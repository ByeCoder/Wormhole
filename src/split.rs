//! Separate-download session pairing (`tunnel.separate_download = true`).
//!
//! Splits one [`MuxSession`] across two authenticated [`Link`]s:
//!
//! * **upload leg** (`LEG_UPLOAD`): carries mux frames from the entry side to the exit side
//!   (dialed to `tunnel.remote`, accepted on `tunnel.listen`).
//! * **download leg** (`LEG_DOWNLOAD`): carries mux frames from the exit side back to the
//!   entry side (dialed to `tunnel.download_remote`, accepted on `tunnel.download_listen` or
//!   the same `tunnel.listen`).
//!
//! Both legs run the normal token handshake ([`channel::connect`] / [`channel::accept`])
//! first, so unauthenticated probes are drained and rejected identically to a single-link
//! tunnel. Inside the encrypted link, the dialing side sends a 20-byte preface (carried as
//! 0-RTT early data alongside the client hello) naming the leg direction and a random
//! 16-byte pair id; once the listening side has both legs of a pair, it answers each with a
//! 4-byte acknowledgement and hands the two halves to [`MuxSession::from_halves`].

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::oneshot;
use tokio::time::{timeout, Instant};

use crate::channel::{self, Link, LinkReader, LinkWriter};
use crate::config::Role;
use crate::crypto::{random_bytes, Crypto};
use crate::mux::{MuxSession, SessionConfig, Side, Transport};
use crate::transport::Dialer;

const SPLIT_MAGIC: [u8; 3] = *b"WHS";
const SPLIT_ACK: [u8; 4] = *b"WHA\0";
const HEADER_LEN: usize = 20;
/// Carries mux frames from `Entry` to `Exit`.
const LEG_UPLOAD: u8 = 0x01;
/// Carries mux frames from `Exit` to `Entry`.
const LEG_DOWNLOAD: u8 = 0x02;
/// Most unmatched half-connections held while waiting for their sibling leg.
const MAX_PENDING: usize = 256;

fn make_header(leg: u8, pair_id: &[u8; 16]) -> [u8; HEADER_LEN] {
    let mut out = [0u8; HEADER_LEN];
    out[..3].copy_from_slice(&SPLIT_MAGIC);
    out[3] = leg;
    out[4..].copy_from_slice(pair_id);
    out
}

fn parse_header(buf: &[u8; HEADER_LEN]) -> io::Result<(u8, [u8; 16])> {
    if buf[..3] != SPLIT_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "peer did not send a separate-download header (check separate_download on both sides)",
        ));
    }
    let leg = buf[3];
    if !matches!(leg, LEG_UPLOAD | LEG_DOWNLOAD) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid separate-download leg role",
        ));
    }
    let mut pair_id = [0u8; 16];
    pair_id.copy_from_slice(&buf[4..]);
    Ok((leg, pair_id))
}

/// Dialing side (entry in `direct` mode, exit in `reverse` mode): opens the upload leg on
/// `up_dialer` and the download leg on `down_dialer` concurrently, waits for the listener to
/// pair them, and starts a [`MuxSession`] over the two legs.
pub async fn connect(
    role: Role,
    up_dialer: &Dialer,
    down_dialer: &Dialer,
    crypto: &Crypto,
    sessions: SessionConfig,
    wait: Duration,
) -> io::Result<MuxSession> {
    let pair_id: [u8; 16] = random_bytes()?;
    let up_hdr = make_header(LEG_UPLOAD, &pair_id);
    let down_hdr = make_header(LEG_DOWNLOAD, &pair_id);
    let (up_link, down_link) = timeout(wait, async {
        tokio::try_join!(
            dial_leg(up_dialer, crypto, &up_hdr),
            dial_leg(down_dialer, crypto, &down_hdr),
        )
    })
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "separate-download handshake timed out",
        )
    })??;
    Ok(build_session(role, up_link, down_link, sessions))
}

async fn dial_leg(
    dialer: &Dialer,
    crypto: &Crypto,
    header: &[u8; HEADER_LEN],
) -> io::Result<Link> {
    let mut link = channel::connect(dialer, crypto, header).await?;
    let mut ack = [0u8; 4];
    link.read_exact(&mut ack).await?;
    if ack != SPLIT_ACK {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid separate-download acknowledgement",
        ));
    }
    Ok(link)
}

struct WaitingLeg {
    leg: u8,
    tx: oneshot::Sender<Link>,
    at: Instant,
}

/// Listening side (exit in `direct` mode, entry in `reverse` mode): pairs incoming upload
/// and download legs by their 16-byte pair id across one or two listeners.
pub struct SplitAcceptor {
    role: Role,
    pending: Mutex<HashMap<[u8; 16], WaitingLeg>>,
}

impl SplitAcceptor {
    pub fn new(role: Role) -> Self {
        Self {
            role,
            pending: Mutex::new(HashMap::new()),
        }
    }

    /// Reads the split header from `link` and pairs it with its sibling leg.
    ///
    /// Returns `Ok(Some(session))` on the task that completes the pair, and `Ok(None)` on the
    /// task that handed its leg over to the waiting sibling.
    pub async fn accept(
        &self,
        mut link: Link,
        pair_timeout: Duration,
        sessions: &SessionConfig,
    ) -> io::Result<Option<MuxSession>> {
        let mut raw = [0u8; HEADER_LEN];
        timeout(pair_timeout, link.read_exact(&mut raw))
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "separate-download header timed out",
                )
            })??;
        let (leg, pair_id) = parse_header(&raw)?;

        let rx = {
            let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            map.retain(|_, w| now.duration_since(w.at) < pair_timeout && !w.tx.is_closed());
            if let Some(waiting) = map.remove(&pair_id) {
                if waiting.leg == leg {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "duplicate separate-download leg role",
                    ));
                }
                return match waiting.tx.send(link) {
                    Ok(()) => Ok(None),
                    Err(_) => Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "sibling separate-download leg timed out",
                    )),
                };
            }
            if map.len() >= MAX_PENDING {
                if let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, w)| w.at)
                    .map(|(k, _)| *k)
                {
                    map.remove(&oldest);
                }
            }
            let (tx, rx) = oneshot::channel();
            map.insert(pair_id, WaitingLeg { leg, tx, at: now });
            rx
        };

        let other = match timeout(pair_timeout, rx).await {
            Ok(Ok(other)) => other,
            _ => {
                let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                map.remove(&pair_id);
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out waiting for separate-download leg",
                ));
            }
        };

        let mut second = other;
        timeout(pair_timeout, async {
            tokio::try_join!(write_ack(&mut link), write_ack(&mut second))
        })
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "separate-download ack timed out",
            )
        })??;

        let (up_link, down_link) = if leg == LEG_UPLOAD {
            (link, second)
        } else {
            (second, link)
        };
        Ok(Some(build_session(
            self.role,
            up_link,
            down_link,
            sessions.clone(),
        )))
    }
}

async fn write_ack(link: &mut Link) -> io::Result<()> {
    link.write_all(&SPLIT_ACK).await?;
    link.flush().await
}

fn build_session(
    role: Role,
    up_link: Link,
    down_link: Link,
    sessions: SessionConfig,
) -> MuxSession {
    let (side, read_link, write_link) = match role {
        Role::Entry => (Side::Client, down_link, up_link),
        Role::Exit => (Side::Server, up_link, down_link),
    };
    let (reader, read_idle_writer) = read_link.into_halves();
    let (write_idle_reader, writer) = write_link.into_halves();
    MuxSession::from_halves(
        SplitReader {
            reader,
            idle_writer: read_idle_writer,
        },
        SplitWriter {
            writer,
            idle_reader: write_idle_reader,
        },
        side,
        sessions,
    )
}

/// Read half of a split session. Keeps the read leg's write half alive so TCP/KCP does not
/// send an early `FIN` that a CDN or proxy could treat as end-of-connection, and flushes any
/// transport-level control replies (such as WebSocket `PONG`s) queued by the reader.
struct SplitReader {
    reader: LinkReader,
    idle_writer: LinkWriter,
}

impl AsyncRead for SplitReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let _ = Pin::new(&mut this.idle_writer).poll_flush(cx);
        let poll = Pin::new(&mut this.reader).poll_read(cx, buf);
        if poll.is_pending() {
            let _ = Pin::new(&mut this.idle_writer).poll_flush(cx);
        }
        poll
    }
}

/// Write half of a split session. Keeps the write leg's read half alive and drains any
/// transport control frames, failing fast if the peer closes the write leg.
struct SplitWriter {
    writer: LinkWriter,
    idle_reader: LinkReader,
}

impl SplitWriter {
    fn check_idle_reader(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        let mut scratch = [0u8; 256];
        loop {
            let mut rb = ReadBuf::new(&mut scratch);
            match Pin::new(&mut self.idle_reader).poll_read(cx, &mut rb) {
                Poll::Pending => return Ok(()),
                Poll::Ready(Err(e)) => return Err(e),
                Poll::Ready(Ok(())) => {
                    if rb.filled().is_empty() {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "separate-download upload leg closed by peer",
                        ));
                    }
                }
            }
        }
    }
}

impl AsyncWrite for SplitWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.check_idle_reader(cx)?;
        Pin::new(&mut this.writer).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.check_idle_reader(cx)?;
        Pin::new(&mut this.writer).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.writer.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check_idle_reader(cx)?;
        Pin::new(&mut this.writer).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bytes::Bytes;

    use super::*;
    use crate::config::{Encryption, TransportKind, Tuning};
    use crate::crypto::ReplayFilter;
    use crate::transport::{Listener, Settings};

    const TOKEN: &str = "split-test-token-01234567";

    fn session_cfg() -> SessionConfig {
        SessionConfig {
            stream_window: 256 * 1024,
            max_streams: 64,
            keepalive: Duration::from_secs(5),
            coalesce: true,
            datagram_buffer: 256 * 1024,
            datagram_queue: 256,
        }
    }

    #[tokio::test]
    async fn split_session_carries_streams_over_same_or_distinct_transports() {
        let tuning = Tuning::for_profile(Default::default());
        let up_settings = Settings {
            kind: TransportKind::Xhttp,
            ..Default::default()
        };
        let down_settings = Settings {
            kind: TransportKind::Ws,
            ..Default::default()
        };
        let up_listener = Listener::bind(&up_settings, "127.0.0.1:0", &tuning)
            .await
            .unwrap();
        let down_listener = Listener::bind(&down_settings, "127.0.0.1:0", &tuning)
            .await
            .unwrap();
        let up_addr = up_listener.local_addr().unwrap().to_string();
        let down_addr = down_listener.local_addr().unwrap().to_string();

        let crypto = Crypto::new(TOKEN, Encryption::Auto).with_mux(true);
        let acceptor = Arc::new(SplitAcceptor::new(Role::Exit));
        let replay = Arc::new(ReplayFilter::default());
        let (srv_tx, srv_rx) = oneshot::channel();
        let srv_tx = Arc::new(Mutex::new(Some(srv_tx)));

        for listener in [up_listener, down_listener] {
            let (crypto, acceptor, replay, srv_tx) = (
                crypto.clone(),
                acceptor.clone(),
                replay.clone(),
                srv_tx.clone(),
            );
            tokio::spawn(async move {
                let (inc, _) = listener.accept().await.unwrap();
                let link = channel::accept(inc, &crypto, &replay, Duration::from_secs(5))
                    .await
                    .unwrap();
                if let Some(s) = acceptor
                    .accept(link, Duration::from_secs(5), &session_cfg())
                    .await
                    .unwrap()
                {
                    if let Some(tx) = srv_tx.lock().unwrap().take() {
                        let _ = tx.send(s);
                    }
                }
            });
        }

        let up_dialer = Dialer::new(&up_settings, &up_addr, &tuning).unwrap();
        let down_dialer = Dialer::new(&down_settings, &down_addr, &tuning).unwrap();
        let client = connect(
            Role::Entry,
            &up_dialer,
            &down_dialer,
            &crypto,
            session_cfg(),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let server = srv_rx.await.unwrap();

        let a = client.open(Bytes::from_static(b"syn")).unwrap();
        let (b, syn) = server.accept().await.unwrap();
        assert_eq!(&syn[..], b"syn");
        a.send(Bytes::from_static(b"upload-payload")).await.unwrap();
        assert_eq!(
            b.recv().await.unwrap().unwrap(),
            Bytes::from_static(b"upload-payload")
        );
        b.send(Bytes::from_static(b"download-payload-direct"))
            .await
            .unwrap();
        assert_eq!(
            a.recv().await.unwrap().unwrap(),
            Bytes::from_static(b"download-payload-direct")
        );
    }
}
