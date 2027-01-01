//! Bidirectional byte relay between a user connection and a tunnel connection.
//!
//! Both relays add to the rule's (or the exit's) counters as data goes, not when the
//! connection ends, so a connection that stays open for hours shows up in `status`.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio::time::{sleep, Instant};

use crate::session::{PooledStream, ResetReason, SessionPool, SessionStream};

/// Where a relay counts the bytes it moves: `read` for what it reads from the socket,
/// `written` for what it writes to it.
#[derive(Clone, Copy)]
pub struct Counters<'a> {
    pub read: &'a AtomicU64,
    pub written: &'a AtomicU64,
}

/// Copies data in both directions until both sides are done, counting what is read from
/// and written to `a`. Returns `(a_to_b, b_to_a)` byte counts.
pub async fn relay<A, B>(
    a: &mut A,
    b: &mut B,
    buffer_size: usize,
    counters: Counters<'_>,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let mut a = Counted { io: a, counters };
    tokio::io::copy_bidirectional_with_sizes(&mut a, b, buffer_size, buffer_size).await
}

/// An I/O object that adds what passes through it to [`Counters`].
struct Counted<'a, 'c, T: ?Sized> {
    io: &'a mut T,
    counters: Counters<'c>,
}

impl<T: AsyncRead + Unpin + ?Sized> AsyncRead for Counted<'_, '_, T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut *self.io).poll_read(cx, buf);
        let n = buf.filled().len() - before;
        if n > 0 {
            self.counters.read.fetch_add(n as u64, Relaxed);
        }
        result
    }
}

impl<T: AsyncWrite + Unpin + ?Sized> AsyncWrite for Counted<'_, '_, T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut *self.io).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = result {
            self.counters.written.fetch_add(n as u64, Relaxed);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.io).poll_shutdown(cx)
    }
}

/// Relays between a TCP connection and a session stream without copying payloads in
/// user space: what is read from the socket is handed to the session as is, and what
/// arrives on the stream is written to the socket straight from the frames it came in.
/// Returns `(socket_to_stream, stream_to_socket)` byte counts.
pub async fn relay_stream(
    socket: &mut TcpStream,
    stream: &SessionStream,
    buffer_size: usize,
    counters: Counters<'_>,
) -> io::Result<(u64, u64)> {
    relay_stream_with(socket, stream, buffer_size, counters, HALF_CLOSED_IDLE).await
}

/// How long a connection may stay open after one of its directions has ended while
/// nothing moves the other way. Without it, a user that sent its FIN (or got ours) and
/// then went silent for good kept the connection, its stream and its buffers until the
/// tunnel restarted.
pub const HALF_CLOSED_IDLE: Duration = Duration::from_secs(120);

/// Initial user->tunnel bytes buffered until the first response byte arrives, allowing
/// transparent zero-drop failover to another session in `multi` / `auto` if the selected
/// session dies or stalls before delivering any response.
const EARLY_REPLAY_CAP: usize = 64 * 1024;
/// Extra sessions tried when the initial session drops before any byte reaches the user.
const MAX_EARLY_RETRIES: usize = 2;
/// How long a session's ping + receive silence must both stall before switching an
/// unanswered early stream to another healthy session in the pool.
const EARLY_STALL_SWITCH: Duration = Duration::from_secs(3);
const STALL_POLL: Duration = Duration::from_millis(500);

/// Entry-side mux relay with zero-drop early failover: buffers up to [`EARLY_REPLAY_CAP`]
/// of the user's initial request until the first byte comes back from the exit side (then
/// drops the buffer immediately). If the chosen session fails or blackholes before any
/// byte is written back to `socket`, marks that session degraded and transparently replays
/// the buffered request on another healthy session in `pool`.
#[allow(clippy::too_many_arguments)]
pub async fn relay_stream_resilient(
    socket: &mut TcpStream,
    first: PooledStream,
    pool: &SessionPool,
    open: &Bytes,
    retry_wait: Duration,
    buffer_size: usize,
    counters: Counters<'_>,
) -> io::Result<(u64, u64)> {
    let (mut from_socket, mut to_socket) = socket.split();
    let mut current = first;
    let mut excluded: Vec<u64> = Vec::new();
    let mut replay: Vec<Bytes> = Vec::new();
    let mut replay_bytes = 0usize;
    let mut replay_overflow = false;
    let mut user_eof = false;
    let mut up_total = 0u64;
    let mut read_buf = BytesMut::with_capacity(buffer_size);

    // Phase 1: wait for the first downstream chunk (or clean EOF) while streaming initial
    // user bytes into `current.stream` and holding up to `EARLY_REPLAY_CAP` for replay.
    let first_down: Option<Bytes> = 'early: loop {
        enum EarlyEvent {
            UpRead(io::Result<usize>),
            DownRecv(io::Result<Option<Bytes>>),
            SessionStalled,
        }

        let event = {
            let up_fut = async {
                if user_eof {
                    std::future::pending().await
                } else {
                    if read_buf.capacity() < buffer_size / 4 {
                        read_buf.reserve(buffer_size);
                    }
                    EarlyEvent::UpRead(from_socket.read_buf(&mut read_buf).await)
                }
            };
            let stall_fut = async {
                loop {
                    sleep(STALL_POLL).await;
                    let mut check_excl = excluded.clone();
                    check_excl.push(current.session_id);
                    if pool.is_session_stalled(current.session_id, EARLY_STALL_SWITCH)
                        && pool.has_alternative(&check_excl)
                    {
                        return EarlyEvent::SessionStalled;
                    }
                }
            };
            tokio::select! {
                ev = up_fut => ev,
                res = current.stream.recv() => EarlyEvent::DownRecv(res),
                ev = stall_fut => ev,
            }
        };

        let fail_err = match event {
            EarlyEvent::UpRead(Ok(0)) => {
                user_eof = true;
                match current.stream.finish() {
                    Ok(()) => continue 'early,
                    Err(e) => e,
                }
            }
            EarlyEvent::UpRead(Ok(_)) => {
                let chunk = read_buf.split().freeze();
                let n = chunk.len();
                up_total += n as u64;
                counters.read.fetch_add(n as u64, Relaxed);
                if !replay_overflow {
                    if replay_bytes + n <= EARLY_REPLAY_CAP {
                        replay_bytes += n;
                        replay.push(chunk.clone());
                    } else {
                        replay.clear();
                        replay_overflow = true;
                    }
                }
                match current.stream.send(chunk).await {
                    Ok(()) => continue 'early,
                    Err(e) => e,
                }
            }
            EarlyEvent::UpRead(Err(e)) => return Err(e),
            EarlyEvent::DownRecv(Ok(first_chunk)) => break 'early first_chunk,
            EarlyEvent::DownRecv(Err(e)) => e,
            EarlyEvent::SessionStalled => {
                io::Error::new(io::ErrorKind::TimedOut, "mux session stalled before answer")
            }
        };

        if replay_overflow
            || excluded.len() >= MAX_EARLY_RETRIES
            || is_target_rejection(&fail_err, &current.stream)
        {
            return Err(fail_err);
        }

        pool.report_stream_failure(current.session_id);
        excluded.push(current.session_id);
        if !pool.has_alternative(&excluded) {
            return Err(fail_err);
        }
        let deadline = Instant::now() + retry_wait;
        let Ok(next) = pool.open_tracked(open.clone(), deadline, &excluded).await else {
            return Err(fail_err);
        };
        current = next;
        // Replay buffered initial request bytes onto the replacement stream.
        let mut replay_failed = None;
        for chunk in &replay {
            if let Err(e) = current.stream.send(chunk.clone()).await {
                replay_failed = Some(e);
                break;
            }
        }
        if replay_failed.is_none() && user_eof {
            replay_failed = current.stream.finish().err();
        }
        if let Some(e) = replay_failed {
            if excluded.len() >= MAX_EARLY_RETRIES || is_target_rejection(&e, &current.stream) {
                return Err(e);
            }
            pool.report_stream_failure(current.session_id);
            excluded.push(current.session_id);
            let deadline = Instant::now() + retry_wait;
            let Ok(next) = pool.open_tracked(open.clone(), deadline, &excluded).await else {
                return Err(e);
            };
            current = next;
            for chunk in &replay {
                current.stream.send(chunk.clone()).await?;
            }
            if user_eof {
                current.stream.finish()?;
            }
        }
    };

    // First downstream answer arrived: drop replay memory immediately for zero steady-state
    // overhead and continue bidirectional streaming.
    drop(replay);

    let ended = Ended::default();
    if user_eof {
        ended.set();
    }
    let stream = &current.stream;
    let idle = HALF_CLOSED_IDLE;

    let up = async {
        if user_eof {
            return Ok(up_total);
        }
        loop {
            if read_buf.capacity() < buffer_size / 4 {
                read_buf.reserve(buffer_size);
            }
            if ended
                .within(idle, from_socket.read_buf(&mut read_buf))
                .await?
                == 0
            {
                stream.finish()?;
                ended.set();
                return Ok(up_total);
            }
            let n = read_buf.len() as u64;
            up_total += n;
            counters.read.fetch_add(n, Relaxed);
            ended
                .within(idle, stream.send(read_buf.split().freeze()))
                .await?;
        }
    };
    let down = async {
        let mut down_total = 0u64;
        if let Some(chunk) = first_down {
            ended.within(idle, to_socket.write_all(&chunk)).await?;
            let n = chunk.len() as u64;
            down_total += n;
            counters.written.fetch_add(n, Relaxed);
            while let Some(chunk) = ended.within(idle, stream.recv()).await? {
                ended.within(idle, to_socket.write_all(&chunk)).await?;
                let n = chunk.len() as u64;
                down_total += n;
                counters.written.fetch_add(n, Relaxed);
            }
        }
        to_socket.shutdown().await?;
        ended.set();
        Ok(down_total)
    };
    tokio::try_join!(up, down)
}

fn is_target_rejection(err: &io::Error, stream: &SessionStream) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionRefused | io::ErrorKind::Unsupported
    ) || matches!(
        stream.reset_reason(),
        Some(ResetReason::DialFailed | ResetReason::Unsupported | ResetReason::Protocol)
    )
}

async fn relay_stream_with(
    socket: &mut TcpStream,
    stream: &SessionStream,
    buffer_size: usize,
    counters: Counters<'_>,
    idle: Duration,
) -> io::Result<(u64, u64)> {
    let (mut from_socket, mut to_socket) = socket.split();
    let ended = Ended::default();
    let up = async {
        let mut buf = BytesMut::new();
        let mut total = 0u64;
        loop {
            // Chunks already handed to the mux keep their part of the allocation alive;
            // start a fresh one once little room is left.
            if buf.capacity() < buffer_size / 4 {
                buf.reserve(buffer_size);
            }
            if ended.within(idle, from_socket.read_buf(&mut buf)).await? == 0 {
                stream.finish()?;
                ended.set();
                return Ok(total);
            }
            total += buf.len() as u64;
            counters.read.fetch_add(buf.len() as u64, Relaxed);
            ended
                .within(idle, stream.send(buf.split().freeze()))
                .await?;
        }
    };
    let down = async {
        let mut total = 0u64;
        while let Some(chunk) = ended.within(idle, stream.recv()).await? {
            ended.within(idle, to_socket.write_all(&chunk)).await?;
            total += chunk.len() as u64;
            counters.written.fetch_add(chunk.len() as u64, Relaxed);
        }
        to_socket.shutdown().await?;
        ended.set();
        Ok(total)
    };
    tokio::try_join!(up, down)
}

/// Set once one direction of a relay has ended; from then on the other one has to keep
/// moving.
#[derive(Default)]
struct Ended {
    done: AtomicBool,
    notify: Notify,
}

impl Ended {
    fn set(&self) {
        self.done.store(true, Relaxed);
        self.notify.notify_waiters();
    }

    /// `io`, or a timeout once the other direction has ended and `io` waited `idle`.
    async fn within<T>(
        &self,
        idle: Duration,
        io: impl Future<Output = io::Result<T>>,
    ) -> io::Result<T> {
        let half_closed = async {
            loop {
                // Made before the flag is read, so a `set` in between still wakes it.
                let woken = self.notify.notified();
                if self.done.load(Relaxed) {
                    break;
                }
                woken.await;
            }
            sleep(idle).await;
        };
        tokio::select! {
            result = io => result,
            () = half_closed => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "half-closed connection was idle",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mux::{MuxSession, Side};
    use bytes::Bytes;

    /// The exit side ends its half (a target that answered and closed), the user takes
    /// our FIN and then never sends nor closes: the relay gives up instead of waiting.
    #[tokio::test]
    async fn a_half_closed_connection_that_goes_silent_is_closed() {
        let config = crate::mux::tests::config();
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (near, far) = (
            MuxSession::new(a, Side::Client, config.clone()),
            MuxSession::new(b, Side::Server, config),
        );
        let remote = near.open(Bytes::from_static(b"open")).unwrap();
        let (stream, _) = far.accept().await.unwrap();
        let stream = SessionStream::from(stream);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut user = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut socket, _) = listener.accept().await.unwrap();

        remote.send(Bytes::from_static(b"answer")).await.unwrap();
        remote.finish().unwrap();
        let (read, written) = (AtomicU64::new(0), AtomicU64::new(0));
        let counters = Counters {
            read: &read,
            written: &written,
        };
        let relaying = relay_stream_with(
            &mut socket,
            &stream,
            256,
            counters,
            Duration::from_millis(200),
        );
        let result = tokio::time::timeout(Duration::from_secs(5), relaying)
            .await
            .expect("the relay waited for the silent user for good");
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        // The user got the answer and the end of it; its own side stays open.
        let mut got = Vec::new();
        user.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"answer");
    }

    /// Data that keeps moving holds a half-closed connection open.
    #[tokio::test]
    async fn a_half_closed_connection_that_still_moves_stays() {
        let config = crate::mux::tests::config();
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (near, far) = (
            MuxSession::new(a, Side::Client, config.clone()),
            MuxSession::new(b, Side::Server, config),
        );
        let remote = near.open(Bytes::from_static(b"open")).unwrap();
        let (stream, _) = far.accept().await.unwrap();
        let stream = SessionStream::from(stream);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut user = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut socket, _) = listener.accept().await.unwrap();
        let relaying = tokio::spawn(async move {
            let (read, written) = (AtomicU64::new(0), AtomicU64::new(0));
            let counters = Counters {
                read: &read,
                written: &written,
            };
            relay_stream_with(
                &mut socket,
                &stream,
                256,
                counters,
                Duration::from_millis(300),
            )
            .await
        });
        // The user is done sending; the answer comes slowly, a chunk every 100 ms.
        user.shutdown().await.unwrap();
        for _ in 0..8 {
            remote.send(Bytes::from_static(b"x")).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        remote.finish().unwrap();
        let mut got = Vec::new();
        user.read_to_end(&mut got).await.unwrap();
        assert_eq!(got.len(), 8);
        assert_eq!(relaying.await.unwrap().unwrap(), (0, 8));
    }

    #[tokio::test]
    async fn relay_counts_both_ways_as_it_goes() {
        let (mut user, mut a) = tokio::io::duplex(1024);
        let (mut b, mut target) = tokio::io::duplex(1024);
        let relaying = tokio::spawn(async move {
            let (read, written) = (AtomicU64::new(0), AtomicU64::new(0));
            let counters = Counters {
                read: &read,
                written: &written,
            };
            relay(&mut a, &mut b, 256, counters).await.unwrap();
            (read.into_inner(), written.into_inner())
        });
        // More than the pipes hold, so writing and reading go on together.
        let mut got = vec![0; 3000];
        let (sent, received) =
            tokio::join!(user.write_all(&[1; 3000]), target.read_exact(&mut got));
        sent.unwrap();
        received.unwrap();
        target.write_all(&[2; 500]).await.unwrap();
        let mut back = vec![0; 500];
        user.read_exact(&mut back).await.unwrap();
        drop((user, target));
        // Read from the user's side: 3000; written to it: 500.
        assert_eq!(relaying.await.unwrap(), (3000, 500));
    }

    #[tokio::test]
    async fn early_session_drop_fails_over_and_replays_initial_request_without_loss() {
        let cfg = crate::mux::tests::config();
        let (a1, b1) = tokio::io::duplex(64 * 1024);
        let (a2, b2) = tokio::io::duplex(64 * 1024);
        let s1 = std::sync::Arc::new(crate::session::Session::Kmux(MuxSession::new(
            a1,
            Side::Client,
            cfg.clone(),
        )));
        let peer1 = MuxSession::new(b1, Side::Server, cfg.clone());
        let s2 = std::sync::Arc::new(crate::session::Session::Kmux(MuxSession::new(
            a2,
            Side::Client,
            cfg.clone(),
        )));
        let peer2 = std::sync::Arc::new(MuxSession::new(b2, Side::Server, cfg));

        let pool = std::sync::Arc::new(SessionPool::default());
        pool.add(s1);
        let open = Bytes::from_static(b"instagram-reel");
        let first = pool
            .open_tracked(open.clone(), Instant::now() + Duration::from_secs(2), &[])
            .await
            .unwrap();
        // Second healthy transport session is also in the pool.
        pool.add(s2);

        // Session 1 accepts the stream and then its underlying connection drops before
        // sending a single response byte!
        tokio::spawn(async move {
            let (_dropped_stream, _) = peer1.accept().await.unwrap();
            tokio::time::sleep(Duration::from_millis(40)).await;
            drop(peer1);
        });

        // Session 2 receives the replayed request intact and answers with video bytes.
        let peer2_task = peer2.clone();
        tokio::spawn(async move {
            let (stream, syn) = peer2_task.accept().await.unwrap();
            assert_eq!(&syn[..], b"instagram-reel");
            let req = stream.recv().await.unwrap().unwrap();
            assert_eq!(&req[..], b"GET /reel/123 HTTP/1.1\r\n\r\n");
            stream
                .send(Bytes::from_static(b"HTTP/1.1 200 OK\r\n\r\nVIDEO"))
                .await
                .unwrap();
            stream.finish().unwrap();
            let _ = stream.recv().await;
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut user = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut socket, _) = listener.accept().await.unwrap();

        let p = pool.clone();
        let relaying = tokio::spawn(async move {
            let (read, written) = (AtomicU64::new(0), AtomicU64::new(0));
            let counters = Counters {
                read: &read,
                written: &written,
            };
            let counts = relay_stream_resilient(
                &mut socket,
                first,
                &p,
                &open,
                Duration::from_secs(2),
                4096,
                counters,
            )
            .await
            .unwrap();
            assert_eq!(
                (read.into_inner(), written.into_inner()),
                (26, 24),
                "replayed request bytes are counted once"
            );
            counts
        });

        user.write_all(b"GET /reel/123 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        user.shutdown().await.unwrap();
        let mut resp = Vec::new();
        user.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"HTTP/1.1 200 OK\r\n\r\nVIDEO");
        assert_eq!(relaying.await.unwrap(), (26, 24));
    }
}
