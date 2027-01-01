//! Plain TCP transport.

use std::future::Future;
use std::io;
use std::net::SocketAddr;

use socket2::{SockRef, TcpKeepalive};
use tokio::net::{lookup_host, TcpListener, TcpSocket, TcpStream};
use tokio::time::timeout;

use super::sockopt;
use crate::config::{SockoptConfig, Tuning};

pub struct TcpTransportListener {
    inner: TcpListener,
    tuning: Tuning,
}

impl TcpTransportListener {
    pub async fn bind(addr: &str, tuning: &Tuning) -> io::Result<Self> {
        Ok(Self {
            inner: listen(addr, tuning).await?,
            tuning: tuning.clone(),
        })
    }

    pub async fn accept(&self) -> io::Result<(TcpStream, SocketAddr)> {
        let (stream, peer) = self.inner.accept().await?;
        tune_tunnel_socket(&stream, &self.tuning)?;
        Ok((stream, peer))
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

pub struct TcpTransportDialer {
    addr: String,
    tuning: Tuning,
}

impl TcpTransportDialer {
    pub fn new(addr: &str, tuning: &Tuning) -> Self {
        Self {
            addr: addr.to_owned(),
            tuning: tuning.clone(),
        }
    }

    pub async fn dial(&self) -> io::Result<TcpStream> {
        let open = dial(&self.addr, self.tuning.sockopt.as_deref());
        let stream = in_time(&self.addr, &self.tuning, open).await?;
        tune_tunnel_socket(&stream, &self.tuning)?;
        Ok(stream)
    }
}

/// Connects to `addr` (resolved on every call) within the configured dial timeout.
pub async fn connect(addr: &str, tuning: &Tuning) -> io::Result<TcpStream> {
    let stream = in_time(addr, tuning, TcpStream::connect(addr)).await?;
    stream.set_nodelay(tuning.nodelay)?;
    keep_alive(&stream, tuning)?;
    Ok(stream)
}

/// `open` (connecting to `addr`) within the configured dial timeout.
async fn in_time(
    addr: &str,
    tuning: &Tuning,
    open: impl Future<Output = io::Result<TcpStream>>,
) -> io::Result<TcpStream> {
    timeout(tuning.dial_timeout, open).await.map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("connect to {addr} timed out"),
        )
    })?
}

/// Like [`TcpStream::connect`], with the options of `[tunnel.sockopt]` on the socket before
/// it connects.
async fn dial(addr: &str, options: Option<&SockoptConfig>) -> io::Result<TcpStream> {
    let Some(options) = options else {
        return TcpStream::connect(addr).await;
    };
    let mut last = None;
    for addr in lookup_host(addr).await? {
        let socket = open(addr, options)?;
        match socket.connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(no_address))
}

/// Like [`TcpListener::bind`], with the options of `[tunnel.sockopt]` on the socket before it
/// listens; the connections it accepts have them too.
async fn listen(addr: &str, tuning: &Tuning) -> io::Result<TcpListener> {
    let Some(options) = &tuning.sockopt else {
        return TcpListener::bind(addr).await;
    };
    let mut last = None;
    for addr in lookup_host(addr).await? {
        let socket = open(addr, options)?;
        // As `TcpListener::bind` does.
        #[cfg(not(windows))]
        socket.set_reuseaddr(true)?;
        match socket.bind(addr).and_then(|()| socket.listen(1024)) {
            Ok(listener) => return Ok(listener),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(no_address))
}

/// A TCP socket for `addr` with `options` set.
fn open(addr: SocketAddr, options: &SockoptConfig) -> io::Result<TcpSocket> {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    sockopt::apply(&SockRef::from(&socket), options)?;
    Ok(socket)
}

fn no_address() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "could not resolve to any address",
    )
}

/// TCP keepalive on a user's or a target's connection, so one whose other end vanished
/// (a phone that changed networks, a NAT that forgot it) is noticed and closed instead of
/// staying open for good.
pub fn keep_alive(stream: &TcpStream, tuning: &Tuning) -> io::Result<()> {
    let keepalive = TcpKeepalive::new()
        .with_time(tuning.keepalive)
        .with_interval(tuning.keepalive);
    SockRef::from(stream).set_tcp_keepalive(&keepalive)
}

/// Socket options for long-lived tunnel connections: nodelay plus TCP keepalive,
/// so NAT mappings stay open and dead peers are noticed, and with mux a small
/// unsent-data limit (see [`Tuning::notsent_lowat`]).
fn tune_tunnel_socket(stream: &TcpStream, tuning: &Tuning) -> io::Result<()> {
    stream.set_nodelay(tuning.nodelay)?;
    let keepalive = TcpKeepalive::new()
        .with_time(tuning.keepalive)
        .with_interval(tuning.keepalive);
    let sock = SockRef::from(stream);
    sock.set_tcp_keepalive(&keepalive)?;
    super::mark_dscp(&sock, tuning.dscp);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(lowat) = tuning.notsent_lowat {
        // Only a latency optimisation: an old kernel without it is no reason to fail.
        if let Err(e) = sock.set_tcp_notsent_lowat(lowat) {
            tracing::debug!(error = %e, "TCP_NOTSENT_LOWAT not available");
        }
    }
    Ok(())
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod tests {
    use super::*;
    use crate::config::Profile;

    #[tokio::test]
    async fn tunnel_sockets_get_the_unsent_limit() {
        for lowat in [None, Some(16 * 1024)] {
            let tuning = Tuning {
                notsent_lowat: lowat,
                ..Tuning::for_profile(Profile::Balanced)
            };
            let listener = TcpTransportListener::bind("127.0.0.1:0", &tuning)
                .await
                .unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            let dialer = TcpTransportDialer::new(&addr, &tuning);
            let (dialed, accepted) = tokio::join!(dialer.dial(), listener.accept());
            for stream in [&dialed.unwrap(), &accepted.unwrap().0] {
                let got = SockRef::from(stream).tcp_notsent_lowat().unwrap();
                match lowat {
                    Some(v) => assert_eq!(got, v),
                    // Kernel default: no limit.
                    None => assert!(got == 0 || got == u32::MAX, "{got}"),
                }
            }
        }
    }
}
