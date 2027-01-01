//! Tunnel transports.
//!
//! Each transport provides a [`Listener`] and a [`Dialer`] that produce [`TunnelStream`]s.
//! Dispatch is done with enums instead of trait objects so the hot path stays
//! statically dispatched. New transports (udp) are added as new
//! variants. `tcpmux` is the `tcp` transport with mux on top, so it has no variant;
//! `ws` and `wss` share the WebSocket code and differ only in the TLS layer, and their
//! `httpupgrade` and `tls` modes (`tunnel.ws.mode`) are the same code with the framing
//! (and for `tls`, the HTTP upgrade) left out.

pub mod dns;
#[cfg(feature = "grpc")]
pub mod grpc;
pub mod icmp;
#[cfg(feature = "kcp")]
pub mod kcp;
#[cfg(not(feature = "kcp"))]
#[path = "kcp_disabled.rs"]
pub mod kcp;
pub mod paqet;
#[cfg(feature = "quic")]
pub mod quic;
#[cfg(feature = "quic")]
mod quic_obfs;
#[cfg(feature = "quic")]
mod quic_wire;
#[cfg(feature = "shadowtls")]
pub mod shadowtls;
pub mod sockopt;
pub mod tcp;
pub mod tls;
pub mod ws;
pub mod xhttp;

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use crate::config::{TlsConfig, TransportKind, Tuning, TunnelConfig, WsConfig};
use crate::wire::{self, Leg, TcpGuard};

/// A TLS connection over TCP, either side.
pub type TlsTcp = tokio_rustls::TlsStream<TcpStream>;

/// The transport part of `[tunnel]`: everything listeners and dialers need besides the
/// address.
#[derive(Debug, Clone, Default)]
pub struct Settings {
    pub kind: TransportKind,
    pub ws: Option<WsConfig>,
    pub tls: Option<TlsConfig>,
    /// A listening `wss` serves a self-signed certificate it makes at startup, not files
    /// (`auto`, where the tunnel's own handshake proves both sides).
    pub own_cert: bool,
    pub kcp: kcp::KcpParams,
    /// The tunnel token, for transports that authenticate the carrier (`shadowtls`).
    pub token: String,
    /// `[tunnel.shadowtls]`, for the `shadowtls` transport.
    pub shadowtls: Option<crate::config::ShadowtlsConfig>,
}

impl Settings {
    /// `kcp`: `[tunnel.kcp]` with the profile's defaults (`Config::kcp`). Paqet reuses
    /// those settings with its own packet key and carrier.
    pub fn new(tunnel: &TunnelConfig, kcp: crate::config::KcpConfig) -> Self {
        Self::for_kind(tunnel.transport, tunnel, kcp)
    }

    /// Settings for running `kind` (e.g. `tunnel.download_transport`) using `tunnel`'s
    /// shared transport sub-tables.
    pub fn for_kind(
        kind: TransportKind,
        tunnel: &TunnelConfig,
        kcp: crate::config::KcpConfig,
    ) -> Self {
        let kcp = match kind {
            TransportKind::Paqet => kcp::KcpParams::new_paqet(tunnel, kcp),
            TransportKind::Spoof => kcp::KcpParams::new_spoof(tunnel, kcp),
            TransportKind::Icmp => kcp::KcpParams::new_icmp(tunnel, kcp),
            TransportKind::Dns => kcp::KcpParams::new_dns(tunnel, kcp),
            _ => kcp::KcpParams::new(tunnel, kcp),
        };
        Self {
            kind,
            ws: tunnel.ws.clone(),
            tls: tunnel.tls.clone(),
            own_cert: false,
            kcp,
            token: tunnel.token.clone(),
            shadowtls: tunnel.shadowtls.clone(),
        }
    }
}

pub enum Listener {
    Tcp(tcp::TcpTransportListener),
    /// `ws`, or `wss` with the acceptor.
    Ws(
        tcp::TcpTransportListener,
        Arc<ws::ServerConfig>,
        Option<TlsAcceptor>,
    ),
    Kcp(kcp::KcpListener),
    #[cfg(feature = "grpc")]
    Grpc(tcp::TcpTransportListener),
    Xhttp(tcp::TcpTransportListener),
    #[cfg(feature = "shadowtls")]
    Shadowtls(tcp::TcpTransportListener, String, String),
}

impl Listener {
    pub async fn bind(settings: &Settings, addr: &str, tuning: &Tuning) -> io::Result<Self> {
        // Certificate problems are reported before the port is taken.
        let tls = match settings.kind {
            TransportKind::Wss if settings.own_cert => Some(tls::self_signed_acceptor()?),
            TransportKind::Wss => {
                let tls = settings.tls.as_ref();
                let (Some(cert), Some(key)) = (
                    tls.and_then(|t| t.cert.as_deref()),
                    tls.and_then(|t| t.key.as_deref()),
                ) else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "wss needs tunnel.tls.cert and tunnel.tls.key",
                    ));
                };
                Some(tls::acceptor(cert, key)?)
            }
            _ => None,
        };
        match settings.kind {
            TransportKind::Quic | TransportKind::Auto | TransportKind::Multi => {
                return Err(not_a_stream_transport())
            }
            TransportKind::Kcp
            | TransportKind::Paqet
            | TransportKind::Spoof
            | TransportKind::Icmp
            | TransportKind::Dns => {
                let listener = kcp::KcpListener::bind(addr, &settings.kcp, tuning).await?;
                return Ok(Self::Kcp(listener));
            }
            _ => {}
        }
        #[cfg(feature = "grpc")]
        if settings.kind == TransportKind::Grpc {
            let tcp = tcp::TcpTransportListener::bind(addr, tuning).await?;
            return Ok(Self::Grpc(tcp));
        }
        #[cfg(not(feature = "grpc"))]
        if settings.kind == TransportKind::Grpc {
            return Err(grpc_not_built());
        }
        if settings.kind == TransportKind::Xhttp {
            let tcp = tcp::TcpTransportListener::bind(addr, tuning).await?;
            return Ok(Self::Xhttp(tcp));
        }
        #[cfg(feature = "shadowtls")]
        if settings.kind == TransportKind::Shadowtls {
            let st = settings.shadowtls.as_ref().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "shadowtls needs [tunnel.shadowtls]",
                )
            })?;
            let tcp = tcp::TcpTransportListener::bind(addr, tuning).await?;
            return Ok(Self::Shadowtls(
                tcp,
                settings.token.clone(),
                st.handshake.clone(),
            ));
        }
        #[cfg(not(feature = "shadowtls"))]
        if settings.kind == TransportKind::Shadowtls {
            return Err(shadowtls_not_built());
        }
        let tcp = tcp::TcpTransportListener::bind(addr, tuning).await?;
        match settings.kind {
            TransportKind::Quic
            | TransportKind::Kcp
            | TransportKind::Paqet
            | TransportKind::Spoof
            | TransportKind::Icmp
            | TransportKind::Dns
            | TransportKind::Grpc
            | TransportKind::Xhttp
            | TransportKind::Shadowtls
            | TransportKind::Auto
            | TransportKind::Multi => unreachable!("handled above"),
            TransportKind::Tcp | TransportKind::Tcpmux => Ok(Self::Tcp(tcp)),
            TransportKind::Ws | TransportKind::Wss => Ok(Self::Ws(
                tcp,
                Arc::new(ws::ServerConfig::new(settings.ws.as_ref())),
                tls,
            )),
        }
    }

    /// Accepts a connection. Transports with their own handshake (TLS, the WebSocket
    /// upgrade) finish it in [`Incoming::establish`], so a slow client never holds up
    /// the accept loop.
    pub async fn accept(&self) -> io::Result<(Incoming, SocketAddr)> {
        match self {
            Self::Tcp(l) => {
                let (s, peer) = l.accept().await?;
                Ok((Incoming::Tcp(link_guard(&s), s), peer))
            }
            Self::Ws(l, config, tls) => {
                let (stream, peer) = l.accept().await?;
                let incoming = Incoming::Ws {
                    guard: link_guard(&stream),
                    stream,
                    config: config.clone(),
                    tls: tls.clone(),
                    peer,
                };
                Ok((incoming, peer))
            }
            Self::Kcp(l) => {
                let (s, peer) = l.accept().await?;
                Ok((Incoming::Kcp(s), peer))
            }
            #[cfg(feature = "grpc")]
            Self::Grpc(l) => {
                let (s, peer) = l.accept().await?;
                Ok((Incoming::Grpc(link_guard(&s), s, peer), peer))
            }
            Self::Xhttp(l) => {
                let (s, peer) = l.accept().await?;
                Ok((Incoming::Xhttp(link_guard(&s), s, peer), peer))
            }
            #[cfg(feature = "shadowtls")]
            Self::Shadowtls(l, token, handshake) => {
                let (s, peer) = l.accept().await?;
                Ok((
                    Incoming::Shadowtls(link_guard(&s), s, peer, token.clone(), handshake.clone()),
                    peer,
                ))
            }
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Tcp(l) | Self::Ws(l, ..) => l.local_addr(),
            Self::Kcp(l) => l.local_addr(),
            #[cfg(feature = "grpc")]
            Self::Grpc(l) => l.local_addr(),
            Self::Xhttp(l) => l.local_addr(),
            #[cfg(feature = "shadowtls")]
            Self::Shadowtls(l, ..) => l.local_addr(),
        }
    }
}

/// An accepted connection whose transport handshake may still be pending.
pub enum Incoming {
    Tcp(TcpGuard, TcpStream),
    Ws {
        /// First, so it is dropped while the socket is still open.
        guard: TcpGuard,
        stream: TcpStream,
        config: Arc<ws::ServerConfig>,
        tls: Option<TlsAcceptor>,
        peer: SocketAddr,
    },
    Kcp(kcp::KcpStream),
    #[cfg(feature = "grpc")]
    Grpc(TcpGuard, TcpStream, SocketAddr),
    Xhttp(TcpGuard, TcpStream, SocketAddr),
    #[cfg(feature = "shadowtls")]
    Shadowtls(TcpGuard, TcpStream, SocketAddr, String, String),
}

impl Incoming {
    /// Finishes the transport handshake. A rejected WebSocket upgrade has already been
    /// answered (`404`) and closed when this returns an error. Callers bound the time.
    ///
    /// With WebSocket early data the `101` is held back until the first write, so the
    /// caller can still [`TunnelStream::reject_upgrade`] after checking what it read.
    pub async fn establish(self) -> io::Result<TunnelStream> {
        match self {
            Self::Tcp(g, s) => Ok(TunnelStream::Tcp(g, s)),
            Self::Kcp(s) => Ok(TunnelStream::Kcp(s)),
            #[cfg(feature = "grpc")]
            Self::Grpc(guard, stream, _peer) => {
                let (reader, writer) = grpc::accept(stream).await?;
                Ok(TunnelStream::Grpc(
                    guard,
                    grpc::GrpcStream::new(reader, writer),
                ))
            }
            Self::Xhttp(guard, mut stream, _peer) => {
                let read_ahead = xhttp::server_handshake(&mut stream).await?;
                let (r, w) = stream.into_split();
                let stream = xhttp::XhttpStream::new(
                    xhttp::XhttpReader::new(r, read_ahead),
                    xhttp::XhttpWriter::new(w),
                );
                Ok(TunnelStream::Xhttp(guard, stream))
            }
            #[cfg(feature = "shadowtls")]
            Self::Shadowtls(guard, stream, _peer, token, handshake) => {
                match shadowtls::accept(stream, &token, &handshake).await? {
                    Some(s) => Ok(TunnelStream::Shadow(guard, s)),
                    None => Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "shadowtls relayed an active probe",
                    )),
                }
            }
            Self::Ws {
                guard,
                mut stream,
                config,
                tls: None,
                peer,
            } => {
                let accepted = ws::upgrade::accept(&mut stream, &config, peer).await?;
                let (r, w) = stream.into_split();
                let ws = ws::WsStream::accepted(r, w, accepted)?.unframed(config.mode().unframed());
                let mut stream = TunnelStream::Ws(guard, ws);
                stream.answer_upgrade().await?;
                Ok(stream)
            }
            Self::Ws {
                guard,
                stream,
                config,
                tls: Some(acceptor),
                peer,
            } => {
                let mut stream = TlsTcp::Server(acceptor.accept(stream).await?);
                let ws = if config.mode().upgrades() {
                    let accepted = ws::upgrade::accept(&mut stream, &config, peer).await?;
                    let (r, w) = tokio::io::split(stream);
                    ws::WsStream::accepted(r, w, accepted)?.unframed(config.mode().unframed())
                } else {
                    // `tls`: the tunnel's bytes start right after the TLS handshake.
                    let (r, w) = tokio::io::split(stream);
                    ws::WsStream::new(r, w, ws::Role::Server, &[])?.unframed(true)
                };
                let mut stream = TunnelStream::Wss(guard, Box::new(ws));
                stream.answer_upgrade().await?;
                Ok(stream)
            }
        }
    }
}

pub enum Dialer {
    Tcp(tcp::TcpTransportDialer),
    Ws(tcp::TcpTransportDialer, Box<WsDialer>),
    Kcp(kcp::KcpDialer),
    #[cfg(feature = "grpc")]
    Grpc(tcp::TcpTransportDialer, String),
    Xhttp(tcp::TcpTransportDialer, String),
    #[cfg(feature = "shadowtls")]
    Shadowtls(tcp::TcpTransportDialer, String, String),
}

/// WebSocket part of a [`Dialer`].
pub struct WsDialer {
    config: ws::ClientConfig,
    /// Set for `wss`.
    tls: Option<tls::Client>,
    /// Bound on the TLS handshake plus the upgrade round trip.
    timeout: Duration,
}

impl Dialer {
    pub fn new(settings: &Settings, addr: &str, tuning: &Tuning) -> io::Result<Self> {
        if matches!(
            settings.kind,
            TransportKind::Kcp
                | TransportKind::Paqet
                | TransportKind::Spoof
                | TransportKind::Icmp
                | TransportKind::Dns
        ) {
            return Ok(Self::Kcp(kcp::KcpDialer::new(addr, &settings.kcp, tuning)));
        }
        let tcp = tcp::TcpTransportDialer::new(addr, tuning);
        #[cfg(feature = "grpc")]
        if settings.kind == TransportKind::Grpc {
            return Ok(Self::Grpc(tcp, addr.to_string()));
        }
        #[cfg(not(feature = "grpc"))]
        if settings.kind == TransportKind::Grpc {
            return Err(grpc_not_built());
        }
        if settings.kind == TransportKind::Xhttp {
            return Ok(Self::Xhttp(tcp, addr.to_string()));
        }
        #[cfg(feature = "shadowtls")]
        if settings.kind == TransportKind::Shadowtls {
            let st = settings.shadowtls.as_ref().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "shadowtls needs [tunnel.shadowtls]",
                )
            })?;
            return Ok(Self::Shadowtls(
                tcp,
                settings.token.clone(),
                host_only(&st.handshake),
            ));
        }
        #[cfg(not(feature = "shadowtls"))]
        if settings.kind == TransportKind::Shadowtls {
            return Err(shadowtls_not_built());
        }
        let ws = settings.ws.as_ref();
        let (config, tls) = match settings.kind {
            TransportKind::Tcp | TransportKind::Tcpmux => return Ok(Self::Tcp(tcp)),
            TransportKind::Quic | TransportKind::Auto | TransportKind::Multi => {
                return Err(not_a_stream_transport())
            }
            TransportKind::Kcp
            | TransportKind::Paqet
            | TransportKind::Spoof
            | TransportKind::Icmp
            | TransportKind::Dns
            | TransportKind::Grpc
            | TransportKind::Xhttp
            | TransportKind::Shadowtls => {
                unreachable!("handled above")
            }
            TransportKind::Ws => (ws::ClientConfig::new(ws, addr, "http", 80), None),
            TransportKind::Wss => {
                // SNI: tls.sni, else the Host we send, else the host we dial.
                let host = ws.and_then(|w| w.host.as_deref()).unwrap_or(addr);
                let name = ws::upgrade::split_port(host).0;
                let name = name.trim_start_matches('[').trim_end_matches(']');
                let tls = tls::Client::new(settings.tls.as_ref(), name)?;
                (ws::ClientConfig::new(ws, addr, "https", 443), Some(tls))
            }
        };
        let dialer = WsDialer {
            config,
            tls,
            timeout: tuning.handshake_timeout,
        };
        Ok(Self::Ws(tcp, Box::new(dialer)))
    }

    pub async fn dial(&self) -> io::Result<TunnelStream> {
        self.dial_with(&[]).await
    }

    /// Dials and sends `first` (possibly empty) as the first bytes of the connection:
    /// in the upgrade request itself when WebSocket early data is on and it fits,
    /// otherwise as the first write.
    pub async fn dial_with(&self, first: &[u8]) -> io::Result<TunnelStream> {
        match self {
            Self::Tcp(d) => {
                let mut stream = d.dial().await?;
                if !first.is_empty() {
                    stream.write_all(first).await?;
                    stream.flush().await?;
                }
                Ok(TunnelStream::Tcp(link_guard(&stream), stream))
            }
            Self::Kcp(d) => {
                let mut stream = d.dial().await?;
                if !first.is_empty() {
                    stream.write_all(first).await?;
                }
                Ok(TunnelStream::Kcp(stream))
            }
            #[cfg(feature = "grpc")]
            Self::Grpc(d, authority) => {
                let stream = d.dial().await?;
                let guard = link_guard(&stream);
                let (reader, mut writer) = grpc::connect(stream, authority).await?;
                if !first.is_empty() {
                    writer.write_all(first).await?;
                    writer.flush().await?;
                }
                Ok(TunnelStream::Grpc(
                    guard,
                    grpc::GrpcStream::new(reader, writer),
                ))
            }
            Self::Xhttp(d, host) => {
                let mut stream = d.dial().await?;
                let guard = link_guard(&stream);
                let read_ahead = xhttp::client_handshake(&mut stream, host).await?;
                let (r, w) = stream.into_split();
                let mut out = xhttp::XhttpStream::new(
                    xhttp::XhttpReader::new(r, read_ahead),
                    xhttp::XhttpWriter::new(w),
                );
                if !first.is_empty() {
                    out.write_all(first).await?;
                    out.flush().await?;
                }
                Ok(TunnelStream::Xhttp(guard, out))
            }
            #[cfg(feature = "shadowtls")]
            Self::Shadowtls(d, token, base) => {
                let stream = d.dial().await?;
                let guard = link_guard(&stream);
                let mut s = shadowtls::connect(stream, token, base).await?;
                if !first.is_empty() {
                    s.write_all(first).await?;
                    s.flush().await?;
                }
                Ok(TunnelStream::Shadow(guard, s))
            }
            Self::Ws(d, ws) => {
                let stream = d.dial().await?;
                timeout(ws.timeout, ws.establish(stream, first))
                    .await
                    .map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::TimedOut,
                            "TLS or websocket handshake timed out",
                        )
                    })?
            }
        }
    }
}

impl WsDialer {
    async fn establish(&self, mut stream: TcpStream, first: &[u8]) -> io::Result<TunnelStream> {
        let early = self.config.early_data() && first.len() <= ws::upgrade::MAX_EARLY_DATA;
        let (early, late) = if early {
            (first, &[][..])
        } else {
            (&[][..], first)
        };
        let guard = link_guard(&stream);
        let mode = self.config.mode();
        let mut stream = match &self.tls {
            None => {
                let read_ahead = ws::upgrade::connect(&mut stream, &self.config, early).await?;
                let (r, w) = stream.into_split();
                let ws = ws::WsStream::new(r, w, ws::Role::Client, &read_ahead)?
                    .unframed(mode.unframed());
                TunnelStream::Ws(guard, ws)
            }
            Some(tls) => {
                let mut stream = TlsTcp::Client(tls.connect(stream).await?);
                // `tls` sends no upgrade: the tunnel's bytes follow the TLS handshake.
                let read_ahead = if mode.upgrades() {
                    ws::upgrade::connect(&mut stream, &self.config, early).await?
                } else {
                    Vec::new()
                };
                let (r, w) = tokio::io::split(stream);
                let ws = ws::WsStream::new(r, w, ws::Role::Client, &read_ahead)?
                    .unframed(mode.unframed());
                TunnelStream::Wss(guard, Box::new(ws))
            }
        };
        if !late.is_empty() {
            stream.write_all(late).await?;
            stream.flush().await?;
        }
        Ok(stream)
    }
}

/// Marks a socket's packets with the DSCP codepoint `dscp`:
/// `IP_TOS` for IPv4, and on Unix `IPV6_TCLASS` for IPv6 (plus `IP_TOS` for the IPv4
/// traffic of a dual-stack socket). The ECN bits stay 0. Failing only costs the mark,
/// so it is logged rather than returned. Not for QUIC sockets: quinn sets the TOS byte of
/// every packet itself.
pub fn mark_dscp(sock: &socket2::SockRef<'_>, dscp: Option<u8>) {
    let Some(dscp) = dscp else {
        return;
    };
    let tos = u32::from(dscp) << 2;
    let ipv6 = sock
        .local_addr()
        .is_ok_and(|a| a.as_socket().is_some_and(|a| a.is_ipv6()));
    let result = if ipv6 {
        set_tclass(sock, tos)
    } else {
        sock.set_tos_v4(tos)
    };
    if let Err(e) = result {
        tracing::debug!(error = %e, dscp, "could not set the DSCP mark");
    }
}

#[cfg(unix)]
fn set_tclass(sock: &socket2::SockRef<'_>, tos: u32) -> io::Result<()> {
    let result = sock.set_tclass_v6(tos);
    // IPv4 peers of a dual-stack socket; a v6-only socket refuses it, which is fine.
    let _ = sock.set_tos_v4(tos);
    result
}

#[cfg(not(unix))]
fn set_tclass(_: &socket2::SockRef<'_>, _: u32) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "IPV6_TCLASS is not available on this system",
    ))
}

/// Counts a tunnel connection on the wire ([`wire`]) while it lives. The guard sits in
/// front of the socket in every variant below, so it is dropped (and reads the socket a
/// last time) before the socket closes.
/// The error when `transport = "grpc"` is selected in a build without the `grpc` feature.
#[cfg(not(feature = "grpc"))]
fn grpc_not_built() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "transport = \"grpc\" is not in this build (built without the `grpc` cargo feature)",
    )
}

/// The error when `transport = "shadowtls"` is selected in a build without the feature.
#[cfg(not(feature = "shadowtls"))]
fn shadowtls_not_built() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "transport = \"shadowtls\" is not in this build (built without the `shadowtls` cargo feature)",
    )
}

/// The host part of a `host:port` (or a bare host), for the dialer's SNI base.
#[cfg(feature = "shadowtls")]
fn host_only(handshake: &str) -> String {
    if let Some(rest) = handshake.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest).to_owned();
    }
    match handshake.rsplit_once(':') {
        Some((host, port)) if port.parse::<u16>().is_ok() => host.to_owned(),
        _ => handshake.to_owned(),
    }
}

fn link_guard(stream: &TcpStream) -> TcpGuard {
    wire::meter().track(stream, Leg::Link)
}

/// QUIC is not a byte stream: it has its own endpoints ([`quic`]) and sessions.
fn not_a_stream_transport() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "quic is not a stream transport; use transport::quic",
    )
}

/// A single tunnel connection, whatever transport carries it.
pub enum TunnelStream {
    Tcp(TcpGuard, TcpStream),
    Ws(TcpGuard, ws::WsStream<OwnedReadHalf, OwnedWriteHalf>),
    /// Boxed: the TLS state is large, and it is one allocation per connection.
    /// TLS state is shared by both directions, so its halves share a lock.
    Wss(
        TcpGuard,
        Box<ws::WsStream<ReadHalf<TlsTcp>, WriteHalf<TlsTcp>>>,
    ),
    Kcp(kcp::KcpStream),
    #[cfg(feature = "grpc")]
    Grpc(TcpGuard, grpc::GrpcStream),
    Xhttp(TcpGuard, xhttp::XhttpStream),
    #[cfg(feature = "shadowtls")]
    Shadow(TcpGuard, shadowtls::ShadowStream),
}

impl TunnelStream {
    /// The datagram side of a KCP connection; other transports have none.
    pub fn datagrams(&self) -> Option<kcp::KcpDatagrams> {
        match self {
            Self::Kcp(s) => s.datagrams(),
            Self::Tcp(..) | Self::Ws(..) | Self::Wss(..) => None,
            #[cfg(feature = "grpc")]
            Self::Grpc(..) => None,
            Self::Xhttp(..) => None,
            #[cfg(feature = "shadowtls")]
            Self::Shadow(..) => None,
        }
    }

    /// Sends a held-back `101` now unless early data came with the request, in which
    /// case the caller checks that first (see [`Self::reject_upgrade`]).
    async fn answer_upgrade(&mut self) -> io::Result<()> {
        let early = match self {
            Self::Tcp(..) | Self::Kcp(_) => return Ok(()),
            #[cfg(feature = "grpc")]
            Self::Grpc(..) => return Ok(()),
            Self::Xhttp(..) => return Ok(()),
            #[cfg(feature = "shadowtls")]
            Self::Shadow(..) => return Ok(()),
            Self::Ws(_, s) => s.reader().has_early(),
            Self::Wss(_, s) => s.reader().has_early(),
        };
        if !early {
            self.flush().await?;
        }
        Ok(())
    }

    /// Listening side of a WebSocket with early data: if the `101` has not gone out
    /// yet, replace it with a `404` (sent on shutdown) and return true. For anything
    /// else, false: the connection has to be dealt with some other way.
    pub fn reject_upgrade(&mut self) -> bool {
        match self {
            Self::Tcp(..) | Self::Kcp(_) => false,
            #[cfg(feature = "grpc")]
            Self::Grpc(..) => false,
            Self::Xhttp(..) => false,
            #[cfg(feature = "shadowtls")]
            Self::Shadow(..) => false,
            Self::Ws(_, s) => s.reject_upgrade(),
            Self::Wss(_, s) => s.reject_upgrade(),
        }
    }

    /// Cheap, non-blocking check that an idle connection has not been closed by the peer.
    /// Only meaningful while the peer is not expected to send anything: whatever
    /// arrives counts as "not idle", and may be consumed by the check.
    pub fn is_alive(&mut self) -> bool {
        let mut probe = [0u8; 1];
        let would_block =
            |r: io::Result<usize>| matches!(r, Err(e) if e.kind() == io::ErrorKind::WouldBlock);
        match self {
            Self::Tcp(_, s) => would_block(s.try_read(&mut probe)),
            Self::Kcp(s) => s.is_alive(),
            #[cfg(feature = "grpc")]
            Self::Grpc(_, s) => s.is_alive(),
            Self::Xhttp(_, s) => s.is_alive(),
            #[cfg(feature = "shadowtls")]
            Self::Shadow(_, s) => {
                let waker = Waker::from(Arc::new(NoopWaker));
                let mut buf = ReadBuf::new(&mut probe);
                Pin::new(s)
                    .poll_read(&mut Context::from_waker(&waker), &mut buf)
                    .is_pending()
            }
            // Anything from the peer (even a ping) means the connection is not idle.
            Self::Ws(_, s) => {
                !s.reader().has_buffered() && would_block(s.reader().get_ref().try_read(&mut probe))
            }
            // TLS may carry records that are not data (tickets, key updates), so read
            // through it; pending means idle and open.
            Self::Wss(_, s) => {
                let waker = Waker::from(Arc::new(NoopWaker));
                let mut buf = ReadBuf::new(&mut probe);
                Pin::new(&mut **s)
                    .poll_read(&mut Context::from_waker(&waker), &mut buf)
                    .is_pending()
            }
        }
    }
}

struct NoopWaker;

impl Wake for NoopWaker {
    fn wake(self: Arc<Self>) {}
}

impl AsyncRead for TunnelStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(_, s) => Pin::new(s).poll_read(cx, buf),
            Self::Ws(_, s) => Pin::new(s).poll_read(cx, buf),
            Self::Wss(_, s) => Pin::new(&mut **s).poll_read(cx, buf),
            Self::Kcp(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(feature = "grpc")]
            Self::Grpc(_, s) => Pin::new(s).poll_read(cx, buf),
            Self::Xhttp(_, s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(feature = "shadowtls")]
            Self::Shadow(_, s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for TunnelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(_, s) => Pin::new(s).poll_write(cx, buf),
            Self::Ws(_, s) => Pin::new(s).poll_write(cx, buf),
            Self::Wss(_, s) => Pin::new(&mut **s).poll_write(cx, buf),
            Self::Kcp(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(feature = "grpc")]
            Self::Grpc(_, s) => Pin::new(s).poll_write(cx, buf),
            Self::Xhttp(_, s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(feature = "shadowtls")]
            Self::Shadow(_, s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(_, s) => Pin::new(s).poll_write_vectored(cx, bufs),
            Self::Ws(_, s) => Pin::new(s).poll_write_vectored(cx, bufs),
            Self::Wss(_, s) => Pin::new(&mut **s).poll_write_vectored(cx, bufs),
            Self::Kcp(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            #[cfg(feature = "grpc")]
            Self::Grpc(_, s) => Pin::new(s).poll_write_vectored(cx, bufs),
            Self::Xhttp(_, s) => Pin::new(s).poll_write_vectored(cx, bufs),
            #[cfg(feature = "shadowtls")]
            Self::Shadow(_, s) => Pin::new(s).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Tcp(_, s) => s.is_write_vectored(),
            Self::Ws(_, s) => s.is_write_vectored(),
            Self::Wss(_, s) => s.is_write_vectored(),
            Self::Kcp(_) => false,
            #[cfg(feature = "grpc")]
            Self::Grpc(..) => false,
            Self::Xhttp(..) => false,
            #[cfg(feature = "shadowtls")]
            Self::Shadow(..) => false,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(_, s) => Pin::new(s).poll_flush(cx),
            Self::Ws(_, s) => Pin::new(s).poll_flush(cx),
            Self::Wss(_, s) => Pin::new(&mut **s).poll_flush(cx),
            Self::Kcp(s) => Pin::new(s).poll_flush(cx),
            #[cfg(feature = "grpc")]
            Self::Grpc(_, s) => Pin::new(s).poll_flush(cx),
            Self::Xhttp(_, s) => Pin::new(s).poll_flush(cx),
            #[cfg(feature = "shadowtls")]
            Self::Shadow(_, s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(_, s) => Pin::new(s).poll_shutdown(cx),
            Self::Ws(_, s) => Pin::new(s).poll_shutdown(cx),
            Self::Wss(_, s) => Pin::new(&mut **s).poll_shutdown(cx),
            Self::Kcp(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(feature = "grpc")]
            Self::Grpc(_, s) => Pin::new(s).poll_shutdown(cx),
            Self::Xhttp(_, s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(feature = "shadowtls")]
            Self::Shadow(_, s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

impl TunnelStream {
    /// Splits into independently usable halves (no lock between them).
    // Without the `kcp` feature its stream type has no values, so its arm cannot run.
    #[cfg_attr(not(feature = "kcp"), allow(unreachable_code))]
    pub fn into_split(self) -> (TunnelReader, TunnelWriter) {
        match self {
            // Both halves keep the guard: the one dropped last reads the socket.
            Self::Tcp(g, s) => {
                let (r, w) = s.into_split();
                (TunnelReader::Tcp(g.clone(), r), TunnelWriter::Tcp(g, w))
            }
            Self::Ws(g, s) => {
                let (r, w) = s.into_split();
                (TunnelReader::Ws(g.clone(), r), TunnelWriter::Ws(g, w))
            }
            Self::Wss(g, s) => {
                let (r, w) = s.into_split();
                (
                    TunnelReader::Wss(g.clone(), Box::new(r)),
                    TunnelWriter::Wss(g, Box::new(w)),
                )
            }
            Self::Kcp(s) => {
                let (r, w) = s.into_split();
                (TunnelReader::Kcp(r), TunnelWriter::Kcp(w))
            }
            #[cfg(feature = "grpc")]
            Self::Grpc(g, s) => {
                let (r, w) = s.into_split();
                (TunnelReader::Grpc(g.clone(), r), TunnelWriter::Grpc(g, w))
            }
            Self::Xhttp(g, s) => {
                let (r, w) = s.into_split();
                (TunnelReader::Xhttp(g.clone(), r), TunnelWriter::Xhttp(g, w))
            }
            #[cfg(feature = "shadowtls")]
            Self::Shadow(g, s) => {
                let (r, w) = tokio::io::split(s);
                (
                    TunnelReader::Shadow(g.clone(), r),
                    TunnelWriter::Shadow(g, w),
                )
            }
        }
    }
}

/// Receiving half of a [`TunnelStream`].
pub enum TunnelReader {
    Tcp(TcpGuard, OwnedReadHalf),
    Ws(TcpGuard, ws::WsReader<OwnedReadHalf>),
    Wss(TcpGuard, Box<ws::WsReader<ReadHalf<TlsTcp>>>),
    Kcp(kcp::KcpReader),
    #[cfg(feature = "grpc")]
    Grpc(TcpGuard, grpc::GrpcReader),
    Xhttp(TcpGuard, xhttp::XhttpReader),
    #[cfg(feature = "shadowtls")]
    Shadow(TcpGuard, ReadHalf<shadowtls::ShadowStream>),
}

/// Sending half of a [`TunnelStream`].
pub enum TunnelWriter {
    Tcp(TcpGuard, OwnedWriteHalf),
    Ws(TcpGuard, ws::WsWriter<OwnedWriteHalf>),
    Wss(TcpGuard, Box<ws::WsWriter<WriteHalf<TlsTcp>>>),
    Kcp(kcp::KcpWriter),
    #[cfg(feature = "grpc")]
    Grpc(TcpGuard, grpc::GrpcWriter),
    Xhttp(TcpGuard, xhttp::XhttpWriter),
    #[cfg(feature = "shadowtls")]
    Shadow(TcpGuard, WriteHalf<shadowtls::ShadowStream>),
}

impl AsyncRead for TunnelReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(_, s) => Pin::new(s).poll_read(cx, buf),
            Self::Ws(_, s) => Pin::new(s).poll_read(cx, buf),
            Self::Wss(_, s) => Pin::new(&mut **s).poll_read(cx, buf),
            Self::Kcp(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(feature = "grpc")]
            Self::Grpc(_, s) => Pin::new(s).poll_read(cx, buf),
            Self::Xhttp(_, s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(feature = "shadowtls")]
            Self::Shadow(_, s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for TunnelWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(_, s) => Pin::new(s).poll_write(cx, buf),
            Self::Ws(_, s) => Pin::new(s).poll_write(cx, buf),
            Self::Wss(_, s) => Pin::new(&mut **s).poll_write(cx, buf),
            Self::Kcp(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(feature = "grpc")]
            Self::Grpc(_, s) => Pin::new(s).poll_write(cx, buf),
            Self::Xhttp(_, s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(feature = "shadowtls")]
            Self::Shadow(_, s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(_, s) => Pin::new(s).poll_write_vectored(cx, bufs),
            Self::Ws(_, s) => Pin::new(s).poll_write_vectored(cx, bufs),
            Self::Wss(_, s) => Pin::new(&mut **s).poll_write_vectored(cx, bufs),
            Self::Kcp(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            #[cfg(feature = "grpc")]
            Self::Grpc(_, s) => Pin::new(s).poll_write_vectored(cx, bufs),
            Self::Xhttp(_, s) => Pin::new(s).poll_write_vectored(cx, bufs),
            #[cfg(feature = "shadowtls")]
            Self::Shadow(_, s) => Pin::new(s).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Tcp(_, s) => s.is_write_vectored(),
            Self::Ws(_, s) => s.is_write_vectored(),
            Self::Wss(_, s) => s.is_write_vectored(),
            Self::Kcp(_) => false,
            #[cfg(feature = "grpc")]
            Self::Grpc(..) => false,
            Self::Xhttp(..) => false,
            #[cfg(feature = "shadowtls")]
            Self::Shadow(..) => false,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(_, s) => Pin::new(s).poll_flush(cx),
            Self::Ws(_, s) => Pin::new(s).poll_flush(cx),
            Self::Wss(_, s) => Pin::new(&mut **s).poll_flush(cx),
            Self::Kcp(s) => Pin::new(s).poll_flush(cx),
            #[cfg(feature = "grpc")]
            Self::Grpc(_, s) => Pin::new(s).poll_flush(cx),
            Self::Xhttp(_, s) => Pin::new(s).poll_flush(cx),
            #[cfg(feature = "shadowtls")]
            Self::Shadow(_, s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(_, s) => Pin::new(s).poll_shutdown(cx),
            Self::Ws(_, s) => Pin::new(s).poll_shutdown(cx),
            Self::Wss(_, s) => Pin::new(&mut **s).poll_shutdown(cx),
            Self::Kcp(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(feature = "grpc")]
            Self::Grpc(_, s) => Pin::new(s).poll_shutdown(cx),
            Self::Xhttp(_, s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(feature = "shadowtls")]
            Self::Shadow(_, s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use socket2::SockRef;

    use super::*;
    use crate::config::Profile;

    /// The TOS byte (IPv4) or traffic class (IPv6) a socket reports back.
    pub(crate) fn mark_of(sock: SockRef<'_>) -> u32 {
        let local = sock.local_addr().unwrap().as_socket().unwrap();
        if local.is_ipv4() {
            return sock.tos_v4().unwrap();
        }
        #[cfg(unix)]
        return sock.tclass_v6().unwrap();
        #[cfg(not(unix))]
        unreachable!("IPv6 marks are only set on Unix");
    }

    /// Addresses to test marks on: IPv4, and IPv6 where it can be read back and the
    /// machine has it.
    pub(crate) fn local_addrs() -> Vec<&'static str> {
        let mut addrs = vec!["127.0.0.1:0"];
        if cfg!(unix) && std::net::UdpSocket::bind("[::1]:0").is_ok() {
            addrs.push("[::1]:0");
        }
        addrs
    }

    pub(crate) fn tos(dscp: Option<u8>) -> u32 {
        dscp.map_or(0, |d| u32::from(d) << 2)
    }

    #[test]
    fn udp_sockets_are_marked() {
        for addr in local_addrs() {
            for dscp in [None, Some(46), Some(34)] {
                let socket = std::net::UdpSocket::bind(addr).unwrap();
                mark_dscp(&SockRef::from(&socket), dscp);
                assert_eq!(
                    mark_of(SockRef::from(&socket)),
                    tos(dscp),
                    "{addr} {dscp:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn tcp_tunnel_sockets_are_marked_both_ways() {
        for addr in local_addrs() {
            for dscp in [None, Some(46)] {
                let tuning = Tuning {
                    dscp,
                    ..Tuning::for_profile(Profile::Balanced)
                };
                let settings = Settings::default();
                let l = Listener::bind(&settings, addr, &tuning).await.unwrap();
                let remote = l.local_addr().unwrap().to_string();
                let d = Dialer::new(&settings, &remote, &tuning).unwrap();
                let (dialed, accepted) = tokio::join!(d.dial(), l.accept());
                let TunnelStream::Tcp(_, dialed) = dialed.unwrap() else {
                    panic!("not tcp")
                };
                let Incoming::Tcp(_, accepted) = accepted.unwrap().0 else {
                    panic!("not tcp")
                };
                for s in [&dialed, &accepted] {
                    assert_eq!(mark_of(SockRef::from(s)), tos(dscp), "{addr} {dscp:?}");
                }
            }
        }
    }
}
