//! Configuration file model (TOML) and validation.
//!
//! A tunnel always has two sides:
//!
//! * **entry**: the public-facing server users connect to (usually the Iran server).
//!   It owns the `[[forward]]` rules.
//! * **exit**: the server that reaches the real targets (usually the server abroad).
//!
//! The `mode` decides which side opens the tunnel connections:
//!
//! * `reverse`: exit dials entry (entry listens on `tunnel.listen`).
//! * `direct`: entry dials exit (exit listens on `tunnel.listen`).

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};

pub use crate::auto::{CHOICES as AUTO_CHOICES, MAX_FALLBACKS};
use crate::proto::Duplicate;
pub use crate::proxy_header::ProxyVersion;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Entry,
    Exit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Reverse,
    Direct,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    #[default]
    Balanced,
    /// The most speed: large buffers and windows, more connections. Also accepted under
    /// its old name, `throughput`.
    #[serde(alias = "throughput")]
    Ultraspeed,
    Gaming,
}

impl Profile {
    pub fn name(self) -> &'static str {
        match self {
            Self::Balanced => "balanced",
            Self::Ultraspeed => "ultraspeed",
            Self::Gaming => "gaming",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportKind {
    #[default]
    Tcp,
    /// `tcp` with mux always on.
    Tcpmux,
    /// WebSocket over plain TCP (for example behind a CDN that talks HTTP to the origin).
    Ws,
    /// WebSocket over TLS.
    Wss,
    /// QUIC: its own streams, datagrams and TLS 1.3.
    Quic,
    /// KCP over UDP, every packet encrypted with a key from the token.
    Kcp,
    /// KCP packets in synthetic TCP segments over a Linux IPv4 raw socket, encrypted
    /// with a Paqet-specific key from the token. Not wire-compatible with upstream
    /// `hanselime/paqet`.
    Paqet,
    /// All of tcpmux, kcp and ws at once, and the dialing side moves to the one that gets
    /// through when a link stalls (see `auto.rs`). Always multiplexed.
    Auto,
    /// Like `paqet` (KCP in synthetic IPv4 TCP over a raw socket), but the IP source
    /// address is forged, for a Layer-3 whitelist firewall. Needs a network that permits
    /// source spoofing. Linux and IPv4 only. See `[tunnel.spoof]`.
    Spoof,
    /// KCP packets in the payload of ICMP echo messages over a Linux IPv4 raw socket,
    /// encrypted with an `icmp`-specific key from the token. Firewall rules added by
    /// itself. Linux and IPv4 only.
    Icmp,
    /// KCP packets wrapped in DNS query/response messages over UDP (port 53 on the
    /// listening side), encrypted with a `dns`-specific key from the token. For paths that
    /// pass only DNS. Works over IPv4 and IPv6.
    Dns,
    /// A tunnel stream carried as a bidirectional gRPC call over HTTP/2, to pass through
    /// CDNs and reverse proxies that speak gRPC. A stream transport, like `tcp` and `ws`.
    Grpc,
    /// The tunnel streamed over an ordinary HTTP/1.1 request and response with chunked
    /// bodies (like XHTTP in Xray). A stream transport, like `tcp` and `ws`.
    Xhttp,
    /// The tunnel inside a TLS connection made to look like traffic to a real site, in the
    /// spirit of ShadowTLS/REALITY (the rustls-achievable form). A stream transport.
    Shadowtls,
    /// Several transports at once, each on a port of its own (`[tunnel.multi]`): sessions
    /// are kept over every one of them and new user connections and UDP flows are spread
    /// over all, so no one tunnel carries the whole load and the others carry on when one
    /// is blocked. Always multiplexed. See `multi.rs`.
    Multi,
}

impl TransportKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Tcpmux => "tcpmux",
            Self::Ws => "ws",
            Self::Wss => "wss",
            Self::Quic => "quic",
            Self::Kcp => "kcp",
            Self::Paqet => "paqet",
            Self::Auto => "auto",
            Self::Spoof => "spoof",
            Self::Icmp => "icmp",
            Self::Dns => "dns",
            Self::Grpc => "grpc",
            Self::Xhttp => "xhttp",
            Self::Shadowtls => "shadowtls",
            Self::Multi => "multi",
        }
    }

    fn is_websocket(self) -> bool {
        matches!(self, Self::Ws | Self::Wss)
    }
}

/// Encryption of the tunnel traffic, above the transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
pub enum Encryption {
    /// AES-256-GCM when the CPU has AES instructions, otherwise ChaCha20-Poly1305.
    #[default]
    #[serde(rename = "auto")]
    Auto,
    #[serde(rename = "chacha20-poly1305")]
    Chacha20Poly1305,
    #[serde(rename = "aes-256-gcm")]
    Aes256Gcm,
    #[serde(rename = "none")]
    None,
}

impl Encryption {
    pub fn name(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Chacha20Poly1305 => "chacha20-poly1305",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::None => "none",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
pub enum ForwardProtocol {
    #[default]
    #[serde(rename = "tcp")]
    Tcp,
    #[serde(rename = "udp")]
    Udp,
    /// Both, on the same port.
    #[serde(rename = "tcp+udp")]
    TcpUdp,
}

impl ForwardProtocol {
    pub fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::TcpUdp => "tcp+udp",
        }
    }

    pub fn has_tcp(self) -> bool {
        matches!(self, Self::Tcp | Self::TcpUdp)
    }

    pub fn has_udp(self) -> bool {
        matches!(self, Self::Udp | Self::TcpUdp)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub role: Role,
    pub mode: Mode,
    #[serde(default)]
    pub profile: Profile,
    pub tunnel: TunnelConfig,
    #[serde(default)]
    pub forward: Vec<Forward>,
    #[serde(default)]
    pub tuning: TuningOverrides,
    #[serde(default)]
    pub log: LogConfig,
    #[serde(default)]
    pub control: ControlConfig,
    /// The file this was loaded from, if it was (see [`Config::load`]).
    #[serde(skip)]
    pub path: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelConfig {
    #[serde(default)]
    pub transport: TransportKind,
    /// Address to listen on for tunnel connections (entry in reverse mode, exit in direct mode).
    pub listen: Option<String>,
    /// Address of the other side (exit in reverse mode, entry in direct mode).
    pub remote: Option<String>,
    /// Split each mux session across two connections: upload (entry -> exit) on `remote` /
    /// `listen` and download (exit -> entry) on `download_remote` / `download_listen` (or
    /// the same `listen` port when `download_listen` is omitted).
    #[serde(default)]
    pub separate_download: bool,
    /// Dialing side with `separate_download = true`: address of the other side for the
    /// download (exit -> entry) leg.
    pub download_remote: Option<String>,
    /// Listening side with `separate_download = true`: optional second address to bind for
    /// the download leg (required when `download_transport` differs from `transport`).
    pub download_listen: Option<String>,
    /// Optional transport for the download leg when `separate_download = true`. Defaults
    /// to `transport`.
    pub download_transport: Option<TransportKind>,
    /// Only for `auto`: the transports it uses, in the order the dialing side tries them (of
    /// tcpmux, kcp, ws, quic and wss). Default: tcpmux, kcp, ws. The accepting side has to
    /// listen for the ones the dialing side is to use.
    pub auto_transports: Option<Vec<TransportKind>>,
    /// Dialing side of a multiplexed tunnel: other addresses of the other side (its IPv6 or
    /// IPv4 one, a private network's), tried in this order when `remote` does not get
    /// through.
    #[serde(default)]
    pub fallback_remotes: Vec<String>,
    /// Shared secret. Both sides must use the same value.
    pub token: String,
    /// Reverse mode only: idle tunnel connections the exit keeps open towards the entry.
    #[serde(default = "default_pool")]
    pub pool: usize,
    #[serde(default)]
    pub encryption: Encryption,
    #[serde(default)]
    pub mux: MuxConfig,
    /// Only for `ws` and `wss`.
    pub ws: Option<WsConfig>,
    /// Only for `wss`.
    pub tls: Option<TlsConfig>,
    /// Only for `quic`.
    pub quic: Option<QuicConfig>,
    /// Only for `kcp`.
    pub kcp: Option<KcpConfig>,
    /// Only for `spoof`: the forged source and the peer's forged source address.
    pub spoof: Option<SpoofConfig>,
    /// Only for `shadowtls`: the real site to borrow a TLS appearance from.
    pub shadowtls: Option<ShadowtlsConfig>,
    /// Only for `multi`: the transports it runs at once, and their ports.
    pub multi: Option<MultiConfig>,
    /// Only for `dns`: the resolver path (a domain, and the resolvers the dialing side
    /// sends its queries to).
    pub dns: Option<DnsConfig>,
    /// Only where the tunnel runs over TCP (`tcp`, `tcpmux`, `ws`, `wss`, `grpc`, `xhttp`,
    /// `shadowtls`, `auto` and `multi` TCP members).
    pub sockopt: Option<SockoptConfig>,
    /// The exit side answers speed test streams (`wormhole speedtest` on the entry side).
    /// They only produce, consume and echo data; they dial nothing.
    #[serde(default = "default_true")]
    pub speedtest: bool,
    /// Set by [`Config::member`] when building a `multi` member's config.
    #[serde(skip)]
    pub(crate) multi_member: bool,
}

/// `[control]`: the entry side's local control socket, through which `wormhole speedtest`
/// uses the running daemon's live sessions (Unix only).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlConfig {
    /// Where the socket goes. Default: the config file's path with `.sock` instead of
    /// `.toml` (`/etc/wormhole/main.toml` -> `/etc/wormhole/main.sock`). Owner only.
    pub socket: Option<PathBuf>,
}

/// `[tunnel.spoof]`: the forged addresses of a `spoof` tunnel. Only read for
/// `transport = "spoof"`; the core refuses the table for any other transport. `spoof`
/// reuses every `[tunnel.kcp]` setting of `paqet` for the KCP wire below the carrier.
/// `[tunnel.multi]`: the transports of a `multi` tunnel, run side by side.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MultiConfig {
    /// Two to eight transports. `tcp` is the same as `tcpmux` here (every member is
    /// multiplexed); `auto` and `multi` cannot be members.
    pub transports: Vec<TransportKind>,
    /// One port for each transport, in the same order. Left out: the tunnel's own port for
    /// the first, then the ports after it (+1, +2, ...). Both sides must agree.
    #[serde(default)]
    pub ports: Vec<u16>,
}

/// `[tunnel.shadowtls]`: the camouflage settings of the `shadowtls` transport. The listener
/// relays unauthenticated connections (active probes) to `handshake`, a real TLS site, so a
/// prober sees that site; the dialer names a subdomain of the same host as its TLS SNI, so
/// the connection looks like traffic to it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowtlsConfig {
    /// A real TLS site as `host:port` (443 if the port is left off), e.g.
    /// `www.microsoft.com:443`. The listener relays probes here; the dialer uses `host` as
    /// its SNI base.
    pub handshake: String,
}

/// `[tunnel.dns]`: `transport = "dns"` through real recursive resolvers. Without it, `dns`
/// goes straight to the other server, only looking like DNS.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    /// The domain delegated to the listening side (an NS record pointing at it), e.g.
    /// `t.example.com`, or a list of such domains. Both sides set the same: the listener
    /// answers for them as their authoritative server, the dialer puts its data in names
    /// under them (spread over all of them).
    pub domain: DnsDomains,
    /// The dialing side: the resolvers to send queries through, each `IP`, `IP:port`,
    /// `CIDR` or `CIDR:port` (port 53 if left off; a CIDR stands for every address in it).
    /// Each is tested first; the ones that answer are used, by `balance`.
    #[serde(default)]
    pub resolvers: Vec<String>,
    /// The dialing side: a file with more resolvers, in the same forms, one or more per
    /// line (`#` starts a comment). Read when the tunnel starts.
    pub resolvers_file: Option<PathBuf>,
    /// The dialing side: how many different resolvers each packet is sent through (1–4;
    /// 2 by default). Resolver paths often lose queries, and a copy through another
    /// resolver saves the wait for KCP's resend.
    #[serde(default = "default_duplicate")]
    pub duplicate: u8,
    /// The same for the first seconds of each connection, while its handshake goes
    /// (1–8; 3 by default, never fewer than `duplicate`).
    #[serde(default = "default_setup_duplicate")]
    pub setup_duplicate: u8,
    /// The dialing side: how the next resolver is picked among those that answer:
    /// `hybrid` (the default: round trip weighed up by losses), `round-robin`, `random`,
    /// `least-loss`, `lowest-latency`, `loss-then-latency`, `least-loss-top-random` or
    /// `least-loss-top-round-robin`.
    #[serde(default = "default_balance")]
    pub balance: String,
    /// The dialing side: answers in base64 rather than raw bytes, for resolvers that
    /// mangle binary TXT data (a quarter less per answer).
    #[serde(default)]
    pub base64: bool,
    /// The dialing side: test every resolver when the tunnel starts (on by default).
    /// Off: all are used at once, at the largest sizes.
    #[serde(default = "default_true")]
    pub scan: bool,
    /// The bounds of the sizes tested, in bytes: query data (upload; the domain's room is
    /// the most) and answer payload (download).
    #[serde(default = "default_min_upload")]
    pub min_upload: usize,
    pub max_upload: Option<usize>,
    #[serde(default = "default_min_download")]
    pub min_download: usize,
    #[serde(default = "default_max_download")]
    pub max_download: usize,
    /// How long one test query waits for its answer, how many times it is sent again,
    /// and how many resolvers are tested at once.
    #[serde(default = "default_scan_timeout_ms")]
    pub scan_timeout_ms: u64,
    #[serde(default = "default_scan_retries")]
    pub scan_retries: u8,
    #[serde(default = "default_scan_parallel")]
    pub scan_parallel: usize,
    /// Where to write the resolvers that passed, quickest first (a file
    /// `resolvers_file` reads back).
    pub scan_save: Option<PathBuf>,
    /// The listening side: a DNS server to pass queries for other names on to (so the
    /// listener answers them as a normal server would); unset: they are refused.
    pub fallback: Option<String>,
}

/// One domain, or several.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum DnsDomains {
    One(String),
    Many(Vec<String>),
}

impl DnsDomains {
    pub fn names(&self) -> Vec<&str> {
        match self {
            Self::One(d) => vec![d.as_str()],
            Self::Many(ds) => ds.iter().map(String::as_str).collect(),
        }
    }

    /// The domains, checked.
    pub fn parse(&self) -> Result<Vec<crate::transport::dns::wire::Domain>> {
        let names = self.names();
        if names.is_empty() || names.len() > MAX_DNS_DOMAINS {
            bail!("[tunnel.dns] domain: 1 to {MAX_DNS_DOMAINS} domains");
        }
        names
            .iter()
            .map(|d| {
                crate::transport::dns::wire::Domain::parse(d)
                    .map_err(|e| anyhow!("[tunnel.dns] domain: {e}"))
            })
            .collect()
    }
}

impl std::fmt::Display for DnsDomains {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.names().join(", "))
    }
}

const MAX_DNS_DOMAINS: usize = 16;

fn default_duplicate() -> u8 {
    2
}

fn default_setup_duplicate() -> u8 {
    3
}

fn default_balance() -> String {
    "hybrid".into()
}

fn default_min_upload() -> usize {
    40
}

fn default_min_download() -> usize {
    100
}

fn default_max_download() -> usize {
    1200
}

fn default_scan_timeout_ms() -> u64 {
    1500
}

fn default_scan_retries() -> u8 {
    1
}

fn default_scan_parallel() -> usize {
    64
}

impl DnsConfig {
    /// The resolvers as addresses: the list, then the file's, ranges expanded.
    pub fn resolver_addrs(&self) -> Result<Vec<std::net::SocketAddr>> {
        use crate::transport::dns::list as resolver;
        let file = match &self.resolvers_file {
            Some(path) => std::fs::read_to_string(path).with_context(|| {
                format!("[tunnel.dns] resolvers_file: reading {}", path.display())
            })?,
            None => String::new(),
        };
        let entries = self
            .resolvers
            .iter()
            .flat_map(|r| resolver::resolver_entries(r))
            .chain(resolver::resolver_entries(&file));
        resolver::expand_resolvers(entries).map_err(|e| anyhow!("[tunnel.dns] resolvers: {e}"))
    }

    /// The balancing strategy (checked by validation; `hybrid` if not known).
    pub fn balance(&self) -> crate::transport::dns::list::Balance {
        crate::transport::dns::list::Balance::parse(&self.balance).unwrap_or_default()
    }

    /// The fallback server, port 53 if left off.
    pub fn fallback_addr(&self) -> Result<Option<std::net::SocketAddr>> {
        let Some(f) = &self.fallback else {
            return Ok(None);
        };
        let f = f.trim();
        f.parse::<std::net::SocketAddr>()
            .or_else(|_| f.parse::<std::net::IpAddr>().map(|ip| (ip, 53).into()))
            .map(Some)
            .map_err(|_| anyhow!("[tunnel.dns] fallback: {f:?} is not an IP or IP:port"))
    }

    /// What the dialing side's resolver pool is set to.
    pub fn pool_config(&self) -> Result<crate::transport::dns::list::PoolConfig> {
        let domains = self.domain.parse()?;
        let ceiling = domains
            .iter()
            .map(crate::transport::dns::wire::Domain::query_capacity)
            .min()
            .unwrap_or(0);
        Ok(crate::transport::dns::list::PoolConfig {
            domains,
            resolvers: self.resolver_addrs()?,
            duplicate: usize::from(self.duplicate),
            setup_duplicate: usize::from(self.setup_duplicate.max(self.duplicate)),
            balance: self.balance(),
            base64: self.base64,
            scan: self.scan,
            upload: (
                self.min_upload,
                self.max_upload.unwrap_or(ceiling).min(ceiling),
            ),
            download: (self.min_download, self.max_download),
            timeout: Duration::from_millis(self.scan_timeout_ms),
            retries: usize::from(self.scan_retries),
            parallel: self.scan_parallel,
            save: self.scan_save.clone(),
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpoofConfig {
    /// This side's forged source address (single IPv4, `A-B` range, or `CIDR`). Mutually
    /// exclusive with `spoof_ips`.
    pub spoof_ip: Option<String>,
    /// A list of forged source addresses / `A-B` ranges / `CIDR`s, used round-robin, one
    /// per outgoing packet (for a firewall that rate-limits each whitelisted IP). Mutually
    /// exclusive with `spoof_ip`.
    #[serde(default)]
    pub spoof_ips: Vec<String>,
    /// Path to a text file of forged source IPv4 addresses, `A-B` ranges, `CIDR`s, or
    /// `wormhole spoof-scan` / `spoof-tunnel tester` result lines (one per line, `#`
    /// comments). Combined with `spoof_ip` / `spoof_ips` when set, or used on its own.
    pub spoof_ips_file: Option<PathBuf>,
    /// Expected source address (or `A-B` range / `CIDR`) on the peer's incoming packets,
    /// used only as a receive-side filter. Optional: every packet is authenticated with
    /// the token regardless, so leaving it out accepts any source.
    pub peer_spoof_ip: Option<String>,
    /// The peer's REAL address, where replies are sent. The dialing side takes this from
    /// `tunnel.remote`; the accepting side must set it here, because the peer's packets
    /// arrive with a forged source and its real address cannot be learned from them.
    pub peer_ip: Option<Ipv4Addr>,
    /// Forged source port placed in outgoing TCP/UDP headers. Default: the receive port.
    pub port: Option<u16>,
    /// Dialing side only: local port (or ICMP identifier) where incoming replies from the
    /// peer arrive. Defaults to `tunnel.remote`'s port; set to a dedicated free port (e.g.
    /// `5001`) when `remote`'s port (e.g. `443`) is already bound by `[[forward]]`.
    pub recv_port: Option<u16>,
    /// Listening side only: destination port (or ICMP identifier) on `peer_ip` where
    /// outgoing replies are sent. Defaults to `tunnel.listen`'s port; must match the
    /// dialing side's `recv_port` when `recv_port` is set.
    pub peer_port: Option<u16>,
    /// Carrier protocol for both directions (`tcp` SYN, `tcp-ack`, `udp`, `icmp`, or
    /// `icmpv6` over IPv4). Default: `tcp`. Overridden per direction by `send_protocol`
    /// and `recv_protocol`.
    pub protocol: Option<crate::transport::paqet::packet::SpoofProto>,
    /// Carrier protocol used for outgoing packets from this side.
    pub send_protocol: Option<crate::transport::paqet::packet::SpoofProto>,
    /// Carrier protocol expected for incoming packets on this side.
    pub recv_protocol: Option<crate::transport::paqet::packet::SpoofProto>,
}

impl SpoofConfig {
    /// Builds the compact merged [`IpPool`] of forged source addresses from `spoof_ip`,
    /// `spoof_ips`, and `spoof_ips_file`.
    pub fn source_pool(&self) -> Result<crate::transport::paqet::ip_list::IpPool> {
        let file = match &self.spoof_ips_file {
            Some(path) => std::fs::read_to_string(path).with_context(|| {
                format!("tunnel.spoof.spoof_ips_file: reading {}", path.display())
            })?,
            None => String::new(),
        };
        let mut entries: Vec<&str> = Vec::new();
        if let Some(ip) = &self.spoof_ip {
            entries.push(ip.as_str());
        }
        for ip in &self.spoof_ips {
            entries.push(ip.as_str());
        }
        if !file.is_empty() {
            entries.push(file.as_str());
        }
        crate::transport::paqet::ip_list::IpPool::parse_entries(entries)
            .map_err(|e| anyhow!("tunnel.spoof: {e}"))
    }

    /// Optional compact [`IpPool`] filter for the peer's forged source address(es).
    pub fn peer_spoof_pool(&self) -> Result<Option<crate::transport::paqet::ip_list::IpPool>> {
        let Some(raw) = &self.peer_spoof_ip else {
            return Ok(None);
        };
        crate::transport::paqet::ip_list::IpPool::parse_entries([raw.as_str()])
            .map(Some)
            .map_err(|e| anyhow!("tunnel.spoof.peer_spoof_ip: {e}"))
    }

    pub fn effective_send_protocol(&self) -> crate::transport::paqet::packet::SpoofProto {
        self.send_protocol
            .or(self.protocol)
            .unwrap_or(crate::transport::paqet::packet::SpoofProto::Tcp)
    }

    pub fn effective_recv_protocol(&self) -> crate::transport::paqet::packet::SpoofProto {
        self.recv_protocol
            .or(self.protocol)
            .unwrap_or(crate::transport::paqet::packet::SpoofProto::Tcp)
    }
}

/// `[tunnel.kcp]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KcpConfig {
    #[serde(default)]
    pub mode: KcpMode,
    /// `mode = "manual"` only; unset ones are taken from `fast2`.
    pub nodelay: Option<bool>,
    pub interval_ms: Option<u32>,
    pub resend: Option<u32>,
    pub no_congestion: Option<bool>,
    /// In packets.
    #[serde(default = "default_kcp_window")]
    pub send_window: u16,
    #[serde(default = "default_kcp_window")]
    pub recv_window: u16,
    /// KCP packet size (its 24-byte header included); the UDP packet adds 29 bytes of
    /// protection, 43 with FEC. Equally used by `paqet`, where a 20-byte TCP header and a
    /// 20-byte IPv4 header are added too (see `Config::validate_kcp`).
    #[serde(default = "default_kcp_mtu")]
    pub mtu: usize,
    /// Reed-Solomon FEC: parity packets per group of data packets; both 0 = off. Unset:
    /// the profile's default (`Config::kcp`).
    pub fec_data: Option<usize>,
    pub fec_parity: Option<usize>,
    /// UDP flows take the datagram path beside KCP. Off:
    /// they stay in the reliable stream, as in v0.4 (never lost, but a lost segment makes
    /// them wait for its retransmission).
    #[serde(default = "default_true")]
    pub datagrams: bool,
}

fn default_true() -> bool {
    true
}

fn default_kcp_window() -> u16 {
    1024
}

fn default_kcp_mtu() -> usize {
    1350
}

/// Same values as a `[tunnel.kcp]` table with nothing in it.
impl Default for KcpConfig {
    fn default() -> Self {
        Self {
            mode: KcpMode::default(),
            nodelay: None,
            interval_ms: None,
            resend: None,
            no_congestion: None,
            send_window: default_kcp_window(),
            recv_window: default_kcp_window(),
            mtu: default_kcp_mtu(),
            fec_data: None,
            fec_parity: None,
            datagrams: true,
        }
    }
}

/// KCP presets, as in kcp-go / kcptun: from gentle to aggressive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KcpMode {
    Normal,
    Fast,
    #[default]
    Fast2,
    Fast3,
    /// `nodelay`, `interval_ms`, `resend` and `no_congestion` set by hand.
    Manual,
}

impl KcpMode {
    pub fn name(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Fast => "fast",
            Self::Fast2 => "fast2",
            Self::Fast3 => "fast3",
            Self::Manual => "manual",
        }
    }
}

/// The KCP parameters a mode stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KcpTiming {
    /// Minimum retransmission timeout 30 ms instead of 100 ms, and gentler backoff.
    pub nodelay: bool,
    /// How often KCP flushes: acks and retransmissions wait up to this long.
    pub interval_ms: u32,
    /// Retransmit after this many acks skip a packet (0: only on timeout).
    pub resend: u32,
    /// Send the whole window regardless of loss.
    pub no_congestion: bool,
}

impl KcpConfig {
    /// `(data, parity)` packets per FEC group, or `None` when FEC is off.
    pub fn fec(&self) -> Option<(usize, usize)> {
        let (data, parity) = (self.fec_data.unwrap_or(0), self.fec_parity.unwrap_or(0));
        (data > 0).then_some((data, parity))
    }

    pub fn timing(&self) -> KcpTiming {
        let preset = |nodelay, interval_ms, resend, no_congestion| KcpTiming {
            nodelay,
            interval_ms,
            resend,
            no_congestion,
        };
        match self.mode {
            KcpMode::Normal => preset(false, 40, 2, true),
            KcpMode::Fast => preset(false, 30, 2, true),
            KcpMode::Fast2 => preset(true, 20, 2, true),
            KcpMode::Fast3 => preset(true, 10, 2, true),
            KcpMode::Manual => {
                let fast2 = KcpConfig::default().timing();
                preset(
                    self.nodelay.unwrap_or(fast2.nodelay),
                    self.interval_ms.unwrap_or(fast2.interval_ms),
                    self.resend.unwrap_or(fast2.resend),
                    self.no_congestion.unwrap_or(fast2.no_congestion),
                )
            }
        }
    }
}

/// `[tunnel.quic]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuicConfig {
    #[serde(default)]
    pub congestion: Congestion,
    /// Dialing side: server name in the handshake. Default: the host of `remote` when it
    /// is a name, none when it is an IP address (as browsers do).
    pub sni: Option<String>,
    /// Application protocol announced in the handshake (both sides must agree).
    #[serde(default = "default_alpn")]
    pub alpn: String,
    /// Seal every UDP packet with a key from the token, so the traffic does not look
    /// like QUIC to a middlebox (and the port answers nothing else). Both sides must
    /// agree; costs 28 bytes a packet and some CPU.
    #[serde(default)]
    pub obfs: bool,
}

fn default_alpn() -> String {
    "h3".into()
}

/// Same values as a `[tunnel.quic]` table with nothing in it.
impl Default for QuicConfig {
    fn default() -> Self {
        Self {
            congestion: Congestion::default(),
            sni: None,
            alpn: default_alpn(),
            obfs: false,
        }
    }
}

/// QUIC congestion controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Congestion {
    #[default]
    Cubic,
    /// Copes much better with random loss; experimental in quinn.
    Bbr,
    NewReno,
}

impl Congestion {
    pub fn name(self) -> &'static str {
        match self {
            Self::Cubic => "cubic",
            Self::Bbr => "bbr",
            Self::NewReno => "newreno",
        }
    }
}

/// `[tunnel.mux]`: many user connections over a few long-lived tunnel connections.
/// Unset values come from the profile, see [`MuxSettings`].
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MuxConfig {
    /// Default: on for `tcpmux`, `ws` and `wss`, off for `tcp`.
    pub enabled: Option<bool>,
    /// Long-lived tunnel connections to keep open.
    pub connections: Option<usize>,
    /// Maximum concurrent streams per tunnel connection.
    pub max_streams: Option<usize>,
    /// Per-stream flow-control window in bytes.
    pub stream_window: Option<usize>,
    /// Replace each tunnel connection after this many seconds.
    pub max_lifetime_secs: Option<u64>,
    /// Gather queued frames into larger writes (throughput) or write each at once
    /// (latency). Default: on, off in the gaming profile.
    pub coalesce: Option<bool>,
    /// Seconds between pings; a peer silent for twice as long is dead. Default:
    /// `tuning.keepalive_secs`.
    pub ping_interval_secs: Option<u64>,
    /// Bytes of UDP datagrams a session queues for sending before dropping. Default: the
    /// profile's.
    pub datagram_buffer: Option<usize>,
    /// UDP datagrams each flow queues on the receiving side before dropping the oldest.
    /// Default: the profile's.
    pub datagram_queue: Option<usize>,
    /// `TCP_NOTSENT_LOWAT` in bytes on TCP connections that carry mux; 0 turns it off.
    /// Default: 16384.
    pub notsent_lowat: Option<u32>,
    /// `transport = "auto"` only: the dialing side keeps sessions over every chosen auto
    /// transport at the same time instead of one at a time, and new user connections and UDP
    /// flows are spread over all of them. When one transport stalls, its sessions close and
    /// the others carry on with no reconnect wait. Default: off.
    pub spread: Option<bool>,
}

/// `[tunnel.sockopt]`: kernel options for this side's tunnel connections over TCP (Linux).
/// Unset ones keep the system's value. See `src/transport/sockopt.rs`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SockoptConfig {
    /// `TCP_MAXSEG`: the largest segment, in bytes, for paths that lose larger packets. Set
    /// on one side, it holds for both directions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mss: Option<u32>,
    /// `TCP_USER_TIMEOUT`: a connection whose data is not acknowledged for this long is
    /// closed, instead of after the kernel's many retries (about 15 minutes).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_timeout_secs: Option<u64>,
    /// `TCP_CONGESTION`: the congestion control of what this side sends (`bbr`, `cubic`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub congestion: Option<String>,
    /// `SO_BINDTODEVICE`: the only interface the tunnel's connections use.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// `SO_MARK`: the firewall mark of the tunnel's packets, for `ip rule` and nftables.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mark: Option<u32>,
    /// Any other option, by its numbers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom: Vec<CustomSockopt>,
}

impl SockoptConfig {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Whether the values are ones the kernel could take (not whether this one does).
    pub fn validate(&self) -> Result<()> {
        if self.mss.is_some_and(|v| !SOCKOPT_MSS.contains(&v)) {
            bail!(
                "tunnel.sockopt.mss must be between {} and {} bytes",
                SOCKOPT_MSS.start(),
                SOCKOPT_MSS.end()
            );
        }
        if self
            .user_timeout_secs
            .is_some_and(|v| !SOCKOPT_USER_TIMEOUT.contains(&v))
        {
            bail!(
                "tunnel.sockopt.user_timeout_secs must be between {} and {} seconds",
                SOCKOPT_USER_TIMEOUT.start(),
                SOCKOPT_USER_TIMEOUT.end()
            );
        }
        // The kernel takes at most 15 bytes for both names.
        let plain = |name: &str, extra: &[u8]| {
            (1..=15).contains(&name.len())
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
        };
        if self.congestion.as_deref().is_some_and(|c| !plain(c, b"_-")) {
            bail!("tunnel.sockopt.congestion is a kernel name like \"bbr\" or \"cubic\"");
        }
        if self
            .interface
            .as_deref()
            .is_some_and(|i| !plain(i, b"_-.:@"))
        {
            bail!("tunnel.sockopt.interface is an interface name like \"eth0\"");
        }
        if self.mark == Some(0) {
            bail!("tunnel.sockopt.mark must be at least 1 (leave it out for no mark)");
        }
        if self.custom.len() > SOCKOPT_MAX_CUSTOM {
            bail!("tunnel.sockopt.custom may have at most {SOCKOPT_MAX_CUSTOM} options");
        }
        for c in &self.custom {
            if let SockoptValue::Text(text) = &c.value {
                if text.len() > 255 {
                    bail!(
                        "tunnel.sockopt.custom (level {}, opt {}): the value is too long",
                        c.level,
                        c.opt
                    );
                }
            }
        }
        Ok(())
    }
}

/// One `[[tunnel.sockopt.custom]]`: a raw `setsockopt` call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomSockopt {
    /// The protocol level; 6 is TCP, 1 the socket itself.
    #[serde(default = "tcp_level")]
    pub level: i32,
    pub opt: i32,
    /// A whole number (a C `int`), or text (its bytes).
    pub value: SockoptValue,
}

fn tcp_level() -> i32 {
    6
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SockoptValue {
    Int(i32),
    Text(String),
}

/// `[tunnel.ws]`: WebSocket upgrade request.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WsConfig {
    #[serde(default = "default_ws_path")]
    pub path: String,
    /// `Host` header. Dialing side: sent instead of the `remote` host (lets `remote` be a
    /// CDN IP). Listening side: when set, requests for another host are rejected.
    pub host: Option<String>,
    /// Dialing side only.
    pub user_agent: Option<String>,
    /// Dialing side only: extra request headers.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Dialing side only: send the tunnel hello inside the upgrade request (in
    /// `Sec-WebSocket-Protocol`), saving a round trip. The listening side always
    /// accepts it.
    #[serde(default)]
    pub early_data: bool,
    /// What runs after the TCP (and for `wss`, TLS) connection: WebSocket frames (the
    /// default), the bare bytes after the same HTTP upgrade (`httpupgrade`), or for `wss`
    /// the bare bytes right after TLS (`tls`). Must be the same on both sides.
    #[serde(default)]
    pub mode: WsMode,
}

/// `tunnel.ws.mode`: how the tunnel's bytes travel over a `ws` or `wss` connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WsMode {
    /// RFC 6455 binary frames, as a browser sends them. Passes every CDN that passes
    /// WebSocket.
    #[default]
    Websocket,
    /// The same HTTP/1.1 upgrade (it reads as a WebSocket to a CDN or proxy), then the
    /// tunnel's bytes with no WebSocket framing: no masking and no frame headers, so less
    /// CPU and a few bytes less per write. As Xray's `httpupgrade`.
    Httpupgrade,
    /// `wss` only: TLS, then the tunnel's bytes, with no HTTP at all. The lightest way to
    /// look like an HTTPS server; no CDN can carry it.
    #[serde(alias = "raw")]
    Tls,
}

impl WsMode {
    pub fn name(self) -> &'static str {
        match self {
            Self::Websocket => "websocket",
            Self::Httpupgrade => "httpupgrade",
            Self::Tls => "tls",
        }
    }

    /// Whether the bytes go without WebSocket frames.
    pub fn unframed(self) -> bool {
        self != Self::Websocket
    }

    /// Whether there is an HTTP upgrade before the bytes.
    pub fn upgrades(self) -> bool {
        self != Self::Tls
    }
}

fn default_ws_path() -> String {
    "/".into()
}

/// `[tunnel.tls]`: TLS settings for `wss`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// Dialing side: server name to present, instead of the `remote` host.
    pub sni: Option<String>,
    /// Dialing side: accept only this certificate (hex SHA-256 of its DER encoding).
    pub pin_sha256: Option<String>,
    /// Dialing side: skip certificate verification. Unsafe; prefer `pin_sha256`.
    #[serde(default)]
    pub insecure: bool,
    /// Listening side: certificate chain (PEM).
    pub cert: Option<PathBuf>,
    /// Listening side: private key (PEM).
    pub key: Option<PathBuf>,
}

fn default_pool() -> usize {
    8
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Forward {
    /// Address users connect to on the entry side, e.g. `0.0.0.0:443`.
    pub listen: String,
    /// Address the exit side connects to, e.g. `127.0.0.1:443`.
    pub target: String,
    #[serde(default)]
    pub protocol: ForwardProtocol,
    /// UDP rules: how many times each packet is sent in all, both ways (1-3; default 1).
    /// Copies go only where packets may be lost (KCP's datagram path, QUIC datagrams).
    pub duplicate: Option<u8>,
    /// Milliseconds between the copies of a packet (0-50; default 5).
    pub duplicate_gap_ms: Option<u8>,
    /// TCP rules: the exit side starts each connection to the target with a PROXY
    /// protocol header (`v1` or `v2`) carrying the user's address, so the target sees who
    /// connected instead of the exit side. The target must expect it (Xray:
    /// `acceptProxyProtocol`), or every connection through this port breaks. Needs an
    /// exit side of 2.5 or newer. UDP flows never get one.
    pub proxy_protocol: Option<ProxyVersion>,
    /// Panel / Xray XHTTP marker: clients upload through this entry port and download
    /// directly from the exit (`exit:target`) via Xray `downloadSettings`.
    #[serde(default)]
    pub direct_download: bool,
}

impl Forward {
    /// Packet duplication for this rule's UDP flows; `None` with a single copy.
    pub fn duplication(&self) -> Option<Duplicate> {
        let copies = self.duplicate.unwrap_or(1);
        (copies > 1).then(|| Duplicate {
            copies,
            gap_ms: self.duplicate_gap_ms.unwrap_or(DEFAULT_DUPLICATE_GAP_MS),
        })
    }
}

const DEFAULT_DUPLICATE_GAP_MS: u8 = 5;
const DUPLICATE_COPIES: std::ops::RangeInclusive<u8> = 1..=3;
const MAX_DUPLICATE_GAP_MS: u8 = 50;

/// Optional per-field overrides applied on top of the selected profile.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TuningOverrides {
    pub nodelay: Option<bool>,
    pub buffer_size: Option<usize>,
    pub keepalive_secs: Option<u64>,
    pub dial_timeout_secs: Option<u64>,
    pub handshake_timeout_secs: Option<u64>,
    /// Number of worker threads. Defaults to the number of CPU cores.
    pub threads: Option<usize>,
    /// Idle time after which a UDP flow is closed.
    pub udp_timeout_secs: Option<u64>,
    /// Concurrent UDP flows (client addresses) per UDP forward rule.
    pub udp_max_flows: Option<usize>,
    /// Entry side: open user connections and UDP flows one client address may have, over
    /// all forward rules; more are closed at once. Unset or 0: no limit.
    pub max_conns_per_ip: Option<u32>,
    /// DSCP mark for tunnel sockets and the exit's UDP sockets to targets (unset: none).
    pub dscp: Option<Dscp>,
}

/// A DSCP codepoint as written in `[tuning] dscp`: a name (`"ef"`, `"af41"`, `"cs4"`,
/// ...) or a number 0-63.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum Dscp {
    Name(String),
    Value(u64),
}

impl Dscp {
    /// The 6-bit codepoint; `None` for an unknown name or a number above 63.
    pub fn codepoint(&self) -> Option<u8> {
        match self {
            Self::Value(v) => u8::try_from(*v).ok().filter(|v| *v < 64),
            Self::Name(name) => DSCP_NAMES
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|&(_, v)| v),
        }
    }

    /// The name of `codepoint`, if it has one.
    pub fn name_of(codepoint: u8) -> Option<&'static str> {
        DSCP_NAMES
            .iter()
            .find(|&&(_, v)| v == codepoint)
            .map(|&(n, _)| n)
    }
}

/// Codepoint names of RFC 2474 (class selectors), RFC 2597 (assured forwarding), RFC
/// 3246 (expedited forwarding), RFC 5865 (voice admit) and RFC 8622 (lower effort).
const DSCP_NAMES: [(&str, u8); 24] = [
    ("cs0", 0),
    ("le", 1),
    ("cs1", 8),
    ("af11", 10),
    ("af12", 12),
    ("af13", 14),
    ("cs2", 16),
    ("af21", 18),
    ("af22", 20),
    ("af23", 22),
    ("cs3", 24),
    ("af31", 26),
    ("af32", 28),
    ("af33", 30),
    ("cs4", 32),
    ("af41", 34),
    ("af42", 36),
    ("af43", 38),
    ("cs5", 40),
    ("va", 44),
    ("ef", 46),
    ("cs6", 48),
    ("cs7", 56),
    ("default", 0),
];

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogConfig {
    #[serde(default = "default_log_level")]
    pub level: String,
    /// Colours and the startup banner's art: on a terminal (`auto`), always or never.
    #[serde(default)]
    pub color: LogColor,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
            color: LogColor::default(),
        }
    }
}

/// `[log] color`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogColor {
    /// Colours on a terminal, unless `NO_COLOR` is set.
    #[default]
    Auto,
    Always,
    Never,
}

fn default_log_level() -> String {
    "info".into()
}

/// Effective tuning values after applying profile defaults and overrides.
#[derive(Debug, Clone)]
pub struct Tuning {
    pub nodelay: bool,
    pub buffer_size: usize,
    pub keepalive: Duration,
    pub dial_timeout: Duration,
    pub handshake_timeout: Duration,
    pub threads: Option<usize>,
    pub udp: UdpTuning,
    /// Open user connections and UDP flows per client address (entry side); `None`: no
    /// limit.
    pub max_conns_per_ip: Option<u32>,
    /// `TCP_NOTSENT_LOWAT` for tunnel connections, set when they carry mux. It keeps the
    /// kernel from queueing much unsent data, so what is sent next is decided by the mux
    /// writer (datagrams first, streams in turn) rather than by the order data entered
    /// the socket. Without it, a UDP packet waits behind everything already queued in the
    /// kernel on a slow link.
    pub notsent_lowat: Option<u32>,
    /// DSCP codepoint for tunnel sockets and the exit's UDP sockets to targets;
    /// `None` leaves the OS default (0).
    pub dscp: Option<u8>,
    /// `[tunnel.sockopt]`, when it sets anything: options for the tunnel's TCP sockets.
    /// Shared, as every dialer and listener keeps its own copy of the tuning.
    pub sockopt: Option<Arc<SockoptConfig>>,
}

/// UDP forwarding limits and buffers (phase 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpTuning {
    /// A flow with no packet in either direction for this long is closed.
    pub timeout: Duration,
    /// Concurrent flows per UDP forward rule; packets from further clients are dropped.
    pub max_flows: usize,
    /// `SO_RCVBUF` / `SO_SNDBUF` of UDP sockets.
    pub socket_buffer: usize,
    /// Packets queued per flow and direction before dropping.
    pub flow_queue: usize,
    /// Datagram bytes a mux session queues for sending before dropping.
    pub session_buffer: usize,
}

impl UdpTuning {
    fn for_profile(profile: Profile) -> Self {
        let (socket_buffer, flow_queue, session_buffer) = match profile {
            Profile::Balanced => (1 << 20, 128, 256 * 1024),
            Profile::Ultraspeed => (4 << 20, 512, 1 << 20),
            Profile::Gaming => (1 << 20, 64, 128 * 1024),
        };
        Self {
            timeout: Duration::from_secs(60),
            // As many as a connection takes streams (each flow is one); 1024 was from the
            // time a connection took 512.
            max_flows: 4096,
            socket_buffer,
            flow_queue,
            session_buffer,
        }
    }
}

impl Tuning {
    pub fn for_profile(profile: Profile) -> Self {
        let buffer_size = match profile {
            Profile::Balanced => 64 * 1024,
            Profile::Ultraspeed => 256 * 1024,
            Profile::Gaming => 16 * 1024,
        };
        Self {
            nodelay: true,
            buffer_size,
            keepalive: Duration::from_secs(if profile == Profile::Gaming { 10 } else { 30 }),
            dial_timeout: Duration::from_secs(10),
            handshake_timeout: Duration::from_secs(10),
            threads: None,
            udp: UdpTuning::for_profile(profile),
            max_conns_per_ip: None,
            notsent_lowat: None,
            dscp: None,
            sockopt: None,
        }
    }

    fn apply(mut self, o: &TuningOverrides) -> Self {
        if let Some(v) = o.nodelay {
            self.nodelay = v;
        }
        if let Some(v) = o.buffer_size {
            self.buffer_size = v;
        }
        if let Some(v) = o.keepalive_secs {
            self.keepalive = Duration::from_secs(v);
        }
        if let Some(v) = o.dial_timeout_secs {
            self.dial_timeout = Duration::from_secs(v);
        }
        if let Some(v) = o.handshake_timeout_secs {
            self.handshake_timeout = Duration::from_secs(v);
        }
        if o.threads.is_some() {
            self.threads = o.threads;
        }
        if let Some(v) = o.udp_timeout_secs {
            self.udp.timeout = Duration::from_secs(v);
        }
        if let Some(v) = o.udp_max_flows {
            self.udp.max_flows = v;
        }
        if let Some(v) = o.max_conns_per_ip {
            self.max_conns_per_ip = (v > 0).then_some(v);
        }
        // An invalid value is reported by `Config::validate`.
        if let Some(d) = &o.dscp {
            self.dscp = d.codepoint();
        }
        self
    }
}

/// Effective mux values after applying profile defaults and `[tunnel.mux]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MuxSettings {
    pub enabled: bool,
    pub connections: usize,
    pub max_streams: usize,
    pub stream_window: usize,
    pub max_lifetime: Option<Duration>,
    /// Coalesce queued frames into one record before writing; off means flush every frame.
    pub coalesce: bool,
    /// Ping interval (kmux pings, QUIC keep-alives).
    pub ping_interval: Duration,
    /// How long a session can go with no frames received before it is closed. Twice
    /// `ping_interval` on single-active-way tunnels, and at least [`MULTI_IDLE_SECS`] when
    /// sessions are spread across several active transports (`multi` or `mux.spread`), so
    /// fast 2 s pings steer around stalls right away without killing busy video streams.
    pub idle_timeout: Duration,
    /// UDP datagram bytes a session queues for sending.
    pub datagram_buffer: usize,
    /// UDP datagrams each flow queues on the receiving side.
    pub datagram_queue: usize,
    /// `TCP_NOTSENT_LOWAT` for TCP connections carrying mux (see
    /// [`Tuning::notsent_lowat`]); `None`: off.
    pub notsent_lowat: Option<u32>,
    /// `auto` only: sessions over every auto transport at once (see [`MuxConfig::spread`]).
    pub spread: bool,
}

impl MuxSettings {
    /// `tuning`: the profile's tuning with `[tuning]` applied, for the values mux takes
    /// from it by default. `ways`: the dialing side has fallback addresses to move to.
    fn for_profile(
        profile: Profile,
        transport: TransportKind,
        ways: bool,
        tuning: &Tuning,
    ) -> Self {
        let (stream_window, connections) = match profile {
            Profile::Balanced => (256 * 1024, 4),
            Profile::Ultraspeed => (1024 * 1024, 8),
            Profile::Gaming => (64 * 1024, 2),
        };
        // QUIC streams do not block each other, so more connections only buy more
        // congestion windows; two keep a spare while one reconnects.
        let connections = if transport == TransportKind::Quic {
            2
        } else {
            connections
        };
        // A stalled transport is noticed by unanswered pings: `auto`, `multi`, and tunnels
        // with fallback addresses ping fast so they steer or fail over in seconds.
        let fast_ping = matches!(transport, TransportKind::Auto | TransportKind::Multi) || ways;
        let ping_interval = if fast_ping {
            Duration::from_secs(crate::auto::PING_SECS)
        } else {
            tuning.keepalive
        };
        let idle_timeout = ping_interval.saturating_mul(2);
        Self {
            enabled: transport != TransportKind::Tcp,
            connections,
            max_streams: MUX_DEFAULT_MAX_STREAMS,
            stream_window,
            max_lifetime: None,
            coalesce: profile != Profile::Gaming,
            ping_interval,
            idle_timeout,
            datagram_buffer: tuning.udp.session_buffer,
            datagram_queue: tuning.udp.flow_queue,
            notsent_lowat: Some(NOTSENT_LOWAT),
            spread: false,
        }
    }

    fn apply(mut self, o: &MuxConfig) -> Self {
        if let Some(v) = o.enabled {
            self.enabled = v;
        }
        if let Some(v) = o.connections {
            self.connections = v;
        }
        if let Some(v) = o.max_streams {
            self.max_streams = v;
        }
        if let Some(v) = o.stream_window {
            self.stream_window = v;
        }
        if let Some(v) = o.max_lifetime_secs {
            self.max_lifetime = Some(Duration::from_secs(v));
        }
        if let Some(v) = o.coalesce {
            self.coalesce = v;
        }
        if let Some(v) = o.ping_interval_secs {
            self.ping_interval = Duration::from_secs(v);
            self.idle_timeout = self.ping_interval.saturating_mul(2);
        }
        if let Some(v) = o.datagram_buffer {
            self.datagram_buffer = v;
        }
        if let Some(v) = o.datagram_queue {
            self.datagram_queue = v;
        }
        if let Some(v) = o.notsent_lowat {
            self.notsent_lowat = (v > 0).then_some(v);
        }
        if let Some(v) = o.spread {
            self.spread = v;
        }
        self
    }
}

const MUX_CONNECTIONS: std::ops::RangeInclusive<usize> = 1..=64;
const MUX_MAX_STREAMS: std::ops::RangeInclusive<usize> = 1..=16384;
/// Streams per tunnel connection by default. A stream is one user connection or UDP flow
/// and costs nothing until it is used; at the limit new connections wait and then fail,
/// so it is set far above what a busy server carries (four connections: 16384 streams).
const MUX_DEFAULT_MAX_STREAMS: usize = 4096;
const MUX_STREAM_WINDOW: std::ops::RangeInclusive<usize> = 16 * 1024..=16 * 1024 * 1024;
const KCP_INTERVAL_MS: std::ops::RangeInclusive<u32> = 10..=1000;
const KCP_MAX_RESEND: u32 = 10;
const KCP_SEND_WINDOW: std::ops::RangeInclusive<u16> = 16..=32768;
/// KCP needs 128 to receive its largest messages.
const KCP_RECV_WINDOW: std::ops::RangeInclusive<u16> = 128..=32768;
/// The upper bound keeps the UDP packet (29 bytes of protection added) within 1472 bytes,
/// the most a 1500-byte path carries unfragmented.
const KCP_MTU: std::ops::RangeInclusive<usize> = 576..=1443;
/// With FEC the largest packet is a parity shard: 43 bytes added.
const KCP_MTU_FEC: usize = 1429;
/// Paqet adds a 20-byte TCP header to the sealed packet and the kernel adds 20 bytes of
/// IPv4 header: 1500 - 20 - 20 - 30 (sealed KCP packet) = 1430.
const PAQET_MTU: usize = 1430;
/// With FEC, 43 bytes are added instead of 30: 1500 - 20 - 20 - 43 = 1417.
const PAQET_MTU_FEC: usize = 1417;
/// icmp adds an 8-byte ICMP echo header to the sealed packet and the kernel adds 20 bytes
/// of IPv4 header: 1500 - 20 - 8 - 30 (sealed KCP packet) = 1442.
const ICMP_MTU: usize = 1442;
/// With FEC, 43 bytes are added instead of 30: 1500 - 20 - 8 - 43 = 1429.
const ICMP_MTU_FEC: usize = 1429;
/// dns wraps each sealed packet in a DNS message (about 68 bytes of header, question and
/// record) over UDP. Capping the KCP mtu here keeps the whole message within a common
/// EDNS0 buffer (1232 bytes): 1232 - 68 - 28 (seal) = 1136.
const DNS_MTU: usize = 1136;
/// With FEC, 43 bytes are added instead of 30: 1136 - 13 = 1123.
const DNS_MTU_FEC: usize = 1123;
/// Through resolvers (`[tunnel.dns]`) packets go in fragments both ways, so the cap is only
/// what keeps a packet to a sensible number of queries.
const RESOLVER_MTU_MAX: usize = 1400;
/// The default there: smaller, so a packet takes fewer queries (and fewer can be lost).
const RESOLVER_MTU: usize = 600;
const KCP_FEC_DATA: std::ops::RangeInclusive<usize> = 1..=64;
const KCP_FEC_PARITY: std::ops::RangeInclusive<usize> = 1..=32;
const MUX_MIN_LIFETIME_SECS: u64 = 60;
const MULTI_IDLE_SECS: u64 = 20;
const MUX_PING_INTERVAL_SECS: std::ops::RangeInclusive<u64> = 1..=600;
const MUX_DATAGRAM_BUFFER: std::ops::RangeInclusive<usize> = 16 * 1024..=64 * 1024 * 1024;
const MUX_DATAGRAM_QUEUE: std::ops::RangeInclusive<usize> = 8..=65536;
/// Below 536 no IPv4 host has to send less; 8960 fills a jumbo frame.
pub const SOCKOPT_MSS: std::ops::RangeInclusive<u32> = 536..=8960;
/// Under 5 s an ordinary burst of loss would close a healthy connection.
pub const SOCKOPT_USER_TIMEOUT: std::ops::RangeInclusive<u64> = 5..=3600;
pub const SOCKOPT_MAX_CUSTOM: usize = 16;
const MUX_NOTSENT_LOWAT: std::ops::RangeInclusive<u32> = 4 * 1024..=16 * 1024 * 1024;
/// See [`Tuning::notsent_lowat`]. Over a throttled 20 Mbit/s link with four bulk
/// transfers next to UDP pings (`udp_latency_under_load`), it cut the UDP round trip
/// from about 340 ms to about 60 ms (the rest is the link's own buffer), with no
/// throughput cost on localhost. 16 KiB is also what large HTTP/2 deployments use.
const NOTSENT_LOWAT: u32 = 16 * 1024;
const UDP_TIMEOUT_SECS: std::ops::RangeInclusive<u64> = 5..=3600;
const UDP_MAX_FLOWS: std::ops::RangeInclusive<usize> = 1..=65536;
/// Keepalives (mux pings) at most this far apart keep a WebSocket through a CDN.
const CDN_IDLE_SAFE: Duration = Duration::from_secs(90);

/// Request headers the WebSocket dialer sets itself.
const RESERVED_WS_HEADERS: &[&str] = &[
    "host",
    "upgrade",
    "connection",
    "content-length",
    "transfer-encoding",
    "sec-websocket-key",
    "sec-websocket-version",
    "sec-websocket-accept",
    "sec-websocket-protocol",
    "sec-websocket-extensions",
];

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config file {}", path.display()))?;
        let mut config = Self::parse(&text)
            .with_context(|| format!("invalid config file {}", path.display()))?;
        config.path = Some(path.to_path_buf());
        Ok(config)
    }

    /// Where the control socket is: `[control] socket`, else next to the config file it
    /// was loaded from; `None` for a config that came from elsewhere.
    pub fn control_socket(&self) -> Option<PathBuf> {
        self.control
            .socket
            .clone()
            .or_else(|| self.path.as_ref().map(|p| p.with_extension("sock")))
    }

    pub fn parse(text: &str) -> Result<Self> {
        let config: Config = toml::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    /// Whether this side accepts tunnel connections (as opposed to dialing them).
    pub fn is_acceptor(&self) -> bool {
        matches!(
            (self.role, self.mode),
            (Role::Entry, Mode::Reverse) | (Role::Exit, Mode::Direct)
        )
    }

    pub fn tuning(&self) -> Tuning {
        let mut tuning = Tuning::for_profile(self.profile).apply(&self.tuning);
        let mux = self.mux();
        if mux.enabled {
            tuning.notsent_lowat = mux.notsent_lowat;
        }
        tuning.sockopt = self
            .tunnel
            .sockopt
            .clone()
            .filter(|s| !s.is_empty())
            .map(Arc::new);
        tuning
    }

    pub fn mux(&self) -> MuxSettings {
        let tuning = Tuning::for_profile(self.profile).apply(&self.tuning);
        let ways = !self.tunnel.fallback_remotes.is_empty();
        let mut mux = MuxSettings::for_profile(self.profile, self.tunnel.transport, ways, &tuning)
            .apply(&self.tunnel.mux);
        if self.tunnel.separate_download && self.tunnel.mux.enabled.is_none() {
            mux.enabled = true;
        }
        let spread = self.tunnel.transport == TransportKind::Multi
            || self.tunnel.multi_member
            || (self.tunnel.transport == TransportKind::Auto && mux.spread);
        if spread {
            mux.idle_timeout = mux
                .ping_interval
                .saturating_mul(2)
                .max(Duration::from_secs(MULTI_IDLE_SECS));
        }
        mux
    }

    /// The transport of the download (`exit -> entry`) leg when `separate_download` is on,
    /// or `tunnel.transport` otherwise.
    pub fn download_transport(&self) -> TransportKind {
        self.tunnel
            .download_transport
            .unwrap_or(self.tunnel.transport)
    }

    fn has_transport(&self, pred: impl Fn(TransportKind) -> bool) -> bool {
        pred(self.tunnel.transport)
            || (self.tunnel.separate_download && self.tunnel.download_transport.is_some_and(&pred))
    }

    /// Settings that are valid but weaken the tunnel; shown by `wormhole check` and at startup.
    pub fn warnings(&self) -> Vec<&'static str> {
        let mut warnings = Vec::new();
        if self.tunnel.encryption == Encryption::None {
            warnings
                .push("tunnel.encryption = \"none\": traffic between the servers is not encrypted");
        }
        let mux = self.mux();
        let ping = if mux.enabled {
            mux.ping_interval
        } else {
            self.tuning().keepalive
        };
        if self.tunnel.transport.is_websocket() && ping > CDN_IDLE_SAFE {
            warnings.push(
                "the ping interval (tunnel.mux.ping_interval_secs, or tuning.keepalive_secs) \
                 is above 90 s: CDNs close WebSocket connections that are idle for about \
                 100 s (Cloudflare)",
            );
        }
        if self.forward.iter().any(|f| f.protocol.has_udp()) && !self.mux().enabled {
            warnings.push(
                "UDP is forwarded without mux: every UDP flow uses its own tunnel connection; \
                 enable tunnel.mux (or use tcpmux, ws, wss) for UDP",
            );
        }
        let unreliable = matches!(
            self.tunnel.transport,
            TransportKind::Kcp
                | TransportKind::Paqet
                | TransportKind::Spoof
                | TransportKind::Icmp
                | TransportKind::Dns
                | TransportKind::Quic
        ) && self.mux().enabled;
        if self.forward.iter().any(|f| f.duplication().is_some()) && !unreliable {
            warnings.push(
                "forward.duplicate has no effect here: copies are only sent over kcp, paqet \
                 (with mux) or quic, where packets may be lost; other transports deliver \
                 every packet",
            );
        }
        if self
            .tunnel
            .quic
            .as_ref()
            .is_some_and(|q| q.congestion == Congestion::Bbr)
        {
            warnings.push("tunnel.quic.congestion = \"bbr\": quinn marks its BBR as experimental");
        }
        if self.tunnel.tls.as_ref().is_some_and(|t| t.insecure) {
            warnings.push(
                "tunnel.tls.insecure = true: the server certificate is not verified; \
                 prefer tls.pin_sha256",
            );
        }
        if self.tuning().dscp.is_some() {
            if self.tunnel.transport == TransportKind::Quic {
                warnings.push(
                    "tuning.dscp does not mark QUIC tunnel packets: quinn sets the TOS byte of \
                     every packet itself (for ECN); the exit's UDP sockets to targets are \
                     still marked",
                );
            }
            if cfg!(windows) {
                warnings.push("tuning.dscp has no effect on Windows unless a QoS policy allows it");
            }
        }
        warnings
    }

    pub fn validate(&self) -> Result<()> {
        // A multi tunnel is checked member by member, each as the tunnel it runs as.
        if self.tunnel.transport == TransportKind::Multi {
            return self.validate_multi();
        }
        if self.tunnel.multi.is_some() {
            bail!("[tunnel.multi] is only used with transport = \"multi\"");
        }
        let built_without = match self.tunnel.transport {
            TransportKind::Quic if !cfg!(feature = "quic") => Some("quic"),
            TransportKind::Kcp if !cfg!(feature = "kcp") => Some("kcp"),
            _ => None,
        };
        if let Some(feature) = built_without {
            bail!(
                "transport = \"{feature}\" is not in this build (built without the \
                 `{feature}` cargo feature)"
            );
        }
        if self.tunnel.transport == TransportKind::Paqet {
            if !cfg!(feature = "kcp") {
                bail!(
                    "transport = \"paqet\" is not in this build (built without the `kcp` \
                     cargo feature)"
                );
            }
            if !cfg!(target_os = "linux") {
                bail!("transport = \"paqet\" is only supported on Linux");
            }
            self.validate_paqet_addresses()?;
        }
        if self.has_transport(|k| k == TransportKind::Spoof) {
            if !cfg!(feature = "kcp") {
                bail!(
                    "transport = \"spoof\" is not in this build (built without the `kcp` \
                     cargo feature)"
                );
            }
            if !cfg!(target_os = "linux") {
                bail!("transport = \"spoof\" is only supported on Linux");
            }
            self.validate_spoof()?;
        }
        if self.tunnel.transport == TransportKind::Icmp {
            if !cfg!(feature = "kcp") {
                bail!(
                    "transport = \"icmp\" is not in this build (built without the `kcp` \
                     cargo feature)"
                );
            }
            if !cfg!(target_os = "linux") {
                bail!("transport = \"icmp\" is only supported on Linux");
            }
            self.validate_paqet_addresses_named("icmp")?;
        }
        if self.tunnel.transport == TransportKind::Dns && !cfg!(feature = "kcp") {
            bail!(
                "transport = \"dns\" is not in this build (built without the `kcp` cargo \
                 feature)"
            );
        }
        if self.tunnel.transport == TransportKind::Grpc && !cfg!(feature = "grpc") {
            bail!(
                "transport = \"grpc\" is not in this build (built without the `grpc` cargo \
                 feature)"
            );
        }
        self.validate_dns()?;
        if self.tunnel.transport == TransportKind::Shadowtls {
            if !cfg!(feature = "shadowtls") {
                bail!(
                    "transport = \"shadowtls\" is not in this build (built without the \
                     `shadowtls` cargo feature)"
                );
            }
            match self.tunnel.shadowtls.as_ref() {
                None => bail!("transport = \"shadowtls\" needs a [tunnel.shadowtls] section"),
                Some(s) if s.handshake.trim().is_empty() => {
                    bail!("[tunnel.shadowtls] handshake must be a real site, e.g. www.microsoft.com:443")
                }
                Some(_) => {}
            }
        }
        if self.tunnel.token.trim().len() < 16 {
            bail!(
                "tunnel.token must be at least 16 characters (generate one with `wormhole token`)"
            );
        }
        if self.tunnel.token.contains("CHANGE-ME") {
            bail!("tunnel.token still has the sample value; generate one with `wormhole token`");
        }

        if self.is_acceptor() {
            if self.tunnel.listen.is_none() {
                bail!(
                    "tunnel.listen is required for role = \"{}\" in mode = \"{}\"",
                    role_name(self.role),
                    mode_name(self.mode)
                );
            }
        } else if self.tunnel.remote.is_none() {
            bail!(
                "tunnel.remote is required for role = \"{}\" in mode = \"{}\"",
                role_name(self.role),
                mode_name(self.mode)
            );
        }

        self.validate_auto_transports()?;
        self.validate_fallbacks()?;

        match self.role {
            Role::Entry => {
                if self.forward.is_empty() {
                    bail!("the entry side needs at least one [[forward]] rule");
                }
            }
            Role::Exit => {
                if !self.forward.is_empty() {
                    bail!("[[forward]] rules belong on the entry side, not on the exit side");
                }
            }
        }

        if self.mode == Mode::Reverse && self.role == Role::Exit && self.tunnel.pool == 0 {
            bail!("tunnel.pool must be at least 1");
        }

        for f in &self.forward {
            if f.target.len() > u16::MAX as usize {
                bail!("forward target is too long: {}", f.target);
            }
            if (f.duplicate.is_some() || f.duplicate_gap_ms.is_some()) && !f.protocol.has_udp() {
                bail!(
                    "forward {}: duplicate and duplicate_gap_ms are for UDP rules",
                    f.listen
                );
            }
            // Xray takes no PROXY header on UDP, and a UDP flow has no connection to
            // start with one.
            if f.proxy_protocol.is_some() && !f.protocol.has_tcp() {
                bail!(
                    "forward {}: proxy_protocol is for TCP rules (tcp or tcp+udp)",
                    f.listen
                );
            }
            if f.direct_download && !f.protocol.has_tcp() {
                bail!(
                    "forward.direct_download: {} must forward TCP (tcp or tcp+udp)",
                    f.listen
                );
            }
            if !DUPLICATE_COPIES.contains(&f.duplicate.unwrap_or(1)) {
                bail!("forward.duplicate must be between 1 and 3");
            }
            if f.duplicate_gap_ms.unwrap_or(0) > MAX_DUPLICATE_GAP_MS {
                bail!("forward.duplicate_gap_ms must be at most {MAX_DUPLICATE_GAP_MS}");
            }
        }

        let tuning = self.tuning();
        if tuning.buffer_size < 1024 {
            bail!("tuning.buffer_size must be at least 1024 bytes");
        }
        if tuning.threads == Some(0) {
            bail!("tuning.threads must be at least 1");
        }
        let udp_timeout = tuning.udp.timeout.as_secs();
        if !UDP_TIMEOUT_SECS.contains(&udp_timeout) {
            bail!(
                "tuning.udp_timeout_secs must be between {} and {}",
                UDP_TIMEOUT_SECS.start(),
                UDP_TIMEOUT_SECS.end()
            );
        }
        if !UDP_MAX_FLOWS.contains(&tuning.udp.max_flows) {
            bail!(
                "tuning.udp_max_flows must be between {} and {}",
                UDP_MAX_FLOWS.start(),
                UDP_MAX_FLOWS.end()
            );
        }
        if let Some(d) = self
            .tuning
            .dscp
            .as_ref()
            .filter(|d| d.codepoint().is_none())
        {
            bail!(
                "tuning.dscp must be a codepoint name (ef, af41, cs4, ...) or a number from \
                 0 to 63, not {d:?}"
            );
        }

        self.validate_mux()?;
        self.validate_ws()?;
        self.validate_tls()?;
        self.validate_quic()?;
        self.validate_kcp()?;
        if self.tunnel.spoof.is_some() && !self.has_transport(|k| k == TransportKind::Spoof) {
            bail!("[tunnel.spoof] is only used with transport = \"spoof\"");
        }
        self.validate_separate_download()?;
        self.validate_sockopt()
    }

    /// The transports of an `auto` tunnel, in the order they are tried.
    pub fn auto_transports(&self) -> &[TransportKind] {
        self.tunnel
            .auto_transports
            .as_deref()
            .unwrap_or(&crate::auto::KINDS)
    }

    fn validate_auto_transports(&self) -> Result<()> {
        let Some(kinds) = &self.tunnel.auto_transports else {
            return Ok(());
        };
        if self.tunnel.transport != TransportKind::Auto {
            bail!("tunnel.auto_transports is only used with transport = \"auto\"");
        }
        if kinds.is_empty() {
            bail!("tunnel.auto_transports needs at least one transport");
        }
        for (i, kind) in kinds.iter().enumerate() {
            let name = kind.name();
            if !crate::auto::CHOICES.contains(kind) {
                bail!(
                    "tunnel.auto_transports: \"{name}\" is not one of tcpmux, kcp, ws, quic, wss"
                );
            }
            if kinds[..i].contains(kind) {
                bail!("tunnel.auto_transports: \"{name}\" is there twice");
            }
            // (`wss` makes its certificate with a crate that comes with it.)
            if matches!(kind, TransportKind::Quic | TransportKind::Wss) && !cfg!(feature = "quic") {
                bail!(
                    "tunnel.auto_transports: \"{name}\" is not in this build (built without the \
                     `quic` cargo feature)"
                );
            }
        }
        Ok(())
    }

    fn validate_sockopt(&self) -> Result<()> {
        let Some(s) = &self.tunnel.sockopt else {
            return Ok(());
        };
        if !self.has_transport(is_tcp_transport) {
            bail!(
                "[tunnel.sockopt] is for tunnels over TCP: transport = \"tcp\", \"tcpmux\", \
                 \"ws\", \"wss\", \"grpc\", \"xhttp\", \"shadowtls\", \"auto\" or \"multi\""
            );
        }
        s.validate()
    }

    /// Paqet is IPv4 only. A listener may be on one address or on every IPv4 one
    /// (`0.0.0.0`), where it answers each flow from the address the flow came to. Names
    /// are resolved at bind time; only literals can be checked here.
    fn validate_paqet_addresses(&self) -> Result<()> {
        self.validate_paqet_addresses_named("paqet")
    }

    fn validate_paqet_addresses_named(&self, transport: &str) -> Result<()> {
        if let Some(addr) = self.tunnel.listen.as_deref().and_then(parse_socket_addr) {
            if addr.is_ipv6() {
                bail!(
                    "transport = \"{transport}\" supports IPv4 only in this phase; \
                     tunnel.listen cannot be {addr}"
                );
            }
        }
        for addr in self.remotes().filter_map(parse_socket_addr) {
            if addr.is_ipv6() {
                bail!(
                    "transport = \"{transport}\" supports IPv4 only in this phase; \
                     tunnel.remote (or one of tunnel.fallback_remotes) cannot be {addr}"
                );
            }
        }
        Ok(())
    }

    /// `spoof` uses a raw IPv4 carrier with forged source addresses and optional
    /// asymmetric protocols (`tcp`, `tcp-ack`, `udp`, `icmp`, `icmpv6`).
    fn validate_spoof(&self) -> Result<()> {
        let Some(spoof) = &self.tunnel.spoof else {
            bail!(
                "transport = \"spoof\" needs a [tunnel.spoof] table with spoof_ip (or \
                 spoof_ips / spoof_ips_file), and peer_ip on the listening side"
            );
        };
        if spoof.spoof_ip.is_some() && !spoof.spoof_ips.is_empty() {
            bail!("tunnel.spoof: set either spoof_ip or spoof_ips, not both");
        }
        if spoof.spoof_ip.is_none() && spoof.spoof_ips.is_empty() && spoof.spoof_ips_file.is_none()
        {
            bail!("tunnel.spoof needs spoof_ip, a non-empty spoof_ips, or spoof_ips_file");
        }
        let _ = spoof.source_pool()?;
        let _ = spoof.peer_spoof_pool()?;
        for (field, port) in [
            ("port", spoof.port),
            ("recv_port", spoof.recv_port),
            ("peer_port", spoof.peer_port),
        ] {
            if port == Some(0) {
                bail!("tunnel.spoof.{field} cannot be 0");
            }
        }
        if let Some(ip) = spoof.peer_ip {
            if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
                bail!("tunnel.spoof.peer_ip must be an ordinary unicast IPv4 address, not {ip}");
            }
        }
        // The accepting side cannot learn the peer's real address from forged packets, so
        // it must be configured. The dialing side uses tunnel.remote.
        if self.is_acceptor() && spoof.peer_ip.is_none() {
            bail!(
                "tunnel.spoof.peer_ip is required on the side that listens (the peer's packets \
                 arrive with a forged source, so its real address must be given)"
            );
        }
        if self.is_acceptor() && spoof.recv_port.is_some() {
            bail!(
                "tunnel.spoof.recv_port is only used by the dialing side (the listening side \
                 receives on tunnel.listen and sends replies to tunnel.spoof.peer_port)"
            );
        }
        if !self.is_acceptor() && spoof.peer_port.is_some() {
            bail!(
                "tunnel.spoof.peer_port is only used by the listening side (the dialing side \
                 sends to tunnel.remote and receives replies on tunnel.spoof.recv_port)"
            );
        }
        // The carrier is IPv4 only, like Paqet.
        self.validate_paqet_addresses_named("spoof")?;
        Ok(())
    }

    fn validate_kcp(&self) -> Result<()> {
        let Some(k) = &self.tunnel.kcp else {
            return Ok(());
        };
        if !self.has_transport(|t| {
            matches!(
                t,
                TransportKind::Kcp
                    | TransportKind::Paqet
                    | TransportKind::Auto
                    | TransportKind::Spoof
                    | TransportKind::Icmp
                    | TransportKind::Dns
            )
        }) {
            bail!(
                "[tunnel.kcp] is only used with transport = \"kcp\", \"paqet\", \"spoof\", \
                 \"icmp\", \"dns\" or \"auto\""
            );
        }
        let manual = [
            k.nodelay.is_some(),
            k.interval_ms.is_some(),
            k.resend.is_some(),
            k.no_congestion.is_some(),
        ];
        if k.mode != KcpMode::Manual && manual.contains(&true) {
            bail!(
                "tunnel.kcp.nodelay, interval_ms, resend and no_congestion need \
                 mode = \"manual\" (mode = \"{}\" sets them)",
                k.mode.name()
            );
        }
        let timing = k.timing();
        if !KCP_INTERVAL_MS.contains(&timing.interval_ms) {
            bail!(
                "tunnel.kcp.interval_ms must be between {} and {}",
                KCP_INTERVAL_MS.start(),
                KCP_INTERVAL_MS.end()
            );
        }
        if timing.resend > KCP_MAX_RESEND {
            bail!("tunnel.kcp.resend must be at most {KCP_MAX_RESEND}");
        }
        for (name, window, range) in [
            ("send_window", k.send_window, KCP_SEND_WINDOW),
            ("recv_window", k.recv_window, KCP_RECV_WINDOW),
        ] {
            if !range.contains(&window) {
                bail!(
                    "tunnel.kcp.{name} must be between {} and {} packets",
                    range.start(),
                    range.end()
                );
            }
        }
        if !KCP_MTU.contains(&k.mtu) {
            bail!(
                "tunnel.kcp.mtu must be between {} and {} bytes",
                KCP_MTU.start(),
                KCP_MTU.end()
            );
        }
        match (k.fec_data.unwrap_or(0), k.fec_parity.unwrap_or(0)) {
            (0, 0) => {}
            (data, parity) if KCP_FEC_DATA.contains(&data) && KCP_FEC_PARITY.contains(&parity) => {
                if k.mtu > KCP_MTU_FEC {
                    bail!("tunnel.kcp.mtu must be at most {KCP_MTU_FEC} bytes with FEC");
                }
            }
            _ => bail!(
                "tunnel.kcp.fec_data must be between {} and {} and fec_parity between {} and \
                 {}, or both 0 (FEC off)",
                KCP_FEC_DATA.start(),
                KCP_FEC_DATA.end(),
                KCP_FEC_PARITY.start(),
                KCP_FEC_PARITY.end()
            ),
        }
        if self.tunnel.transport == TransportKind::Paqet {
            let effective = self.kcp();
            let max = if effective.fec().is_some() {
                PAQET_MTU_FEC
            } else {
                PAQET_MTU
            };
            if effective.mtu > max {
                bail!(
                    "tunnel.kcp.mtu must be at most {max} bytes with transport = \"paqet\" \
                     (a 20-byte TCP header and a 20-byte IPv4 header are added; with FEC the \
                     packet is larger)"
                );
            }
        }
        if self.tunnel.transport == TransportKind::Icmp {
            let effective = self.kcp();
            let max = if effective.fec().is_some() {
                ICMP_MTU_FEC
            } else {
                ICMP_MTU
            };
            if effective.mtu > max {
                bail!(
                    "tunnel.kcp.mtu must be at most {max} bytes with transport = \"icmp\" \
                     (an 8-byte ICMP header and a 20-byte IPv4 header are added; with FEC the \
                     packet is larger)"
                );
            }
        }
        if self.tunnel.transport == TransportKind::Dns && self.dns_resolver_path() {
            let effective = self.kcp();
            let fec = if effective.fec().is_some() { 13 } else { 0 };
            let max = RESOLVER_MTU_MAX - fec;
            if effective.mtu > max {
                bail!(
                    "tunnel.kcp.mtu must be at most {max} bytes with [tunnel.dns] (each packet \
                     goes in many DNS queries)"
                );
            }
        } else if self.tunnel.transport == TransportKind::Dns {
            let effective = self.kcp();
            let max = if effective.fec().is_some() {
                DNS_MTU_FEC
            } else {
                DNS_MTU
            };
            if effective.mtu > max {
                bail!(
                    "tunnel.kcp.mtu must be at most {max} bytes with transport = \"dns\" \
                     (each packet is wrapped in a DNS message; this keeps it within a common \
                     EDNS0 buffer)"
                );
            }
        }
        Ok(())
    }

    /// Whether `dns` goes through resolvers (`[tunnel.dns]`).
    pub fn dns_resolver_path(&self) -> bool {
        self.tunnel.dns.is_some()
    }

    fn validate_fallbacks(&self) -> Result<()> {
        let others = &self.tunnel.fallback_remotes;
        if others.is_empty() {
            return Ok(());
        }
        if self.is_acceptor() {
            bail!("tunnel.fallback_remotes is only used by the dialing side");
        }
        if !self.mux().enabled {
            bail!(
                "tunnel.fallback_remotes needs mux: use transport = \"tcpmux\" instead of \
                 \"tcp\", and leave tunnel.mux.enabled on"
            );
        }
        if self.tunnel.mux.spread == Some(true) {
            bail!("tunnel.fallback_remotes cannot be used with tunnel.mux.spread = true");
        }
        if self.tunnel.separate_download {
            bail!("tunnel.fallback_remotes cannot be used with tunnel.separate_download = true");
        }
        if self.tunnel.transport == TransportKind::Spoof {
            bail!("tunnel.fallback_remotes cannot be used with transport = \"spoof\"");
        }
        if self.dns_resolver_path() {
            bail!("tunnel.fallback_remotes cannot be used with [tunnel.dns] resolvers");
        }
        if others.len() > crate::auto::MAX_FALLBACKS {
            bail!(
                "tunnel.fallback_remotes can have at most {} addresses",
                crate::auto::MAX_FALLBACKS
            );
        }
        let all: Vec<&str> = self.remotes().collect();
        for (i, addr) in all.iter().enumerate() {
            // The transports of `auto` that are on a port after this one need it.
            let offsets = self.auto_transports().iter().copied();
            let last = match self.tunnel.transport {
                TransportKind::Auto => {
                    let beyond = offsets.map(crate::auto::port_offset).max();
                    u16::MAX - beyond.unwrap_or(0)
                }
                _ => u16::MAX,
            };
            let port = addr.rsplit_once(':').and_then(|(host, port)| {
                (!host.is_empty())
                    .then(|| port.parse::<u16>().ok())
                    .flatten()
            });
            if !port.is_some_and(|p| (1..=last).contains(&p)) {
                bail!("tunnel.fallback_remotes: {addr:?} is not an address with a port");
            }
            if all[..i].contains(addr) {
                bail!("tunnel.fallback_remotes: {addr} is there twice (tunnel.remote counts too)");
            }
        }
        Ok(())
    }

    /// The other side's addresses on the dialing side, the one to prefer first.
    pub fn remotes(&self) -> impl Iterator<Item = &str> {
        let others = self.tunnel.fallback_remotes.iter();
        self.tunnel.remote.iter().chain(others).map(String::as_str)
    }

    fn validate_dns(&self) -> Result<()> {
        let Some(d) = &self.tunnel.dns else {
            return Ok(());
        };
        if !self.has_transport(|k| k == TransportKind::Dns) {
            bail!("[tunnel.dns] is only used with transport = \"dns\"");
        }
        let domains = d.domain.parse()?;
        // A packet goes up in at most 255 query names: a long domain leaves less room.
        let kcp = self.kcp();
        let extra = 28 + if kcp.fec().is_some() { 13 } else { 0 };
        let wire = crate::transport::dns::wire::QUERY_HEADER;
        for domain in &domains {
            let room = domain.query_capacity().saturating_sub(wire);
            let most = room * crate::transport::dns::wire::MAX_FRAGMENTS;
            if kcp.mtu + extra > most || room < 28 {
                bail!(
                    "[tunnel.dns] domain {:?} leaves too little room for data: use a shorter \
                     domain or a smaller tunnel.kcp.mtu",
                    domain.name()
                );
            }
        }
        let resolvers = d.resolver_addrs()?;
        if self.is_acceptor() {
            if !resolvers.is_empty() {
                bail!(
                    "[tunnel.dns] resolvers are for the dialing side; this side listens as the \
                     domain's server"
                );
            }
            d.fallback_addr()?;
        } else {
            if resolvers.is_empty() {
                bail!(
                    "[tunnel.dns] needs resolvers on the dialing side, e.g. resolvers = \
                     [\"8.8.8.8\", \"1.1.1.1\"]"
                );
            }
            if d.fallback.is_some() {
                bail!("[tunnel.dns] fallback is for the listening side");
            }
        }
        if !(1..=4).contains(&d.duplicate) {
            bail!("[tunnel.dns] duplicate must be 1 to 4");
        }
        if !(1..=8).contains(&d.setup_duplicate) {
            bail!("[tunnel.dns] setup_duplicate must be 1 to 8");
        }
        if crate::transport::dns::list::Balance::parse(&d.balance).is_none() {
            bail!(
                "[tunnel.dns] balance must be one of {}",
                crate::transport::dns::list::Balance::NAMES.join(", ")
            );
        }
        let ceiling = domains
            .iter()
            .map(|d| d.query_capacity())
            .min()
            .unwrap_or(0);
        let max_upload = d.max_upload.unwrap_or(ceiling);
        if d.min_upload < 24 || d.min_upload > max_upload || max_upload > ceiling {
            bail!(
                "[tunnel.dns] min_upload and max_upload must be 24 to {ceiling} bytes (what \
                 the domain leaves room for), min_upload no more than max_upload"
            );
        }
        if d.min_download < 16 || d.min_download > d.max_download || d.max_download > 2040 {
            bail!(
                "[tunnel.dns] min_download and max_download must be 16 to 2040 bytes, \
                 min_download no more than max_download"
            );
        }
        if !(100..=10_000).contains(&d.scan_timeout_ms) {
            bail!("[tunnel.dns] scan_timeout_ms must be 100 to 10000");
        }
        if d.scan_retries > 5 {
            bail!("[tunnel.dns] scan_retries must be 0 to 5");
        }
        if !(1..=1024).contains(&d.scan_parallel) {
            bail!("[tunnel.dns] scan_parallel must be 1 to 1024");
        }
        Ok(())
    }

    /// `[tunnel.kcp]` with the profile's defaults filled in: the gaming profile turns FEC
    /// on (10 data + 3 parity packets per group) unless the table sets `fec_data` or
    /// `fec_parity`, or an MTU too large for FEC.
    pub fn kcp(&self) -> KcpConfig {
        self.kcp_for(self.tunnel.transport)
    }

    /// [`Self::kcp`] for `kind` (used when `download_transport` differs from `transport`).
    pub fn kcp_for(&self, kind: TransportKind) -> KcpConfig {
        let mut k = self.tunnel.kcp.clone().unwrap_or_default();
        // dns wraps every packet in a DNS message, which must stay small; lower the
        // default mtu to its cap when the user has not chosen one of their own (an explicit
        // mtu over the cap is reported by validation instead).
        if kind == TransportKind::Dns && k.mtu == default_kcp_mtu() {
            k.mtu = if self.dns_resolver_path() {
                RESOLVER_MTU
            } else {
                DNS_MTU
            };
        }
        let unset = k.fec_data.is_none() && k.fec_parity.is_none();
        if self.profile == Profile::Gaming && unset && k.mtu <= KCP_MTU_FEC {
            (k.fec_data, k.fec_parity) = (Some(10), Some(3));
        }
        k
    }

    fn validate_quic(&self) -> Result<()> {
        let quic = self.tunnel.transport == TransportKind::Quic;
        if self.tunnel.quic.is_some() && !quic {
            bail!("[tunnel.quic] is only used with transport = \"quic\"");
        }
        if !quic {
            return Ok(());
        }
        if self.tunnel.encryption != Encryption::Auto {
            bail!(
                "transport = \"quic\" always encrypts with TLS 1.3; leave tunnel.encryption \
                 at \"auto\""
            );
        }
        if !self.mux().enabled {
            bail!("transport = \"quic\" always multiplexes; tunnel.mux cannot be disabled");
        }
        let Some(q) = &self.tunnel.quic else {
            return Ok(());
        };
        if q.alpn.is_empty() || q.alpn.len() > 255 || !is_visible_ascii(&q.alpn) {
            bail!("tunnel.quic.alpn must be 1 to 255 visible ASCII characters");
        }
        if self.is_acceptor() && q.sni.is_some() {
            bail!("tunnel.quic.sni is only used by the dialing side");
        }
        if q.sni
            .as_deref()
            .is_some_and(|s| s.is_empty() || !is_visible_ascii(s) || s.contains('/'))
        {
            bail!("tunnel.quic.sni must be a host name");
        }
        Ok(())
    }

    fn validate_mux(&self) -> Result<()> {
        if self.tunnel.mux.spread == Some(true) && self.tunnel.transport != TransportKind::Auto {
            bail!(
                "tunnel.mux.spread only works with transport = \"auto\" (it spreads sessions \
                 over auto's tcpmux, kcp and ws)"
            );
        }
        if self.tunnel.transport == TransportKind::Auto && self.tunnel.mux.enabled == Some(false) {
            bail!("transport = \"auto\" always uses mux; tunnel.mux cannot be disabled");
        }
        if self.tunnel.transport == TransportKind::Tcpmux && self.tunnel.mux.enabled == Some(false)
        {
            bail!("transport = \"tcpmux\" always uses mux; use transport = \"tcp\" to disable it");
        }
        let mux = self.mux();
        if !MUX_CONNECTIONS.contains(&mux.connections) {
            bail!(
                "tunnel.mux.connections must be between {} and {}",
                MUX_CONNECTIONS.start(),
                MUX_CONNECTIONS.end()
            );
        }
        if !MUX_MAX_STREAMS.contains(&mux.max_streams) {
            bail!(
                "tunnel.mux.max_streams must be between {} and {}",
                MUX_MAX_STREAMS.start(),
                MUX_MAX_STREAMS.end()
            );
        }
        if !MUX_STREAM_WINDOW.contains(&mux.stream_window) {
            bail!(
                "tunnel.mux.stream_window must be between {} and {} bytes",
                MUX_STREAM_WINDOW.start(),
                MUX_STREAM_WINDOW.end()
            );
        }
        if mux
            .max_lifetime
            .is_some_and(|d| d.as_secs() < MUX_MIN_LIFETIME_SECS)
        {
            bail!("tunnel.mux.max_lifetime_secs must be at least {MUX_MIN_LIFETIME_SECS}");
        }
        if !MUX_PING_INTERVAL_SECS.contains(&mux.ping_interval.as_secs()) {
            bail!(
                "tunnel.mux.ping_interval_secs must be between {} and {}",
                MUX_PING_INTERVAL_SECS.start(),
                MUX_PING_INTERVAL_SECS.end()
            );
        }
        if !MUX_DATAGRAM_BUFFER.contains(&mux.datagram_buffer) {
            bail!(
                "tunnel.mux.datagram_buffer must be between {} and {} bytes",
                MUX_DATAGRAM_BUFFER.start(),
                MUX_DATAGRAM_BUFFER.end()
            );
        }
        if !MUX_DATAGRAM_QUEUE.contains(&mux.datagram_queue) {
            bail!(
                "tunnel.mux.datagram_queue must be between {} and {} packets",
                MUX_DATAGRAM_QUEUE.start(),
                MUX_DATAGRAM_QUEUE.end()
            );
        }
        if mux
            .notsent_lowat
            .is_some_and(|v| !MUX_NOTSENT_LOWAT.contains(&v))
        {
            bail!(
                "tunnel.mux.notsent_lowat must be 0 (off) or between {} and {} bytes",
                MUX_NOTSENT_LOWAT.start(),
                MUX_NOTSENT_LOWAT.end()
            );
        }
        Ok(())
    }

    fn validate_ws(&self) -> Result<()> {
        let Some(ws) = &self.tunnel.ws else {
            return Ok(());
        };
        if !self.has_transport(TransportKind::is_websocket) {
            bail!("[tunnel.ws] is only used with transport = \"ws\" or \"wss\"");
        }
        if ws.mode == WsMode::Tls && !self.has_transport(|k| k == TransportKind::Wss) {
            bail!("tunnel.ws.mode = \"tls\" is only for transport = \"wss\" (it is TLS with nothing else on top)");
        }
        if ws.mode == WsMode::Tls && ws.early_data {
            bail!("tunnel.ws.early_data needs the HTTP upgrade, which tunnel.ws.mode = \"tls\" does not send");
        }
        if !ws.path.starts_with('/') || !is_visible_ascii(&ws.path) {
            bail!("tunnel.ws.path must start with '/' and contain no spaces or control characters");
        }
        if ws
            .host
            .as_deref()
            .is_some_and(|h| h.is_empty() || !is_visible_ascii(h) || h.contains('/'))
        {
            bail!("tunnel.ws.host must be a host name, optionally with a port");
        }
        if self.is_acceptor() {
            if ws.user_agent.is_some() || !ws.headers.is_empty() || ws.early_data {
                bail!(
                    "tunnel.ws.user_agent, headers and early_data are only used by the \
                     dialing side"
                );
            }
            return Ok(());
        }
        if ws
            .user_agent
            .as_deref()
            .is_some_and(|ua| !is_header_value(ua))
        {
            bail!("tunnel.ws.user_agent contains invalid characters");
        }
        for (name, value) in &ws.headers {
            if !is_header_name(name) {
                bail!("tunnel.ws.headers: invalid header name {name:?}");
            }
            if RESERVED_WS_HEADERS.contains(&name.to_ascii_lowercase().as_str()) {
                bail!("tunnel.ws.headers: {name} is set by wormhole itself");
            }
            if !is_header_value(value) {
                bail!("tunnel.ws.headers: invalid value for {name}");
            }
        }
        Ok(())
    }

    fn validate_tls(&self) -> Result<()> {
        let tls = match (
            &self.tunnel.tls,
            self.has_transport(|k| k == TransportKind::Wss),
        ) {
            (Some(_), false) => bail!("[tunnel.tls] is only used with transport = \"wss\""),
            (None, false) => return Ok(()),
            (tls, true) => tls.clone().unwrap_or_default(),
        };
        if self.is_acceptor() {
            if tls.cert.is_none() || tls.key.is_none() {
                bail!(
                    "tunnel.tls.cert and tunnel.tls.key are required on the listening side of wss"
                );
            }
            if tls.sni.is_some() || tls.pin_sha256.is_some() || tls.insecure {
                bail!("tunnel.tls.sni, pin_sha256 and insecure are only used by the dialing side");
            }
            return Ok(());
        }
        if tls.cert.is_some() || tls.key.is_some() {
            bail!("tunnel.tls.cert and tunnel.tls.key are only used by the listening side");
        }
        if tls
            .sni
            .as_deref()
            .is_some_and(|s| s.is_empty() || !is_visible_ascii(s) || s.contains('/'))
        {
            bail!("tunnel.tls.sni must be a host name");
        }
        if let Some(pin) = &tls.pin_sha256 {
            if tls.insecure {
                bail!("tunnel.tls.pin_sha256 and tunnel.tls.insecure cannot be used together");
            }
            if pin.len() != 64 || !pin.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!(
                    "tunnel.tls.pin_sha256 must be 64 hex characters (SHA-256 of the certificate)"
                );
            }
        }
        Ok(())
    }

    fn validate_separate_download(&self) -> Result<()> {
        if !self.tunnel.separate_download {
            if self.tunnel.download_remote.is_some() {
                bail!("tunnel.download_remote requires tunnel.separate_download = true");
            }
            if self.tunnel.download_listen.is_some() {
                bail!("tunnel.download_listen requires tunnel.separate_download = true");
            }
            if self.tunnel.download_transport.is_some() {
                bail!("tunnel.download_transport requires tunnel.separate_download = true");
            }
            return Ok(());
        }
        if matches!(
            self.tunnel.transport,
            TransportKind::Quic | TransportKind::Auto | TransportKind::Multi
        ) {
            bail!(
                "tunnel.separate_download cannot be used with transport = \"{}\"",
                self.tunnel.transport.name()
            );
        }
        if self.tunnel.mux.enabled == Some(false) {
            bail!("tunnel.separate_download requires mux; tunnel.mux.enabled cannot be false");
        }
        if !self.tunnel.fallback_remotes.is_empty() {
            bail!("tunnel.fallback_remotes cannot be used with tunnel.separate_download = true");
        }
        let down_kind = self.download_transport();
        if matches!(
            down_kind,
            TransportKind::Quic | TransportKind::Auto | TransportKind::Multi
        ) {
            bail!(
                "tunnel.download_transport cannot be \"{}\"",
                down_kind.name()
            );
        }
        let down_addr = if self.is_acceptor() {
            if self.tunnel.download_remote.is_some() {
                bail!("tunnel.download_remote is only used by the dialing side");
            }
            let same_wire = crate::multi::normalize(self.tunnel.transport)
                == crate::multi::normalize(down_kind);
            if let Some(dl) = &self.tunnel.download_listen {
                let port = crate::multi::port_of(dl)
                    .map_err(|e| anyhow!("tunnel.download_listen: {e}"))?;
                if port == 0 {
                    bail!("tunnel.download_listen: port cannot be 0");
                }
                if Some(dl.as_str()) == self.tunnel.listen.as_deref()
                    && same_socket_family(self.tunnel.transport, down_kind)
                {
                    bail!(
                        "tunnel.download_listen must differ from tunnel.listen (omit \
                         tunnel.download_listen to accept both legs on tunnel.listen)"
                    );
                }
                dl.as_str()
            } else {
                if !same_wire {
                    bail!(
                        "tunnel.download_listen is required when tunnel.download_transport \
                         differs from tunnel.transport"
                    );
                }
                self.tunnel.listen.as_deref().expect("validated")
            }
        } else {
            if self.tunnel.download_listen.is_some() {
                bail!("tunnel.download_listen is only used by the listening side");
            }
            let Some(dr) = &self.tunnel.download_remote else {
                bail!(
                    "tunnel.download_remote is required on the dialing side when \
                     tunnel.separate_download = true"
                );
            };
            let port =
                crate::multi::port_of(dr).map_err(|e| anyhow!("tunnel.download_remote: {e}"))?;
            if port == 0 {
                bail!("tunnel.download_remote: port cannot be 0");
            }
            dr.as_str()
        };
        if self.tunnel.download_transport.is_some()
            || self.tunnel.download_listen.is_some()
            || self.tunnel.download_remote.is_some()
        {
            self.member(crate::multi::normalize(down_kind), down_addr)
                .validate()
                .with_context(|| {
                    format!(
                        "tunnel.download_transport \"{}\" on {down_addr}",
                        down_kind.name()
                    )
                })?;
        }
        Ok(())
    }
}

fn same_socket_family(a: TransportKind, b: TransportKind) -> bool {
    let is_udp = |k: TransportKind| matches!(k, TransportKind::Kcp | TransportKind::Dns);
    is_udp(a) == is_udp(b)
}

/// Whether `kind` opens kernel TCP sockets (and therefore honours `[tunnel.sockopt]`).
pub(crate) fn is_tcp_transport(kind: TransportKind) -> bool {
    matches!(
        kind,
        TransportKind::Tcp
            | TransportKind::Tcpmux
            | TransportKind::Ws
            | TransportKind::Wss
            | TransportKind::Auto
            | TransportKind::Grpc
            | TransportKind::Xhttp
            | TransportKind::Shadowtls
    )
}

fn is_visible_ascii(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_graphic())
}

fn parse_socket_addr(addr: &str) -> Option<SocketAddr> {
    addr.parse().ok()
}

/// RFC 9110 token.
fn is_header_name(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn is_header_value(s: &str) -> bool {
    s.bytes().all(|b| b == b'\t' || (b' '..=b'~').contains(&b))
}

pub fn role_name(role: Role) -> &'static str {
    match role {
        Role::Entry => "entry",
        Role::Exit => "exit",
    }
}

pub fn mode_name(mode: Mode) -> &'static str {
    match mode {
        Mode::Reverse => "reverse",
        Mode::Direct => "direct",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "0123456789abcdef0123";

    fn entry_reverse() -> String {
        format!(
            r#"
            role = "entry"
            mode = "reverse"
            [tunnel]
            listen = "0.0.0.0:3080"
            token = "{TOKEN}"
            [[forward]]
            listen = "0.0.0.0:443"
            target = "127.0.0.1:443"
            "#
        )
    }

    #[test]
    fn parses_entry_reverse() {
        let c = Config::parse(&entry_reverse()).unwrap();
        assert!(c.is_acceptor());
        assert_eq!(c.profile, Profile::Balanced);
        assert_eq!(c.forward.len(), 1);
    }

    #[test]
    fn exit_reverse_requires_remote() {
        let text = format!(
            r#"
            role = "exit"
            mode = "reverse"
            [tunnel]
            token = "{TOKEN}"
            "#
        );
        let err = Config::parse(&text).unwrap_err().to_string();
        assert!(err.contains("tunnel.remote"), "{err}");
    }

    #[test]
    fn rejects_short_token() {
        let text = entry_reverse().replace(TOKEN, "short");
        assert!(Config::parse(&text).is_err());
    }

    #[test]
    fn rejects_forward_on_exit() {
        let text = format!(
            r#"
            role = "exit"
            mode = "direct"
            [tunnel]
            listen = "0.0.0.0:3080"
            token = "{TOKEN}"
            [[forward]]
            listen = "0.0.0.0:443"
            target = "127.0.0.1:443"
            "#
        );
        assert!(Config::parse(&text).is_err());
    }

    #[test]
    fn rejects_unknown_fields() {
        let text = entry_reverse().replace("mode = \"reverse\"", "mode = \"reverse\"\ntypo = 1");
        assert!(Config::parse(&text).is_err());
    }

    #[test]
    fn overrides_apply_on_top_of_profile() {
        let text = format!(
            "profile = \"gaming\"\n{}\n[tuning]\nbuffer_size = 4096\n",
            entry_reverse()
        );
        let c = Config::parse(&text).unwrap();
        let t = c.tuning();
        assert_eq!(t.buffer_size, 4096);
        assert_eq!(t.keepalive, Duration::from_secs(10));
    }

    /// A config for `transport`, with extra `[tunnel]` lines and sub-tables appended.
    fn with_transport(role: &str, transport: &str, extra: &str) -> String {
        let (tunnel, forward) = if role == "entry" {
            (
                "remote = \"203.0.113.1:443\"",
                "[[forward]]\nlisten = \"0.0.0.0:443\"\ntarget = \"127.0.0.1:443\"",
            )
        } else {
            ("listen = \"0.0.0.0:443\"", "")
        };
        format!(
            "role = \"{role}\"\nmode = \"direct\"\n{forward}\n\
             [tunnel]\ntransport = \"{transport}\"\n{tunnel}\ntoken = \"{TOKEN}\"\n{extra}\n"
        )
    }

    fn parse_err(text: &str) -> String {
        format!("{:#}", Config::parse(text).unwrap_err())
    }

    #[test]
    fn ultraspeed_profile_also_under_its_old_name() {
        for name in ["ultraspeed", "throughput"] {
            let text = format!("profile = \"{name}\"\n{}", entry_reverse());
            let c = Config::parse(&text).unwrap();
            assert_eq!(c.profile, Profile::Ultraspeed, "{name}");
            assert_eq!(c.profile.name(), "ultraspeed");
            assert_eq!(c.mux().stream_window, 1024 * 1024);
            assert_eq!(c.tuning().buffer_size, 256 * 1024);
        }
    }

    #[test]
    fn gaming_profile_turns_kcp_fec_on_unless_set() {
        let kcp = |profile: &str, table: &str| {
            let text = format!(
                "profile = \"{profile}\"\n{}",
                with_transport("entry", "kcp", &format!("[tunnel.kcp]\n{table}"))
            );
            Config::parse(&text).unwrap().kcp().fec()
        };
        assert_eq!(kcp("gaming", ""), Some((10, 3)));
        assert_eq!(kcp("balanced", ""), None);
        assert_eq!(kcp("ultraspeed", ""), None);
        assert_eq!(kcp("throughput", ""), None);
        // Set in the table: the table wins, off included.
        assert_eq!(kcp("gaming", "fec_data = 0\nfec_parity = 0"), None);
        assert_eq!(kcp("gaming", "fec_data = 4\nfec_parity = 2"), Some((4, 2)));
        // An MTU too large for FEC keeps it off rather than making the config invalid.
        assert_eq!(kcp("gaming", "mtu = 1440"), None);
        assert_eq!(kcp("gaming", "mtu = 1429"), Some((10, 3)));
    }

    /// Parses without validation, for checking effective values on their own.
    fn parse_unchecked(text: &str) -> Config {
        toml::from_str(text).unwrap()
    }

    #[test]
    fn v01_config_gets_defaults() {
        let c = Config::parse(&entry_reverse()).unwrap();
        assert_eq!(c.tunnel.transport, TransportKind::Tcp);
        assert_eq!(c.tunnel.encryption, Encryption::Auto);
        assert!(!c.mux().enabled);
        assert!(c.warnings().is_empty());
    }

    #[test]
    fn mux_defaults_follow_transport_and_profile() {
        let tcpmux = parse_unchecked(&with_transport("entry", "tcpmux", ""));
        assert!(tcpmux.mux().enabled);
        assert_eq!(tcpmux.mux().stream_window, 256 * 1024);
        assert_eq!(tcpmux.mux().connections, 4);

        let ws = parse_unchecked(&format!(
            "profile = \"gaming\"\n{}",
            with_transport("entry", "ws", "")
        ));
        let mux = ws.mux();
        assert!(mux.enabled);
        assert_eq!(mux.stream_window, 64 * 1024);
        assert!(!mux.coalesce);

        let off = parse_unchecked(&with_transport(
            "entry",
            "ws",
            "[tunnel.mux]\nenabled = false\nconnections = 3",
        ));
        assert!(!off.mux().enabled);
        assert_eq!(off.mux().connections, 3);
    }

    #[test]
    fn paqet_is_not_part_of_auto() {
        assert!(!crate::auto::KINDS.contains(&TransportKind::Paqet));
        assert_eq!(TransportKind::Paqet.name(), "paqet");
    }

    #[cfg(all(feature = "kcp", target_os = "linux"))]
    #[test]
    fn paqet_reuses_kcp_settings_with_a_tight_mtu() {
        let ok = with_transport(
            "entry",
            "paqet",
            "[tunnel.kcp]\nmtu = 1400\nfec_data = 0\nfec_parity = 0",
        );
        let config = Config::parse(&ok).unwrap();
        assert_eq!(config.tunnel.transport, TransportKind::Paqet);
        assert_eq!(config.kcp().mtu, 1400);

        let no_fec = with_transport(
            "entry",
            "paqet",
            "[tunnel.kcp]\nmtu = 1430\nfec_data = 0\nfec_parity = 0",
        );
        assert!(Config::parse(&no_fec).is_ok());
        let too_large = with_transport(
            "entry",
            "paqet",
            "[tunnel.kcp]\nmtu = 1431\nfec_data = 0\nfec_parity = 0",
        );
        assert!(parse_err(&too_large).contains("1430"));

        let fec = with_transport(
            "entry",
            "paqet",
            "[tunnel.kcp]\nmtu = 1417\nfec_data = 4\nfec_parity = 2",
        );
        assert!(Config::parse(&fec).is_ok());
        let fec_too_large = with_transport(
            "entry",
            "paqet",
            "[tunnel.kcp]\nmtu = 1418\nfec_data = 4\nfec_parity = 2",
        );
        assert!(parse_err(&fec_too_large).contains("1417"));

        // A listener on every IPv4 address answers each flow from the address it came to;
        // IPv6 is not supported yet.
        let wildcard = with_transport("exit", "paqet", "");
        Config::parse(&wildcard).unwrap();
        let listen6 = wildcard.replace("listen = \"0.0.0.0:443\"", "listen = \"[::]:443\"");
        assert!(parse_err(&listen6).contains("IPv4 only"));
        let ipv6 = with_transport("entry", "paqet", "").replace(
            "remote = \"203.0.113.1:443\"",
            "remote = \"[2001:db8::1]:443\"",
        );
        assert!(parse_err(&ipv6).contains("IPv4 only"));
    }

    #[cfg(all(feature = "kcp", not(target_os = "linux")))]
    #[test]
    fn paqet_is_rejected_off_linux() {
        let err = parse_err(&with_transport("entry", "paqet", ""));
        assert!(err.contains("only supported on Linux"), "{err}");
    }

    #[test]
    fn spread_is_for_auto_only_and_off_by_default() {
        let c = Config::parse(&with_transport("entry", "auto", "")).unwrap();
        assert!(!c.mux().spread);
        let spread = "[tunnel.mux]\nspread = true";
        let c = Config::parse(&with_transport("entry", "auto", spread)).unwrap();
        assert!(c.mux().spread);
        // The dialing side keeps at least two sessions per transport when connections >= 2.
        let wanted = crate::auto::spread_connections(c.mux().connections, 3) * 3;
        assert!(wanted >= c.mux().connections, "{wanted}");
        // The listening side may have it too (the panel writes the same table to both).
        assert!(Config::parse(&with_transport("exit", "auto", spread)).is_ok());
        for other in ["tcpmux", "kcp", "ws"] {
            let err = parse_err(&with_transport("entry", other, spread));
            assert!(err.contains("spread"), "{other}: {err}");
        }
        // Turned off explicitly, it is fine anywhere.
        let off = "[tunnel.mux]\nspread = false";
        assert!(Config::parse(&with_transport("entry", "tcpmux", off)).is_ok());
    }

    #[test]
    fn auto_always_multiplexes_and_pings_fast() {
        let c = Config::parse(&with_transport("entry", "auto", "")).unwrap();
        let mux = c.mux();
        assert!(mux.enabled);
        assert_eq!(
            mux.ping_interval,
            Duration::from_secs(crate::auto::PING_SECS)
        );
        // An explicit ping still wins.
        let slow = with_transport(
            "entry",
            "auto",
            "[tunnel.mux]
ping_interval_secs = 10",
        );
        assert_eq!(
            Config::parse(&slow).unwrap().mux().ping_interval,
            Duration::from_secs(10)
        );
        let err = parse_err(&with_transport(
            "entry",
            "auto",
            "[tunnel.mux]
enabled = false",
        ));
        assert!(err.contains("auto"), "{err}");
        // Its own tables are only the KCP one.
        assert!(Config::parse(&with_transport(
            "entry",
            "auto",
            "[tunnel.kcp]
mtu = 1200"
        ))
        .is_ok());
        assert!(Config::parse(&with_transport(
            "entry",
            "auto",
            "[tunnel.ws]
path = \"/x\""
        ))
        .is_err());
    }

    #[test]
    fn auto_transports_are_chosen_and_ordered() {
        let with = |transport: &str, list: &str| {
            let text = with_transport("entry", transport, "");
            Config::parse(&text.replacen(
                "[tunnel]\n",
                &format!("[tunnel]\nauto_transports = [{list}]\n"),
                1,
            ))
        };
        let c = Config::parse(&with_transport("entry", "auto", "")).unwrap();
        assert_eq!(c.auto_transports(), crate::auto::KINDS);
        let c = with("auto", r#""ws", "tcpmux""#).unwrap();
        assert_eq!(
            c.auto_transports(),
            [TransportKind::Ws, TransportKind::Tcpmux]
        );
        assert_eq!(
            with("auto", r#""tcpmux", "quic""#).is_ok(),
            cfg!(feature = "quic")
        );
        assert_eq!(with("auto", r#""wss""#).is_ok(), cfg!(feature = "quic"));
        let err = |t: &str, list: &str| with(t, list).unwrap_err().to_string();
        assert!(err("kcp", r#""kcp""#).contains("only used with"));
        assert!(err("auto", "").contains("at least one"));
        assert!(err("auto", r#""kcp", "kcp""#).contains("twice"));
        for no in ["tcp", "paqet", "spoof", "auto", "multi"] {
            assert!(err("auto", &format!("\"{no}\"")).contains("not one of"));
        }
    }

    #[test]
    fn sockopt_is_read_and_checked() {
        let with = |transport: &str, table: &str| {
            Config::parse(&with_transport(
                "entry",
                transport,
                &format!("[tunnel.sockopt]\n{table}"),
            ))
        };
        let raw = "mss = 1360\nuser_timeout_secs = 20\ncongestion = \"bbr\"\n\
                   interface = \"eth0.5\"\nmark = 100\n\
                   custom = [{ opt = 13, value = \"bbr\" }, { level = 1, opt = 12, value = 3 }]";
        let c = with("tcpmux", raw).unwrap();
        let s = c.tuning().sockopt.unwrap();
        assert_eq!(
            (s.mss, s.user_timeout_secs, s.mark),
            (Some(1360), Some(20), Some(100))
        );
        assert_eq!(
            s.custom,
            [
                CustomSockopt {
                    level: 6,
                    opt: 13,
                    value: SockoptValue::Text("bbr".into()),
                },
                CustomSockopt {
                    level: 1,
                    opt: 12,
                    value: SockoptValue::Int(3),
                },
            ]
        );
        assert_eq!(with("tcpmux", "").unwrap().tuning().sockopt, None);
        assert_eq!(
            Config::parse(&entry_reverse()).unwrap().tuning().sockopt,
            None
        );
        assert!(with("ws", "mss = 1200").is_ok());
        assert!(with("xhttp", "mss = 1200").is_ok());
        for (transport, table, word) in [
            ("kcp", "mss = 1360", "over TCP"),
            ("quic", "mss = 1360", "over TCP"),
            ("tcpmux", "mss = 100", "mss"),
            ("tcpmux", "mss = 9000", "mss"),
            ("tcpmux", "user_timeout_secs = 1", "user_timeout_secs"),
            ("tcpmux", "congestion = \"b b\"", "congestion"),
            (
                "tcpmux",
                "interface = \"a-name-too-long-for-it\"",
                "interface",
            ),
            ("tcpmux", "interface = \"../x\"", "interface"),
            ("tcpmux", "mark = 0", "mark"),
            ("tcpmux", "custom = [{ value = 1 }]", "opt"),
            ("tcpmux", "windowclamp = 1", "windowclamp"),
        ] {
            let e = format!("{:#}", with(transport, table).unwrap_err());
            assert!(e.contains(word), "{transport} {table}: {e}");
        }
    }

    #[test]
    fn long_keepalive_over_websocket_is_warned() {
        let slow = "[tuning]\nkeepalive_secs = 120";
        let c = Config::parse(&format!("{}{slow}", with_transport("entry", "ws", ""))).unwrap();
        assert_eq!(c.warnings().len(), 1);
        let c = Config::parse(&format!("{}{slow}", with_transport("entry", "tcp", ""))).unwrap();
        assert!(c.warnings().is_empty());
    }

    /// An entry config with one forward rule using `protocol` and extra top-level lines.
    fn with_forward(protocol: &str, transport: &str, extra: &str) -> String {
        with_transport("entry", transport, extra).replace(
            "target = \"127.0.0.1:443\"",
            &format!("target = \"127.0.0.1:443\"\nprotocol = \"{protocol}\""),
        )
    }

    #[test]
    fn forward_protocols() {
        for (name, tcp, udp) in [
            ("tcp", true, false),
            ("udp", false, true),
            ("tcp+udp", true, true),
        ] {
            let c = parse_unchecked(&with_forward(name, "tcpmux", ""));
            let p = c.forward[0].protocol;
            assert_eq!((p.name(), p.has_tcp(), p.has_udp()), (name, tcp, udp));
        }
        assert_eq!(
            Config::parse(&entry_reverse()).unwrap().forward[0].protocol,
            ForwardProtocol::Tcp
        );
        assert!(toml::from_str::<Config>(&with_forward("sctp", "tcp", "")).is_err());
    }

    #[test]
    fn udp_tuning_defaults_and_overrides() {
        let t = Tuning::for_profile(Profile::Balanced);
        assert_eq!(t.udp.timeout, Duration::from_secs(60));
        assert_eq!(t.udp.max_flows, 4096);
        assert!(Tuning::for_profile(Profile::Gaming).udp.flow_queue < t.udp.flow_queue);
        let c = parse_unchecked(&format!(
            "{}[tuning]\nudp_timeout_secs = 30\nudp_max_flows = 10\n",
            with_forward("udp", "tcpmux", "")
        ));
        assert_eq!(c.tuning().udp.timeout, Duration::from_secs(30));
        assert_eq!(c.tuning().udp.max_flows, 10);
        for bad in [
            "udp_timeout_secs = 1",
            "udp_timeout_secs = 4000",
            "udp_max_flows = 0",
        ] {
            let err = parse_err(&format!("{}[tuning]\n{bad}\n", entry_reverse()));
            assert!(err.contains("tuning.udp_"), "{bad}: {err}");
        }
    }

    #[test]
    fn the_per_address_limit_is_off_unless_set() {
        assert_eq!(
            Tuning::for_profile(Profile::Balanced).max_conns_per_ip,
            None
        );
        let with = |line: &str| {
            parse_unchecked(&format!("{}[tuning]\n{line}\n", entry_reverse()))
                .tuning()
                .max_conns_per_ip
        };
        assert_eq!(with("max_conns_per_ip = 300"), Some(300));
        assert_eq!(with("max_conns_per_ip = 0"), None);
    }

    #[test]
    fn mux_carries_thousands_of_streams_by_default() {
        for profile in ["balanced", "ultraspeed", "gaming"] {
            let c = parse_unchecked(&format!("profile = \"{profile}\"\n{}", entry_reverse()));
            assert_eq!(c.mux().max_streams, 4096, "{profile}");
        }
        let c = parse_unchecked(&format!(
            "{}[tunnel.mux]\nmax_streams = 16384\n",
            entry_reverse()
        ));
        assert!(c.validate_mux().is_ok());
        let c = parse_unchecked(&format!(
            "{}[tunnel.mux]\nmax_streams = 16385\n",
            entry_reverse()
        ));
        assert!(c.validate_mux().is_err());
    }

    #[test]
    fn udp_forward_rules_are_valid() {
        for protocol in ["udp", "tcp+udp"] {
            let c = Config::parse(&with_forward(protocol, "tcpmux", "")).unwrap();
            assert!(c.forward[0].protocol.has_udp());
        }
        // UDP rules belong to the entry side like TCP ones.
        let exit = with_transport("exit", "tcpmux", "");
        assert!(Config::parse(&exit).is_ok());
    }

    #[test]
    fn udp_without_mux_is_warned() {
        let c = parse_unchecked(&with_forward("udp", "tcp", ""));
        assert_eq!(c.warnings().len(), 1);
        assert!(c.warnings()[0].contains("mux"));
        assert!(parse_unchecked(&with_forward("udp", "tcpmux", ""))
            .warnings()
            .is_empty());
        assert!(parse_unchecked(&with_forward("tcp", "tcp", ""))
            .warnings()
            .is_empty());
    }

    #[test]
    fn dscp_names_and_numbers() {
        let with = |value: &str| format!("{}[tuning]\ndscp = {value}\n", entry_reverse());
        for (value, codepoint) in [
            ("\"ef\"", 46),
            ("\"EF\"", 46),
            ("\"af41\"", 34),
            ("\"cs4\"", 32),
            ("\"le\"", 1),
            ("\"default\"", 0),
            ("0", 0),
            ("63", 63),
        ] {
            let c = Config::parse(&with(value)).unwrap();
            assert_eq!(c.tuning().dscp, Some(codepoint), "{value}");
        }
        assert_eq!(Config::parse(&entry_reverse()).unwrap().tuning().dscp, None);
        for bad in ["\"fast\"", "64", "-1", "\"\""] {
            let err = parse_err(&with(bad));
            assert!(err.contains("dscp"), "{bad}: {err}");
        }
        assert_eq!(Dscp::name_of(46), Some("ef"));
        assert_eq!(Dscp::name_of(0), Some("cs0"));
        assert_eq!(Dscp::name_of(7), None);
        // Over QUIC the tunnel's own packets cannot be marked: said, not hidden.
        let quic = Config::parse(&format!(
            "{}[tuning]\ndscp = \"ef\"\n",
            with_transport("entry", "quic", "")
        ))
        .unwrap();
        assert!(quic.warnings().iter().any(|w| w.contains("QUIC")));
    }

    #[test]
    fn duplication_on_udp_rules() {
        let dup = |protocol: &str, transport: &str, lines: &str| {
            with_forward(protocol, transport, "").replace(
                &format!("protocol = \"{protocol}\""),
                &format!("protocol = \"{protocol}\"\n{lines}"),
            )
        };
        let c = Config::parse(&dup("udp", "kcp", "duplicate = 2")).unwrap();
        assert_eq!(
            c.forward[0].duplication(),
            Some(Duplicate {
                copies: 2,
                gap_ms: 5
            })
        );
        assert!(c.warnings().is_empty(), "{:?}", c.warnings());
        let c = Config::parse(&dup(
            "tcp+udp",
            "quic",
            "duplicate = 3\nduplicate_gap_ms = 0",
        ))
        .unwrap();
        assert_eq!(
            c.forward[0].duplication(),
            Some(Duplicate {
                copies: 3,
                gap_ms: 0
            })
        );
        let one = Config::parse(&dup("udp", "kcp", "duplicate = 1")).unwrap();
        assert_eq!(one.forward[0].duplication(), None);
        // Accepted, but pointless over transports that lose nothing.
        let c = Config::parse(&dup("udp", "tcpmux", "duplicate = 2")).unwrap();
        assert!(c.warnings().iter().any(|w| w.contains("duplicate")));
        for (protocol, lines, needle) in [
            ("tcp", "duplicate = 2", "for UDP rules"),
            ("udp", "duplicate = 0", "between 1 and 3"),
            ("udp", "duplicate = 4", "between 1 and 3"),
            ("udp", "duplicate = 2\nduplicate_gap_ms = 51", "at most 50"),
        ] {
            let err = parse_err(&dup(protocol, "kcp", lines));
            assert!(err.contains(needle), "{lines}: {err}");
        }
    }

    #[test]
    fn proxy_protocol_on_tcp_rules() {
        let rule = |protocol: &str, line: &str| {
            with_forward(protocol, "tcpmux", "").replace(
                &format!("protocol = \"{protocol}\""),
                &format!("protocol = \"{protocol}\"\n{line}"),
            )
        };
        let off = Config::parse(&with_forward("tcp", "tcpmux", "")).unwrap();
        assert_eq!(off.forward[0].proxy_protocol, None);
        for (protocol, line, want) in [
            ("tcp", "proxy_protocol = \"v1\"", ProxyVersion::V1),
            ("tcp", "proxy_protocol = \"v2\"", ProxyVersion::V2),
            ("tcp+udp", "proxy_protocol = \"v2\"", ProxyVersion::V2),
        ] {
            let c = Config::parse(&rule(protocol, line)).unwrap();
            assert_eq!(c.forward[0].proxy_protocol, Some(want), "{protocol} {line}");
        }
        let err = parse_err(&rule("udp", "proxy_protocol = \"v2\""));
        assert!(err.contains("proxy_protocol is for TCP rules"), "{err}");
        let err = parse_err(&rule("tcp", "proxy_protocol = \"v3\""));
        assert!(err.contains("v3"), "{err}");
    }

    #[test]
    fn notsent_lowat_only_with_mux() {
        let tcp = Config::parse(&with_transport("entry", "tcp", "")).unwrap();
        assert_eq!(tcp.tuning().notsent_lowat, None);
        for transport in ["tcpmux", "ws", "wss"] {
            let c = parse_unchecked(&with_transport("entry", transport, ""));
            assert_eq!(c.tuning().notsent_lowat, Some(NOTSENT_LOWAT), "{transport}");
        }
    }

    #[test]
    fn mux_settings_default_to_the_profile_and_can_be_set() {
        let mux_of = |top: &str, table: &str| {
            let text = format!(
                "{top}\n{}",
                with_transport("entry", "tcpmux", &format!("[tunnel.mux]\n{table}"))
            );
            let c = Config::parse(&text).unwrap();
            (c.mux(), c.tuning())
        };
        // Defaults: the profile's values, and the keepalive for pings.
        let (mux, tuning) = mux_of("", "");
        assert!(mux.coalesce);
        assert_eq!(mux.ping_interval, tuning.keepalive);
        assert_eq!(mux.datagram_buffer, tuning.udp.session_buffer);
        assert_eq!(mux.datagram_queue, tuning.udp.flow_queue);
        assert_eq!(tuning.notsent_lowat, Some(NOTSENT_LOWAT));
        let (gaming, _) = mux_of("profile = \"gaming\"", "");
        assert!(!gaming.coalesce);
        assert_eq!(gaming.ping_interval, Duration::from_secs(10));
        // [tuning] keepalive_secs still sets the ping when the mux table does not.
        let text = format!(
            "{}[tuning]\nkeepalive_secs = 20\n",
            with_transport("entry", "tcpmux", "")
        );
        let c = Config::parse(&text).unwrap();
        assert_eq!(c.mux().ping_interval, Duration::from_secs(20));
        // A 1 s keepalive, valid before the mux setting existed, stays valid.
        let text = format!(
            "{}[tuning]
keepalive_secs = 1
",
            with_transport("entry", "ws", "")
        );
        assert!(Config::parse(&text).is_ok());

        // Set by hand.
        let (mux, tuning) = mux_of(
            "",
            "coalesce = false\nping_interval_secs = 15\ndatagram_buffer = 65536\n\
             datagram_queue = 32\nnotsent_lowat = 65536",
        );
        assert!(!mux.coalesce);
        assert_eq!(mux.ping_interval, Duration::from_secs(15));
        assert_eq!((mux.datagram_buffer, mux.datagram_queue), (65536, 32));
        assert_eq!(tuning.notsent_lowat, Some(65536));
        let (mux, tuning) = mux_of("", "notsent_lowat = 0");
        assert_eq!((mux.notsent_lowat, tuning.notsent_lowat), (None, None));

        for (table, needle) in [
            ("ping_interval_secs = 0", "ping_interval_secs"),
            ("ping_interval_secs = 601", "ping_interval_secs"),
            ("datagram_buffer = 1024", "datagram_buffer"),
            ("datagram_queue = 4", "datagram_queue"),
            ("notsent_lowat = 100", "notsent_lowat"),
        ] {
            let text = with_transport("entry", "tcpmux", &format!("[tunnel.mux]\n{table}"));
            let err = parse_err(&text);
            assert!(err.contains(needle), "{table}: {err}");
        }
        // A CDN cuts idle WebSockets after about 100 s: warned for the mux ping too.
        let ws = with_transport("entry", "ws", "[tunnel.mux]\nping_interval_secs = 120");
        assert!(Config::parse(&ws).unwrap().warnings()[0].contains("90"));
    }

    #[test]
    fn encryption_none_is_allowed_with_a_warning() {
        let c = Config::parse(&with_transport("entry", "tcp", "encryption = \"none\"")).unwrap();
        assert_eq!(c.tunnel.encryption, Encryption::None);
        assert_eq!(c.warnings().len(), 1);
        assert!(Config::parse(&with_transport("entry", "tcp", "encryption = \"rot13\"")).is_err());
        for cipher in ["chacha20-poly1305", "aes-256-gcm", "auto"] {
            let text = with_transport("entry", "tcp", &format!("encryption = \"{cipher}\""));
            let c = Config::parse(&text).unwrap();
            assert_eq!(c.tunnel.encryption.name(), cipher);
            assert!(c.warnings().is_empty());
        }
    }

    #[test]
    fn mux_configs_parse() {
        let c = Config::parse(&with_transport("entry", "tcpmux", "")).unwrap();
        assert!(c.mux().enabled);
        let text = with_transport(
            "exit",
            "tcp",
            "[tunnel.mux]\nenabled = true\nmax_lifetime_secs = 600",
        );
        let c = Config::parse(&text).unwrap();
        assert_eq!(c.mux().max_lifetime, Some(Duration::from_secs(600)));
    }

    #[test]
    fn tcpmux_cannot_disable_mux() {
        let err = parse_err(&with_transport(
            "entry",
            "tcpmux",
            "[tunnel.mux]\nenabled = false",
        ));
        assert!(err.contains("tcpmux"), "{err}");
    }

    #[test]
    fn mux_bounds() {
        for extra in [
            "connections = 0",
            "connections = 65",
            "max_streams = 0",
            "stream_window = 1024",
            "stream_window = 1073741824",
            "max_lifetime_secs = 5",
        ] {
            let err = parse_err(&with_transport(
                "entry",
                "tcpmux",
                &format!("[tunnel.mux]\n{extra}"),
            ));
            assert!(err.contains("tunnel.mux."), "{extra}: {err}");
        }
    }

    #[test]
    fn ws_and_tls_sections_need_a_matching_transport() {
        let err = parse_err(&with_transport(
            "entry",
            "tcp",
            "[tunnel.ws]\npath = \"/x\"",
        ));
        assert!(err.contains("[tunnel.ws]"), "{err}");
        let err = parse_err(&with_transport(
            "entry",
            "ws",
            "[tunnel.tls]\nsni = \"a.example\"",
        ));
        assert!(err.contains("[tunnel.tls]"), "{err}");
    }

    #[test]
    fn ws_validation() {
        for (extra, expect) in [
            ("path = \"no-slash\"", "tunnel.ws.path"),
            ("path = \"/a b\"", "tunnel.ws.path"),
            ("host = \"\"", "tunnel.ws.host"),
            ("user_agent = \"a\\r\\nX: y\"", "user_agent"),
            ("headers = { \"Bad Name\" = \"v\" }", "invalid header name"),
            (
                "headers = { \"Sec-WebSocket-Key\" = \"v\" }",
                "set by wormhole",
            ),
            ("headers = { \"X-A\" = \"a\\nb\" }", "invalid value"),
        ] {
            let err = parse_err(&with_transport(
                "entry",
                "ws",
                &format!("[tunnel.ws]\n{extra}"),
            ));
            assert!(err.contains(expect), "{extra}: {err}");
        }

        let ok = "[tunnel.ws]\npath = \"/api/v1\"\nhost = \"a.example\"\n\
                  headers = { \"Accept-Language\" = \"en-US\" }";
        let c = Config::parse(&with_transport("entry", "ws", ok)).unwrap();
        assert_eq!(c.tunnel.ws.unwrap().path, "/api/v1");
        // `[tunnel.ws]` is optional: path "/", any host.
        let c = Config::parse(&with_transport("exit", "ws", "")).unwrap();
        assert!(c.mux().enabled);

        for extra in ["user_agent = \"x\"", "early_data = true"] {
            let err = parse_err(&with_transport(
                "exit",
                "ws",
                &format!("[tunnel.ws]\n{extra}"),
            ));
            assert!(err.contains("dialing side"), "{extra}: {err}");
        }
        let c = Config::parse(&with_transport(
            "entry",
            "ws",
            "[tunnel.ws]\nearly_data = true",
        ))
        .unwrap();
        assert!(c.tunnel.ws.unwrap().early_data);
    }

    #[test]
    fn ws_modes() {
        for (transport, mode) in [
            ("ws", "httpupgrade"),
            ("wss", "httpupgrade"),
            ("wss", "tls"),
            ("ws", "websocket"),
        ] {
            let extra = format!("[tunnel.ws]\nmode = \"{mode}\"");
            let c = Config::parse(&with_transport("entry", transport, &extra)).unwrap();
            assert_eq!(c.tunnel.ws.unwrap().mode.name(), mode, "{transport} {mode}");
        }
        // `raw` is another name for `tls`.
        let c = Config::parse(&with_transport(
            "entry",
            "wss",
            "[tunnel.ws]\nmode = \"raw\"",
        ))
        .unwrap();
        assert_eq!(c.tunnel.ws.unwrap().mode, WsMode::Tls);
        let err = parse_err(&with_transport(
            "entry",
            "ws",
            "[tunnel.ws]\nmode = \"tls\"",
        ));
        assert!(err.contains("only for transport = \"wss\""), "{err}");
        let err = parse_err(&with_transport(
            "entry",
            "wss",
            "[tunnel.ws]\nmode = \"tls\"\nearly_data = true",
        ));
        assert!(err.contains("early_data"), "{err}");
        let err = parse_err(&with_transport(
            "entry",
            "ws",
            "[tunnel.ws]\nmode = \"grpc\"",
        ));
        assert!(err.contains("mode") || err.contains("variant"), "{err}");
        assert!(WsMode::Httpupgrade.unframed() && WsMode::Httpupgrade.upgrades());
        assert!(WsMode::Tls.unframed() && !WsMode::Tls.upgrades());
        assert!(!WsMode::Websocket.unframed() && WsMode::Websocket.upgrades());
    }

    #[test]
    fn tls_validation() {
        // Listening side of wss.
        let err = parse_err(&with_transport("exit", "wss", ""));
        assert!(err.contains("tunnel.tls.cert"), "{err}");
        let err = parse_err(&with_transport(
            "exit",
            "wss",
            "[tunnel.tls]\ncert = \"c.pem\"\nkey = \"k.pem\"\nsni = \"a.example\"",
        ));
        assert!(err.contains("dialing side"), "{err}");
        let ok = "[tunnel.tls]\ncert = \"c.pem\"\nkey = \"k.pem\"";
        assert!(Config::parse(&with_transport("exit", "wss", ok)).is_ok());

        // Dialing side of wss.
        let pin = "ab".repeat(32);
        for (extra, expect) in [
            ("cert = \"c.pem\"".to_string(), "listening side"),
            ("pin_sha256 = \"abc\"".to_string(), "64 hex"),
            (
                format!("pin_sha256 = \"{pin}\"\ninsecure = true"),
                "together",
            ),
            ("sni = \"\"".to_string(), "tunnel.tls.sni"),
        ] {
            let err = parse_err(&with_transport(
                "entry",
                "wss",
                &format!("[tunnel.tls]\n{extra}"),
            ));
            assert!(err.contains(expect), "{extra}: {err}");
        }
        let ok = format!("[tunnel.tls]\nsni = \"a.example\"\npin_sha256 = \"{pin}\"");
        assert!(Config::parse(&with_transport("entry", "wss", &ok)).is_ok());
        // Without [tunnel.tls] the dialer verifies against the bundled Mozilla roots.
        assert!(Config::parse(&with_transport("entry", "wss", "")).is_ok());

        let insecure = parse_unchecked(&with_transport(
            "entry",
            "wss",
            "[tunnel.tls]\ninsecure = true",
        ));
        assert!(insecure.validate_tls().is_ok());
        assert_eq!(insecure.warnings().len(), 1);
    }

    #[cfg(feature = "quic")]
    #[test]
    fn quic_configs_parse() {
        let c = Config::parse(&with_transport("entry", "quic", "")).unwrap();
        assert!(c.mux().enabled);
        assert_eq!(c.mux().connections, 2);
        assert!(c.tunnel.quic.is_none());
        assert!(c.warnings().is_empty());
        let q = QuicConfig::default();
        assert_eq!(
            (q.alpn.as_str(), q.congestion, q.sni),
            ("h3", Congestion::Cubic, None)
        );

        let text = with_transport(
            "entry",
            "quic",
            "[tunnel.quic]\ncongestion = \"bbr\"\nsni = \"a.example\"\nalpn = \"hq-29\"",
        );
        let q = Config::parse(&text).unwrap().tunnel.quic.unwrap();
        assert_eq!(q.congestion, Congestion::Bbr);
        assert_eq!(q.sni.as_deref(), Some("a.example"));
        assert_eq!(q.alpn, "hq-29");
        let text = with_transport("entry", "quic", "[tunnel.quic]\ncongestion = \"bbr\"");
        assert_eq!(Config::parse(&text).unwrap().warnings().len(), 1);
        // `obfs` is off unless asked for, and asking for it is no warning.
        assert!(!QuicConfig::default().obfs);
        let text = with_transport("entry", "quic", "[tunnel.quic]\nobfs = true");
        let c = Config::parse(&text).unwrap();
        assert!(c.tunnel.quic.as_ref().unwrap().obfs);
        assert!(c.warnings().is_empty());
        // An empty table means the defaults, as no table does.
        let text = with_transport("exit", "quic", "[tunnel.quic]");
        assert_eq!(
            Config::parse(&text).unwrap().tunnel.quic.unwrap().alpn,
            "h3"
        );
    }

    #[cfg(feature = "quic")]
    #[test]
    fn quic_validation() {
        let err = parse_err(&with_transport("entry", "tcp", "[tunnel.quic]"));
        assert!(err.contains("[tunnel.quic]"), "{err}");
        let err = parse_err(&with_transport("entry", "quic", "encryption = \"none\""));
        assert!(err.contains("TLS 1.3"), "{err}");
        let err = parse_err(&with_transport(
            "entry",
            "quic",
            "[tunnel.mux]\nenabled = false",
        ));
        assert!(err.contains("multiplexes"), "{err}");
        for (role, extra, expect) in [
            ("entry", "alpn = \"\"", "tunnel.quic.alpn"),
            ("entry", "alpn = \"a b\"", "tunnel.quic.alpn"),
            ("entry", "sni = \"\"", "tunnel.quic.sni"),
            ("entry", "sni = \"a.example/x\"", "tunnel.quic.sni"),
            ("exit", "sni = \"a.example\"", "dialing side"),
            ("entry", "congestion = \"vegas\"", "congestion"),
        ] {
            let err = parse_err(&with_transport(
                role,
                "quic",
                &format!("[tunnel.quic]\n{extra}"),
            ));
            assert!(err.contains(expect), "{extra}: {err}");
        }
    }

    #[cfg(feature = "kcp")]
    #[test]
    fn kcp_configs_parse() {
        let c = Config::parse(&with_transport("entry", "kcp", "")).unwrap();
        assert!(c.mux().enabled, "mux on by default, as for ws");
        assert!(c.warnings().is_empty());
        let k = KcpConfig::default();
        assert_eq!(k.mode, KcpMode::Fast2);
        assert_eq!((k.send_window, k.recv_window, k.mtu), (1024, 1024, 1350));
        assert_eq!(
            k.timing(),
            KcpTiming {
                nodelay: true,
                interval_ms: 20,
                resend: 2,
                no_congestion: true
            }
        );

        // Without mux, and with an explicit cipher: KCP is a stream like tcp.
        let text = with_transport(
            "exit",
            "kcp",
            "encryption = \"chacha20-poly1305\"\n[tunnel.mux]\nenabled = false",
        );
        assert!(!Config::parse(&text).unwrap().mux().enabled);

        let text = with_transport(
            "entry",
            "kcp",
            "[tunnel.kcp]\nmode = \"normal\"\nsend_window = 256\nrecv_window = 512\nmtu = 1200",
        );
        let k = Config::parse(&text).unwrap().tunnel.kcp.unwrap();
        assert_eq!((k.send_window, k.recv_window, k.mtu), (256, 512, 1200));
        assert_eq!(k.fec(), None);
        assert_eq!(k.timing().interval_ms, 40);
        assert!(!k.timing().nodelay);

        let text = with_transport(
            "entry",
            "kcp",
            "[tunnel.kcp]\nfec_data = 10\nfec_parity = 3\nmtu = 1429",
        );
        let k = Config::parse(&text).unwrap().tunnel.kcp.unwrap();
        assert_eq!(k.fec(), Some((10, 3)));

        // Manual: what is set, and fast2 for the rest.
        let text = with_transport(
            "entry",
            "kcp",
            "[tunnel.kcp]\nmode = \"manual\"\ninterval_ms = 15\nno_congestion = false",
        );
        let t = Config::parse(&text).unwrap().tunnel.kcp.unwrap().timing();
        assert_eq!(
            t,
            KcpTiming {
                nodelay: true,
                interval_ms: 15,
                resend: 2,
                no_congestion: false
            }
        );
    }

    /// Only in builds without the transports: their configs are rejected up front.
    #[cfg(not(all(feature = "quic", feature = "kcp")))]
    #[test]
    fn transports_not_built_in_are_rejected() {
        for (transport, built) in [
            ("quic", cfg!(feature = "quic")),
            ("kcp", cfg!(feature = "kcp")),
        ] {
            if !built {
                let err = parse_err(&with_transport("entry", transport, ""));
                assert!(err.contains("not in this build"), "{err}");
            }
        }
    }

    #[cfg(feature = "kcp")]
    #[test]
    fn kcp_validation() {
        let err = parse_err(&with_transport("entry", "quic", "[tunnel.kcp]"));
        assert!(err.contains("[tunnel.kcp]"), "{err}");
        for (extra, expect) in [
            ("nodelay = false", "mode = \"manual\""),
            ("mode = \"fast3\"\nresend = 0", "mode = \"manual\""),
            ("mode = \"turbo\"", "mode"),
            (
                "mode = \"manual\"\ninterval_ms = 5",
                "tunnel.kcp.interval_ms",
            ),
            (
                "mode = \"manual\"\ninterval_ms = 2000",
                "tunnel.kcp.interval_ms",
            ),
            ("mode = \"manual\"\nresend = 11", "tunnel.kcp.resend"),
            ("send_window = 8", "tunnel.kcp.send_window"),
            ("recv_window = 64", "tunnel.kcp.recv_window"),
            ("recv_window = 40000", "tunnel.kcp.recv_window"),
            ("mtu = 500", "tunnel.kcp.mtu"),
            ("mtu = 1444", "tunnel.kcp.mtu"),
            ("fec = 1", "unknown field"),
            ("fec_data = 10", "fec_parity between"),
            ("fec_parity = 3", "fec_parity between"),
            ("fec_data = 65\nfec_parity = 3", "fec_parity between"),
            ("fec_data = 10\nfec_parity = 33", "fec_parity between"),
            ("fec_data = 10\nfec_parity = 3\nmtu = 1430", "with FEC"),
        ] {
            let err = parse_err(&with_transport(
                "entry",
                "kcp",
                &format!("[tunnel.kcp]\n{extra}"),
            ));
            assert!(err.contains(expect), "{extra}: {err}");
        }
    }

    #[test]
    fn multi_runs_each_transport_on_a_port_of_its_own() {
        let multi = "[tunnel.multi]\ntransports = [\"xhttp\", \"tcp\", \"wss\"]";
        let c = Config::parse(&with_transport("entry", "multi", multi)).unwrap();
        let members = c.multi_members().unwrap();
        assert_eq!(
            members,
            vec![
                (TransportKind::Xhttp, "203.0.113.1:443".to_owned()),
                (TransportKind::Tcpmux, "203.0.113.1:444".to_owned()),
                (TransportKind::Wss, "203.0.113.1:445".to_owned()),
            ]
        );
        let mux = c.mux();
        assert!(mux.enabled, "multi is always multiplexed");
        assert_eq!(
            mux.ping_interval,
            Duration::from_secs(crate::auto::PING_SECS)
        );
        // A member runs as that transport alone, with the sections it reads.
        let wss = c.member(TransportKind::Wss, "203.0.113.1:445");
        assert_eq!(wss.tunnel.transport, TransportKind::Wss);
        assert_eq!(wss.tunnel.remote.as_deref(), Some("203.0.113.1:445"));
        assert!(wss.tunnel.multi.is_none());
        // ... but pings at the multi tunnel's fast pace, not at its own slower default, so a
        // dead path is noticed in seconds; a ping that was set is kept.
        assert_eq!(
            wss.mux().ping_interval,
            Duration::from_secs(crate::auto::PING_SECS)
        );
        let quic = c.member(TransportKind::Quic, "203.0.113.1:446");
        assert_eq!(
            quic.mux().ping_interval,
            Duration::from_secs(crate::auto::PING_SECS)
        );
        let set = "[tunnel.multi]\ntransports = [\"tcp\", \"ws\"]\n\n[tunnel.mux]\nping_interval_secs = 15";
        let slow = Config::parse(&with_transport("entry", "multi", set)).unwrap();
        assert_eq!(
            slow.member(TransportKind::Ws, "203.0.113.1:444")
                .mux()
                .ping_interval,
            Duration::from_secs(15)
        );
        // Listed ports are taken as they are.
        let listed = "[tunnel.multi]\ntransports = [\"kcp\", \"ws\"]\nports = [8443, 80]";
        let c = Config::parse(&with_transport("exit", "multi", listed)).unwrap();
        assert_eq!(
            c.multi_members().unwrap(),
            vec![
                (TransportKind::Kcp, "0.0.0.0:8443".to_owned()),
                (TransportKind::Ws, "0.0.0.0:80".to_owned()),
            ]
        );
    }

    #[test]
    fn dns_through_resolvers_takes_a_domain_and_resolvers_on_the_dialing_side() {
        let dialer = "[tunnel.dns]\ndomain = \"t.example.com\"\nresolvers = [\"8.8.8.8\", \"1.1.1.1:5353\", \"2001:4860:4860::8888\", \"10.9.0.0/30\"]";
        let c = Config::parse(&with_transport("entry", "dns", dialer)).unwrap();
        assert!(c.dns_resolver_path());
        let d = c.tunnel.dns.as_ref().unwrap();
        assert_eq!((d.duplicate, d.setup_duplicate), (2, 3));
        assert!(d.scan && !d.base64);
        assert_eq!(d.balance(), crate::transport::dns::list::Balance::Hybrid);
        let addrs = d.resolver_addrs().unwrap();
        assert_eq!(addrs.len(), 5);
        assert_eq!(addrs[0], "8.8.8.8:53".parse().unwrap());
        assert_eq!(addrs[1].port(), 5353);
        assert!(addrs[2].is_ipv6());
        assert_eq!(addrs[3], "10.9.0.1:53".parse().unwrap());
        let pool = d.pool_config().unwrap();
        assert_eq!(pool.upload.1, pool.upload_ceiling());
        assert_eq!(pool.download, (100, 1200));
        // The smaller default MTU, and a cap.
        assert_eq!(c.kcp().mtu, RESOLVER_MTU);
        // Several domains, a list file, and the options.
        let file =
            std::env::temp_dir().join(format!("wormhole-resolvers-{}.txt", std::process::id()));
        std::fs::write(
            &file,
            "9.9.9.9 # quad9\n149.112.112.112:53, 208.67.222.222\n",
        )
        .unwrap();
        let many = format!(
            "[tunnel.dns]\ndomain = [\"t.example.com\", \"u.example.net\"]\nresolvers_file = {:?}\nbalance = \"least-loss-top-random\"\nbase64 = true\nscan = false\nscan_save = \"/tmp/ok.txt\"",
            file.display().to_string()
        );
        let c = Config::parse(&with_transport("entry", "dns", &many)).unwrap();
        let d = c.tunnel.dns.as_ref().unwrap();
        assert_eq!(d.domain.names(), ["t.example.com", "u.example.net"]);
        assert_eq!(d.resolver_addrs().unwrap().len(), 3);
        let pool = d.pool_config().unwrap();
        assert_eq!(pool.domains.len(), 2);
        assert!(pool.base64 && !pool.scan);
        let _ = std::fs::remove_file(&file);
        let listener = "[tunnel.dns]\ndomain = \"t.example.com\"\nfallback = \"127.0.0.53\"";
        let c = Config::parse(&with_transport("exit", "dns", listener)).unwrap();
        assert_eq!(
            c.tunnel.dns.unwrap().fallback_addr().unwrap(),
            Some("127.0.0.53:53".parse().unwrap())
        );
        let r = "resolvers = [\"8.8.8.8\"]";
        for (role, extra, wanted) in [
            (
                "entry",
                "[tunnel.dns]\ndomain = \"t.example.com\"".to_owned(),
                "needs resolvers",
            ),
            ("exit", dialer.to_owned(), "for the dialing side"),
            (
                "entry",
                format!("[tunnel.dns]\ndomain = \"bad_name.com\"\n{r}"),
                "domain",
            ),
            (
                "entry",
                format!("[tunnel.dns]\ndomain = []\n{r}"),
                "1 to 16 domains",
            ),
            (
                "entry",
                "[tunnel.dns]\ndomain = \"t.example.com\"\nresolvers = [\"dns.google\"]".to_owned(),
                "not an IP",
            ),
            (
                "entry",
                "[tunnel.dns]\ndomain = \"t.example.com\"\nresolvers = [\"10.0.0.0/8\"]".to_owned(),
                "CIDR",
            ),
            (
                "entry",
                "[tunnel.dns]\ndomain = \"t.example.com\"\nresolvers_file = \"/nonexistent/list\""
                    .to_owned(),
                "resolvers_file",
            ),
            (
                "entry",
                format!("[tunnel.dns]\ndomain = \"t.example.com\"\n{r}\nduplicate = 9"),
                "duplicate",
            ),
            (
                "entry",
                format!("[tunnel.dns]\ndomain = \"t.example.com\"\n{r}\nsetup_duplicate = 0"),
                "setup_duplicate",
            ),
            (
                "entry",
                format!("[tunnel.dns]\ndomain = \"t.example.com\"\n{r}\nbalance = \"fastest\""),
                "balance must be one of",
            ),
            (
                "entry",
                format!("[tunnel.dns]\ndomain = \"t.example.com\"\n{r}\nmax_upload = 900"),
                "max_upload",
            ),
            (
                "entry",
                format!("[tunnel.dns]\ndomain = \"t.example.com\"\n{r}\nmin_download = 2000"),
                "min_download",
            ),
            (
                "entry",
                format!("[tunnel.dns]\ndomain = \"t.example.com\"\n{r}\nscan_timeout_ms = 5"),
                "scan_timeout_ms",
            ),
            (
                "entry",
                format!("[tunnel.dns]\ndomain = \"t.example.com\"\n{r}\nscan_parallel = 0"),
                "scan_parallel",
            ),
            (
                "entry",
                format!("[tunnel.dns]\ndomain = \"t.example.com\"\n{r}\nfallback = \"1.1.1.1\""),
                "for the listening side",
            ),
            (
                "exit",
                "[tunnel.dns]\ndomain = \"t.example.com\"\nfallback = \"nowhere\"".to_owned(),
                "fallback",
            ),
            (
                "entry",
                format!(
                    "[tunnel.dns]\ndomain = \"t.example.com\"\n{r}\n\n[tunnel.kcp]\nmtu = 1420"
                ),
                "at most 1400",
            ),
        ] {
            let e = parse_err(&with_transport(role, "dns", &extra));
            assert!(e.contains(wanted), "{extra}: {e}");
        }
        let long = format!(
            "[tunnel.dns]\ndomain = \"{}.example.com\"\nresolvers = [\"8.8.8.8\"]",
            "a.".repeat(90).trim_end_matches('.')
        );
        assert!(parse_err(&with_transport("entry", "dns", &long)).contains("shorter domain"));
        let e = parse_err(&with_transport("entry", "tcp", dialer));
        assert!(e.contains("only used with transport = \"dns\""), "{e}");
    }

    #[test]
    fn multi_checks_its_list_and_every_member() {
        for (extra, expect) in [
            ("", "needs a [tunnel.multi]"),
            ("[tunnel.multi]\ntransports = [\"ws\"]", "2 to 8"),
            (
                "[tunnel.multi]\ntransports = [\"tcp\", \"tcpmux\"]",
                "twice",
            ),
            (
                "[tunnel.multi]\ntransports = [\"ws\", \"auto\"]",
                "cannot contain \"auto\"",
            ),
            (
                "[tunnel.multi]\ntransports = [\"ws\", \"kcp\"]\nports = [80]",
                "one port for each",
            ),
            (
                "[tunnel.multi]\ntransports = [\"ws\", \"kcp\"]\nports = [80, 80]",
                "port 80",
            ),
            (
                "[tunnel.mux]\nenabled = false\n[tunnel.multi]\ntransports = [\"ws\", \"kcp\"]",
                "always uses mux",
            ),
            (
                "[tunnel.multi]\ntransports = [\"ws\", \"xhttp\"]\n[tunnel.kcp]\nmode = \"fast\"",
                "[tunnel.kcp] is not used",
            ),
            // The listening side of wss needs its certificate, as a wss tunnel alone does.
            (
                "[tunnel.multi]\ntransports = [\"ws\", \"wss\"]",
                "member wss",
            ),
        ] {
            let err = parse_err(&with_transport("exit", "multi", extra));
            assert!(err.contains(expect), "{extra}: {err}");
        }
        let stray = "[tunnel.multi]\ntransports = [\"ws\", \"kcp\"]";
        assert!(parse_err(&with_transport("entry", "tcp", stray)).contains("only used with"));
    }

    #[test]
    fn fallback_remotes_are_for_a_dialing_side_with_mux() {
        let with = |transport: &str, role: &str, others: &str| {
            let addr = if role == "exit" {
                "remote = \"203.0.113.5:3080\""
            } else {
                "listen = \"0.0.0.0:3080\""
            };
            let forward = if role == "entry" {
                "[[forward]]\nlisten = \"0.0.0.0:443\"\ntarget = \"127.0.0.1:443\"\n"
            } else {
                ""
            };
            Config::parse(&format!(
                "role = \"{role}\"\nmode = \"reverse\"\n[tunnel]\ntransport = \"{transport}\"\n\
                 {addr}\ntoken = \"0123456789abcdef0123\"\nfallback_remotes = [{others}]\n{forward}"
            ))
        };
        let c = with("auto", "exit", r#""[2001:db8::5]:3080", "10.77.0.2:3080""#).unwrap();
        assert_eq!(
            c.remotes().collect::<Vec<_>>(),
            ["203.0.113.5:3080", "[2001:db8::5]:3080", "10.77.0.2:3080"]
        );
        let err = |t: &str, r: &str, o: &str| with(t, r, o).unwrap_err().to_string();
        for t in [
            "tcpmux",
            "ws",
            "wss",
            "xhttp",
            "kcp",
            #[cfg(feature = "quic")]
            "quic",
        ] {
            let c = with(t, "exit", r#""10.0.0.1:65535""#).unwrap();
            assert_eq!(c.remotes().count(), 2, "{t}");
            let fast = Duration::from_secs(crate::auto::PING_SECS);
            assert_eq!(c.mux().ping_interval, fast, "{t}");
        }
        assert!(err("tcp", "exit", r#""10.0.0.1:1""#).contains("needs mux"));
        #[cfg(target_os = "linux")]
        {
            assert!(with("paqet", "exit", r#""10.0.0.1:3080""#).is_ok());
            assert!(err("paqet", "exit", r#""[2001:db8::5]:1""#).contains("IPv4 only"));
        }
        assert!(err("auto", "entry", r#""10.0.0.1:1""#).contains("dialing side"));
        assert!(err("auto", "exit", r#""203.0.113.5:3080""#).contains("twice"));
        for bad in [
            r#""10.0.0.1""#,
            r#"":3080""#,
            r#""10.0.0.1:65535""#,
            r#""10.0.0.1:0""#,
        ] {
            assert!(err("auto", "exit", bad).contains("with a port"), "{bad}");
        }
        assert!(err("auto", "exit", r#""a:1", "b:1", "c:1", "d:1""#).contains("at most 3"));
    }

    #[test]
    fn separate_download_validates_both_sides_and_transports() {
        let entry = format!(
            r#"
            role = "entry"
            mode = "direct"
            [tunnel]
            transport = "xhttp"
            remote = "203.0.113.10:80"
            separate_download = true
            download_remote = "198.51.100.7:3080"
            download_transport = "tcpmux"
            token = "{TOKEN}"
            [[forward]]
            listen = "0.0.0.0:443"
            target = "127.0.0.1:443"
            direct_download = true
            "#
        );
        let c = Config::parse(&entry).unwrap();
        assert!(c.mux().enabled);
        assert!(c.forward[0].direct_download);
        assert_eq!(c.download_transport(), TransportKind::Tcpmux);

        let exit_same_port = format!(
            r#"
            role = "exit"
            mode = "direct"
            [tunnel]
            transport = "xhttp"
            listen = "0.0.0.0:80"
            separate_download = true
            token = "{TOKEN}"
            "#
        );
        assert!(Config::parse(&exit_same_port).is_ok());

        let exit_diff_transport_missing_port = format!(
            r#"
            role = "exit"
            mode = "direct"
            [tunnel]
            transport = "xhttp"
            listen = "0.0.0.0:80"
            separate_download = true
            download_transport = "tcpmux"
            token = "{TOKEN}"
            "#
        );
        assert!(Config::parse(&exit_diff_transport_missing_port)
            .unwrap_err()
            .to_string()
            .contains("tunnel.download_listen is required"));

        let missing_flag = format!(
            r#"
            role = "entry"
            mode = "direct"
            [tunnel]
            transport = "xhttp"
            remote = "203.0.113.10:80"
            download_remote = "198.51.100.7:80"
            token = "{TOKEN}"
            [[forward]]
            listen = "0.0.0.0:443"
            target = "127.0.0.1:443"
            "#
        );
        assert!(Config::parse(&missing_flag)
            .unwrap_err()
            .to_string()
            .contains("tunnel.separate_download = true"));
    }

    #[cfg(all(target_os = "linux", feature = "kcp"))]
    #[test]
    fn spoof_validates_ranges_protocols_and_ports() {
        use crate::transport::paqet::packet::SpoofProto;

        let entry_ok = format!(
            r#"
            role = "entry"
            mode = "direct"
            [[forward]]
            listen = "0.0.0.0:443"
            target = "127.0.0.1:443"
            [tunnel]
            transport = "spoof"
            remote = "198.51.100.20:443"
            token = "{TOKEN}"
            [tunnel.spoof]
            spoof_ips = ["5.6.7.0/29", "9.10.11.1-9.10.11.5"]
            port = 443
            recv_port = 5001
            send_protocol = "tcp"
            recv_protocol = "icmpv6"
            "#
        );
        let entry = Config::parse(&entry_ok).unwrap();
        let sp = entry.tunnel.spoof.as_ref().unwrap();
        assert_eq!(sp.source_pool().unwrap().len(), 8 + 5);
        assert_eq!(sp.effective_send_protocol(), SpoofProto::Tcp);
        assert_eq!(sp.effective_recv_protocol(), SpoofProto::Icmpv6);

        let exit_ok = format!(
            r#"
            role = "exit"
            mode = "direct"
            [tunnel]
            transport = "spoof"
            listen = "0.0.0.0:443"
            token = "{TOKEN}"
            [tunnel.spoof]
            spoof_ip = "198.51.100.0/30"
            peer_ip = "203.0.113.10"
            peer_port = 5001
            send_protocol = "icmpv6"
            recv_protocol = "tcp"
            "#
        );
        let exit = Config::parse(&exit_ok).unwrap();
        assert_eq!(
            exit.tunnel
                .spoof
                .as_ref()
                .unwrap()
                .source_pool()
                .unwrap()
                .len(),
            4
        );

        let misplaced_recv = format!(
            r#"
            role = "exit"
            mode = "direct"
            [tunnel]
            transport = "spoof"
            listen = "0.0.0.0:443"
            token = "{TOKEN}"
            [tunnel.spoof]
            spoof_ip = "5.6.7.8"
            peer_ip = "203.0.113.10"
            recv_port = 5001
            "#
        );
        assert!(Config::parse(&misplaced_recv)
            .unwrap_err()
            .to_string()
            .contains("tunnel.spoof.recv_port is only used by the dialing side"));
    }
}
