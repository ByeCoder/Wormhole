//! `transport = "spoof"`: bidirectional IP-spoofing carrier inspired by
//! `ParsaKSH/spoof-tunnel` (`v3+`), built underneath Wormhole's authenticated KCP, FEC,
//! datagrams and mux.
//!
//! ```text
//!  handshake / records / kmux      unchanged, over a KcpStream
//!  KCP / protection / FEC          unchanged (spoof derives its own packet key)
//!  asymmetric L4 carriers          tcp (SYN), tcp-ack, udp, icmp, icmpv6 (proto 58 / IPv4)
//!  forged IPv4 + fragmentation     IPPROTO_RAW (IP_HDRINCL), DF=0, round-robin IpPool
//!  receive socket                  raw TCP+BPF, bound UDP, raw ICMP+BPF, or raw proto 58+BPF
//! ```
//!
//! Key guarantees:
//! - **Multi-IP rotation (`spoof_ips` / CIDRs / ranges / file):** `recv()` always reports
//!   the peer's canonical real `(peer_real, peer_port)` endpoint so KCP demultiplexing
//!   (`key = (peer, conv)`) and TCP sequence tracking stay locked onto one session even
//!   when every packet rotates to a new forged source IP.
//! - **Separate `recv_port` vs `peer_port` & shared dialer socket:** the dialing side can
//!   receive on a dedicated `recv_port` (never colliding with forwarded ports such as 443)
//!   and shares one `SpoofSocket` across all `mux.connections` sessions.
//! - **Scoped `wormhole-spoof` firewall & `rp_filter` handling:** installs `raw` `NOTRACK`,
//!   `filter INPUT ACCEPT`, and kernel RST / SYN-ACK / ICMP Echo-Reply suppression rules
//!   that match forged traffic, and relaxes strict `rp_filter=1` while active so Linux
//!   does not drop incoming forged source addresses before the socket sees them.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, Once, Weak};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::io::unix::AsyncFd;
use tokio::net::UdpSocket;
use tokio::task::yield_now;
use tracing::{debug, warn};

use super::ip_list::IpPool;
use super::packet::{self, SpoofProto, SPOOF_FRAG_MTU};

const INVALID_BEFORE_YIELD: u32 = 32;
const IPPROTO_RAW: i32 = 255;
const ACCEPT_WHOLE: u32 = u16::MAX as u32;
const MARK: &str = "wormhole-spoof";
const IPTABLES: &str = "iptables";
const TABLES: [&str; 2] = ["raw", "filter"];

/// Addresses, ports and directional carrier protocols for one `SpoofSocket`.
#[derive(Clone, Debug)]
pub(crate) struct SpoofAddrs {
    /// This side's forged source IPv4 pool (cycled round-robin per outgoing packet).
    pub sources: Arc<IpPool>,
    /// Optional receive filter for the peer's forged source IPv4(s).
    pub peer_spoof: Option<Arc<IpPool>>,
    /// The peer's real IPv4 address where outgoing packets are routed.
    pub peer_real: Ipv4Addr,
    /// Destination port (or ICMP identifier) on `peer_real` where outgoing packets go.
    pub peer_port: u16,
    /// Local port (or ICMP identifier) where incoming packets arrive on this host.
    pub recv_port: u16,
    /// Forged source port placed in outgoing TCP/UDP headers.
    pub src_port: u16,
    /// Carrier protocol used for outgoing packets.
    pub send_proto: SpoofProto,
    /// Carrier protocol expected for incoming packets.
    pub recv_proto: SpoofProto,
}

enum RecvSocket {
    RawTcp {
        recv: AsyncFd<Socket>,
        _reserved: Socket,
    },
    Udp(UdpSocket),
    RawIcmp {
        recv: AsyncFd<Socket>,
        proto: SpoofProto,
    },
}

/// A bidirectional spoofing IPv4 carrier socket.
pub(crate) struct SpoofSocket {
    send: Socket,
    recv: RecvSocket,
    local: SocketAddrV4,
    canonical_peer: SocketAddrV4,
    addrs: SpoofAddrs,
    src_cursor: AtomicU32,
    ip_id: AtomicU16,
    tx_seq: AtomicU32,
    rx_ack: AtomicU32,
    _firewall: SpoofFirewall,
}

impl SpoofSocket {
    /// Listening side: receives on `local` (`addr:port`) and sends replies to
    /// `(addrs.peer_real, addrs.peer_port)`.
    pub(crate) fn listen(
        local: SocketAddr,
        buffer: usize,
        dscp: Option<u8>,
        mut addrs: SpoofAddrs,
    ) -> io::Result<Self> {
        let SocketAddr::V4(local) = local else {
            return Err(unsupported());
        };
        if addrs.peer_real.is_unspecified()
            || addrs.peer_real.is_multicast()
            || addrs.peer_real.is_broadcast()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "spoof listener needs a valid peer_ip, not {}",
                    addrs.peer_real
                ),
            ));
        }
        addrs.recv_port = local.port();
        if addrs.peer_port == 0 {
            addrs.peer_port = local.port();
        }
        if addrs.src_port == 0 {
            addrs.src_port = local.port();
        }
        Self::bind(*local.ip(), buffer, dscp, addrs)
    }

    /// Dialing side: sends to `peer` (`remote_ip:remote_port`) and receives replies on
    /// `addrs.recv_port` (which defaults to `peer.port()`).
    pub(crate) fn dial(
        peer: SocketAddr,
        buffer: usize,
        dscp: Option<u8>,
        mut addrs: SpoofAddrs,
    ) -> io::Result<Self> {
        let SocketAddr::V4(peer) = peer else {
            return Err(unsupported());
        };
        if peer.port() == 0
            || peer.ip().is_unspecified()
            || peer.ip().is_multicast()
            || peer.ip().is_broadcast()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("spoof cannot dial {peer}"),
            ));
        }
        if addrs.peer_real.is_unspecified() {
            addrs.peer_real = *peer.ip();
        }
        addrs.peer_port = peer.port();
        if addrs.recv_port == 0 {
            addrs.recv_port = peer.port();
        }
        if addrs.src_port == 0 {
            addrs.src_port = addrs.recv_port;
        }
        let local_ip = route_local_ip(peer)?;
        Self::bind(local_ip, buffer, dscp, addrs)
    }

    fn bind(ip: Ipv4Addr, buffer: usize, dscp: Option<u8>, addrs: SpoofAddrs) -> io::Result<Self> {
        let recv_port = addrs.recv_port;
        if recv_port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "spoof receive port cannot be 0",
            ));
        }
        let single_peer_spoof = addrs.peer_spoof.as_ref().and_then(|p| p.single());

        // Install firewall & rp_filter rules BEFORE opening sockets so early kernel RSTs
        // or ICMP auto-replies cannot leak during startup.
        let firewall = SpoofFirewall::install(FirewallScope {
            local_ip: ip,
            recv_port,
            peer_real: addrs.peer_real,
            peer_spoof_single: single_peer_spoof,
            send_proto: addrs.send_proto,
            recv_proto: addrs.recv_proto,
        });

        let (recv, bound_port) = match addrs.recv_proto {
            SpoofProto::Tcp | SpoofProto::TcpAck => {
                let reserved = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
                let _ = reserved.set_reuse_address(true);
                reserved
                    .bind(&SockAddr::from(SocketAddr::from((ip, recv_port))))
                    .map_err(|e| {
                        io::Error::new(
                            e.kind(),
                            format!(
                                "spoof could not reserve TCP receive port {recv_port} on {ip} \
                                 (set [tunnel.spoof] recv_port to a free port if {recv_port} is \
                                 already used by a forwarded port): {e}"
                            ),
                        )
                    })?;
                let raw = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::TCP))
                    .map_err(need_cap_net_raw)?;
                raw.set_nonblocking(true)?;
                set_buffers(&raw, buffer);
                raw.bind(&SockAddr::from(SocketAddr::from((ip, 0))))?;
                attach_tcp_filter(&raw, recv_port, single_peer_spoof)?;
                // SAFETY: `raw` owns its fd until `AsyncFd` drops it.
                let recv = unsafe { AsyncFd::register(raw) }?;
                (
                    RecvSocket::RawTcp {
                        recv,
                        _reserved: reserved,
                    },
                    recv_port,
                )
            }
            SpoofProto::Udp => {
                let std_udp = std::net::UdpSocket::bind((ip, recv_port)).map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!(
                            "spoof could not bind UDP receive port {recv_port} on {ip} \
                             (set [tunnel.spoof] recv_port to a free port): {e}"
                        ),
                    )
                })?;
                std_udp.set_nonblocking(true)?;
                let sock_ref = socket2::SockRef::from(&std_udp);
                let _ = sock_ref.set_recv_buffer_size(buffer);
                let actual = std_udp.local_addr()?.port();
                let udp = UdpSocket::from_std(std_udp)?;
                (RecvSocket::Udp(udp), actual)
            }
            SpoofProto::Icmp | SpoofProto::Icmpv6 => {
                let proto_num = libc::c_int::from(addrs.recv_proto.ip_proto());
                let raw = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::from(proto_num)))
                    .map_err(need_cap_net_raw)?;
                raw.set_nonblocking(true)?;
                set_buffers(&raw, buffer);
                raw.bind(&SockAddr::from(SocketAddr::from((ip, 0))))?;
                attach_icmp_filter(&raw, addrs.recv_proto, recv_port, single_peer_spoof)?;
                // SAFETY: `raw` owns its fd until `AsyncFd` drops it.
                let recv = unsafe { AsyncFd::register(raw) }?;
                (
                    RecvSocket::RawIcmp {
                        recv,
                        proto: addrs.recv_proto,
                    },
                    recv_port,
                )
            }
        };

        let send = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::from(IPPROTO_RAW)))
            .map_err(need_cap_net_raw)?;
        send.set_nonblocking(true)?;
        set_buffers(&send, buffer);
        let one: libc::c_int = 1;
        unsafe {
            libc::setsockopt(
                send.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_HDRINCL,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        if let Some(dscp) = dscp {
            let _ = send.set_tos_v4(u32::from(dscp) << 2);
        }

        let canonical_peer = SocketAddrV4::new(addrs.peer_real, addrs.peer_port);
        Ok(Self {
            send,
            recv,
            local: SocketAddrV4::new(ip, bound_port),
            canonical_peer,
            addrs,
            src_cursor: AtomicU32::new(0),
            ip_id: AtomicU16::new(random_u32() as u16),
            tx_seq: AtomicU32::new(random_u32()),
            rx_ack: AtomicU32::new(0),
            _firewall: firewall,
        })
    }

    pub(crate) fn local_addr(&self) -> SocketAddr {
        SocketAddr::V4(self.local)
    }

    pub(crate) fn peer_addr(&self) -> SocketAddr {
        SocketAddr::V4(self.canonical_peer)
    }

    fn source_allowed(&self, src: Ipv4Addr) -> bool {
        match &self.addrs.peer_spoof {
            Some(pool) => pool.contains(src),
            None => true,
        }
    }

    fn next_source(&self) -> Ipv4Addr {
        let idx = u64::from(self.src_cursor.fetch_add(1, Ordering::Relaxed));
        self.addrs.sources.nth(idx)
    }

    fn record_rx(&self, end: u32) {
        let mut cur = self.rx_ack.load(Ordering::Relaxed);
        loop {
            if cur != 0 && !later(end, cur) {
                break;
            }
            match self
                .rx_ack
                .compare_exchange_weak(cur, end, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Receives one carrier payload and always tags it with the peer's canonical real
    /// address (`peer_real:peer_port`) so rotating `spoof_ips` stay in one KCP session.
    pub(crate) async fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        match &self.recv {
            RecvSocket::Udp(udp) => loop {
                let (n, from) = udp.recv_from(buf).await?;
                if n == 0 {
                    continue;
                }
                let IpAddr::V4(src_ip) = from.ip() else {
                    continue;
                };
                if !self.source_allowed(src_ip) {
                    continue;
                }
                return Ok((n, SocketAddr::V4(self.canonical_peer)));
            },
            RecvSocket::RawTcp { recv, .. } => {
                self.recv_raw(recv, self.addrs.recv_proto, buf).await
            }
            RecvSocket::RawIcmp { recv, proto } => self.recv_raw(recv, *proto, buf).await,
        }
    }

    async fn recv_raw(
        &self,
        fd: &AsyncFd<Socket>,
        proto: SpoofProto,
        buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddr)> {
        let mut invalid = 0u32;
        loop {
            let mut ready = fd.readable().await?;
            let received = ready.try_io(|s| recv_once(s.get_ref(), buf));
            let length = match received {
                Ok(result) => result?,
                Err(_) => continue,
            };
            let Some(parsed) = packet::parse_spoofed_raw(
                proto,
                &buf[..length],
                *self.local.ip(),
                self.local.port(),
                false,
            )
            .filter(|p| self.source_allowed(*p.peer.ip())) else {
                invalid += 1;
                if invalid % INVALID_BEFORE_YIELD == 0 {
                    yield_now().await;
                }
                continue;
            };
            let start = parsed.payload.as_ptr() as usize - buf.as_ptr() as usize;
            let len = parsed.payload.len();
            if proto.is_tcp() {
                self.record_rx(parsed.sequence.wrapping_add(len as u32));
            }
            buf.copy_within(start..start + len, 0);
            return Ok((len, SocketAddr::V4(self.canonical_peer)));
        }
    }

    /// Sends `payload` with the next round-robin forged source IPv4 to
    /// `(addrs.peer_real, addrs.peer_port)`.
    pub(crate) fn try_send_to(
        &self,
        payload: &[u8],
        _flow_peer: Option<SocketAddrV4>,
        scratch: &mut Vec<u8>,
    ) -> io::Result<usize> {
        let source = self.next_source();
        let id = self.ip_id.fetch_add(1, Ordering::Relaxed);
        let step = if self.addrs.send_proto.is_tcp() {
            payload.len().max(1) as u32
        } else {
            1
        };
        let seq = self.tx_seq.fetch_add(step, Ordering::Relaxed);
        let ack = self.rx_ack.load(Ordering::Relaxed);
        let mut frames = Vec::new();
        packet::build_spoofed_frames(
            self.addrs.send_proto,
            source,
            self.addrs.src_port,
            self.addrs.peer_real,
            self.addrs.peer_port,
            id,
            seq,
            ack,
            SPOOF_FRAG_MTU,
            payload,
            scratch,
            &mut frames,
        )?;
        let address = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes(self.addrs.peer_real.octets()),
            },
            sin_zero: [0; 8],
        };
        let fd = self.send.as_raw_fd();
        for frame in &frames {
            send_raw_packet(fd, frame, &address)?;
        }
        Ok(payload.len())
    }
}

pub(crate) fn send_raw_packet(
    fd: libc::c_int,
    frame: &[u8],
    address: &libc::sockaddr_in,
) -> io::Result<()> {
    let sent = loop {
        let sent = unsafe {
            libc::sendto(
                fd,
                frame.as_ptr().cast(),
                frame.len(),
                0,
                (address as *const libc::sockaddr_in).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if sent >= 0 {
            break sent as usize;
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(error);
    };
    if sent != frame.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "spoof raw socket accepted only part of a packet",
        ));
    }
    Ok(())
}

// ---- Scoped firewall & rp_filter management ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FirewallScope {
    pub local_ip: Ipv4Addr,
    pub recv_port: u16,
    pub peer_real: Ipv4Addr,
    pub peer_spoof_single: Option<Ipv4Addr>,
    pub send_proto: SpoofProto,
    pub recv_proto: SpoofProto,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Rule {
    pub table: &'static str,
    pub chain: &'static str,
    pub spec: Vec<String>,
}

static INSTALLED: Mutex<Vec<(FirewallScope, Weak<InstalledSpoof>)>> = Mutex::new(Vec::new());

pub(crate) struct SpoofFirewall {
    _installed: Arc<InstalledSpoof>,
}

struct InstalledSpoof {
    scope: FirewallScope,
    added: Vec<Rule>,
    restored_rp: Vec<(PathBuf, String)>,
}

impl SpoofFirewall {
    pub(crate) fn install(scope: FirewallScope) -> Self {
        static CLEANUP: Once = Once::new();
        CLEANUP.call_once(remove_stale);

        let mut installed = INSTALLED.lock().unwrap_or_else(|e| e.into_inner());
        installed.retain(|(_, w)| w.strong_count() > 0);
        if let Some(existing) = installed
            .iter()
            .find(|(s, _)| *s == scope)
            .and_then(|(_, w)| w.upgrade())
        {
            return Self {
                _installed: existing,
            };
        }
        let restored_rp = relax_rp_filter();
        let comment = format!("{MARK} pid={}", std::process::id());
        let mut added = Vec::new();
        for rule in spoof_rules_for(scope, &comment) {
            match run_iptables(&rule_args("-I", &rule)) {
                Ok(()) => added.push(rule),
                Err(e) => {
                    warn!(
                        error = %e,
                        table = rule.table,
                        chain = rule.chain,
                        "spoof could not add an iptables rule; check host firewall if packets drop"
                    );
                    if e.kind() == io::ErrorKind::NotFound {
                        break;
                    }
                }
            }
        }
        if !added.is_empty() {
            debug!(?scope, rules = added.len(), "spoof firewall rules added");
        }
        let arc = Arc::new(InstalledSpoof {
            scope,
            added,
            restored_rp,
        });
        installed.push((scope, Arc::downgrade(&arc)));
        Self { _installed: arc }
    }
}

impl Drop for InstalledSpoof {
    fn drop(&mut self) {
        let mut installed = INSTALLED.lock().unwrap_or_else(|e| e.into_inner());
        for rule in self.added.iter().rev() {
            if let Err(e) = run_iptables(&rule_args("-D", rule)) {
                debug!(error = %e, chain = rule.chain, "could not remove spoof firewall rule");
            }
        }
        installed.retain(|(s, w)| *s != self.scope || w.strong_count() > 0);
        // Only restore rp_filter when no active spoof tunnel remains in this process.
        if installed.is_empty() {
            for (path, prev) in &self.restored_rp {
                let _ = std::fs::write(path, prev);
            }
        }
    }
}

/// Builds the scoped `iptables` rules for `scope`.
///
/// Unlike non-spoofed `paqet`, incoming packets carry the peer's **forged** source IP
/// (which may rotate on every packet) and outgoing packets carry **our** forged source IP,
/// so:
/// - Outgoing `raw OUTPUT` matches `-d <peer_real> -p <send_proto>` (no `-s`), keeping
///   rotated forged source IPs out of `nf_conntrack`.
/// - Incoming `raw PREROUTING` and `filter INPUT` match `<recv_proto>` on `recv_port` (and
///   `-s <peer_spoof>` only when it is a single fixed IP).
/// - Kernel auto-responses (`TCP RST`, `TCP SYN,ACK`, or `ICMP echo-reply`) on `filter
///   OUTPUT` are dropped without `-d <peer_real>`, because the kernel addresses them to
///   the peer's forged source IP!
pub(crate) fn spoof_rules_for(scope: FirewallScope, comment: &str) -> Vec<Rule> {
    let with = |base: Vec<String>, extra: &[&str], target: &[&str]| -> Vec<String> {
        let mut spec = base;
        spec.extend(extra.iter().map(|s| (*s).to_string()));
        spec.extend([
            "-m".into(),
            "comment".into(),
            "--comment".into(),
            comment.to_string(),
        ]);
        spec.extend(target.iter().map(|s| (*s).to_string()));
        spec
    };
    let notrack = ["-j", "CT", "--notrack"];
    let mut rules = Vec::new();

    // 1. Outgoing forged packets to peer_real: bypass conntrack.
    if !scope.peer_real.is_unspecified() {
        let out_base = vec![
            "-d".into(),
            scope.peer_real.to_string(),
            "-p".into(),
            scope.send_proto.ip_proto().to_string(),
        ];
        rules.push(Rule {
            table: "raw",
            chain: "OUTPUT",
            spec: with(out_base, &[], &notrack),
        });
    }

    // 2. Incoming forged packets + suppression of kernel auto-answers.
    let mut in_base = Vec::new();
    if let Some(peer_spoof) = scope.peer_spoof_single {
        in_base.extend(["-s".into(), peer_spoof.to_string()]);
    }
    if !scope.local_ip.is_unspecified() {
        in_base.extend(["-d".into(), scope.local_ip.to_string()]);
    }

    let mut out_local = Vec::new();
    if !scope.local_ip.is_unspecified() {
        out_local.extend(["-s".into(), scope.local_ip.to_string()]);
    }
    if let Some(peer_spoof) = scope.peer_spoof_single {
        out_local.extend(["-d".into(), peer_spoof.to_string()]);
    }

    match scope.recv_proto {
        SpoofProto::Tcp | SpoofProto::TcpAck => {
            let port = scope.recv_port.to_string();
            let mut inc = in_base;
            inc.extend(["-p".into(), "tcp".into(), "--dport".into(), port.clone()]);
            let mut out = out_local;
            out.extend(["-p".into(), "tcp".into(), "--sport".into(), port]);

            rules.push(Rule {
                table: "raw",
                chain: "PREROUTING",
                spec: with(inc.clone(), &[], &notrack),
            });
            rules.push(Rule {
                table: "filter",
                chain: "OUTPUT",
                spec: with(out.clone(), &["--tcp-flags", "RST", "RST"], &["-j", "DROP"]),
            });
            rules.push(Rule {
                table: "filter",
                chain: "OUTPUT",
                spec: with(out, &["--tcp-flags", "SYN,ACK", "SYN,ACK"], &["-j", "DROP"]),
            });
            rules.push(Rule {
                table: "filter",
                chain: "INPUT",
                spec: with(inc, &[], &["-j", "ACCEPT"]),
            });
        }
        SpoofProto::Udp => {
            let port = scope.recv_port.to_string();
            let mut inc = in_base;
            inc.extend(["-p".into(), "udp".into(), "--dport".into(), port]);
            rules.push(Rule {
                table: "raw",
                chain: "PREROUTING",
                spec: with(inc.clone(), &[], &notrack),
            });
            rules.push(Rule {
                table: "filter",
                chain: "INPUT",
                spec: with(inc, &[], &["-j", "ACCEPT"]),
            });
        }
        SpoofProto::Icmp => {
            let mut inc = in_base;
            inc.extend(["-p".into(), "icmp".into()]);
            let mut out = out_local;
            out.extend(["-p".into(), "icmp".into()]);
            rules.push(Rule {
                table: "raw",
                chain: "PREROUTING",
                spec: with(inc.clone(), &["--icmp-type", "echo-request"], &notrack),
            });
            rules.push(Rule {
                table: "filter",
                chain: "OUTPUT",
                spec: with(out, &["--icmp-type", "echo-reply"], &["-j", "DROP"]),
            });
            rules.push(Rule {
                table: "filter",
                chain: "INPUT",
                spec: with(inc, &["--icmp-type", "echo-request"], &["-j", "ACCEPT"]),
            });
        }
        SpoofProto::Icmpv6 => {
            let mut inc = in_base;
            inc.extend(["-p".into(), "58".into()]);
            rules.push(Rule {
                table: "raw",
                chain: "PREROUTING",
                spec: with(inc.clone(), &[], &notrack),
            });
            rules.push(Rule {
                table: "filter",
                chain: "INPUT",
                spec: with(inc, &[], &["-j", "ACCEPT"]),
            });
        }
    }
    rules
}

/// Relaxes strict Linux reverse-path filtering (`rp_filter = 1` -> `0`) on
/// `/proc/sys/net/ipv4/conf/*/rp_filter` so incoming packets with forged source IPs are
/// not silently dropped by `fib_validate_source` before reaching the socket.
fn relax_rp_filter() -> Vec<(PathBuf, String)> {
    let mut changed = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc/sys/net/ipv4/conf") else {
        return changed;
    };
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path().join("rp_filter");
        let Ok(cur) = std::fs::read_to_string(&path) else {
            continue;
        };
        let trimmed = cur.trim();
        if (trimmed == "1" || trimmed == "2") && std::fs::write(&path, "0\n").is_ok() {
            changed.push((path, format!("{trimmed}\n")));
        }
    }
    if !changed.is_empty() {
        debug!(
            interfaces = changed.len(),
            "relaxed strict ipv4 rp_filter for spoof"
        );
    }
    changed
}

fn rule_args(action: &str, rule: &Rule) -> Vec<String> {
    let mut args = vec![
        "-w".into(),
        "5".into(),
        "-t".into(),
        rule.table.into(),
        action.into(),
        rule.chain.into(),
    ];
    if action == "-I" {
        args.push("1".into());
    }
    args.extend(rule.spec.iter().cloned());
    args
}

fn run_iptables(args: &[String]) -> io::Result<()> {
    let out = Command::new(IPTABLES)
        .args(args)
        .stdin(Stdio::null())
        .output()?;
    if out.status.success() {
        return Ok(());
    }
    let text = String::from_utf8_lossy(&out.stderr);
    Err(io::Error::other(format!(
        "iptables {}: {}",
        args.join(" "),
        text.trim()
    )))
}

fn remove_stale() {
    for table in TABLES {
        let listing = match Command::new(IPTABLES)
            .args(["-w", "5", "-t", table, "-S"])
            .stdin(Stdio::null())
            .output()
        {
            Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).into_owned(),
            Ok(_) | Err(_) => continue,
        };
        for line in listing.lines() {
            let words = split_words(line);
            if words.first().map(String::as_str) != Some("-A") || words.len() < 2 {
                continue;
            }
            let Some(pid) = words.iter().find_map(|w| {
                w.strip_prefix(MARK)?
                    .strip_prefix(" pid=")?
                    .parse::<u32>()
                    .ok()
            }) else {
                continue;
            };
            if pid == std::process::id() || Path::new(&format!("/proc/{pid}")).exists() {
                continue;
            }
            let mut args = vec![
                "-w".to_string(),
                "5".into(),
                "-t".into(),
                table.into(),
                "-D".into(),
            ];
            args.extend(words.into_iter().skip(1));
            let _ = run_iptables(&args);
        }
    }
}

fn split_words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    let mut any = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' if quoted => {
                if let Some(next) = chars.next() {
                    word.push(next);
                }
            }
            '"' => {
                quoted = !quoted;
                any = true;
            }
            c if c.is_whitespace() && !quoted => {
                if any || !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                    any = false;
                }
            }
            c => word.push(c),
        }
    }
    if any || !word.is_empty() {
        words.push(word);
    }
    words
}

// ---- Low-level socket & BPF helpers ----

fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "spoof supports IPv4 only in this phase",
    )
}

pub(crate) fn need_cap_net_raw(e: io::Error) -> io::Error {
    if e.kind() == io::ErrorKind::PermissionDenied {
        io::Error::new(
            e.kind(),
            format!("spoof needs root or CAP_NET_RAW to open a raw socket: {e}"),
        )
    } else {
        e
    }
}

fn later(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

fn random_u32() -> u32 {
    crate::crypto::random_bytes::<4>().map_or(0x5eed_1e55, u32::from_le_bytes)
}

pub(crate) fn set_buffers(socket: &Socket, buffer: usize) {
    let size = libc::c_int::try_from(buffer).unwrap_or(libc::c_int::MAX);
    for (force, plain) in [
        (libc::SO_RCVBUFFORCE, libc::SO_RCVBUF),
        (libc::SO_SNDBUFFORCE, libc::SO_SNDBUF),
    ] {
        if setsockopt_int(socket, force, size).is_ok() {
            continue;
        }
        let _ = setsockopt_int(socket, plain, size);
    }
}

fn setsockopt_int(socket: &Socket, option: libc::c_int, value: libc::c_int) -> io::Result<()> {
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            (&value as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(crate) fn route_local_ip(peer: SocketAddrV4) -> io::Result<Ipv4Addr> {
    let probe = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    probe.connect(SocketAddr::V4(peer))?;
    let IpAddr::V4(ip) = probe.local_addr()?.ip() else {
        return Err(io::Error::other("a route probe chose a non-IPv4 address"));
    };
    if ip.is_unspecified() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("no route to {peer}"),
        ));
    }
    Ok(ip)
}

fn recv_once(socket: &Socket, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        let received =
            unsafe { libc::recv(socket.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if received >= 0 {
            return Ok(received as usize);
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(error);
    }
}

pub(crate) fn attach_tcp_filter(
    socket: &Socket,
    port: u16,
    peer: Option<Ipv4Addr>,
) -> io::Result<()> {
    let port = u32::from(port);
    let proto = u32::from(packet::IPPROTO_TCP_V4);
    let filter = if let Some(peer) = peer {
        vec![
            instruction(libc::BPF_LD | libc::BPF_B | libc::BPF_ABS, 0, 0, 0),
            instruction(libc::BPF_ALU | libc::BPF_AND | libc::BPF_K, 0, 0, 0xf0),
            instruction(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 0, 7, 0x40),
            instruction(libc::BPF_LDX | libc::BPF_B | libc::BPF_MSH, 0, 0, 0),
            instruction(libc::BPF_LD | libc::BPF_H | libc::BPF_IND, 0, 0, 2),
            instruction(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 0, 4, port),
            instruction(libc::BPF_LD | libc::BPF_B | libc::BPF_ABS, 0, 0, 9),
            instruction(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 0, 2, proto),
            instruction(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, 12),
            instruction(
                libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                1,
                0,
                u32::from_be_bytes(peer.octets()),
            ),
            instruction(libc::BPF_RET | libc::BPF_K, 0, 0, 0),
            instruction(libc::BPF_RET | libc::BPF_K, 0, 0, ACCEPT_WHOLE),
        ]
    } else {
        vec![
            instruction(libc::BPF_LD | libc::BPF_B | libc::BPF_ABS, 0, 0, 0),
            instruction(libc::BPF_ALU | libc::BPF_AND | libc::BPF_K, 0, 0, 0xf0),
            instruction(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 0, 5, 0x40),
            instruction(libc::BPF_LDX | libc::BPF_B | libc::BPF_MSH, 0, 0, 0),
            instruction(libc::BPF_LD | libc::BPF_H | libc::BPF_IND, 0, 0, 2),
            instruction(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 0, 2, port),
            instruction(libc::BPF_LD | libc::BPF_B | libc::BPF_ABS, 0, 0, 9),
            instruction(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 1, 0, proto),
            instruction(libc::BPF_RET | libc::BPF_K, 0, 0, 0),
            instruction(libc::BPF_RET | libc::BPF_K, 0, 0, ACCEPT_WHOLE),
        ]
    };
    attach_bpf(socket, &filter)
}

/// Classic BPF filter for incoming ICMP (proto 1, type 8) or ICMPv6-over-IPv4 (proto 58,
/// type 128) Echo Requests matching `icmp_id` (`0` = accept any id).
pub(crate) fn attach_icmp_filter(
    socket: &Socket,
    proto_kind: SpoofProto,
    icmp_id: u16,
    peer: Option<Ipv4Addr>,
) -> io::Result<()> {
    let ip_proto = u32::from(proto_kind.ip_proto());
    let echo_type = if proto_kind == SpoofProto::Icmp {
        8u32
    } else {
        128u32
    };
    let mut filter = vec![
        // 0: IPv4 check
        instruction(libc::BPF_LD | libc::BPF_B | libc::BPF_ABS, 0, 0, 0),
        instruction(libc::BPF_ALU | libc::BPF_AND | libc::BPF_K, 0, 0, 0xf0),
        instruction(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 1, 0, 0x40),
        instruction(libc::BPF_RET | libc::BPF_K, 0, 0, 0),
        // 4: IP protocol check
        instruction(libc::BPF_LD | libc::BPF_B | libc::BPF_ABS, 0, 0, 9),
        instruction(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 1, 0, ip_proto),
        instruction(libc::BPF_RET | libc::BPF_K, 0, 0, 0),
        // 7: Echo Request type at `ip_hdr_len + 0`
        instruction(libc::BPF_LDX | libc::BPF_B | libc::BPF_MSH, 0, 0, 0),
        instruction(libc::BPF_LD | libc::BPF_B | libc::BPF_IND, 0, 0, 0),
        instruction(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 1, 0, echo_type),
        instruction(libc::BPF_RET | libc::BPF_K, 0, 0, 0),
    ];
    if icmp_id != 0 {
        filter.extend([
            instruction(libc::BPF_LD | libc::BPF_H | libc::BPF_IND, 0, 0, 4),
            instruction(
                libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                1,
                0,
                u32::from(icmp_id),
            ),
            instruction(libc::BPF_RET | libc::BPF_K, 0, 0, 0),
        ]);
    }
    if let Some(peer) = peer {
        filter.extend([
            instruction(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, 12),
            instruction(
                libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                1,
                0,
                u32::from_be_bytes(peer.octets()),
            ),
            instruction(libc::BPF_RET | libc::BPF_K, 0, 0, 0),
        ]);
    }
    filter.push(instruction(libc::BPF_RET | libc::BPF_K, 0, 0, ACCEPT_WHOLE));
    attach_bpf(socket, &filter)
}

fn attach_bpf(socket: &Socket, filter: &[libc::sock_filter]) -> io::Result<()> {
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_ptr().cast_mut(),
    };
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            (&program as *const libc::sock_fprog).cast(),
            std::mem::size_of::<libc::sock_fprog>() as libc::socklen_t,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn instruction(code: u32, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code: code as u16,
        jt,
        jf,
        k,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spoof_firewall_rules_do_not_restrict_incoming_to_peer_real() {
        let rules = spoof_rules_for(
            FirewallScope {
                local_ip: Ipv4Addr::new(192, 0, 2, 10),
                recv_port: 5001,
                peer_real: Ipv4Addr::new(198, 51, 100, 20),
                peer_spoof_single: None,
                send_proto: SpoofProto::Tcp,
                recv_proto: SpoofProto::Icmpv6,
            },
            "wormhole-spoof pid=42",
        );
        let text: Vec<String> = rules
            .iter()
            .map(|r| format!("{} {} {}", r.table, r.chain, r.spec.join(" ")))
            .collect();
        // Outgoing NOTRACK matches peer_real and protocol 6 (no -s local_ip!).
        assert_eq!(
            text[0],
            "raw OUTPUT -d 198.51.100.20 -p 6 -m comment --comment wormhole-spoof pid=42 -j CT --notrack"
        );
        // Incoming ICMPv6-over-IPv4 matches protocol 58 to local_ip without -s peer_real!
        assert_eq!(
            text[1],
            "raw PREROUTING -d 192.0.2.10 -p 58 -m comment --comment wormhole-spoof pid=42 -j CT --notrack"
        );
        assert_eq!(
            text[2],
            "filter INPUT -d 192.0.2.10 -p 58 -m comment --comment wormhole-spoof pid=42 -j ACCEPT"
        );
    }
}
