//! `wormhole spoof-scan`: built-in forged-source IP tester and discovery tool, following
//! `ParsaKSH/spoof-tunnel`'s `spoof tester` (`sender` + `receiver` modes).
//!
//! Run `wormhole spoof-scan recv` on the target server first, then `wormhole spoof-scan
//! send` on the source server with the candidate IPs / ranges / CIDRs. Each probe carries
//! an 18-byte tagged payload (`WHSPv1\0\0` + forged IPv4 + seq + count + fold) so stray
//! internet port-scan noise is ignored and NAT source-rewriting is rejected.

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use super::ip_list::IpPool;
use super::packet::{self, SpoofProto, SPOOF_FRAG_MTU};
use super::spoof::{
    attach_icmp_filter, attach_tcp_filter, need_cap_net_raw, send_raw_packet, set_buffers,
    FirewallScope, SpoofFirewall,
};

const MAGIC: &[u8; 8] = b"WHSPv1\0\0";
const PROBE_LEN: usize = 18;
const IPPROTO_RAW: i32 = 255;

/// Loads an [`IpPool`] from `--sources`: either a path to an existing file or an inline
/// comma/line-separated IP / range / CIDR string.
pub fn load_sources(spec: &str) -> Result<IpPool, String> {
    let path = Path::new(spec);
    if path.is_file() {
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("reading {}: {e}", path.display()))?;
        IpPool::parse_entries([content.as_str()])
    } else {
        IpPool::parse_entries([spec])
    }
}

/// Summary of one tested forged source IP on the receiving side.
#[derive(Debug, Clone, PartialEq)]
pub struct ScanResult {
    pub ip: Ipv4Addr,
    pub received: u32,
    pub sent: u32,
    pub loss_pct: f64,
    pub passed: bool,
}

fn encode_probe(src_ip: Ipv4Addr, seq: u16, count: u16) -> [u8; PROBE_LEN] {
    let mut out = [0u8; PROBE_LEN];
    out[0..8].copy_from_slice(MAGIC);
    out[8..12].copy_from_slice(&src_ip.octets());
    out[12..14].copy_from_slice(&seq.to_be_bytes());
    out[14..16].copy_from_slice(&count.to_be_bytes());
    let tag = fold_tag(&out[..16]);
    out[16..18].copy_from_slice(&tag.to_be_bytes());
    out
}

fn decode_probe(payload: &[u8]) -> Option<(Ipv4Addr, u16, u16)> {
    if payload.len() < PROBE_LEN || &payload[0..8] != MAGIC {
        return None;
    }
    let tag = u16::from_be_bytes([payload[16], payload[17]]);
    if tag != fold_tag(&payload[..16]) {
        return None;
    }
    let ip = Ipv4Addr::new(payload[8], payload[9], payload[10], payload[11]);
    let seq = u16::from_be_bytes([payload[12], payload[13]]);
    let count = u16::from_be_bytes([payload[14], payload[15]]);
    Some((ip, seq, count))
}

fn fold_tag(bytes: &[u8]) -> u16 {
    let mut acc = 0x9e37u16;
    for chunk in bytes.chunks_exact(2) {
        acc = acc.rotate_left(3) ^ u16::from_be_bytes([chunk[0], chunk[1]]);
    }
    acc
}

/// Sends `count` forged probe packets per IP in `sources` to `dst_ip:port` over `proto`.
pub fn run_sender(
    sources: &IpPool,
    dst_ip: Ipv4Addr,
    port: u16,
    src_port: u16,
    proto: SpoofProto,
    count: u16,
    pps: u32,
) -> io::Result<(u64, u64)> {
    let count = count.max(1);
    let send = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::from(IPPROTO_RAW)))
        .map_err(need_cap_net_raw)?;
    set_buffers(&send, 4 * 1024 * 1024);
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
    let _fw = SpoofFirewall::install(FirewallScope {
        local_ip: Ipv4Addr::UNSPECIFIED,
        recv_port: port,
        peer_real: dst_ip,
        peer_spoof_single: None,
        send_proto: proto,
        recv_proto: proto,
    });
    let address = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(dst_ip.octets()),
        },
        sin_zero: [0; 8],
    };
    let fd = send.as_raw_fd();
    let mut l4 = Vec::with_capacity(64);
    let mut frames = Vec::with_capacity(1);
    let mut sent = 0u64;
    let mut errors = 0u64;
    let mut ip_id = 1u16;
    let pace = (pps > 0).then(|| Duration::from_secs_f64(1.0 / f64::from(pps)));
    let mut next_tick = Instant::now();

    for src_ip in sources.iter() {
        for p in 0..count {
            let probe = encode_probe(src_ip, p, count);
            ip_id = ip_id.wrapping_add(1);
            packet::build_spoofed_frames(
                proto,
                src_ip,
                src_port,
                dst_ip,
                port,
                ip_id,
                u32::from(p) + 1,
                0,
                SPOOF_FRAG_MTU,
                &probe,
                &mut l4,
                &mut frames,
            )?;
            let mut ok = true;
            for frame in &frames {
                if send_raw_packet(fd, frame, &address).is_err() {
                    ok = false;
                }
            }
            if ok {
                sent += 1;
            } else {
                errors += 1;
            }
            if let Some(step) = pace {
                next_tick += step;
                let now = Instant::now();
                if next_tick > now {
                    std::thread::sleep(next_tick - now);
                } else {
                    next_tick = now;
                }
            }
        }
    }
    Ok((sent, errors))
}

/// Listens for `timeout` and tallies verified forged probes arriving on `port` over
/// `proto` whose forged source IP belongs to `sources` (when `Some`).
pub fn run_receiver(
    sources: Option<&IpPool>,
    port: u16,
    proto: SpoofProto,
    expected_count: u16,
    max_loss_pct: f64,
    timeout: Duration,
) -> io::Result<Vec<ScanResult>> {
    let expected_count = u32::from(expected_count.max(1));
    let _fw = SpoofFirewall::install(FirewallScope {
        local_ip: Ipv4Addr::UNSPECIFIED,
        recv_port: port,
        peer_real: Ipv4Addr::UNSPECIFIED,
        peer_spoof_single: None,
        send_proto: proto,
        recv_proto: proto,
    });

    let mut counts: BTreeMap<u32, (u32, u32)> = BTreeMap::new();
    let deadline = Instant::now() + timeout;

    if proto == SpoofProto::Udp {
        let udp = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port))?;
        let mut buf = [0u8; 2048];
        while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
            udp.set_read_timeout(Some(rem.min(Duration::from_millis(250))))?;
            match udp.recv_from(&mut buf) {
                Ok((n, from)) => {
                    if let IpAddr::V4(outer_src) = from.ip() {
                        record_probe(&mut counts, sources, outer_src, &buf[..n], expected_count);
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e),
            }
        }
    } else {
        let _reserved = if proto.is_tcp() {
            let r = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
            let _ = r.set_reuse_address(true);
            r.bind(&SockAddr::from(SocketAddr::from((
                Ipv4Addr::UNSPECIFIED,
                port,
            ))))?;
            Some(r)
        } else {
            None
        };
        let raw_proto = libc::c_int::from(proto.ip_proto());
        let raw = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::from(raw_proto)))
            .map_err(need_cap_net_raw)?;
        set_buffers(&raw, 4 * 1024 * 1024);
        if proto.is_tcp() {
            attach_tcp_filter(&raw, port, None)?;
        } else {
            attach_icmp_filter(&raw, proto, port, None)?;
        }
        let tv = libc::timeval {
            tv_sec: 0,
            tv_usec: 250_000,
        };
        unsafe {
            libc::setsockopt(
                raw.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
        let mut buf = vec![0u8; 65_536];
        while Instant::now() < deadline {
            let n = unsafe { libc::recv(raw.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) {
                    continue;
                }
                return Err(err);
            }
            if let Some(parsed) = packet::parse_spoofed_raw(
                proto,
                &buf[..n as usize],
                Ipv4Addr::UNSPECIFIED,
                port,
                false,
            ) {
                record_probe(
                    &mut counts,
                    sources,
                    *parsed.peer.ip(),
                    parsed.payload,
                    expected_count,
                );
            }
        }
    }

    let mut out = Vec::with_capacity(counts.len());
    for (bits, (recv_cnt, sent_cnt)) in counts {
        let ip = Ipv4Addr::from(bits);
        let denom = sent_cnt.max(1);
        let loss_pct = ((f64::from(denom.saturating_sub(recv_cnt))) / f64::from(denom)) * 100.0;
        out.push(ScanResult {
            ip,
            received: recv_cnt,
            sent: denom,
            loss_pct,
            passed: loss_pct <= max_loss_pct + 1e-6,
        });
    }
    Ok(out)
}

fn record_probe(
    counts: &mut BTreeMap<u32, (u32, u32)>,
    sources: Option<&IpPool>,
    outer_src: Ipv4Addr,
    payload: &[u8],
    fallback_count: u32,
) {
    let Some((claimed_ip, _seq, total)) = decode_probe(payload) else {
        return;
    };
    // Ensure a middlebox did not SNAT/masquerade the forged source IP away.
    if claimed_ip != outer_src {
        return;
    }
    if let Some(pool) = sources {
        if !pool.contains(outer_src) {
            return;
        }
    }
    let expected = if total > 0 {
        u32::from(total)
    } else {
        fallback_count
    };
    let entry = counts.entry(u32::from(outer_src)).or_insert((0, expected));
    entry.0 = entry.0.saturating_add(1);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_payload_verifies_and_rejects_nat_rewrite() {
        let ip = Ipv4Addr::new(5, 6, 7, 8);
        let p = encode_probe(ip, 3, 10);
        assert_eq!(decode_probe(&p), Some((ip, 3, 10)));
        let mut counts = BTreeMap::new();
        record_probe(&mut counts, None, Ipv4Addr::new(1, 2, 3, 4), &p, 10);
        assert!(counts.is_empty(), "NAT-rewritten source IP must be ignored");
        record_probe(&mut counts, None, ip, &p, 10);
        assert_eq!(counts.get(&u32::from(ip)), Some(&(1, 10)));
    }
}
