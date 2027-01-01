//! The synthetic IPv4 + TCP framing of a Paqet packet.
//!
//! One sealed KCP packet goes into one TCP segment. There is no TCP handshake, no
//! retransmission and no stream: KCP is the reliable layer. The segment only has to be
//! well-formed enough for the IPv4/TCP checksum, and look like ordinary established TCP
//! data to a middlebox.

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};

use serde::Deserialize;

/// IPv4 header without options.
pub const IPV4_HEADER: usize = 20;
/// TCP header without options.
pub const TCP_HEADER: usize = 20;
/// UDP header.
pub const UDP_HEADER: usize = 8;
/// ICMP / ICMPv6 echo header.
pub const ICMP_HEADER: usize = 8;
/// Maximum single IPv4 packet size sent before IP-level fragmentation on `spoof`
/// (`DF = 0` + 8-byte-aligned fragments above this, since ICMP `Frag Needed` goes to the
/// forged `spoof_ip` rather than back to the sender).
pub const SPOOF_FRAG_MTU: usize = 1480;
/// The most a TCP segment can carry.
pub const MAX_PAYLOAD: usize = (u16::MAX as usize) - TCP_HEADER;

pub const IPPROTO_ICMP_V4: u8 = 1;
pub const IPPROTO_TCP_V4: u8 = 6;
pub const IPPROTO_UDP_V4: u8 = 17;
pub const IPPROTO_ICMP_V6: u8 = 58;

const IPPROTO_TCP: u8 = IPPROTO_TCP_V4;
const ICMP_ECHO_REQUEST: u8 = 8;
const ICMPV6_ECHO_REQUEST: u8 = 128;

/// Carrier protocol used for forged IPv4 packets in `transport = "spoof"`, following
/// `ParsaKSH/spoof-tunnel` (supports asymmetric send/receive protocols too).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SpoofProto {
    /// Synthetic IPv4 + TCP `SYN` (`0x02`) with payload: passes stateful firewalls that
    /// drop unestablished `ACK|PSH` on unidirectional forged 4-tuples.
    #[default]
    #[serde(alias = "tcp-syn", alias = "syn")]
    Tcp,
    /// Legacy synthetic IPv4 + TCP `ACK|PSH` (`0x18`).
    #[serde(alias = "psh-ack", alias = "ack")]
    TcpAck,
    /// Forged IPv4 + UDP datagram; received on an ordinary bound UDP socket.
    Udp,
    /// Forged IPv4 + ICMP Echo Request (protocol 1, type 8).
    Icmp,
    /// Forged IPv4 carrying ICMPv6 Echo Request (protocol 58, type 128) — passes IPv4
    /// firewalls that forget to filter IP protocol 58.
    Icmpv6,
}

impl SpoofProto {
    pub fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::TcpAck => "tcp-ack",
            Self::Udp => "udp",
            Self::Icmp => "icmp",
            Self::Icmpv6 => "icmpv6",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "tcp" | "tcp-syn" | "syn" => Some(Self::Tcp),
            "tcp-ack" | "psh-ack" | "ack" => Some(Self::TcpAck),
            "udp" => Some(Self::Udp),
            "icmp" => Some(Self::Icmp),
            "icmpv6" => Some(Self::Icmpv6),
            _ => None,
        }
    }

    pub fn ip_proto(self) -> u8 {
        match self {
            Self::Tcp | Self::TcpAck => IPPROTO_TCP_V4,
            Self::Udp => IPPROTO_UDP_V4,
            Self::Icmp => IPPROTO_ICMP_V4,
            Self::Icmpv6 => IPPROTO_ICMP_V6,
        }
    }

    pub fn is_tcp(self) -> bool {
        matches!(self, Self::Tcp | Self::TcpAck)
    }
}
const FLAG_FIN: u8 = 0x01;
const FLAG_SYN: u8 = 0x02;
const FLAG_RST: u8 = 0x04;
const FLAG_ACK: u8 = 0x10;
const FLAG_PSH: u8 = 0x08;
const WINDOW: u16 = u16::MAX;

/// A segment received for the local TCP port.
pub struct Incoming<'a> {
    pub payload: &'a [u8],
    pub peer: SocketAddrV4,
    /// The segment's sequence number: the reply's acknowledgment is this plus the
    /// payload length, as a real TCP endpoint's would be.
    pub sequence: u32,
    /// The address it was sent to: the source of the replies to it (for a listener on
    /// every address, the one the peer dialed).
    pub local: Ipv4Addr,
}

/// Builds a TCP segment (header and `payload`) for `source` -> `destination`.
///
/// The IP header is added by the kernel for an IPv4 raw socket, so this writes only the
/// TCP header and payload. The sequence and acknowledgment numbers are arbitrary but
/// monotonic per sender; the checksum covers the TCP pseudo-header with both addresses.
pub fn build_tcp_segment(
    source: SocketAddrV4,
    destination: SocketAddrV4,
    sequence: u32,
    acknowledgment: u32,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> io::Result<()> {
    let length = TCP_HEADER + payload.len();
    u16::try_from(length).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "paqet payload does not fit in a TCP segment",
        )
    })?;
    out.clear();
    out.reserve(length);
    out.extend_from_slice(&source.port().to_be_bytes());
    out.extend_from_slice(&destination.port().to_be_bytes());
    out.extend_from_slice(&sequence.to_be_bytes());
    out.extend_from_slice(&acknowledgment.to_be_bytes());
    out.push(5 << 4);
    out.push(FLAG_ACK | FLAG_PSH);
    out.extend_from_slice(&WINDOW.to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(payload);
    let checksum = tcp_checksum(*source.ip(), *destination.ip(), out);
    out[16..18].copy_from_slice(&checksum.to_be_bytes());
    Ok(())
}

/// Builds a COMPLETE IPv4 packet (header + TCP segment) with a FORGED source address,
/// for an `IP_HDRINCL` raw socket (`transport = "spoof"`). `source_ip` is the forged
/// address written into both the IPv4 header and the TCP pseudo-header; `dest_ip` is the
/// peer's real address the packet is routed to. `ip_id` varies the IPv4 identification.
///
/// Unlike [`build_tcp_segment`] (where the kernel writes the IPv4 header), the whole
/// header is ours, so both the IPv4 header checksum and the TCP checksum are computed
/// here. The builder and both checksums are verified against reference values in the
/// tests.
#[allow(clippy::too_many_arguments)]
pub fn build_spoofed_ipv4_tcp(
    source_ip: Ipv4Addr,
    source_port: u16,
    dest_ip: Ipv4Addr,
    dest_port: u16,
    ip_id: u16,
    sequence: u32,
    acknowledgment: u32,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> io::Result<()> {
    let total = IPV4_HEADER + TCP_HEADER + payload.len();
    u16::try_from(total).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "spoof packet does not fit in an IPv4 datagram",
        )
    })?;
    out.clear();
    out.reserve(total);
    // IPv4 header (no options).
    out.push(0x45); // version 4, IHL 5 words
    out.push(0); // DSCP/ECN
    out.extend_from_slice(&(total as u16).to_be_bytes());
    out.extend_from_slice(&ip_id.to_be_bytes());
    out.extend_from_slice(&0x4000u16.to_be_bytes()); // DF, fragment offset 0
    out.push(64); // TTL
    out.push(IPPROTO_TCP);
    out.extend_from_slice(&[0, 0]); // header checksum placeholder
    out.extend_from_slice(&source_ip.octets());
    out.extend_from_slice(&dest_ip.octets());
    let ip_checksum = !checksum16(sum_bytes(&out[..IPV4_HEADER]));
    out[10..12].copy_from_slice(&ip_checksum.to_be_bytes());
    // TCP header + payload. The pseudo-header checksum uses the forged source, which is
    // what the peer verifies against.
    let tcp = out.len();
    out.extend_from_slice(&source_port.to_be_bytes());
    out.extend_from_slice(&dest_port.to_be_bytes());
    out.extend_from_slice(&sequence.to_be_bytes());
    out.extend_from_slice(&acknowledgment.to_be_bytes());
    out.push(5 << 4);
    out.push(FLAG_ACK | FLAG_PSH);
    out.extend_from_slice(&WINDOW.to_be_bytes());
    out.extend_from_slice(&[0, 0]); // TCP checksum placeholder
    out.extend_from_slice(&[0, 0]); // urgent pointer
    out.extend_from_slice(payload);
    let checksum = tcp_checksum(source_ip, dest_ip, &out[tcp..]);
    out[tcp + 16..tcp + 18].copy_from_slice(&checksum.to_be_bytes());
    Ok(())
}

/// Builds one or more IPv4 datagrams (fragmenting at `mtu` on 8-byte boundaries when
/// needed, with `DF = 0`) carrying `payload` encapsulated in `proto` (`tcp` SYN,
/// `tcp-ack`, `udp`, `icmp`, or `icmpv6`-over-IPv4).
#[allow(clippy::too_many_arguments)]
pub fn build_spoofed_frames(
    proto: SpoofProto,
    source_ip: Ipv4Addr,
    source_port: u16,
    dest_ip: Ipv4Addr,
    dest_port: u16,
    ip_id: u16,
    sequence: u32,
    acknowledgment: u32,
    mtu: usize,
    payload: &[u8],
    l4_scratch: &mut Vec<u8>,
    frames_out: &mut Vec<Vec<u8>>,
) -> io::Result<()> {
    build_spoof_l4(
        proto,
        source_ip,
        source_port,
        dest_ip,
        dest_port,
        sequence,
        acknowledgment,
        payload,
        l4_scratch,
    )?;
    frames_out.clear();
    let mtu = mtu.clamp(576, u16::MAX as usize);
    let ip_proto = proto.ip_proto();
    if IPV4_HEADER + l4_scratch.len() <= mtu {
        let mut pkt = Vec::with_capacity(IPV4_HEADER + l4_scratch.len());
        write_ipv4_header(
            &mut pkt,
            source_ip,
            dest_ip,
            ip_id,
            0,
            false,
            ip_proto,
            l4_scratch.len(),
        );
        pkt.extend_from_slice(l4_scratch);
        frames_out.push(pkt);
        return Ok(());
    }
    let max_chunk = ((mtu - IPV4_HEADER) / 8) * 8;
    let mut offset = 0usize;
    while offset < l4_scratch.len() {
        let end = (offset + max_chunk).min(l4_scratch.len());
        let more = end < l4_scratch.len();
        let chunk = &l4_scratch[offset..end];
        let mut pkt = Vec::with_capacity(IPV4_HEADER + chunk.len());
        write_ipv4_header(
            &mut pkt,
            source_ip,
            dest_ip,
            ip_id,
            offset as u16,
            more,
            ip_proto,
            chunk.len(),
        );
        pkt.extend_from_slice(chunk);
        frames_out.push(pkt);
        offset = end;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_spoof_l4(
    proto: SpoofProto,
    source_ip: Ipv4Addr,
    source_port: u16,
    dest_ip: Ipv4Addr,
    dest_port: u16,
    sequence: u32,
    acknowledgment: u32,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> io::Result<()> {
    out.clear();
    match proto {
        SpoofProto::Tcp | SpoofProto::TcpAck => {
            let len = TCP_HEADER + payload.len();
            if IPV4_HEADER + len > u16::MAX as usize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "spoof TCP payload does not fit in an IPv4 datagram",
                ));
            }
            out.reserve(len);
            out.extend_from_slice(&source_port.to_be_bytes());
            out.extend_from_slice(&dest_port.to_be_bytes());
            out.extend_from_slice(&sequence.to_be_bytes());
            let (ack, flags) = if proto == SpoofProto::Tcp {
                (0u32, FLAG_SYN)
            } else {
                (acknowledgment, FLAG_ACK | FLAG_PSH)
            };
            out.extend_from_slice(&ack.to_be_bytes());
            out.push(5 << 4);
            out.push(flags);
            out.extend_from_slice(&WINDOW.to_be_bytes());
            out.extend_from_slice(&[0, 0]);
            out.extend_from_slice(&[0, 0]);
            out.extend_from_slice(payload);
            let csum = tcp_checksum(source_ip, dest_ip, out);
            out[16..18].copy_from_slice(&csum.to_be_bytes());
        }
        SpoofProto::Udp => {
            let len = UDP_HEADER + payload.len();
            if IPV4_HEADER + len > u16::MAX as usize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "spoof UDP payload does not fit in an IPv4 datagram",
                ));
            }
            out.reserve(len);
            out.extend_from_slice(&source_port.to_be_bytes());
            out.extend_from_slice(&dest_port.to_be_bytes());
            out.extend_from_slice(&(len as u16).to_be_bytes());
            out.extend_from_slice(&[0, 0]);
            out.extend_from_slice(payload);
            let mut csum = !checksum16(pseudo_sum_proto(source_ip, dest_ip, IPPROTO_UDP_V4, out));
            if csum == 0 {
                csum = u16::MAX;
            }
            out[6..8].copy_from_slice(&csum.to_be_bytes());
        }
        SpoofProto::Icmp | SpoofProto::Icmpv6 => {
            let len = ICMP_HEADER + payload.len();
            if IPV4_HEADER + len > u16::MAX as usize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "spoof ICMP payload does not fit in an IPv4 datagram",
                ));
            }
            out.reserve(len);
            let echo_type = if proto == SpoofProto::Icmp {
                ICMP_ECHO_REQUEST
            } else {
                ICMPV6_ECHO_REQUEST
            };
            out.push(echo_type);
            out.push(0);
            out.extend_from_slice(&[0, 0]);
            out.extend_from_slice(&dest_port.to_be_bytes());
            out.extend_from_slice(&(sequence as u16).to_be_bytes());
            out.extend_from_slice(payload);
            let csum = !checksum16(sum_bytes(out));
            out[2..4].copy_from_slice(&csum.to_be_bytes());
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn write_ipv4_header(
    out: &mut Vec<u8>,
    source_ip: Ipv4Addr,
    dest_ip: Ipv4Addr,
    ip_id: u16,
    frag_offset_bytes: u16,
    more_fragments: bool,
    protocol: u8,
    body_len: usize,
) {
    let total = (IPV4_HEADER + body_len) as u16;
    let mut flags_offset = frag_offset_bytes / 8;
    if more_fragments {
        flags_offset |= 0x2000;
    }
    out.push(0x45);
    out.push(0);
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(&ip_id.to_be_bytes());
    out.extend_from_slice(&flags_offset.to_be_bytes());
    out.push(64);
    out.push(protocol);
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&source_ip.octets());
    out.extend_from_slice(&dest_ip.octets());
    let ip_csum = !checksum16(sum_bytes(&out[..IPV4_HEADER]));
    out[10..12].copy_from_slice(&ip_csum.to_be_bytes());
}

/// Parses an incoming raw IPv4 packet for `transport = "spoof"`:
/// - `Tcp` / `TcpAck`: accepts BOTH `SYN` and `ACK` data segments (rejecting `RST`/`FIN`),
/// - `Icmp`: accepts IPv4 protocol 1 Echo Request (type 8) whose echo identifier is
///   `local_port` (or any identifier when `local_port == 0`),
/// - `Icmpv6`: accepts IPv4 protocol 58 Echo Request (type 128) whose echo identifier is
///   `local_port` (or any identifier when `local_port == 0`).
pub fn parse_spoofed_raw<'a>(
    proto: SpoofProto,
    packet: &'a [u8],
    local_ip: Ipv4Addr,
    local_port: u16,
    allow_empty: bool,
) -> Option<Incoming<'a>> {
    if packet.len() < IPV4_HEADER + 8 || packet[0] >> 4 != 4 {
        return None;
    }
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    if header_len < IPV4_HEADER || packet.len() < header_len + 8 {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len < header_len + 8 || total_len > packet.len() {
        return None;
    }
    let fragment = u16::from_be_bytes([packet[6], packet[7]]);
    if fragment & 0x3fff != 0 {
        return None;
    }
    if packet[9] != proto.ip_proto() {
        return None;
    }
    let source_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let destination_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let to_us = if local_ip.is_unspecified() {
        !(destination_ip.is_unspecified()
            || destination_ip.is_multicast()
            || destination_ip.is_broadcast())
    } else {
        destination_ip == local_ip
    };
    if !to_us || source_ip.is_unspecified() || source_ip.is_multicast() || source_ip.is_broadcast()
    {
        return None;
    }
    let body = &packet[header_len..total_len];
    match proto {
        SpoofProto::Tcp | SpoofProto::TcpAck => {
            if body.len() < TCP_HEADER {
                return None;
            }
            let source_port = u16::from_be_bytes([body[0], body[1]]);
            let destination_port = u16::from_be_bytes([body[2], body[3]]);
            if source_port == 0 || (local_port != 0 && destination_port != local_port) {
                return None;
            }
            let data_offset = usize::from(body[12] >> 4) * 4;
            if data_offset < TCP_HEADER || data_offset > body.len() {
                return None;
            }
            let flags = body[13];
            if flags & (FLAG_RST | FLAG_FIN) != 0 || flags & (FLAG_SYN | FLAG_ACK) == 0 {
                return None;
            }
            if !tcp_checksum_valid(source_ip, destination_ip, body) {
                return None;
            }
            let payload = &body[data_offset..];
            if !allow_empty && payload.is_empty() {
                return None;
            }
            Some(Incoming {
                payload,
                peer: SocketAddrV4::new(source_ip, source_port),
                sequence: u32::from_be_bytes([body[4], body[5], body[6], body[7]]),
                local: destination_ip,
            })
        }
        SpoofProto::Icmp | SpoofProto::Icmpv6 => {
            if body.len() < ICMP_HEADER {
                return None;
            }
            let want_type = if proto == SpoofProto::Icmp {
                ICMP_ECHO_REQUEST
            } else {
                ICMPV6_ECHO_REQUEST
            };
            if body[0] != want_type || body[1] != 0 {
                return None;
            }
            let id = u16::from_be_bytes([body[4], body[5]]);
            if local_port != 0 && id != local_port {
                return None;
            }
            if checksum16(sum_bytes(body)) != u16::MAX {
                return None;
            }
            let seq = u16::from_be_bytes([body[6], body[7]]);
            let payload = &body[ICMP_HEADER..];
            if !allow_empty && payload.is_empty() {
                return None;
            }
            Some(Incoming {
                payload,
                peer: SocketAddrV4::new(source_ip, id),
                sequence: u32::from(seq),
                local: destination_ip,
            })
        }
        SpoofProto::Udp => {
            if body.len() < UDP_HEADER {
                return None;
            }
            let source_port = u16::from_be_bytes([body[0], body[1]]);
            let destination_port = u16::from_be_bytes([body[2], body[3]]);
            if source_port == 0 || (local_port != 0 && destination_port != local_port) {
                return None;
            }
            let payload = &body[UDP_HEADER..];
            if !allow_empty && payload.is_empty() {
                return None;
            }
            Some(Incoming {
                payload,
                peer: SocketAddrV4::new(source_ip, source_port),
                sequence: 0,
                local: destination_ip,
            })
        }
    }
}

/// One's-complement 16-bit sum of `bytes` (for the IPv4 header checksum).
fn sum_bytes(bytes: &[u8]) -> u32 {
    let mut sum = 0u32;
    add_words(&mut sum, bytes);
    sum
}

/// Parses a received IPv4 packet and returns the TCP payload and where it came from.
///
/// Raw IPv4 sockets receive the IP header as well as the segment. Packets for another
/// address (`local_ip`, or any unicast one when it is `0.0.0.0`) or port, fragments (the
/// kernel reassembles before a raw socket sees them), non-data segments and segments with
/// a bad checksum are rejected. A rejected packet never reaches the AEAD or KCP.
pub fn parse_ipv4_tcp(packet: &[u8], local_ip: Ipv4Addr, local_port: u16) -> Option<Incoming<'_>> {
    if packet.len() < IPV4_HEADER + TCP_HEADER || packet[0] >> 4 != 4 {
        return None;
    }
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    if header_len < IPV4_HEADER || packet.len() < header_len + TCP_HEADER {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len < header_len + TCP_HEADER || total_len > packet.len() {
        return None;
    }
    // Only unfragmented packets: raw sockets get reassembled datagrams, but an MF bit
    // here would mean a fragment was delivered on its own.
    let fragment = u16::from_be_bytes([packet[6], packet[7]]);
    if fragment & 0x3fff != 0 {
        return None;
    }
    if packet[9] != IPPROTO_TCP {
        return None;
    }
    let source_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let destination_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let to_us = if local_ip.is_unspecified() {
        !(destination_ip.is_unspecified()
            || destination_ip.is_multicast()
            || destination_ip.is_broadcast())
    } else {
        destination_ip == local_ip
    };
    if !to_us || source_ip.is_unspecified() || source_ip.is_multicast() || source_ip.is_broadcast()
    {
        return None;
    }
    let tcp = &packet[header_len..total_len];
    let source_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let destination_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    if source_port == 0 || destination_port != local_port {
        return None;
    }
    let data_offset = usize::from(tcp[12] >> 4) * 4;
    if data_offset < TCP_HEADER || data_offset > tcp.len() {
        return None;
    }
    let flags = tcp[13];
    if flags & (FLAG_SYN | FLAG_RST | FLAG_FIN) != 0 || flags & FLAG_ACK == 0 {
        return None;
    }
    if !tcp_checksum_valid(source_ip, destination_ip, tcp) {
        return None;
    }
    let payload = &tcp[data_offset..];
    if payload.is_empty() {
        return None;
    }
    Some(Incoming {
        payload,
        peer: SocketAddrV4::new(source_ip, source_port),
        sequence: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        local: destination_ip,
    })
}

/// The TCP checksum for `source` -> `destination` with the segment's checksum field
/// zeroed.
fn tcp_checksum(source: Ipv4Addr, destination: Ipv4Addr, tcp: &[u8]) -> u16 {
    !checksum16(pseudo_sum(source, destination, tcp))
}

/// Whether a received TCP segment's checksum is correct.
fn tcp_checksum_valid(source: Ipv4Addr, destination: Ipv4Addr, tcp: &[u8]) -> bool {
    checksum16(pseudo_sum(source, destination, tcp)) == u16::MAX
}

/// The one's-complement sum of the TCP pseudo-header and `tcp`.
fn pseudo_sum(source: Ipv4Addr, destination: Ipv4Addr, tcp: &[u8]) -> u32 {
    pseudo_sum_proto(source, destination, IPPROTO_TCP, tcp)
}

fn pseudo_sum_proto(source: Ipv4Addr, destination: Ipv4Addr, proto: u8, l4: &[u8]) -> u32 {
    let mut sum = 0u32;
    add_words(&mut sum, &source.octets());
    add_words(&mut sum, &destination.octets());
    sum += u32::from(proto);
    sum += l4.len() as u32;
    add_words(&mut sum, l4);
    sum
}

fn add_words(sum: &mut u32, bytes: &[u8]) {
    let mut words = bytes.chunks_exact(2);
    for word in &mut words {
        *sum += u32::from(u16::from_be_bytes([word[0], word[1]]));
    }
    if let [last] = words.remainder() {
        *sum += u32::from(*last) << 8;
    }
}

fn checksum16(mut sum: u32) -> u16 {
    while sum > u32::from(u16::MAX) {
        sum = (sum & u32::from(u16::MAX)) + (sum >> 16);
    }
    sum as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source() -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 40_000)
    }

    fn destination() -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 20), 3_080)
    }

    fn segment(payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        build_tcp_segment(source(), destination(), 7, 9, payload, &mut out).unwrap();
        out
    }

    /// An IPv4 packet around `tcp`, with no options.
    fn ipv4(tcp: &[u8]) -> Vec<u8> {
        let mut packet = vec![0u8; IPV4_HEADER];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(IPV4_HEADER as u16 + tcp.len() as u16).to_be_bytes());
        packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
        packet[8] = 64;
        packet[9] = IPPROTO_TCP;
        packet[12..16].copy_from_slice(&source().ip().octets());
        packet[16..20].copy_from_slice(&destination().ip().octets());
        packet.extend_from_slice(tcp);
        packet
    }

    #[test]
    fn builds_a_valid_segment() {
        let tcp = segment(b"hello");
        assert_eq!(tcp.len(), TCP_HEADER + 5);
        assert_eq!(&tcp[0..2], &source().port().to_be_bytes());
        assert_eq!(&tcp[2..4], &destination().port().to_be_bytes());
        assert_eq!(&tcp[4..8], &7u32.to_be_bytes());
        assert_eq!(&tcp[8..12], &9u32.to_be_bytes());
        assert_eq!(tcp[12], 5 << 4);
        assert_eq!(tcp[13], FLAG_ACK | FLAG_PSH);
        assert_eq!(&tcp[14..16], &WINDOW.to_be_bytes());
        assert_eq!(&tcp[18..20], &[0, 0]);
        assert!(tcp_checksum_valid(
            *source().ip(),
            *destination().ip(),
            &tcp
        ));
        assert_eq!(&tcp[TCP_HEADER..], b"hello");
    }

    #[test]
    fn parses_a_built_segment() {
        let tcp = segment(b"a packet");
        let packet = ipv4(&tcp);
        let incoming = parse_ipv4_tcp(&packet, *destination().ip(), destination().port()).unwrap();
        assert_eq!(incoming.payload, b"a packet");
        assert_eq!(incoming.peer, source());
        assert_eq!(
            incoming.sequence, 7,
            "the sequence number it was built with"
        );
    }

    #[test]
    fn parses_ip_options() {
        let tcp = segment(b"optioned");
        let mut packet = vec![0u8; 24];
        packet[0] = 0x46; // 24-byte IPv4 header
        packet[2..4].copy_from_slice(&(24u16 + tcp.len() as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = IPPROTO_TCP;
        packet[12..16].copy_from_slice(&source().ip().octets());
        packet[16..20].copy_from_slice(&destination().ip().octets());
        packet[20..24].copy_from_slice(&[1, 1, 1, 1]); // NOP padding
        packet.extend_from_slice(&tcp);
        let incoming = parse_ipv4_tcp(&packet, *destination().ip(), destination().port()).unwrap();
        assert_eq!(incoming.payload, b"optioned");
    }

    #[test]
    fn endian_and_odd_lengths_round_trip() {
        for len in 0..=64usize {
            let payload: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let tcp = segment(&payload);
            assert!(tcp_checksum_valid(
                *source().ip(),
                *destination().ip(),
                &tcp
            ));
            let packet = ipv4(&tcp);
            let incoming = parse_ipv4_tcp(&packet, *destination().ip(), destination().port());
            if len == 0 {
                assert!(incoming.is_none());
            } else {
                assert_eq!(incoming.unwrap().payload, &payload[..]);
            }
        }
    }

    fn fix_checksum(packet: &mut [u8]) {
        packet[IPV4_HEADER + 16..IPV4_HEADER + 18].fill(0);
        let checksum = !checksum16(pseudo_sum(
            *source().ip(),
            *destination().ip(),
            &packet[IPV4_HEADER..],
        ));
        packet[IPV4_HEADER + 16..IPV4_HEADER + 18].copy_from_slice(&checksum.to_be_bytes());
    }

    #[test]
    fn a_changed_byte_is_rejected() {
        let mut packet = ipv4(&segment(b"authenticated later"));
        let last = packet.len() - 1;
        packet[last] ^= 0x01;
        assert!(parse_ipv4_tcp(&packet, *destination().ip(), destination().port()).is_none());
    }

    #[test]
    fn wrong_address_or_port_is_rejected() {
        let tcp = segment(b"data");
        let packet = ipv4(&tcp);
        assert!(
            parse_ipv4_tcp(&packet, Ipv4Addr::new(203, 0, 113, 1), destination().port()).is_none()
        );
        assert!(parse_ipv4_tcp(&packet, *destination().ip(), destination().port() + 1).is_none());
    }

    #[test]
    fn a_listener_on_every_address_takes_any_unicast_one_and_says_which() {
        let packet = ipv4(&segment(b"data"));
        let incoming =
            parse_ipv4_tcp(&packet, Ipv4Addr::UNSPECIFIED, destination().port()).unwrap();
        assert_eq!(incoming.local, *destination().ip());
        assert!(parse_ipv4_tcp(&packet, Ipv4Addr::UNSPECIFIED, destination().port() + 1).is_none());
        let mut broadcast = packet.clone();
        broadcast[16..20].copy_from_slice(&[255, 255, 255, 255]);
        assert!(parse_ipv4_tcp(&broadcast, Ipv4Addr::UNSPECIFIED, destination().port()).is_none());
    }

    #[test]
    fn non_data_segments_are_rejected() {
        let tcp = segment(b"data");
        let packet = ipv4(&tcp);
        for flag in [FLAG_SYN, FLAG_FIN, FLAG_RST] {
            let mut changed = packet.clone();
            changed[IPV4_HEADER + 13] |= flag;
            // The checksum must be corrected for the packet to be rejected on its flags,
            // not on its checksum.
            fix_checksum(&mut changed);
            assert!(
                parse_ipv4_tcp(&changed, *destination().ip(), destination().port()).is_none(),
                "flag {flag:#x}"
            );
        }
        // No ACK: a stray SYN-like segment, never data.
        let mut no_ack = packet;
        no_ack[IPV4_HEADER + 13] = FLAG_PSH;
        fix_checksum(&mut no_ack);
        assert!(parse_ipv4_tcp(&no_ack, *destination().ip(), destination().port()).is_none());
    }

    #[test]
    fn fragments_are_rejected() {
        let tcp = segment(b"data");
        let mut packet = ipv4(&tcp);
        packet[6..8].copy_from_slice(&0x2000u16.to_be_bytes()); // MF
        assert!(parse_ipv4_tcp(&packet, *destination().ip(), destination().port()).is_none());
        packet[6..8].copy_from_slice(&0x0001u16.to_be_bytes()); // offset 1
        assert!(parse_ipv4_tcp(&packet, *destination().ip(), destination().port()).is_none());
    }

    #[test]
    fn truncated_or_empty_packets_are_rejected() {
        let tcp = segment(b"data");
        let packet = ipv4(&tcp);
        for len in 0..packet.len() {
            assert!(
                parse_ipv4_tcp(&packet[..len], *destination().ip(), destination().port()).is_none(),
                "length {len}"
            );
        }
        let empty = segment(b"");
        let packet = ipv4(&empty);
        assert!(parse_ipv4_tcp(&packet, *destination().ip(), destination().port()).is_none());
    }

    #[test]
    fn a_bad_data_offset_is_rejected() {
        let tcp = segment(b"data");
        let mut packet = ipv4(&tcp);
        packet[IPV4_HEADER + 12] = 4 << 4;
        assert!(parse_ipv4_tcp(&packet, *destination().ip(), destination().port()).is_none());
        packet[IPV4_HEADER + 12] = 15 << 4;
        assert!(parse_ipv4_tcp(&packet, *destination().ip(), destination().port()).is_none());
    }

    #[test]
    fn an_oversized_segment_is_refused() {
        let payload = vec![0u8; MAX_PAYLOAD + 1];
        let mut out = Vec::new();
        assert!(build_tcp_segment(source(), destination(), 0, 0, &payload, &mut out).is_err());
        let payload = vec![0u8; MAX_PAYLOAD];
        assert!(build_tcp_segment(source(), destination(), 0, 0, &payload, &mut out).is_ok());
        assert_eq!(out.len(), u16::MAX as usize);
    }

    /// Whether a built IPv4 header's own checksum verifies (the fold over it is all ones).
    fn ipv4_checksum_ok(header: &[u8]) -> bool {
        checksum16(sum_bytes(header)) == u16::MAX
    }

    #[test]
    fn builds_a_valid_spoofed_packet() {
        let spoof = Ipv4Addr::new(5, 6, 7, 8); // forged source
        let real = Ipv4Addr::new(198, 51, 100, 20); // peer's real address
        for (payload, id, seq, ack) in [
            (&b""[..], 0u16, 1u32, 0u32),
            (&b"x"[..], 1, 2, 3),
            (&b"hello spoof"[..], 0xabcd, 0xdead_beef, 5),
            (&vec![0x5a; 1380][..], 0xffff, u32::MAX, u32::MAX),
        ] {
            let mut pkt = Vec::new();
            build_spoofed_ipv4_tcp(spoof, 443, real, 8090, id, seq, ack, payload, &mut pkt)
                .unwrap();
            // The forged source and real destination are in the IPv4 header.
            assert_eq!(&pkt[12..16], &spoof.octets());
            assert_eq!(&pkt[16..20], &real.octets());
            // Total-length field matches, both checksums verify.
            assert_eq!(u16::from_be_bytes([pkt[2], pkt[3]]) as usize, pkt.len());
            assert!(ipv4_checksum_ok(&pkt[..IPV4_HEADER]));
            let tcp = &pkt[IPV4_HEADER..];
            assert!(tcp_checksum_valid(spoof, real, tcp));
            // The payload round-trips, and (when non-empty) the parser accepts it as
            // coming from the forged source, addressed to the peer.
            assert_eq!(&tcp[TCP_HEADER..], payload);
            if !payload.is_empty() {
                let parsed = parse_ipv4_tcp(&pkt, real, 8090).unwrap();
                assert_eq!(parsed.payload, payload);
                assert_eq!(*parsed.peer.ip(), spoof);
                assert_eq!(parsed.peer.port(), 443);
            }
        }
    }

    #[test]
    fn an_oversized_spoofed_packet_is_refused() {
        let ip = Ipv4Addr::new(1, 2, 3, 4);
        let payload = vec![0u8; MAX_PAYLOAD];
        let mut out = Vec::new();
        assert!(build_spoofed_ipv4_tcp(ip, 1, ip, 2, 0, 0, 0, &payload, &mut out).is_err());
    }

    #[test]
    fn spoofed_frames_round_trip_across_all_protocols_and_fragmentation() {
        let spoof = Ipv4Addr::new(5, 6, 7, 8);
        let real = Ipv4Addr::new(198, 51, 100, 20);
        let mut l4 = Vec::new();
        let mut frames = Vec::new();
        for proto in [
            SpoofProto::Tcp,
            SpoofProto::TcpAck,
            SpoofProto::Udp,
            SpoofProto::Icmp,
            SpoofProto::Icmpv6,
        ] {
            build_spoofed_frames(
                proto,
                spoof,
                443,
                real,
                8090,
                0x1234,
                99,
                77,
                SPOOF_FRAG_MTU,
                b"spoof-v3-payload",
                &mut l4,
                &mut frames,
            )
            .unwrap();
            assert_eq!(frames.len(), 1);
            let pkt = &frames[0];
            assert!(ipv4_checksum_ok(&pkt[..IPV4_HEADER]));
            // DF bit must NOT be set on spoofed frames.
            assert_eq!(u16::from_be_bytes([pkt[6], pkt[7]]) & 0x4000, 0);
            let parsed = parse_spoofed_raw(proto, pkt, real, 8090, false).unwrap();
            assert_eq!(parsed.payload, b"spoof-v3-payload");
            assert_eq!(*parsed.peer.ip(), spoof);
        }

        // Large payload fragments cleanly on 8-byte boundaries with MF set on early pieces.
        let big = vec![0xab; 2600];
        build_spoofed_frames(
            SpoofProto::Tcp,
            spoof,
            443,
            real,
            8090,
            0x7788,
            1,
            0,
            1000,
            &big,
            &mut l4,
            &mut frames,
        )
        .unwrap();
        assert!(frames.len() >= 3);
        let mut reassembled = Vec::new();
        for (i, frag) in frames.iter().enumerate() {
            assert!(ipv4_checksum_ok(&frag[..IPV4_HEADER]));
            let fo = u16::from_be_bytes([frag[6], frag[7]]);
            let mf = (fo & 0x2000) != 0;
            assert_eq!(mf, i + 1 < frames.len());
            assert_eq!((fo & 0x1fff) as usize * 8, reassembled.len());
            reassembled.extend_from_slice(&frag[IPV4_HEADER..]);
        }
        let mut whole = Vec::with_capacity(IPV4_HEADER + reassembled.len());
        write_ipv4_header(
            &mut whole,
            spoof,
            real,
            0x7788,
            0,
            false,
            IPPROTO_TCP_V4,
            reassembled.len(),
        );
        whole.extend_from_slice(&reassembled);
        let parsed = parse_spoofed_raw(SpoofProto::Tcp, &whole, real, 8090, false).unwrap();
        assert_eq!(parsed.payload, &big[..]);
    }
}
