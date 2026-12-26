//! Bytes from the wire, random and malformed, must not crash or hang the parsers and the
//! mux session. The same bodies run under cargo-fuzz (`fuzz/`); this runs them with a few
//! thousand pseudo-random inputs on every platform, so every CI run checks them too.

#[path = "../fuzz/harness.rs"]
mod harness;

/// xorshift64*: the same inputs on every run, so a failure can be reproduced.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// Mostly short inputs, some long, some full of one byte.
    fn input(&mut self, max: usize) -> Vec<u8> {
        let len = match self.next() % 4 {
            0 => (self.next() % 16) as usize,
            1 | 2 => (self.next() % 256) as usize,
            _ => (self.next() as usize) % max,
        };
        if self.next() % 8 == 0 {
            return vec![self.next() as u8; len];
        }
        (0..len).map(|_| self.next() as u8).collect()
    }
}

fn run(seed: u64, rounds: usize, max: usize, body: fn(&[u8])) {
    let mut rng = Rng(seed);
    for _ in 0..rounds {
        let input = rng.input(max);
        let caught = std::panic::catch_unwind(|| body(&input));
        if caught.is_err() {
            panic!("input that failed ({} bytes): {:02x?}", input.len(), input);
        }
    }
}

#[test]
fn mux_headers() {
    run(1, 20_000, 32, harness::mux_header);
}

#[test]
fn websocket_frames() {
    run(2, 20_000, 64, harness::ws_frames);
}

#[test]
fn open_requests() {
    run(3, 20_000, 300, harness::open_request);
}

/// Found by the fuzzer: a PROXY v2 header for TCP over IPv6 whose addresses are IPv4-mapped.
/// Wormhole writes those as IPv4, so the request changes once on its first encoding.
#[test]
fn open_request_with_mapped_proxy_addresses() {
    use wormhole::proto::Open;
    use wormhole::proxy_header::{ProxyHeader, ProxyVersion};
    let (source, destination) = (
        "2001:db8::6".parse().unwrap(),
        "2001:db8::7".parse().unwrap(),
    );
    let proxy = ProxyHeader {
        version: ProxyVersion::V2,
        source: std::net::SocketAddr::new(source, 60161),
        destination: std::net::SocketAddr::new(destination, 1),
    };
    let mut bytes = Vec::new();
    Open::tcp_proxied("", proxy).encode(&mut bytes);
    // The same request as the peer may send it, with the addresses mapped from IPv4.
    for (ip, mapped) in [
        (source, "::ffff:0.0.2.6"),
        (destination, "::ffff:255.50.235.235"),
    ] {
        let std::net::IpAddr::V6(ip) = ip else {
            unreachable!()
        };
        let mapped: std::net::Ipv6Addr = mapped.parse().unwrap();
        let at = bytes
            .windows(16)
            .position(|w| w == ip.octets())
            .expect("the address is in the request");
        bytes[at..at + 16].copy_from_slice(&mapped.octets());
    }
    let decoded = Open::decode(&bytes).unwrap();
    assert!(
        decoded.proxy.unwrap().source.is_ipv6(),
        "the mapped form decodes as written"
    );
    harness::open_request(&bytes);
}

#[test]
fn paqet_packets() {
    run(4, 20_000, 200, harness::paqet_packet);
}

#[test]
fn sealed_packets() {
    run(5, 5_000, 1500, harness::sealed_packets);
}

/// Found by the fuzzer: a datagram numbered `u64::MAX` overflowed the replay window.
#[test]
fn sealed_packet_with_the_last_number() {
    harness::sealed_packets(&[0xff; 8]);
    harness::sealed_packets(&[0xff; 40]);
}

#[test]
fn fec_shards() {
    run(6, 5_000, 4096, harness::fec_shards);
}

#[test]
fn websocket_upgrades() {
    run(7, 300, 4096, harness::ws_upgrade);
    // Requests that look like one, broken in different places.
    let good = b"GET /ws HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    for cut in 0..good.len() {
        harness::ws_upgrade(&good[..cut]);
    }
    harness::ws_upgrade(&[b'A'; 70_000]);
}

#[test]
fn mux_sessions() {
    run(8, 300, 2048, harness::mux_session);
}

#[test]
fn mux_frame_sequences() {
    run(9, 1_000, 8192, harness::mux_frames);
}
