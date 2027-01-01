//! What the fuzz targets (`fuzz/fuzz_targets/`) and `tests/robustness.rs` feed bytes to.
//!
//! Each function takes bytes as a peer or a stranger could send them and must neither
//! panic nor hang, whatever they are. The same bodies run under cargo-fuzz (coverage
//! guided, Linux and nightly) and as a plain test with random inputs (every platform, in
//! CI), so a crash the fuzzer finds becomes a test case here.

#![allow(dead_code)]

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wormhole::crypto::datagram::DatagramOpener;
use wormhole::crypto::Cipher;
use wormhole::mux::{frame, MuxSession, SessionConfig, Side};
use wormhole::proto::Open;
use wormhole::transport::kcp::fec::FecDecoder;
use wormhole::transport::kcp::protect::Protection;
use wormhole::transport::paqet::packet::parse_ipv4_tcp;
use wormhole::transport::ws::{self, frame::Header as WsHeader};

const KEY: [u8; 32] = [7; 32];

/// A mux frame header.
pub fn mux_header(data: &[u8]) {
    if let Some(head) = data.get(..frame::HEADER_LEN) {
        let _ = frame::Header::decode(head.try_into().unwrap());
    }
}

/// WebSocket frame headers, one after another as a reader takes them from its buffer.
pub fn ws_frames(data: &[u8]) {
    let mut rest = data;
    while let Ok(Some((header, used))) = WsHeader::decode(rest) {
        let _ = header.is_control();
        assert!(
            used > 0 && used <= rest.len(),
            "decode used {used} of {}",
            rest.len()
        );
        rest = &rest[used..];
    }
}

/// An open request (the payload of a mux SYN). Encoding may normalize what was decoded (a
/// PROXY header's IPv4-mapped IPv6 addresses come back as IPv4), but after one encoding it
/// round-trips exactly.
pub fn open_request(data: &[u8]) {
    if let Ok(open) = Open::decode(data) {
        let mut once = Vec::new();
        open.encode(&mut once);
        let normal = Open::decode(&once).expect("an encoded open request did not decode");
        let mut twice = Vec::new();
        normal.encode(&mut twice);
        assert_eq!(once, twice, "an open request did not round trip");
        assert_eq!(Open::decode(&twice).ok(), Some(normal));
    }
}

/// A raw IPv4 packet as Paqet's socket reads it.
pub fn paqet_packet(data: &[u8]) {
    let _ = parse_ipv4_tcp(data, Ipv4Addr::new(10, 0, 0, 1), 443);
    let _ = parse_ipv4_tcp(data, Ipv4Addr::UNSPECIFIED, 443);
}

/// A KCP / Paqet packet and a mux datagram, opened with a key that did not seal them.
pub fn sealed_packets(data: &[u8]) {
    let mut buf = data.to_vec();
    let _ = Protection::new(&KEY).open(&mut buf);
    for cipher in [Cipher::None, Cipher::Chacha20Poly1305, Cipher::Aes256Gcm] {
        let mut opener = DatagramOpener::new(cipher, &KEY).unwrap();
        let mut buf = data.to_vec();
        let _ = opener.open(&mut buf);
    }
}

/// FEC shards in any order and shape: `kind group index k m len` then the shard, repeated.
pub fn fec_shards(data: &[u8]) {
    let mut decoder = FecDecoder::default();
    let mut rest = data;
    while rest.len() >= 6 {
        let (kind, group, index, k, m) = (rest[0], rest[1] as u32, rest[2], rest[3], rest[4]);
        let len = (rest[5] as usize).min(rest.len() - 6);
        let shard = &rest[6..6 + len];
        rest = &rest[6 + len..];
        let rebuilt = if kind % 2 == 0 {
            decoder.data(group, index, shard)
        } else {
            decoder.parity(group, index, k % 8, m % 8, shard)
        };
        drop(rebuilt);
    }
}

thread_local! {
    /// Set by a panic on this thread, also inside a spawned task (tokio would only end
    /// that task). The runtime below runs every task on the thread that calls it.
    static PANICKED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Runs `body` on a runtime of its own and fails if anything in it panicked.
fn block_on<F: std::future::Future<Output = ()>>(body: F) {
    static HOOK: std::sync::Once = std::sync::Once::new();
    HOOK.call_once(|| {
        let default = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            PANICKED.with(|p| p.set(true));
            default(info);
        }));
    });
    PANICKED.with(|p| p.set(false));
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(body);
    assert!(!PANICKED.with(|p| p.get()), "a task panicked");
}

/// What a WebSocket listener reads before the upgrade (anything, from anyone).
pub fn ws_upgrade(data: &[u8]) {
    block_on(async {
        let (mut ours, mut theirs) = tokio::io::duplex(64 * 1024);
        let config = ws::ServerConfig::new(None);
        let peer: SocketAddr = "192.0.2.1:40000".parse().unwrap();
        let input = data.to_vec();
        let feed = tokio::spawn(async move {
            let _ = theirs.write_all(&input).await;
            let _ = theirs.shutdown().await;
            let mut sink = Vec::new();
            let _ = theirs.read_to_end(&mut sink).await;
        });
        let result = tokio::time::timeout(Duration::from_secs(5), async {
            let _ = ws::upgrade::accept(&mut ours, &config, peer).await;
        })
        .await;
        drop(ours);
        let _ = feed.await;
        assert!(result.is_ok(), "the upgrade hung on {} bytes", data.len());
    });
}

fn mux_config() -> SessionConfig {
    SessionConfig {
        stream_window: 64 * 1024,
        max_streams: 16,
        keepalive: Duration::from_secs(60),
        idle_timeout: Some(Duration::from_secs(120)),
        coalesce: true,
        datagram_buffer: 64 * 1024,
        datagram_queue: 16,
    }
}

/// A mux session fed `data` by its peer, then the end of the connection. The session reads
/// every stream it accepts, so frames for them are handled all the way through.
pub fn mux_session(data: &[u8]) {
    block_on(async {
        let (ours, mut theirs) = tokio::io::duplex(256 * 1024);
        let session = MuxSession::new(ours, Side::Client, mux_config());
        let input = data.to_vec();
        let feed = tokio::spawn(async move {
            let _ = theirs.write_all(&input).await;
            // The end of the connection, but keep reading what the session writes back.
            let (mut reader, mut writer) = tokio::io::split(theirs);
            let _ = writer.shutdown().await;
            let mut sink = Vec::new();
            let _ = reader.read_to_end(&mut sink).await;
        });
        let result = tokio::time::timeout(Duration::from_secs(5), async {
            let mut readers = Vec::new();
            while let Some((stream, _syn)) = session.accept().await {
                readers.push(tokio::spawn(async move {
                    while let Ok(Some(_)) = stream.recv().await {}
                    while let Ok(Some(_)) = stream.recv_datagram().await {}
                }));
            }
            session.closed().await;
            for r in readers {
                let _ = r.await;
            }
        })
        .await;
        session.close();
        drop(session);
        feed.abort();
        assert!(
            result.is_ok(),
            "the mux session hung on {} bytes",
            data.len()
        );
    });
}

/// Mux frames built from `data`, shaped so most get past the decoder and the session's
/// first checks: the server side's streams are opened with rising even ids (as the session
/// expects from its peer), and the other frames go to those streams or to a few others.
pub fn mux_frames(data: &[u8]) {
    let mut out = Vec::new();
    let mut rest = data;
    let mut next_id = 2u32;
    while rest.len() >= 4 {
        let (pick, which, l0, l1) = (rest[0], rest[1], rest[2], rest[3]);
        rest = &rest[4..];
        // Mostly SYN and DATA, then the rest; an unknown type now and then.
        let kind = match pick % 16 {
            0..=3 => 0,
            4..=8 => 1,
            15 => 9 + pick / 16,
            n => n - 7,
        };
        let stream = if kind == 0 && which % 8 != 0 {
            next_id += 2;
            next_id - 2
        } else if which % 4 == 0 {
            which as u32
        } else {
            2 + 2 * (which as u32 % (next_id / 2).max(1))
        };
        let want = match kind {
            2 | 7 => 0,
            3 => 1,
            4 => 4,
            5 | 6 => 8,
            _ => u16::from_be_bytes([l0, l1]) as usize % 2048,
        };
        let len = want.min(rest.len());
        out.push(kind);
        out.extend_from_slice(&stream.to_be_bytes());
        out.extend_from_slice(&(len as u16).to_be_bytes());
        out.extend_from_slice(&rest[..len]);
        rest = &rest[len..];
    }
    mux_session(&out);
}
