# Fuzzing

**English** · [فارسی](fa/fuzzing.md)

Everything Wormhole reads from the network can be sent by anyone: a scanner, a censor's
active probe, a peer with a bug. Whatever those bytes are, the parsers and the mux session
must not crash or hang. Two things check this, on the same code (`fuzz/harness.rs`):

- **`tests/robustness.rs`**, a normal test: a few thousand fixed pseudo-random inputs per
  target, on every platform, in every CI run (`cargo test --test robustness`).
- **`fuzz/`**, coverage-guided fuzzing with [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz)
  (libFuzzer): it keeps the inputs that reach new code and grows them, so it finds what random
  bytes rarely hit. CI's `fuzz` job runs each target for a minute.

| Target | What it reads |
|---|---|
| `mux_session` | a mux session fed raw bytes by its peer |
| `mux_frames` | a mux session fed well-formed frames in any order (streams, windows, resets) |
| `ws_upgrade` | the HTTP request a `ws` / `wss` listener reads before the upgrade |
| `ws_frames` | WebSocket frame headers |
| `open_request` | the request that opens a stream (target, UDP options); must round-trip |
| `paqet_packet` | an IPv4 packet from Paqet's raw socket |
| `fec_shards` | KCP's FEC data and parity shards, in any order and shape |
| `sealed_packets` | KCP packets and mux datagrams opened with the wrong key |

## Running it

Linux or macOS, with the nightly toolchain:

```bash
cargo install cargo-fuzz
cd fuzz
cargo +nightly fuzz list
cargo +nightly fuzz run mux_frames -- -max_total_time=600    # ten minutes
```

A crash leaves its input in `fuzz/artifacts/<target>/`. `cargo +nightly fuzz run <target>
<file>` reproduces it. Fix the bug, then add the input to `tests/robustness.rs` so it stays
fixed on every platform.
