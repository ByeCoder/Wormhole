# Profiling

**English** · [فارسی](fa/profiling.md)

[Performance](performance.md) has the measured numbers. This page finds where the CPU of a
real server goes, so that work on speed starts with what costs the most.

## On the server

`perf` samples the running process; nothing has to be rebuilt. Release builds are stripped,
so functions show by address; build with symbols to read them (below).

```bash
apt install linux-tools-common linux-tools-$(uname -r)          # Debian / Ubuntu
perf top -p "$(pidof -s wormhole)"                              # live: the hottest functions now
perf record -F 499 -g -p "$(pidof -s wormhole)" -- sleep 30     # 30 s while the tunnel is busy
perf report --no-children                                       # read it
```

Run it while the tunnel carries real traffic: an idle tunnel shows timers and nothing else.
With one service per tunnel (`wormhole@NAME`), `systemctl show -p MainPID wormhole@NAME` gives
the process to look at.

## A flame graph

```bash
cargo install inferno
perf script | inferno-collapse-perf | inferno-flamegraph > wormhole.svg
```

Wide boxes are where the time goes. What to look for in a tunnel:

| Wide box | What it means | Where to look |
|---|---|---|
| `aes_gcm` / `chacha20_poly1305` (ring) | encryption | `encryption = "auto"` picks AES-GCM on CPUs with AES instructions |
| `sendto`, `recvfrom`, `sendmsg`, `writev` | one system call per packet or write | packet batching (`recvmmsg` / `sendmmsg`), `tunnel.mux.coalesce` |
| `memcpy`, `__memmove` | copies | buffers handed on instead of copied |
| `mi_malloc`, `mi_free` | allocation per packet | buffers reused |
| `quinn_proto` | QUIC itself (all of QUIC runs in user space) | GSO / GRO, the congestion controller |
| `kcp::` | KCP's update and its window | `kcp.interval_ms`, `kcp.window` ([Paqet setup](paqet.md)) |

## With symbols

Build the release with symbols kept, copy it over the installed one, restart the tunnel, and
record again:

```bash
CARGO_PROFILE_RELEASE_STRIP=false CARGO_PROFILE_RELEASE_DEBUG=1 \
  cargo build --release --target x86_64-unknown-linux-musl
```

`wormhole-manager update` puts the official build back.

## Memory

`scripts/rss.sh` measures the resident memory of a tunnel with many idle connections or UDP
flows ([Performance](performance.md#running-the-benchmarks)). On a server,
`grep -E 'VmRSS|VmHWM' /proc/$(pidof -s wormhole)/status` gives the memory now and the most it
has used.
