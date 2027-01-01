<p align="center">
  <img src="assets/banner.png" alt="Wormhole. A shortcut through spacetime, for your traffic." width="100%">
</p>

<p align="center">
  <a href="https://github.com/ByeCoder/Wormhole/actions/workflows/ci.yml"><img src="https://github.com/ByeCoder/Wormhole/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/ByeCoder/Wormhole/releases"><img src="https://img.shields.io/github/v/release/ByeCoder/Wormhole?label=version&color=22f3ff" alt="Latest release"></a>
  <img src="https://img.shields.io/badge/rust-1.80%2B-8b5cff?logo=rust" alt="Rust 1.80+">
  <img src="https://img.shields.io/badge/platform-linux-ff3fd8?logo=linux&logoColor=white" alt="Linux">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-3dffb4" alt="MIT"></a>
</p>

<p align="center">
  <b>English</b> · <a href="README_FA.md">فارسی</a> ·
  <a href="https://byecoder.github.io/Wormhole/">Website</a> ·
  <a href="https://byecoder.github.io/Wormhole/try/">Live demo</a> ·
  <a href="https://byecoder.github.io/Wormhole/docs/">Docs</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

---

## So, what is it? 🌌

In physics, a wormhole is a shortcut: spacetime folds over so two faraway points touch, and whatever goes in one end pops straight out the other.

Wormhole does exactly that for your traffic. It links two servers with a fast, encrypted tunnel:

- your users connect to the **entry** server,
- Wormhole carries their TCP and UDP traffic across,
- and the **exit** server hands it to wherever it was going.

It's one small Rust program (around 8 MiB of RAM per side, no garbage collector) plus a good-looking web panel, so you run the whole thing from your browser.

```mermaid
flowchart LR
    U([Users]) -->|TCP / UDP| E[Entry]
    E <==>|"Wormhole tunnel<br/>tcp · tcpmux · ws · wss · httpupgrade · tls · quic · kcp · paqet · spoof · icmp · dns · grpc · xhttp · shadowtls"| X[Exit]
    X --> T([Targets])
```

<p align="center">
  <img src="assets/screens/map-night-en.png" alt="The panel's map: a neon planet with your servers standing in their cities and tunnels as arcs of light" width="92%">
</p>

<table align="center">
  <tr>
    <td align="center" width="62%"><img src="assets/screens/tunnels-dawn-en.png" alt="A tunnel's page: a wormhole between two small worlds, in the light theme" width="100%"></td>
    <td align="center" width="26%"><img src="assets/screens/servers-phone-en.png" alt="The servers page on a phone" width="100%"></td>
  </tr>
</table>

## Install ⚡

On the server that'll run the panel, as root:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/ByeCoder/Wormhole/main/scripts/wormhole.sh)
```

The script figures out your CPU (x86_64, aarch64 or armv7), grabs the latest release, checks its signature and opens a menu. Pick **Install the web panel here** and it prints the panel's address and a one-time login link.

From there, everything's in the browser:

1. add your other servers (one command on each, with a code the panel gives you),
2. use the wizard to make a tunnel between any two of them,
3. done! 🎉

## New in 1.5.0 ✨

- **Fuzzy, zero-drop [`multi` transport](docs/transports.md#multi) & full-pool bandwidth scaling:** fuzzy multi-metric session scoring (RTT, jitter, in-flight pings, decaying drop strikes, throughput bonus & `±15%` jitter), `64 KiB` initial-byte stream replay on early drop or `3 s` stall (keeping Instagram, Reels & video streams smooth), no false keepalive drops under bursts, and `>= 2` sessions per member to grow aggregate bandwidth across all healthy transports.
- **[Backup entry server](docs/panel.md#a-backup-server), custom [`smart` choices](docs/transports.md#smart-auto) & universal [backup addresses](docs/transports.md#more-than-one-address):** pair a second always-on entry server to the same exit (with automatic port sync, one-click swap & Telegram status), pick and order `tcpmux`, `kcp`, `ws`, sealed `quic` and self-signed `wss` in `smart` (`auto_transports`), and give *any* mux transport up to four ordered `fallback_remotes`.
- **Linux [`[tunnel.sockopt]`](docs/configuration.md#tunnelsockopt), 64-stream [speed test](docs/speedtest.md) & [Half tunnel](docs/direct-download.md) check:** tune `mss`, `congestion`, `user_timeout_secs`, `interface` (`SO_BINDTODEVICE`), `mark` and raw `setsockopt` options in the panel; measure sustained 5 s peak capacity with 64 parallel streams × 15 s; and convert & verify Xray / `3x-ui` XHTTP direct-download links in the new **Half tunnel** tab.
- **Overhauled [`spoof` transport](docs/transports.md#spoof) (`ParsaKSH/spoof-tunnel` parity) & `wormhole spoof-scan`:** multi-protocol & asymmetric carriers (`tcp` SYN, `udp`, `icmp`, `icmpv6` proto 58 over IPv4, `tcp-ack`) with `DF = 0` + IPv4 fragmentation, compact IPv4 `A-B` range / CIDR / file pools, shared `SpoofDialMux`, separate `recv_port` / `peer_port`, scoped kernel `RST` / `SYN,ACK` / `ICMP echo-reply` suppression + automatic `rp_filter` handling, and `wormhole spoof-scan recv` / `send`.

### Added in 1.4.0

- **[Use separate download](docs/transports.md#separate-download) — inside Wormhole tunnels & direct from exit (`3x-ui` / Xray XHTTP):**
  - **Server-to-server split connections:** tick **Use separate download** on any single-connection transport (`tcp`, `tcpmux`, `ws`, `wss`, `kcp`, `paqet`, `spoof`, `icmp`, `dns`, `grpc`, `xhttp`, `shadowtls`) to carry uplink (`entry -> exit`) and downlink (`exit -> entry`) over two paired connections — on the same port or with a separate download IP, port and transport (e.g. upload via CDN `xhttp`/`wss`, download direct via `tcpmux`/`kcp`).
  - **Direct download from exit (`3x-ui` / Xray XHTTP):** tick **Use separate download from exit** on forwarded Xray XHTTP ports so users upload through the entry (over *any* Wormhole transport) and download straight from the exit, with a built-in `vless://` / `trojan://` / `ss://` & base64 subscription converter on the tunnel's page that injects `extra.downloadSettings`.

### Added in 1.3.0

- **`smart` (`auto`) multi-address failover & failback:** give a `smart` tunnel up to four ordered addresses of the other server (IPv6, IPv4, private links). It dials in staggered 2 s steps, backs off unstable paths (10 m to 2 h), comes back to your preferred route cleanly without dropping open connections, and notifies you on [Telegram](docs/telegram.md).
- **Faster paths out of the box:** forwarded ports on `0.0.0.0` automatically serve dual-stack IPv4 + IPv6, Linux UDP forwards and KCP batch packets with `recvmmsg` / `sendmmsg`, and `wormhole-manager` applies reversible BBR + 32 MiB buffer kernel tuning (`wormhole-manager tune`).
- **[Works without GitHub](docs/offline.md):** install or update from a local tarball (`--file ARCHIVE`), and the panel caches the verified release so one-click updates to all your other servers still run over their agent links.
- **One-click [VPN presets](docs/vpn.md), PWA & [Live panel demo](https://byecoder.github.io/Wormhole/try/):** instant presets for WireGuard, AmneziaWG, OpenVPN, L2TP/IPsec, IKEv2 and VLESS / Xray, a zero-flash inline boot screen, Add-to-Home-Screen PWA + mobile *More* sheet, clearer 10+ tunnel planet arcs, and an interactive demo & [guided tour](https://byecoder.github.io/Wormhole/docs/tour/) built from the real panel.
- **[Fuzz-hardened](docs/fuzzing.md):** 8 `cargo-fuzz` targets across every wire parser and replay window, plus a [profiling guide](docs/profiling.md) and `scripts/bench-compare.sh`.

### Added in 1.2.x

- **Five new transports** for the hardest paths: [`icmp`](docs/transports.md#icmp), [`dns`](docs/transports.md#dns) (including recursive DNS resolver tunneling in 1.2.5), [`grpc`](docs/transports.md#grpc), [`xhttp`](docs/transports.md#xhttp), [`shadowtls`](docs/transports.md#shadowtls), plus [`multi`](docs/transports.md#multi).
- **Three new private-network kinds**, beside GRE and VXLAN: **IPIP**, **Geneve**, and encrypted **[WireGuard](docs/networks.md#wireguard)** with automatic key distribution, plus multi-panel agent support (`wormhole-agent@NAME`).

## What you get 🚀

- **Lots of ways through.** `tcp`, `tcpmux`, `ws` and `wss` (for CDNs, or whenever you need to look like HTTPS; now also as [`httpupgrade`](docs/transports.md#httpupgrade-and-plain-tls) and plain `tls`). Then `quic` and `kcp` over UDP for long or lossy routes, and [`paqet`](docs/paqet.md): KCP hidden in raw TCP segments, for networks that block UDP but let TCP through. `quic` can be sealed packet by packet so it stops looking like QUIC. [`spoof`](docs/transports.md) goes one step further and forges the source address, for Layer-3 whitelist firewalls. And for the hardest paths there are [`icmp`, `dns`, `grpc`, `xhttp` and `shadowtls`](docs/transports.md). Can't be bothered to choose? `auto` finds one that works.
- **Either direction.** The exit can call the entry (`reverse`) or the other way round (`direct`), and it reconnects on its own if the link drops.
- **TCP and UDP.** WireGuard, DNS and games all go through. On `kcp`, `paqet` and `quic` one lost packet doesn't hold up everything else, and games get FEC and optional packet duplication.
- **A panel that cleans up after itself.** The wizard checks both servers before it builds anything, and if something breaks halfway it puts both back the way they were. The map, charts, logs, speed test, backups, private GRE/VXLAN/IPIP/Geneve/WireGuard networks and updates all live in the same place.
- **Real usage numbers.** Every tunnel and server shows what it used today, this week, this month and all time (Solar Hijri or Gregorian calendar). The numbers come from the kernel's own counters, overhead and resends included. Give a server a monthly quota and it warns you before you hit it.
- **Telegram alerts.** Your own bot pings you when a server goes offline or a tunnel drops (and when it's back), and answers `/status` with the state of everything. If Telegram is blocked, it goes through a proxy or a tunnel. [Set it up](https://byecoder.github.io/Wormhole/docs/telegram/).
- **Signed releases.** The install script, the panel and its agents all check a release's signature before running anything from it.

## Docs 📚

Everything else is on the website, in English and Persian:

| | |
|---|---|
| [Getting started](https://byecoder.github.io/Wormhole/docs/getting-started/) | install, your first tunnel, systemd |
| [Using the panel](https://byecoder.github.io/Wormhole/docs/using-the-panel/) | the panel, page by page |
| [The manager script](https://byecoder.github.io/Wormhole/docs/manager/) | installing, updating, the menu |
| [Transports](https://byecoder.github.io/Wormhole/docs/transports/) · [Which one?](https://byecoder.github.io/Wormhole/docs/how-it-works/) · [Paqet](https://byecoder.github.io/Wormhole/docs/paqet/) | picking and tuning |
| [Configuration reference](https://byecoder.github.io/Wormhole/docs/configuration/) | every setting, with defaults and limits |
| [UDP and games](https://byecoder.github.io/Wormhole/docs/udp-and-games/) · [Half tunnel](https://byecoder.github.io/Wormhole/docs/direct-download/) · [VPNs](https://byecoder.github.io/Wormhole/docs/vpn/) · [CDN](https://byecoder.github.io/Wormhole/docs/cdn/) | specific setups |
| [Without GitHub](https://byecoder.github.io/Wormhole/docs/offline/) · [Troubleshooting](https://byecoder.github.io/Wormhole/docs/troubleshooting/) · [Security](https://byecoder.github.io/Wormhole/docs/security/) | offline ops & when something's off |
| [Changelog](CHANGELOG.md) | what changed in each version |

The same pages are plain Markdown in [`docs/`](docs/README.md) (Persian: [`docs/fa/`](docs/fa/README.md)).

## Build it yourself 🛠️

```bash
cargo build --release                         # target/release/wormhole
cargo test                                    # the nginx tests run too if nginx is installed
cargo build --release --no-default-features   # without quic and kcp
```

The panel's web app is in `panel/web` (`npm ci && npm run build`), and the website is in `site/`. The design and the protocol are written up in [docs/ROADMAP.md](docs/ROADMAP.md).

## Support 💜

Wormhole is built by one person and it's free to run on your own servers. If it's useful to you and you'd like to keep it going, you can donate, but it's never required.

One thing to watch: send each coin **only on the network listed next to it**. Coins sent on the wrong network are gone for good. (This is on the website too, in [English](docs/support.md) and [Persian](docs/fa/support.md).)

| Coin | Network | Address |
|---|---|---|
| USDT / TRX | TRON (TRC20) | `TC9mneBoe71LCeUukWVCctgnP5FLGzQjY4` |
| Bitcoin (BTC) | Bitcoin | `bc1qah4d07e57xr53n5n9vuxf55rx5p4423tw22frm` |

A ⭐ on the repo, a bug report with its log, or telling a friend who runs servers helps just as much.

## License

Wormhole is released under the [MIT license](LICENSE): use it, change it, share it; just keep the copyright and license text.

<p align="center"><sub>Made with 💜 by <a href="https://github.com/ByeCoder">ByeCoder</a></sub></p>
