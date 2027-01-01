# Changelog

## 1.5.0 - 2027-01-01

- **Fuzzy, zero-drop `multi` transport with initial-byte failover & full-pool bandwidth scaling.**
  - **Fuzzy multi-metric session scoring.** `SessionPool` now scores sessions across smoothed RTT,
    RTT jitter (`rttvar`), in-flight unanswered keepalive pings, per-transport recent drop strikes
    (exponentially decaying half-life), a warmup caution multiplier on brand-new sessions, a live
    throughput bonus (`bytes_received` rate), and `±15%` randomized jitter so concurrent bursts
    spread smoothly across every healthy transport instead of herding onto one link or getting
    trapped on a flapping member.
  - **No false keepalive drops under heavy video/reel bursts.** Multiplexed sessions now track an
    8-slot in-flight ping ring with `unanswered_since` wall-clock deadlines and `20 s` `idle_timeout`
    on multi-path pools (`multi`, `multi_member`, `mux.spread`), so RTT variance during bursty
    streams never triggers spurious timeout kills while truly silent links are quarantined within
    seconds.
  - **Zero-drop initial-byte stream replay & >= 2 sessions per member.** `relay_stream_resilient`
    buffers up to `64 KiB` of the client's opening request and transparently replays it onto a
    healthy sibling session if the chosen stream drops or stalls for `3 s` before any response
    arrives — keeping Instagram feeds, Reels, and video seeks uninterrupted. `multi` also keeps at
    least `2` mux sessions per member transport whenever `mux.connections >= 2` so every healthy
    transport contributes full aggregate bandwidth. Guide: [`multi`](docs/transports.md#multi).
- **Backup entry server.** Any tunnel can now have an always-connected **backup server** — a second
  entry server paired to the same exit with the same user ports, targets, and connection settings
  (and its own token). User-port edits propagate automatically to the backup (with a one-click sync
  banner if the backup was offline), **Make main** swaps primary and backup atomically, **Separate**
  turns them into independent tunnels, and Telegram down alerts report whether the backup is ready
  along with its address. Guide: [A backup server](docs/panel.md#a-backup-server).
- **Custom `smart` (`auto`) transport list (`quic` & self-signed `wss`) and `fallback_remotes` on every mux transport.**
  - `[tunnel] auto_transports` lets you choose and order any subset of `tcpmux`, `kcp`, `ws`,
    sealed `quic` (UDP `port + 1`), and certificate-free `wss` (TCP `port + 2`), configured in the
    panel under *What smart uses, in order* (new `smart` tunnels default to
    `["tcpmux", "kcp", "ws", "quic"]`).
  - `[tunnel] fallback_remotes` (up to four ordered addresses with staggered parallel dialing,
    backoff, and automatic failback, *Add a backup address* in the panel) now works on **every**
    multiplexed transport (`tcpmux`, `ws`, `wss`, `kcp`, `quic`, `paqet`, `grpc`, `xhttp`,
    `shadowtls`, and `dns`), not just `auto`. Guide:
    [More than one address](docs/transports.md#more-than-one-address).
- **Linux `[tunnel.sockopt]` TCP kernel options.** Set `mss` (`TCP_MAXSEG`), `user_timeout_secs`
  (`TCP_USER_TIMEOUT`), `congestion` (`bbr`, `cubic`, …), `interface` (`SO_BINDTODEVICE`), `mark`
  (`SO_MARK`), and up to 16 raw `[[tunnel.sockopt.custom]]` `setsockopt` entries per side on TCP
  transports (`tcp`, `tcpmux`, `ws`, `wss`, `grpc`, `xhttp`, `shadowtls`, and the TCP members of
  `auto` and `multi`), validated by `wormhole check` and editable under **TCP socket options** in
  the panel. Guide: [`[tunnel.sockopt]`](docs/configuration.md#tunnelsockopt).
- **64-stream / 15 s sustained speed test & well-curb gauge.** `wormhole speedtest` and the panel's
  **Tools** tab now saturate high-bandwidth paths with `64` parallel streams for `15 s` each way
  (exit cap raised to `136`, falling back automatically for older agents), reporting the best
  sustained 5-second window plus peak second and exact exit-arrived upload bytes. Guide:
  [Speed test](docs/speedtest.md).
- **Half-tunnel tab & live download-path reachability check.** Every tunnel's page now includes a
  dedicated **Half tunnel** tab for Xray / `3x-ui` XHTTP links and subscriptions (`vless://`,
  `trojan://`, `ss://`, and raw `downloadSettings` JSON) alongside the `[[forward]]
  direct_download` toggle, plus a **Check the download path** button (`/api/tunnels/reach`) that
  verifies the exit inbound listens publicly and tests TCP reachability from the entry server.
  Guide: [Half tunnel](docs/direct-download.md).
- **Overhauled `spoof` transport (`ParsaKSH/spoof-tunnel` parity) & built-in `wormhole spoof-scan`.**
  - **Multi-protocol & asymmetric forged carriers (`tcp`, `udp`, `icmp`, `icmpv6`, `tcp-ack`).**
    `transport = "spoof"` now defaults to **TCP SYN** segments (`0x02`) with `DF = 0` and 8-byte
    aligned IPv4 fragmentation above MTU so stateful middleboxes no longer drop unestablished
    `ACK|PSH` segments and sub-1500 MTU links no longer blackhole ICMP `Fragmentation Needed`
    notices to forged IPs. Supports `udp`, `icmp` (type 8), `icmpv6` (IP protocol `58` Echo Request
    directly inside IPv4), and `tcp-ack`, with independent `send_protocol` / `recv_protocol` per
    direction.
  - **Fixed multi-IP rotation, `mux.connections > 1` port clashes, firewall rules & `rp_filter`.**
    Incoming forged packets now map back to the canonical peer endpoint so round-robin `spoof_ips`
    rotation never breaks KCP's `(peer, conv)` demultiplexer; all `mux.connections` sessions on the
    dialer share a single `SpoofDialMux` carrier socket; separate `recv_port` / `peer_port` prevents
    port `443` collisions with `[[forward]]` listeners; and `SpoofFirewall` installs proper
    unfiltered `raw` / `filter` rules, suppresses kernel `RST`, `SYN,ACK` and `ICMP echo-reply`
    leaks toward whitelisted forged IPs, and relaxes/restores Linux `rp_filter` automatically.
  - **Compact IP range / CIDR pools & `wormhole spoof-scan` (`send` / `recv`).** `spoof_ip`,
    `spoof_ips`, `spoof_ips_file` and `peer_spoof_ip` accept single IPv4s, inclusive `A-B` ranges,
    CIDRs (`/8`–`/32`), and `wormhole spoof-scan` output lines in `O(1)` memory per range. The new
    `wormhole spoof-scan recv` and `wormhole spoof-scan send` CLI subcommands test candidate IPs and
    subnets across the live path (rejecting NAT-rewritten sources) and save passing IPs ready for
    the config or web panel.
  - Guide: [`spoof`](docs/transports.md#spoof).

## 1.4.0 - 2026-12-29

- **Use separate download — both inside Wormhole tunnels and direct from exit (`3x-ui` / Xray XHTTP).**
  - **Server-to-server separate download (`[tunnel] separate_download = true`).** Splits every
    multiplexed tunnel session across two paired connections — one dedicated to uplink
    (`entry -> exit`) and one to downlink (`exit -> entry`) — using a 0-RTT 16-byte session
    preface inside early data while keeping idle transport halves alive so CDNs and WebSocket
    keepalives never drop half-closed connections. Works on every single-connection transport
    (`tcp`, `tcpmux`, `ws`, `wss`, `kcp`, `paqet`, `spoof`, `icmp`, `dns`, `grpc`, `xhttp` and
    `shadowtls`) in both `direct` and `reverse` modes, on the same listener or with an optional
    distinct `download_remote`, `download_listen` and `download_transport` (for example upload via
    a CDN over `xhttp` or `wss`, and download directly over `tcpmux` or `kcp`). `xhttp` responses
    now also send `X-Accel-Buffering: no` so nginx reverse proxies stream without buffering.
  - **Client direct-from-exit separate download (`[[forward]] direct_download = true`).** A second
    checkbox on tunnels marks forwarded Xray / `3x-ui` XHTTP ports so users send uploads through
    the entry server (over *any* Wormhole transport) and receive downloads directly from the exit
    server, cutting entry-server bandwidth by 80–90%. Opening the tunnel in the panel shows a
    **Direct download (`3x-ui` / Xray XHTTP)** card with ready-to-copy upload and download
    endpoints plus an instant converter for `vless://`, `trojan://` and `ss://` XHTTP share links
    and base64 subscription blocks that injects `extra.downloadSettings` (preserving TLS/REALITY
    parameters and XHTTP session settings, and upgrading `mode=stream-one` to `auto`).
  - Guide: [Separate download](docs/transports.md#separate-download).

## 1.3.0 - 2026-12-26

- **`smart` (`auto`) with multiple fallback addresses and automatic failback.** A `smart`
  (`transport = "auto"`) tunnel can now dial up to four ordered addresses of the other side
  (`remote` plus up to three `fallback_remotes`: IPv6, IPv4, and private network links), with
  staggered 2-second parallel attempts so a silent path costs seconds rather than a full
  timeout. A route that drops twice in a row within a minute is put aside with exponential
  backoff (10 minutes up to 2 hours; cleared after 10 minutes stable), while earlier
  preferred routes are probed every 10 minutes and adopted cleanly for new connections once
  they hold for 30 seconds — leaving open connections undisturbed. `wormhole status`
  (`peer.remote`), the panel and Telegram (`🔀 Tunnel moved from … to …`) report the active
  route and every switch. Guide: [Transports](docs/transports.md#more-than-one-address).
- **Dual-stack forwarded ports & adaptive Linux UDP batching.** A forwarded port configured
  on `0.0.0.0:PORT` now listens on `[::]:PORT` with IPv4-mapped support (falling back to IPv4
  if IPv6 is disabled on the host), so users reach the entry over both IPv4 and IPv6 without
  doubling rules. On Linux, forwarded UDP ports and `kcp` now use `recvmmsg` / `sendmmsg`
  batching (adaptive 8 × 64 KiB receive slots on UDP forwards with single-lock flow
  admission, and up to 64 packets per syscall on KCP with RAII batch flushing).
- **Automatic kernel network tuning.** `wormhole-manager` applies `/etc/sysctl.d/90-wormhole.conf`
  on install and update (BBR with `fq`, 32 MiB socket buffer caps without lowering larger user
  values, TCP Fast Open and MTU probing), saving previous values to
  `/etc/wormhole/sysctl-before.conf`. Manage or revert anytime with
  `wormhole-manager tune [on | off | status]` (menu item 11) or skip with `WORMHOLE_NO_TUNE=1`.
  Guide: [Network tuning](docs/manager.md#network-tuning).
- **Install and update without GitHub.** `wormhole-manager` accepts `--file ARCHIVE` (or
  `WORMHOLE_ARCHIVE` / an archive placed beside the script) for `install`, `update` and
  `--agent`, verifying `.sha256` and `.sig` offline and caching the verified release in
  `/var/lib/wormhole-panel/updates/` so the panel can still push one-click updates to all its
  agents over their existing tunnel links. Guide: [Without GitHub](docs/offline.md).
- **One-click VPN presets & guide.** The tunnel wizard and editor have one-click port presets
  for OpenVPN, WireGuard / AmneziaWG, L2TP/IPsec, IKEv2 and VLESS / Xray, paired with a full
  [VPNs guide](docs/vpn.md) covering protocol selection and inner MTU sizing.
- **Panel polish, PWA, 10+ tunnel planet map & live demo.**
  - **No-flash inline boot screen** hashed into the panel's Content-Security-Policy (`sha256-…`),
    painting in the saved theme and language before the JS bundle finishes loading.
  - **Installable PWA & mobile *More* sheet** (`app.webmanifest`, home-screen icons, bottom
    sheet navigation on phones).
  - **Readable 10+ tunnel map:** quieter background arcs when many tunnels share the globe,
    parallel arc separation, hover focus dimming, and tap-to-inspect on touch screens.
  - **Live panel demo & guided tour** built directly from `panel/web` with simulated sample
    data (`/try/` and `/docs/tour/`), so the website's demo is always the real panel.
- **Fuzzing suite & protocol hardening.** Added 8 `cargo-fuzz` targets (`fuzz/`) and
  deterministic regression tests (`tests/robustness.rs`, [Fuzzing](docs/fuzzing.md)) plus a
  [Profiling guide](docs/profiling.md) and `scripts/bench-compare.sh`. Fixed a datagram
  replay-window wrap at `u64::MAX` (`src/crypto/datagram.rs`) and inserted Paqet's `OUTPUT`
  RST-drop rule before `INPUT ACCEPT` (`src/transport/paqet/firewall.rs`) so early kernel RSTs
  cannot escape during startup.

## 1.2.5 - 2026-11-19

- **DNS through resolvers.** `transport = "dns"` with `[tunnel.dns]` goes through ordinary
  recursive resolvers to a listener that is the authoritative server of a domain delegated
  to it: for a shutdown where only DNS still gets out. The dialing side puts the packets in
  the names of TXT queries (base32, in fragments) and keeps queries waiting at the listener,
  which answers with the packets it has; KCP, the token's sealing and mux work above it as
  on `kcp`. Written for Wormhole from scratch, after the idea of resolver tunnels such as
  MasterDnsVPN and dnstt.
  - **Any number of resolvers:** `IP`, `IP:port`, `CIDR` or `CIDR:port`, and a
    `resolvers_file`. Each is **tested first** through the listener — does it answer, and
    the largest query (upload) and answer (download) it passes — and the ones that pass
    are used, each at its own sizes; `scan_save` writes them to a file, and
    `wormhole dns-scan` runs the test by hand.
  - **Eight ways to pick** the next resolver (`balance`: `hybrid` by default,
    `round-robin`, `random`, `least-loss`, `lowest-latency`, `loss-then-latency`,
    `least-loss-top-random`, `least-loss-top-round-robin`). One that stops answering is
    set aside and tested again later; the panel's tunnel page and the status show each.
  - Copies of each packet through several resolvers (`duplicate`, more while a connection
    starts with `setup_duplicate`), answers as large as each resolver takes, in pieces both
    ways, polls that thin out as the connection idles, several domains, base64 answers, and
    on the listening side a `fallback` server for other names.
  - In the panel: *DNS*, then *Through DNS resolvers*. Sample configs:
    `configs/entry-dns-resolvers.toml`, `configs/exit-dns-resolvers.toml`. Guide:
    [Transports](docs/transports.md).

## 1.2.4 - 2026-11-18

- **One server in several panels.** A server that is in a panel already can join more:
  the manager asks whether a new join code adds a panel or replaces the current one, and
  `wormhole-manager agent add CODE [--name NAME]` adds one (`agent list`, `agent logs NAME`,
  `agent remove NAME`). Each further panel has an agent of its own
  (`wormhole-agent@NAME`, settings in `/etc/wormhole-panel/panels/NAME/`) and sees and
  changes only its own tunnels and private-network links; a name another panel uses on the
  server is refused. Updates restart every agent on the server. Guide:
  [Panel](docs/panel.md#one-server-in-several-panels).

## 1.2.3 - 2026-11-18

- **Fix:** the x86_64 binaries of 1.2.2 stopped at once with *Illegal instruction* on
  servers whose CPU has no AVX2 (older or some virtual CPUs): the release runner's C
  compiler built mimalloc and SQLite for a newer x86-64 level. The release now pins the
  baseline (`-march=x86-64`), and CI and the release check that both programs start on an
  emulated CPU of the first x86-64 level (`scripts/check-baseline.sh`).

## 1.2.2 - 2026-11-16

- **A tunnel's transports side by side.** The page of an `auto` or `multi` tunnel has a
  *By transport* table: for each transport its share of the traffic, bytes sent and
  received, connections open now and since the tunnel started, live sessions and round
  trip. The status document has it as `peer.by_transport`
  ([status](docs/status.md)).
- **Lighter on the servers.** The agent no longer runs `systemctl` for every tunnel on every
  poll (a daemon that answers on its control socket is running), the panel asks its
  servers every 10 s instead of 2 s while no one has it open (at once back to 2 s when
  someone does), and it writes a server's *last seen* to its database every 30 s, not
  every 2 s.
- **Lighter in the browser.** A new sign-in screen: planets in 3D tied together by
  tunnels with light running along them, drawn at 24 frames a second at most, in place of
  the wormhole of rings; the floor grid and most of the form's blur are gone. The space
  behind every page no longer follows the pointer and draws at 20 frames a second.
- **Cards hold still under the hand.** A card with fields or chips in it (the tunnel
  editor's ports, the wizard) no longer leans toward the pointer.
- **Defaults filled in.** A new tunnel's shadowtls handshake site and wss SNI start as
  `www.microsoft.com:443` and `www.microsoft.com`, so what the form shows is what the
  tunnel gets; the WebSocket Host field shows the address it falls back to.
- **The panel's address starts with `w-`.** A panel's secret path made by the panel itself
  (`k-` and eight hex digits) becomes `w-` with the same digits on its next start; the old
  address still opens it (it is sent on to the new one).
- **Update hint.** A `wormhole-manager` from before 1.2.0 cannot check releases signed
  with the new key; the error now says to get the current manager with the install line.

## 1.2.1 - 2026-11-16

- **Fix:** a `shadowtls` tunnel built in the panel with the handshake site left empty failed
  with `transport = "shadowtls" needs a [tunnel.shadowtls] section`. The panel now uses
  `www.microsoft.com:443` when the field is empty, for `shadowtls` alone and as a `multi`
  member.
- **Fix:** each transport of a `multi` tunnel now pings at the tunnel's fast pace, so a dead
  path is noticed in seconds rather than half a minute.

## 1.2.0 - 2026-11-15

New transports, each a sibling of an existing one, so the handshake, encryption, mux and KCP
layers above them are unchanged. Both servers need 1.2.0.

- **`icmp`** — the encrypted KCP of `paqet`, carried in the payload of ICMP echo (ping)
  packets over a raw socket, for the hardest routes where both UDP and TCP are blocked or
  throttled but ping still gets through. IPv4 and Linux only, needs root (or `CAP_NET_RAW`).
  The service opens the raw socket and adds scoped host firewall rules of its own (dropping
  only the kernel's own echo replies to the peer, so the traffic does not double), and removes
  them when it stops. The ICMP echo identifier stands in for a port, so several tunnels — and
  the host's own `ping` — stay apart. In the panel: pick *ICMP (ping)* as the transport in the
  tunnel wizard and editor. Sample configs: `configs/entry-icmp.toml`, `configs/exit-icmp.toml`.
  Guide: [Transports](docs/transports.md#icmp).
- **`dns`** — the encrypted KCP of `kcp`, wrapped in DNS query/response messages over UDP
  (port 53 on the listening side), for paths that pass only DNS. A direct server-to-server
  tunnel, so the sealed packet rides whole in a record's RDATA (not squeezed into the query
  name) and does not go through a recursive resolver. Works over IPv4 and IPv6; binding port
  53 needs root. The KCP MTU is capped so each DNS message stays within a common EDNS0 buffer,
  so throughput is lower — DNS is a last resort. In the panel: pick *DNS* as the transport.
  Sample configs: `configs/entry-dns.toml`, `configs/exit-dns.toml`. Guide:
  [Transports](docs/transports.md#dns).
- **`grpc`** — the tunnel carried as one bidirectional gRPC call over HTTP/2 (the `h2`
  crate, behind the default-on `grpc` cargo feature), to pass through CDNs and reverse
  proxies that speak gRPC. A stream transport like `tcp`/`ws`: the handshake, encryption and
  mux run on top, and the bytes travel in gRPC length-prefixed messages. This phase is
  cleartext HTTP/2 (h2c), so run it behind a TLS-terminating CDN or proxy; native TLS with
  ALPN `h2` is a planned follow-up. No root; IPv4 or IPv6. In the panel: pick *gRPC* as the
  transport. Sample configs: `configs/entry-grpc.toml`, `configs/exit-grpc.toml`. Guide:
  [Transports](docs/transports.md#grpc).
- **`xhttp`** — the tunnel streamed over one ordinary HTTP/1.1 request and response with
  chunked bodies (like XHTTP in Xray), for paths that pass only HTTP or that sit behind an
  HTTP CDN/proxy. A stream transport like `tcp`/`ws`, with no new dependency (the HTTP is
  written and parsed directly). Cleartext HTTP/1.1 in this phase, so run it behind a
  TLS-terminating front; native TLS is a planned follow-up. No root; IPv4 or IPv6. In the
  panel: pick *XHTTP* as the transport. Sample configs: `configs/entry-xhttp.toml`,
  `configs/exit-xhttp.toml`. Guide: [Transports](docs/transports.md#xhttp).

- **`shadowtls`** — a TLS tunnel disguised as a connection to a real HTTPS site
  (ShadowTLS v3 idea, behind the default-on `shadowtls` cargo feature). The listening side
  reads the TLS ClientHello: a real client proves itself with a token-keyed server name
  (SNI) and gets the tunnel; any other probe is relayed byte-for-byte to the genuine
  `[tunnel.shadowtls] handshake` site, so an active prober sees that site's real
  certificate and cannot tell the port from a reverse proxy in front of it. A stream
  transport like `tcp`/`ws`; needs no certificate of your own (unlike `wss`). No root; IPv4
  or IPv6. In the panel: pick *ShadowTLS* and fill in the handshake site. Sample configs:
  `configs/entry-shadowtls.toml`, `configs/exit-shadowtls.toml`. Guide:
  [Transports](docs/transports.md#shadowtls).
- **`multi`** — several tunnels in one. Pick two to eight of `tcp`, `ws`, `wss`, `quic`,
  `kcp`, `dns`, `grpc`, `xhttp` and `shadowtls` (`[tunnel.multi] transports`); each runs on a
  port of its own (the tunnel's port, then the next ones, or `ports`), sessions are kept over
  all of them, and every new connection or UDP flow goes to the one with the shortest expected
  wait, so no single path carries the whole load and a blocked transport leaves the others
  running. The generalisation of `auto`'s `spread`, with the list chosen. In the panel: pick
  `multi` in the tunnel wizard or editor and tap the transports; their ports are listed under
  the port field. Sample configs: `configs/entry-multi.toml`, `configs/exit-multi.toml`.
  Guide: [Transports](docs/transports.md#multi).
- **Fix:** the panel's delete dialog could stay open (and offer to delete again) when the
  tunnel's page went back to the list before the dialog closed itself.

Private networks:

- **IPIP** and **Geneve** link kinds, beside GRE and VXLAN, in the panel's private networks.
  IPIP is the lightest (IPv4 in IPv4, 20 bytes per packet, no key or port); Geneve is VXLAN's
  IETF-standard cousin (UDP port 6081 by default, 50 bytes). Both work over IPv4 and IPv6, are
  offered in *Add server* and when making a network, and the agent reports whether the kernel
  can make each. Guide: [Private networks](docs/networks.md#ipip-and-geneve).
- **WireGuard** private networks, the first **encrypted** link kind. The panel generates a
  Curve25519 key pair for each end (as `wg genkey` does), stores them, and hands each server only
  its own private key and the peer's public key — nothing is typed by hand. UDP (port 51820 by
  default), 60 bytes per packet, over IPv4 or IPv6; needs the `wireguard` module and the `wg`
  tool. Offered in *Add server* alongside GRE/VXLAN/IPIP/Geneve. Guide:
  [Private networks](docs/networks.md#wireguard).
- **6in4 (`sit`)** private networks — the one link kind whose own addresses are **IPv6**. It
  carries IPv6 inside an IPv4 packet (IP protocol 41, 20 bytes), so two servers get a private
  IPv6 link over an IPv4 path. The panel still reserves an IPv4 `/30` per link for bookkeeping but
  puts an IPv6 `/126` (a ULA derived from it) on the interface. Needs the `sit` module. Guide:
  [Private networks](docs/networks.md#6in4-sit).

## 1.1.0 - 2026-11-13

- **Two new ways to carry a `ws` / `wss` tunnel** (`[tunnel.ws] mode`, both servers 1.1.0):
  - `httpupgrade`: the same HTTP upgrade a CDN sees, then the tunnel's bytes with no WebSocket
    framing or masking: less CPU and overhead, through the same CDNs.
  - `tls` (wss only): TLS with the tunnel right inside, no HTTP: the lightest HTTPS look-alike
    for direct routes.
  In the panel: *Carried as*, under the transport in the tunnel wizard and editor.
- **A new look, in space.** The panel floats in a living galaxy (one light canvas behind every
  screen); the map is a 3D neon planet where servers stand in their cities and every tunnel is
  an arc of light from one side of the world to the other, drawn as a beam when it comes up;
  each tunnel's page shows it as a wormhole between two worlds. Drag the planet to turn it.
- **Lighter:** the panel's script is 16 % smaller (UTF-8 instead of escaped text), cards no
  longer blur the moving background, and every scene pauses off screen.
- The author's GitHub account is now **ByeCoder** (`github.com/ByeCoder/Wormhole`): update
  links, the manager script and the panel's update check follow it.

## 1.0.0 - 2026-11-13

The first release of Wormhole: a fast, encrypted tunnel between two servers, and a web panel to
run it.

- **The tunnel core.** One small Rust program per side (about 8 MiB of memory, no garbage
  collector) that carries TCP and UDP traffic from the **entry** to the **exit**, in `reverse`
  (the exit dials the entry) or `direct` mode.
- **Eight transports:** `tcp`, `tcpmux`, `ws`, `wss` (also behind a CDN), `quic` (optionally
  sealed with `obfs`), `kcp`, `paqet` (KCP in synthetic TCP over a raw socket, firewall rules
  added by itself) and `spoof` (like `paqet`, with a forged source address for a Layer-3
  whitelist firewall). `auto` picks a working one, and with `[tunnel.mux] spread = true` keeps
  `tcpmux`, `kcp` and `ws` together and spreads users over them.
- **Profiles and tuning** for speed, games and lossy routes; UDP over any transport; real user
  addresses for Xray and others with the PROXY protocol; per-address and UDP flow limits.
- **The web panel:** servers and tunnels on a live map, a tunnel wizard, charts, logs, usage,
  a speed test and a benchmark that finds the transport that gets through best, GRE and VXLAN
  private networks, Telegram alerts, encrypted backups and signed updates for the panel and
  every agent.
- **The manager script** (`wormhole-manager`): install, update, uninstall, the panel and the
  agent, with signed release checks.
