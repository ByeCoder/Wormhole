# Configuration reference

One TOML file per side, `/etc/wormhole/config.toml` by default. Only `role`, `mode` and
`[tunnel]` (with its `token`) are required; everything else has a default, and most
defaults come from the [profile](profiles.md). `wormhole check -c <file>` validates a file
and prints the values in effect.

Unknown keys are errors, so a typo is caught rather than ignored.

## Top level

| Key | Values | Default | Notes |
|---|---|---|---|
| `role` | `entry`, `exit` | required | The entry owns the `[[forward]]` rules. |
| `mode` | `reverse`, `direct` | required | `reverse`: the exit dials the entry. `direct`: the entry dials the exit. |
| `profile` | `balanced`, `ultraspeed`, `gaming` | `balanced` | See [Profiles](profiles.md). `throughput` is accepted as the old name of `ultraspeed`. |

## `[tunnel]`

| Key | Values | Default | Notes |
|---|---|---|---|
| `transport` | `auto`, `multi`, `tcp`, `tcpmux`, `ws`, `wss`, `quic`, `kcp`, `paqet`, `spoof`, `icmp`, `dns`, `grpc`, `xhttp`, `shadowtls` | `tcp` | Same on both sides. `auto` is *smart* in the panel. See [Transports](transports.md). |
| `listen` | `host:port` | | Listening side: entry in reverse mode, exit in direct mode. |
| `remote` | `host:port` | | Dialing side: the other side's address (or a CDN edge). Resolved on every attempt. |
| `fallback_remotes` | up to 3 `host:port` | `[]` | Dialing side, with mux: other addresses of the same server, tried in order after `remote` ([more than one address](transports.md#more-than-one-address)). From 1.3.0 with `auto`, from 1.5.0 with the other mux transports (not with `multi`, `mux.spread`, or `separate_download`). |
| `auto_transports` | list of `tcpmux`, `kcp`, `ws`, `quic`, `wss` | `["tcpmux", "kcp", "ws"]` | Only with `auto`: the transports it opens and tries, in order ([smart](transports.md#smart-auto)). Same on both sides; from 1.5.0. |
| `separate_download` | `true`, `false` | `false` | Split each multiplexed session across two paired connections — one for uplink (`entry -> exit`) and one for downlink (`exit -> entry`) — over any single-connection transport except `quic`, `auto` and `multi` (1.4.0+ on both sides). Turns mux on automatically. See [Transports](transports.md#separate-download). |
| `download_remote` | `host:port` | `remote` | Dialing side, with `separate_download = true`: optional distinct address/port (for example direct server IP instead of CDN edge) dialed for the downlink leg. |
| `download_listen` | `host:port` | `listen` | Listening side, with `separate_download = true`: optional second listener address/port for the downlink leg. Required when `download_transport` differs from `transport`. |
| `download_transport` | single transport | `transport` | Optional distinct transport for the downlink leg (for example upload over `xhttp` or `wss`, download over `tcpmux` or `kcp`). Same on both sides; requires `download_listen` on the listening side. |
| `token` | at least 16 characters | required | Same on both sides. Generate with `wormhole token`. |
| `encryption` | `auto`, `chacha20-poly1305`, `aes-256-gcm`, `none` | `auto` | `auto` dials with AES-256-GCM on CPUs with AES instructions, else ChaCha20-Poly1305, and accepts either. `none` only authenticates; set it on both sides or neither. `quic` always uses TLS 1.3: leave `auto`. |
| `pool` | at least 1 | `8` | Reverse mode without mux: idle connections the exit keeps open. |
| `speedtest` | `true`, `false` | `true` | The exit answers speed test streams from `wormhole speedtest` on the entry side (at most 136 at once). They only produce, read and echo data. See [Speed test](speedtest.md). |

## `[tunnel.mux]`

Many user connections as streams over a few long-lived tunnel connections. Must be on
or off on both sides.

| Key | Values | Default | Notes |
|---|---|---|---|
| `enabled` | `true`, `false` | on for `tcpmux`, `ws`, `wss`, `kcp`, `quic`; off for `tcp` | `tcpmux` and `quic` cannot turn it off. |
| `connections` | 1-64 | profile (`quic`: 2) | Long-lived connections the dialing side keeps. |
| `max_streams` | 1-16384 | 4096 | Concurrent streams per connection. A stream is one user connection or UDP flow; when every connection has this many, new ones wait and then fail (*every tunnel connection is full* in the log), while the open ones keep working. Each side checks its own limit. |
| `stream_window` | 16 KiB - 16 MiB | profile | Bytes a stream may have in flight. One stream moves at most one window per round trip. |
| `max_lifetime_secs` | at least 60 | off | Replace each connection after this long (streams on it finish first). |
| `coalesce` | `true`, `false` | on (`gaming`: off) | Gather frames into larger writes (speed) or write each at once (latency). |
| `ping_interval_secs` | 1-600 | `tuning.keepalive_secs`; 2 with `auto` or `fallback_remotes` | Pings; a peer silent for twice this long (or 20 s on `multi` / `mux.spread`) is dead. Also QUIC's keep-alive. Keep it at 90 or less behind a CDN. |
| `datagram_buffer` | 16 KiB - 64 MiB | profile | UDP bytes a session queues for sending; more are dropped. |
| `datagram_queue` | 8-65536 | profile | UDP packets each flow queues on the receiving side; the oldest are dropped. |
| `notsent_lowat` | 0, or 4 KiB - 16 MiB | 16384 | `TCP_NOTSENT_LOWAT` on TCP connections carrying mux, so UDP and new data are not stuck behind a kernel backlog. 0 turns it off. Linux only. |
| `spread` | `true`, `false` | off | `transport = "auto"` only: the dialing side keeps sessions over `tcpmux`, `kcp` and `ws` at once and spreads connections over them (see [Transports](transports.md#every-transport-at-once-spread)). |

## `[tunnel.ws]` (`ws`, `wss`)

| Key | Side | Default | Notes |
|---|---|---|---|
| `mode` | both | `websocket` | How the bytes travel: `websocket` (binary frames), `httpupgrade` (the same upgrade, then bare bytes) or, for `wss` only, `tls` (bare bytes right after TLS, no HTTP; also accepted as `raw`). Must match on both sides; 1.1.0 or newer. See [Transports](transports.md#httpupgrade-and-plain-tls). |
| `path` | both | `/` | Must match on both sides; any other path gets a `404` page. |
| `host` | both | | Dialer: the `Host` header (and SNI for `wss`), so `remote` can be a CDN IP. Listener: requests for any other host are rejected. |
| `early_data` | dialer | `false` | Put the tunnel hello inside the upgrade request, saving a round trip. The listener always accepts it. |
| `user_agent` | dialer | a desktop Chrome | |
| `headers` | dialer | | Extra request headers, e.g. `{ "Accept-Language" = "en-US,en;q=0.9" }`. Headers Wormhole sets itself cannot be overridden. |

## `[tunnel.tls]` (`wss`)

| Key | Side | Notes |
|---|---|---|
| `cert`, `key` | listener | PEM certificate chain and private key. Reloaded when the files change, so certificate renewals need no restart. |
| `sni` | dialer | Server name in the TLS handshake. Default: `ws.host`, then the host in `remote`. |
| `pin_sha256` | dialer | Accept only this certificate (for self-signed ones). Print it with `wormhole pin cert.pem`. |
| `insecure` | dialer | Accept any certificate. Warned; prefer `pin_sha256`. |

Without `pin_sha256` or `insecure`, the dialer checks the certificate against the Mozilla
root certificates.

## `[tunnel.quic]` (`quic`)

| Key | Default | Notes |
|---|---|---|
| `congestion` | `cubic` | `cubic`, `bbr` or `newreno`. BBR keeps its speed under random loss but is experimental in quinn and fills queues (warned). |
| `sni` | the host in `remote` (none for an IP) | Dialer only. |
| `alpn` | `h3` | Must match on both sides. |
| `obfs` | `false` | Seal every UDP packet with a key derived from the token, so the traffic does not look like QUIC (see [Transports](transports.md#obfs)). Must be the same on both sides. Costs 28 bytes a packet, and some CPU. |

## `[tunnel.kcp]` (`kcp`)

[Paqet](paqet.md) uses this table with an MTU cap of 1430, or 1417 with FEC.

| Key | Values | Default | Notes |
|---|---|---|---|
| `mode` | `normal`, `fast`, `fast2`, `fast3`, `manual` | `fast2` | Presets from gentle to aggressive (below). |
| `nodelay`, `interval_ms`, `resend`, `no_congestion` | | from `fast2` | `manual` mode only. `interval_ms` 10-1000, `resend` at most 10. |
| `send_window` | 16-32768 packets | 1024 | About bandwidth x RTT / 1300 fills the path; smaller queues less but keeps less speed under loss. |
| `recv_window` | 128-32768 packets | 1024 | |
| `mtu` | 576-1443 | 1350 | KCP packet size; at most 1429 with FEC. |
| `fec_data`, `fec_parity` | 1-64 and 1-32, or both 0 | off (`gaming`: 10 and 3) | Reed-Solomon FEC per sending side: `fec_parity` parity packets per `fec_data` data packets. Both 0 turns it off. |
| `datagrams` | `true`, `false` | `true` | UDP flows travel beside KCP. `false`: inside its reliable stream, as in v0.4 (never lost, but they wait for retransmissions). |

| Preset | nodelay | interval | resend | congestion control |
|---|---|---|---|---|
| `normal` | off | 40 ms | 2 | off |
| `fast` | off | 30 ms | 2 | off |
| `fast2` | on | 20 ms | 2 | off |
| `fast3` | on | 10 ms | 2 | off |

## `[tunnel.sockopt]`

Kernel options for this side's tunnel connections over TCP (`tcp`, `tcpmux`, `ws`, `wss`,
`grpc`, `xhttp`, `shadowtls`, and the TCP members of `auto` and `multi`), Linux only.
Everything is unset by default and keeps the system's value; most tunnels need none of it.
The connections of users and to targets are not touched. `quic`, `kcp`, `paqet`, `spoof`,
`icmp`, and `dns` do not use the kernel's TCP and refuse the table; `auto` and `multi` apply
it only on their TCP members.

| Key | Values | Notes |
|---|---|---|
| `mss` | 536-8960 bytes | `TCP_MAXSEG`, the largest segment. For a path that loses larger packets: the tunnel connects, then stalls. Set on one side, it holds for both directions. |
| `user_timeout_secs` | 5-3600 | `TCP_USER_TIMEOUT`: a connection whose data is not acknowledged for this long is closed. The kernel by itself retries for about 15 minutes. Most useful without mux, whose pings find a dead link anyway. |
| `congestion` | `bbr`, `cubic`, ... | `TCP_CONGESTION`, for what this side sends. If the kernel does not have it, the tunnel runs with the system's and says so in the log. |
| `interface` | a name such as `eth1` | `SO_BINDTODEVICE`: the tunnel's connections use only this interface, listening side too. |
| `mark` | 1-4294967295 | `SO_MARK`, for `ip rule` and nftables. |
| `custom` | a list, at most 16 | Any other option by its numbers (below). |

```toml
[tunnel.sockopt]
mss = 1360
user_timeout_secs = 20
congestion = "bbr"
interface = "eth1"
mark = 100
```

Except for `congestion`, an option the kernel refuses stops the connection and is named in
the log, so a wrong interface never sends the tunnel another way without a word. `wormhole
check` tries them all. In the panel they are under **TCP socket options** in the wizard and
on a tunnel's edit page (1.5.0 or newer on the server that has them).

**`custom`** is a raw `setsockopt` call. A whole number is passed as a C `int`, text as its
bytes; `level` is 6 (TCP) unless set. It is set before the socket connects or listens, and
accepted connections take over what the kernel lets them. Wormhole sets `TCP_NODELAY`,
keep-alive, `dscp` and `notsent_lowat` after it: use their own keys for those. A wrong
number can slow the tunnel down or stop it, so the panel shows only how many there are and
keeps them.

```toml
[[tunnel.sockopt.custom]]
opt = 10          # TCP_WINDOW_CLAMP
value = 1048576
```

## `[[forward]]` (entry only)

One table per rule; as many as needed.

| Key | Values | Default | Notes |
|---|---|---|---|
| `listen` | `host:port` | required | Where users connect, on the entry. |
| `target` | `host:port` | required | Resolved and dialed on the exit. |
| `protocol` | `tcp`, `udp`, `tcp+udp` | `tcp` | `tcp+udp` serves both on the same port. Use mux for UDP. |
| `duplicate` | 1-3 | 1 | UDP: send each packet this many times in all, both ways. Copies go only where packets may be lost (`kcp`, `quic`). |
| `duplicate_gap_ms` | 0-50 | 5 | Time between the copies of a packet. |
| `proxy_protocol` | `v1`, `v2` | off | TCP rules (`tcp`, `tcp+udp`): the exit starts every connection to the target with a PROXY protocol header carrying the user's address. See below. |
| `direct_download` | `true`, `false` | `false` | Marks the rule for client direct-from-exit separate download (`3x-ui` / Xray XHTTP `downloadSettings`, 1.4.0+): users upload via the entry (`listen`) and download directly from the exit (`target` port). Enables the ready-to-copy XHTTP share-link & subscription converter on the tunnel's panel page. See [Half tunnel](direct-download.md) and [Transports](transports.md#separate-download). |

### Real user addresses (`proxy_protocol`)

Without it, every user reaches the target from the exit server's own Wormhole process, so
Xray sees `127.0.0.1` for everyone: per-account IP and device limits in 3x-ui or
Marzban, Xray's access log, IP routing rules and fail2ban on the exit server all see one
address. With `proxy_protocol`, the exit writes a PROXY header (HAProxy's format, `v1`
text or `v2` binary) to the target before any user data, naming the user's address and
port and the entry port they connected to. Xray reads both versions; `v2` is the
smaller.

```toml
[[forward]]
listen = "0.0.0.0:443"
target = "127.0.0.1:443"
proxy_protocol = "v2"
```

> **Warning:** the target must expect the header. In Xray turn on
> `"acceptProxyProtocol": true` in the inbound's `streamSettings.sockopt` (in 3x-ui: the
> inbound's **Proxy Protocol** switch) for exactly the ports behind these rules. A target
> that does not expect it reads the header as the start of the user's traffic, and every
> connection through that port breaks. Turn it on in Xray and in Wormhole together.

- Both servers need Wormhole 1.0.0 or newer: the entry sends the user's address with each
  connection, and an older exit refuses such connections.
- TCP only. UDP flows never get a header (Xray does not take one on UDP), so a
  `tcp+udp` rule sends one on its TCP connections only, and a `udp` rule refuses the
  setting.
- The health probe only connects to the target and closes, sending nothing, so it does
  not trip a target that expects headers.

## `[tuning]`

Overrides of the profile's values.

| Key | Values | Default | Notes |
|---|---|---|---|
| `nodelay` | `true`, `false` | `true` | `TCP_NODELAY` on user and target connections. |
| `buffer_size` | at least 1024 bytes | profile | Relay buffer per connection. |
| `keepalive_secs` | | 30 (`gaming`: 10) | TCP keep-alive, and the default ping interval. QUIC and KCP ping every third of it. |
| `dial_timeout_secs` | | 10 | Connecting to the other side or a target. |
| `handshake_timeout_secs` | | 10 | The tunnel handshake. |
| `threads` | at least 1 | one per CPU core | Worker threads. |
| `udp_timeout_secs` | 5-3600 | 60 | A UDP flow ends after this long without packets. |
| `udp_max_flows` | 1-65536 | 4096 | UDP flows (client addresses) per rule; packets from more clients are dropped (existing flows go on). Each flow is one stream of a tunnel connection. In the panel: *UDP clients per port* in the wizard and on a tunnel's edit page (1.0.0 or newer on the entry server). |
| `max_conns_per_ip` | 0 or more | 0 (off) | Entry side: user connections and UDP flows one client address may have open, over all rules; more are closed at once. Users on mobile networks often share one address, so keep it well above what one person uses. |
| `dscp` | a name (`ef`, `af41`, `cs4`, ...) or 0-63 | off | DSCP mark on tunnel sockets and the exit's UDP sockets to targets. Not on QUIC sockets. See [UDP and games](udp-and-games.md#dscp). |

## `[control]`

A local socket on each side, through which `wormhole status` reads the running daemon's
counters (both sides, see [Status](status.md)) and `wormhole speedtest` uses its sessions
(the entry side, see [Speed test](speedtest.md)). Linux only.

| Key | Default | Notes |
|---|---|---|
| `socket` | the config file's path with `.sock` (`/etc/wormhole/main.toml` gives `/etc/wormhole/main.sock`) | Owner only. If it cannot be made, the tunnel runs without it and logs a warning. |

## `[log]`

| Key | Values | Default |
|---|---|---|
| `level` | `error`, `warn`, `info`, `debug`, `trace` | `info` |
| `color` | `auto`, `always`, `never` | `auto` |

`RUST_LOG=wormhole=debug` in the environment overrides `level`. With `color = "auto"`, log
lines are coloured on a terminal unless `NO_COLOR` is set.

`wormhole run` starts with a banner: the version, and what this side is about to do (its
role and mode, transport, profile, addresses and forward rules). On a terminal, each
line then shows the local time, a coloured level badge and the fields. Under systemd,
lines carry systemd's priority prefix instead, so `journalctl` highlights warnings and
errors itself and `journalctl -u wormhole -p warning` shows only those.

## Settings that must match on both sides

`transport`, `token`, mux on or off, `ws.path`, `quic.alpn`, `quic.obfs`, and `encryption = "none"`
(both or neither). A mismatch fails the handshake with an error saying which setting
differs, where the protocol can tell.

### `[tunnel.spoof]` (spoof only)

| Key | Values | Default | Meaning |
|---|---|---|---|
| `spoof_ip` | IPv4, `A-B` range, or CIDR (`/8`–`/32`) | — | This side's forged source address or range (1.5.0+ for ranges/CIDRs). Exclusive with `spoof_ips`. |
| `spoof_ips` | list of IPv4 / `A-B` / CIDR | — | Forged source addresses or ranges, cycled round-robin across packets. |
| `spoof_ips_file` | file path | — | File of forged source IPv4s, ranges, CIDRs or `wormhole spoof-scan` output lines (`#` comments allowed; 1.5.0+). May be used alone or alongside `spoof_ip` / `spoof_ips`. |
| `peer_ip` | IPv4 | — | The peer's real IPv4 address, where replies go. Required on the listening side. |
| `peer_spoof_ip` | IPv4, `A-B` range, or CIDR | — | Optional receive filter: the forged source IP or range the peer sends from. |
| `protocol` | `tcp`, `udp`, `icmp`, `icmpv6`, `tcp-ack` | `tcp` | Carrier protocol for both directions (`tcp` sends SYN segments; `icmpv6` sends IP protocol `58` over IPv4; 1.5.0+). |
| `send_protocol` | `tcp`, `udp`, `icmp`, `icmpv6`, `tcp-ack` | `protocol` | Outgoing carrier protocol override for asymmetric paths (1.5.0+). |
| `recv_protocol` | `tcp`, `udp`, `icmp`, `icmpv6`, `tcp-ack` | `protocol` | Incoming carrier protocol override for asymmetric paths (1.5.0+). |
| `recv_port` | 1–65535 | `remote`'s port | Dialing side only: local receive port (or ICMP identifier) so the dialer does not collide with forwarded ports like `443` (1.5.0+). |
| `peer_port` | 1–65535 | `listen`'s port | Listening side only: destination port (or ICMP identifier) on `peer_ip`, matching the dialer's `recv_port` (1.5.0+). |
| `port` | 1–65535 | the receive port | Forged TCP/UDP source port. |
