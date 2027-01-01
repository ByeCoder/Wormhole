# Transports

The transport is how the tunnel travels between the two servers. It is one line,
`tunnel.transport`, and must be the same on both sides.

```mermaid
flowchart TD
    A{Does UDP reach the<br/>other server reliably?} -->|no, or unsure| B{Is there a CDN or<br/>reverse proxy in between?}
    A -->|yes| C{Is the path lossy?<br/>long, international, throttled}
    B -->|yes| WS[ws / wss]
    B -->|no| TM[tcpmux, wss to look like HTTPS,<br/>or paqet when TCP passes and UDP does not]
    C -->|yes| K[kcp<br/>or quic with BBR]
    C -->|no| TM2[tcpmux<br/>or quic]
```

| Transport | What goes over the network | Use it when |
|---|---|---|
| `tcp` | one TCP connection per user connection | simple setups, the most speed on one connection |
| `tcpmux` | a few long-lived TCP connections carrying all user connections | many user connections; fewer connections between the servers |
| `ws` | WebSocket over TCP (HTTP) | behind a CDN or reverse proxy that talks HTTP to the origin |
| `wss` | WebSocket over TLS (HTTPS) | behind a CDN, or on its own to look like an HTTPS site |
| `ws` / `wss` + `mode = "httpupgrade"` | the same HTTP upgrade, then bare bytes (no WebSocket frames) | as `ws` / `wss`, with less CPU and overhead |
| `wss` + `mode = "tls"` | TLS and the tunnel inside, no HTTP | to look like an HTTPS server, the lightest way; not through a CDN |
| `quic` | QUIC over UDP: streams and datagrams, TLS 1.3 | UDP flows without head-of-line blocking; paths where UDP works well |
| `kcp` | KCP over UDP, every packet encrypted, optional FEC | lossy links where TCP collapses; games |
| [`paqet`](paqet.md) | the same encrypted KCP, in raw TCP segments with no handshake (IPv4, Linux) | UDP is blocked or throttled but TCP gets through |
| `icmp` | the same encrypted KCP, in the payload of ICMP echo (ping) packets (IPv4, Linux, root) | UDP and TCP are blocked but ping still gets through |
| `dns` | the same encrypted KCP, wrapped in DNS query/response messages over UDP 53 | only DNS passes; a direct server-to-server link |
| `grpc` | the tunnel as a bidirectional gRPC call over HTTP/2 (cleartext h2c in this phase) | behind a CDN or reverse proxy that speaks gRPC |
| `xhttp` | the tunnel streamed over an HTTP/1.1 request/response with chunked bodies | only HTTP passes, or behind an HTTP CDN/proxy |
| [`multi`](#multi) | several of the above at once, each on its own port, one tunnel | no single way is reliable; to spread the load over several paths |

Everything except `quic` runs the same layers on top: the handshake (mutual
authentication with the token, X25519 for forward secrecy), AEAD records, and mux.

## `tcp` and `tcpmux`

`tcp` opens one tunnel connection per user connection. In reverse mode the exit keeps
`pool` connections ready so a new user does not wait for the handshake; in direct mode
the user's first bytes ride along with the handshake.

`tcpmux` is `tcp` with mux: a few long-lived connections, each carrying many streams
with their own flow control. Opening a stream costs no round trip. On Linux, Wormhole sets
`TCP_NOTSENT_LOWAT` on these connections so the kernel does not hold a backlog that
UDP packets and new streams would wait behind.

Both are the fastest choice on a clean path. On a lossy one, TCP's congestion control
halves its rate on every loss: at 1 % loss on a 60 ms path, about 2 Mbit/s.

## `ws` and `wss`

A WebSocket that looks like a browser's, over plain HTTP (`ws`) or TLS (`wss`). They
work through CDNs and reverse proxies ([guide](CDN.md)).

- **Early data** (`ws.early_data = true` on the dialer) puts the tunnel hello inside
  the upgrade request, saving a round trip through the CDN.
- **Anything that is not a valid upgrade** on the configured path gets the `404` page of
  a stock nginx.
- **`wss` certificates:** a real one (Let's Encrypt), reloaded when the files change, or
  a self-signed one pinned on the dialer with `tls.pin_sha256` (`wormhole pin cert.pem`).
- Keep pings at 90 s or less behind a CDN, which closes idle WebSockets after about
  100 s. `wormhole check` warns otherwise.

## HTTPUpgrade and plain TLS

`[tunnel.ws] mode` changes what runs inside a `ws` or `wss` connection. It must be the same on
both sides, and both servers need 1.1.0 or newer. In the panel's tunnel wizard it is *Carried
as*, under the transport, for `ws` and `wss`.

```toml
[tunnel]
transport = "wss"

[tunnel.ws]
mode = "httpupgrade"   # or "websocket" (the default), or "tls" (wss only)
path = "/api/v1/upload"
```

- **`websocket`** (default): RFC 6455 binary frames. The dialing side masks every byte it sends
  (the standard requires it of a client) and both sides add a frame header to every write.
- **`httpupgrade`**: the dialing side sends exactly the same upgrade request (a CDN or reverse
  proxy sees a WebSocket and treats it as one) and the listening side answers `101` as before;
  after that the tunnel's own bytes go as they are, with no framing and no masking. It saves the
  XOR of every byte on the dialing side and 2 to 14 bytes per write, which shows at high speeds
  and on small CPUs. Early data, the path, `host`, the `404` page for anything else, and real or
  pinned certificates work as with `websocket`. Cloudflare and nginx pass it, as they do Xray's
  `httpupgrade`; a proxy that inspects WebSocket frames does not (use `websocket` there).
- **`tls`** (`wss` only; also accepted as `raw`): TLS, and the tunnel's bytes right after the
  TLS handshake, with no HTTP at all. On the wire it is an ordinary HTTPS connection to the
  name in `tls.sni`, with the least overhead of the TLS transports. No CDN can carry it (a CDN
  needs HTTP), so it is for direct routes. Anything that connects without the token gets a
  TLS handshake and then silence, as a server would. `path`, `host` and `early_data` are not
  used.

All three run the same handshake, records and mux on top, so encryption, profiles, UDP and
the panel's charts are the same.

## `quic`

QUIC (quinn), over UDP:

- Each user connection is its own QUIC stream: a lost packet delays only its own
  stream.
- UDP flows travel as QUIC datagrams. Packets too large for a datagram (above about
  1,200 bytes) go on the flow's stream instead, so they still arrive.
- Both sides prove the token with mutual TLS 1.3 using keys derived from it: no
  certificate files.
- Congestion control: `cubic` (default), `bbr` (keeps its speed under random loss, but
  fills queues; experimental in quinn) or `newreno`.
- The handshake reads as HTTP/3 (ALPN `h3`, SNI of the remote host), unless `obfs` is on.

Some networks throttle or block UDP, and UDP on port 443 in particular. Treat `quic` as
an option for paths where UDP works, with `tcpmux` or `wss` as the fallback.

### `obfs`

QUIC's first packets can be read by anyone, so a network that looks for QUIC (and filters
by the SNI in it) can spot and drop it even where other UDP passes. `obfs = true` in
`[tunnel.quic]`, on both sides, seals every UDP packet with a key derived from the token
(ChaCha20-Poly1305, as `kcp` does): on the wire there is no QUIC header or version to
match, and the port answers nothing that was not sealed with the token. It changes nothing
inside: the TLS 1.3 handshake and the streams run as before.

- It costs 28 bytes a packet (QUIC's packet size is lowered by as much, so the packets on
  the wire stay the same size) and some CPU.
- Both sides must agree. A side that does not speak it sees noise, and the other side
  times out connecting. In the panel's tunnel wizard it is a switch under the transport,
  on by default for `quic`.
- It hides the protocol, not the fact that UDP flows to this address; where all UDP is
  blocked it does not help (use `tcpmux` or `wss`).

The link between the panel and a server can be `quic` too, and that one is always sealed, with no
setting: [The web panel](panel.md#connect-another-server).

## `kcp`

KCP is an ARQ protocol over UDP that resends aggressively and keeps its rate under
loss, where TCP collapses.

- **Every UDP packet is sealed** with a key from the token, so the port answers nothing
  else and KCP's headers are hidden. The handshake, records and mux run inside it as
  over TCP.
- **Presets** from gentle to aggressive (`normal`, `fast`, `fast2`, `fast3`) or
  `manual`.
- **FEC** (`fec_data` / `fec_parity`): Reed-Solomon parity rebuilds lost packets without
  a resend. The gaming profile turns on 10 / 3.
- **UDP flows travel beside KCP's stream**, never waiting for a lost segment. With FEC
  on, lost ones are mostly rebuilt. `datagrams = false` keeps them in the stream
  instead.
- **Its window can overfill a small path.** The default (1024 packets) is sized for
  fast links; about bandwidth x RTT / 1300 packets queues less.

KCP runs in user space, a packet at a time, so on localhost it reaches a fraction of
TCP's speed (hundreds of Mbit/s). Between two servers this rarely matters.

## `paqet`

Paqet carries the packets of `kcp` (sealed with the token, with the same presets, FEC and
windows) inside raw TCP segments instead of UDP datagrams. Each segment looks like data on an
established TCP connection, and there is no handshake. It is for routes that block or throttle
UDP but let TCP through.

- **Nothing to set up.** The tunnel service opens the raw socket and adds the host firewall
  rules Paqet needs, and removes them when the tunnel stops.
- **IPv4 only, and not over GRE or VXLAN**: inside a private network a filter sees only the
  outer packets, so Paqet gains nothing there. The panel offers neither for Paqet.
- **The same settings as `kcp`:** the profile, `[tunnel.mux]`, `[tunnel.kcp]` and `[tuning]`.
- **It needs a path that passes TCP without a handshake.** A stateful firewall in front of a
  server that drops such segments stops it (`handshake timed out`).

The whole guide, with examples and troubleshooting: [Paqet over raw TCP](paqet.md).

## `icmp`

`transport = "icmp"` carries the packets of `kcp` (sealed with the token, same presets, FEC
and windows) inside the payload of **ICMP echo requests** — ordinary `ping` packets — over a
raw socket. It is for the hardest routes, where both UDP and TCP are blocked or throttled but
ICMP (ping) still passes.

```toml
[tunnel]
transport = "icmp"
listen = "0.0.0.0:4000"       # acceptor: the port is the ICMP echo identifier, not a TCP/UDP port
# remote = "203.0.113.9:4000" # dialer: the peer's real address and its identifier
```

- **Nothing to set up.** The tunnel service opens the raw socket and adds scoped host
  firewall rules of its own, and removes them when it stops. Both ends send echo *requests*,
  so the only echo *replies* on the wire are the kernel's own answers; one firewall rule
  drops those for the peer, which keeps the traffic from doubling without touching the
  tunnel.
- **The port is an ICMP identifier, not a real port.** ICMP has no ports, so Wormhole uses
  the echo identifier (from `listen` / `remote`) to tell several tunnels — and the host's own
  `ping` — apart. It reserves no TCP or UDP port.
- **IPv4 only, needs root** (or `CAP_NET_RAW`), **and not over GRE or VXLAN**: inside a
  private network a filter sees only the outer packets, so the disguise gains nothing. The
  panel offers neither for `icmp`.
- **The same settings as `kcp`:** the profile, `[tunnel.mux]` and `[tuning]`. (`[tunnel.kcp]`
  custom tuning is a Paqet-only field in the panel; `icmp` uses the profile's KCP presets.)
- **It needs a path that passes ICMP echo.** Where ping is dropped or rate-limited, use
  `paqet` or `wss`.

Both ends send echo requests (never replies), so there is no ping/pong pairing; the echo
sequence and identifier fields carry the two ends' identifiers so replies find their way,
and the two ends differ even on loopback. Needs 1.2.0 on both servers.

## `dns`

`transport = "dns"` carries the packets of `kcp` (sealed with the token) wrapped in **DNS
query/response messages** over UDP. The dialing side sends queries, the listening side
responses, so a filter that passes only DNS on UDP 53 lets the tunnel through.

```toml
[tunnel]
transport = "dns"
listen = "0.0.0.0:53"         # acceptor: UDP 53, where a DNS filter expects traffic (needs root)
# remote = "203.0.113.9:53"   # dialer: the peer's address and DNS port
```

- **A direct server-to-server tunnel, not through a resolver.** Because the two servers
  talk straight to each other, the sealed packet rides whole in a record's RDATA rather
  than being squeezed into the query name (which a real recursive resolver would cap). It
  looks like DNS to a filter on the path; it will not survive being forwarded through a
  real DNS server.
- **Port 53 needs root** (or `CAP_NET_BIND_SERVICE`) on the listening side, to bind the
  privileged port. The dialing side needs nothing special.
- **Works over IPv4 and IPv6**, and over a private network if you like (unlike the raw
  transports).
- **A small MTU.** Each packet is wrapped in a DNS message kept within a common EDNS0
  buffer, so the KCP MTU is capped (about 1136 bytes); throughput is lower than the other
  transports. DNS is a last-resort carrier.
- **The same settings as `kcp`:** the profile, `[tunnel.mux]` and `[tuning]`.

In the panel: pick *DNS* as the transport in the tunnel wizard and editor. Needs 1.2.0 on
both servers.

### Through DNS resolvers (`[tunnel.dns]`)

When a shutdown leaves only DNS working, the two servers may not reach each other at all,
but the inside server can still ask a DNS resolver, and the resolver can still ask the
outside world. With `[tunnel.dns]`, `dns` goes that way: the dialing side sends its packets
as **DNS queries to ordinary resolvers**, and they pass them on to the listening side as
the **authoritative server of a domain** delegated to it. Give it as many resolvers as you
like — single addresses, whole ranges, or a file of them: it **tests every one** first,
**uses the ones that answer**, spreads the queries over them, and sets aside the ones that
stop.

```toml
# the listening side (outside): answers for the domain on UDP 53
[tunnel]
transport = "dns"
listen = "0.0.0.0:53"
[tunnel.dns]
domain = "t.example.com"            # or a list: ["t.example.com", "t.example.net"]
# fallback = "127.0.0.53"           # pass other names on to this DNS server (else refused)

# the dialing side (inside): queries go through these resolvers
[tunnel]
transport = "dns"
remote = "203.0.113.9:53"           # the other server (for the status; traffic goes via resolvers)
[tunnel.dns]
domain = "t.example.com"
resolvers = ["8.8.8.8", "1.1.1.1:53", "5.160.0.0/24", "[2001:db8::/120]:53"]
resolvers_file = "/etc/wormhole/resolvers.txt"   # more, one or more per line, # comments
duplicate = 2                       # 1–4: each packet through as many resolvers
setup_duplicate = 3                 # 1–8: the same for a connection's first seconds
balance = "hybrid"                  # how the next resolver is picked (below)
base64 = false                      # answers in base64, for resolvers that mangle binary
scan = true                         # test every resolver first
scan_save = "/var/lib/wormhole/resolvers-ok.txt"  # the ones that passed, quickest first
```

**The domain.** At your DNS provider, give the listening server a name and delegate a
subdomain to it:

```text
ns.example.com.  A   203.0.113.9        ; the listening server
t.example.com.   NS  ns.example.com.
```

Several domains (each delegated the same way) spread the queries over more names; both
sides list the same ones.

**The resolvers.** Each entry is `IP`, `IP:port`, `CIDR` or `CIDR:port` (port 53 if left
off; IPv6 with a port in brackets). A range stands for every address in it — IPv4 `/16` to
`/32`, IPv6 `/112` to `/128` — so `5.160.0.0/24` is 254 resolvers to try. Repeats count
once; up to 65 536 in all.

**The test (scan).** When the tunnel starts, every resolver is tested through the listener
itself, 64 at a time (`scan_parallel`). A test is a small query whose answer must come back
whole with the token it carried; then the largest query name it passes (**upload**) and the
largest answer it brings back (**download**) are found by halving, each between
`min_upload`/`max_upload` (default 40 to all the domain leaves room for) and
`min_download`/`max_download` (default 100 to 1200). Each probe waits `scan_timeout_ms`
(1500) and is sent again `scan_retries` times (1). The tunnel starts as soon as the first
resolver passes; the rest join as they pass. The log sums it up (`dns: resolvers tested
answering=… upload=… download=…`), and with `scan_save` the ones that passed are written
to a file that `resolvers_file` can read back. `scan = false` skips the test and uses all
of them at once, at the largest sizes.

`wormhole dns-scan -c config.toml [--save file]` runs the same test by hand on the dialing
side and lists what answered, with the sizes and round trips — handy to sort a long list
before a shutdown.

**Picking resolvers (`balance`).**

| `balance` | Each query goes to |
|---|---|
| `hybrid` (default) | the shortest round trip, weighed up by losses |
| `round-robin` | each in turn |
| `random` | a random one |
| `least-loss` | the fewest losses |
| `lowest-latency` | the shortest round trip |
| `loss-then-latency` | the fewest losses, then the shortest round trip |
| `least-loss-top-random` | a random one of those within 5 % of the fewest losses |
| `least-loss-top-round-robin` | those, in turn |

The ones that go by score send a few queries elsewhere so the others' figures stay current.

**Set aside and back.** A resolver that loses four queries in a row, or answers nothing for
30 seconds, is set aside, and tested again after 20 s (doubling up to 10 minutes each time
it fails again); one that failed its first test is tested again the same way. When it
passes, it is used again. The tunnel page in the panel and `wormhole status --json`
(`peer.dns_resolvers`) show each resolver: in use, set aside or not answering, its round
trip, how many queries it answered, and its sizes.

**How it works.**

- **Up:** a packet is split into fragments as large as the picked resolvers pass (their
  upload size), each base32 in the name of a TXT query (`<data>.t.example.com`) — base32,
  because resolvers may change the case of a name. A counter in every name keeps any two
  from being the same, so nothing is answered from a cache. With `duplicate`, the packet
  goes through that many different resolvers, split alike, and the listener takes it once;
  the first seconds of each connection (its handshake) go with `setup_duplicate` copies.
- **Down:** the listener can only answer what it is asked, so the dialing side keeps
  queries waiting there: eight while data moves, then one, then one every 0.75 s, 2 s and
  finally 15 s as the connection idles (any data brings them back at once). The listener
  holds each up to 350 ms and answers it with as much of the session's packets as **that
  query's resolver** takes (its download size), in pieces when a packet is larger; an
  answer that says more is waiting brings more queries at once.
- **Above it, the same as `kcp`:** KCP resends what is lost, packets are sealed with the
  token, and mux carries many connections in one session.

**What to expect.**

- **Slow:** tens to a few hundred KB/s, depending on the resolvers — more of them, and
  better ones, help. It is for when nothing else gets out.
- **MTU:** packets go in pieces both ways, so the KCP MTU is only kept moderate: 600 by
  default here (at most 1400), so a packet takes fewer queries. A very long domain leaves
  too little room for data (`wormhole check` says so).
- **Port 53:** the listening side binds UDP 53 (root, or `CAP_NET_BIND_SERVICE`), where
  resolvers ask; on a server with `systemd-resolved` listening on 127.0.0.53:53, bind the
  public address rather than `0.0.0.0`. It answers other names of its domains with no
  records, and other domains with REFUSED — or passes them on to `fallback`.
- **Which side dials:** the side inside must dial, so in a shutdown use `mode = "direct"`
  with the entry inside.
- **Resolvers:** the defaults are public ones. In a shutdown, put the ones that may still
  work from the inside server — its data centre's or ISP's, or a range of them — and let
  the test find which do.

In the panel: pick *DNS*, then *Through DNS resolvers*, and fill in the domain(s), the
resolvers (addresses or ranges), the copies, how to pick resolvers and base64; the port
becomes 53. The tunnel page shows the resolvers. Needs 1.2.5 on both servers. Sample
configs: `configs/entry-dns-resolvers.toml`, `configs/exit-dns-resolvers.toml`.

## `grpc`

`transport = "grpc"` carries the tunnel as one **bidirectional gRPC call over HTTP/2**. The
dialing side opens a `POST` to a gRPC-looking path with `content-type: application/grpc`,
the listening side answers `200`, and the tunnel's bytes travel in gRPC length-prefixed
messages. It is for getting through a CDN or reverse proxy that speaks gRPC/HTTP-2.

```toml
[tunnel]
transport = "grpc"
listen = "0.0.0.0:2096"       # acceptor: the HTTP/2 port the CDN/proxy forwards gRPC to
# remote = "203.0.113.9:2096" # dialer: the peer's gRPC endpoint
```

- **Cleartext HTTP/2 in this phase.** The tunnel speaks h2c (HTTP/2 without TLS). To use a
  CDN, put it **behind a CDN or reverse proxy that terminates TLS** and forwards gRPC to
  this port — the usual way gRPC runs behind Cloudflare, nginx or Caddy. (Native TLS with
  ALPN `h2`, so no front is needed, is a planned follow-up.)
- **A stream transport**, like `tcp` and `ws`: the handshake, encryption and `[tunnel.mux]`
  run on top. HTTP/2 is provided by the `h2` crate, behind the `grpc` cargo feature (on by
  default).
- **No root, IPv4 or IPv6.**

In the panel: pick *gRPC* as the transport in the tunnel wizard and editor. Needs 1.2.0 on
both servers.

## `xhttp`

`transport = "xhttp"` streams the tunnel over one **ordinary HTTP/1.1 request and
response**, like XHTTP in Xray. The dialing side sends a `POST` whose chunked body is the
upstream; the listening side answers `200` whose chunked body is the downstream; both
bodies stay open for the life of the connection.

```toml
[tunnel]
transport = "xhttp"
listen = "0.0.0.0:8080"       # acceptor: the HTTP port the CDN/proxy forwards to
# remote = "203.0.113.9:8080" # dialer: the peer's HTTP endpoint
```

- **Cleartext HTTP/1.1 in this phase.** Put it behind a CDN or reverse proxy that
  terminates TLS and forwards HTTP, or use it where plain HTTP already passes. (Native TLS,
  like `wss`, is a planned follow-up.)
- **A stream transport**, like `tcp` and `ws`: the handshake, encryption and `[tunnel.mux]`
  run on top, and the bytes travel in HTTP chunks. No new dependency — the HTTP is written
  and parsed directly.
- **No root, IPv4 or IPv6.** Needs a path that keeps a single HTTP response streaming
  (full-duplex); responses carry `X-Accel-Buffering: no` so nginx does not buffer them, while a
  proxy that still buffers whole responses will stall it (or pair `xhttp` with
  [separate download](#separate-download)).

In the panel: pick *XHTTP* as the transport in the tunnel wizard and editor. Needs 1.2.0 on
both servers.

## `shadowtls`

`transport = "shadowtls"` makes the tunnel port **look like an ordinary HTTPS mirror of a
real website**. The listening side watches the incoming TLS ClientHello: a real Wormhole
client proves itself by the server name (SNI) it sends, derived from the tunnel token; any
other probe is relayed byte-for-byte to the genuine site, so an active prober sees that
site's real certificate and handshake. The idea follows ShadowTLS v3.

```toml
[tunnel]
transport = "shadowtls"
listen = "0.0.0.0:443"        # acceptor: looks like an HTTPS site
# remote = "203.0.113.9:443"  # dialer: the peer's endpoint

[tunnel.shadowtls]
handshake = "www.microsoft.com:443"   # the real site to imitate; same on both sides
```

- **Active-probe resistance by relay.** A client whose SNI does not carry a valid
  token-keyed tag is not rejected (which would stand out) but transparently proxied to
  `handshake`, so the port is indistinguishable from a reverse proxy in front of that site.
- **The token is the secret.** The SNI a real client sends is `<nonce>.<base>` with a
  keyed BLAKE3 tag over the nonce, verified on the listening side; a probe cannot forge it
  without the token.
- **A stream transport**, like `tcp` and `ws`: once the camouflage TLS is established the
  handshake, encryption and `[tunnel.mux]` run on top. The outer TLS uses an ephemeral
  self-signed certificate for real clients (they do not check it — the token already
  authenticated the peer); probes get the real site's certificate via the relay.
- **`handshake` must be a reachable HTTPS host as `host:port`** (a DNS name, not a bare IP,
  since it is also used as the SNI). Both sides must set the same value.
- **No root. IPv4 or IPv6.**

This is a rustls-based camouflage, not a byte-exact clone of a specific proxy's wire
format; it does not need your own certificate (unlike `wss`). In the panel: pick
*ShadowTLS* as the transport and fill in the handshake site. Needs 1.2.0 on both servers.

## `wss` with a real certificate

By default a listening `wss` side serves a self-signed certificate that the dialing side pins.
In the panel you can instead choose *Let's Encrypt*, give a domain (or a public IPv4 address) that
points at the listening server, and press the button: the server runs
`wormhole-manager tunnel-cert`, which stops whatever holds port 80 for a few seconds, gets the
certificate, and sets up the renewal timer. The tunnel then names the files under
`/etc/letsencrypt/live/` (`tunnel.tls.cert` / `key`), reloads them when they are renewed, and the
dialing side checks the certificate against the web's roots (no pin).

**A certificate of your own** works the same way: choose *Your own* and give the paths of its
full chain and its private key on the listening server (PEM, without a passphrase: absolute
paths ending in `.pem`, `.crt`, `.cer` or `.key`) and the domain (or IPv4 address) it is for.
Before the tunnel is changed, the server checks that the files are there and that the key is the
certificate's. It must be a certificate browsers trust (from acme.sh, your provider, a CA), since
the dialing side checks it against the web's roots; Wormhole does not renew it, but the tunnel reads
the new files by itself when you do. The listening server needs 1.0.0 or newer.

The dialing side checks it against **the name it was issued for**: the panel sets that as its
`tls.sni`, so it does not matter which address the side dials (a private GRE address, another
address of the server) or which WebSocket *Host* it sends. A certificate checked against another
name is refused, and the listening side logs `received fatal alert: BadCertificate`; in a config
written by hand, set `tls.sni` to the certificate's domain or address.

## smart (`auto`)

`transport = "auto"`, *smart* in the panel, is for networks where you do not know which way gets
through, or where a way that worked stops working. The listening side opens all of these at once:

| Transport | Port |
|---|---|
| `tcpmux` | TCP, the tunnel's port |
| `kcp` | UDP, the same port number |
| `ws` | TCP, the next port (the WebSocket path is made from the token) |
| `quic` | UDP, the next port, always [sealed](#quic) |
| `wss` | TCP, two ports after (the same path as `ws`) |

The first three are what a tunnel uses unless you choose. From 1.5.0 the list is yours, with its
order: in the panel under *More options*, *What smart uses, in order*. A new tunnel there starts
with `tcpmux`, `kcp`, `ws` and `quic`, and `wss` is one press away; a tunnel made before keeps what
it had. Every server of the tunnel has to run 1.5.0 or newer for `auto_transports`. In a config
file, the same on both sides:

```toml
[tunnel]
transport = "auto"
auto_transports = ["quic", "tcpmux", "wss"]
```

The `wss` of a smart tunnel needs no certificate from you: the listening side makes one when it
starts, and the two sides prove themselves to each other with the token inside the connection.

The dialing side tries them in the order of the list and uses the first that gets through. When a
way does not answer within a second the next one is tried beside it, and the first of the list
still wins if it gets through within two seconds, so a silent network costs seconds. It always
multiplexes and pings every 2 seconds (`tunnel.mux.ping_interval_secs` changes it), so a link that
goes quiet is dropped after about 4 seconds and made again over whichever way gets through.

It needs these ports open on the listening side; one that is closed only takes that way out. If a
port other than `tcpmux`'s cannot be bound, that transport is left out (and logged); `tcpmux` must
bind. `[tunnel.kcp]` applies to its KCP part; `[tunnel.ws]` and `[tunnel.tls]` are not used.

## More than one address

The dialing side can have up to four addresses of the other server, in the order you prefer them:
its IPv6 and its IPv4, or its address on a [private network](networks.md) between the two. When
IPv6 stops, the tunnel goes on over IPv4, and the other way round. In the panel this is *Add a
backup address*, next to the tunnel's address.

```toml
[tunnel]
transport = "kcp"
remote = "[2001:db8::5]:3080"
fallback_remotes = ["203.0.113.5:3080", "10.77.0.2:3080"]
```

| Transport | More than one address |
|---|---|
| `auto` (*smart*) | yes, from 1.3.0 |
| `tcpmux`, `ws`, `wss`, `kcp`, `quic`, `grpc`, `xhttp`, `shadowtls`, `dns` | yes, from 1.5.0, with mux on |
| `paqet` | from 1.5.0, with mux on: public IPv4 addresses only |
| `tcp` (no mux), `multi`, `spoof`, `icmp` | no, one address |

The version is that of the dialing side; the other one needs nothing new. An `auto` tunnel prefers
every transport on the first address to any on the second, and so on. They are tried side by side,
so with the first address dead it is on the next one about 3 seconds later, however many transports
it has. The listening side must listen on every address: `0.0.0.0:3080`, or `[::]:3080` when one of
them is IPv6 (that takes IPv4 too).

A tunnel with more than one address pings every 2 seconds, like *smart*, so it notices in about 4
seconds that it has to move (`tunnel.mux.ping_interval_secs` changes it).

A GRE, VXLAN, IPIP, Geneve or WireGuard link runs over the servers' own IPv4 or IPv6 addresses and
stops when those do, so a link over IPv4 is no way out of a broken IPv4: keep an address of the
other kind in the list.

### Leaving a way, and coming back

- **A way that keeps dropping is left alone.** Two connections in a row that end within a minute
  put it aside for 10 minutes, then 20, 40, up to 2 hours. It is still tried last, when nothing
  else gets through. A connection that holds for 10 minutes clears its record.
- **The better way is taken up again.** While the tunnel is on a later way, the earlier ones are
  tried every 10 minutes. One that holds for 30 seconds is used again. Connections that are open
  end where they started; new ones take the better way.

`wormhole status` and the panel say which transport and address are in use, and the panel's
Telegram bot tells you when they change.

### Every transport at once (`spread`)

```toml
[tunnel]
transport = "auto"

[tunnel.mux]
spread = true
```

With `spread`, the dialing side does not pick one transport: it keeps sessions over `tcpmux`,
`kcp` and `ws` at the same time (`mux.connections` shared out over the three, at least one
each), and every new user connection or UDP flow goes to the session with the shortest
expected wait: the streams it carries, weighed by its round trip. A faster path takes more,
and a path whose pings stop coming back is avoided at once, before it times out. When a
network blocks one of the three, its sessions close and the others carry on: nobody waits for
a reconnect. The status shows `kcp+tcpmux+ws` while all three are up.

The unit spread is one connection or flow, not packets: a single download still runs over one
path, and many users together use all of them. Only the dialing side changes, but the panel
writes the setting to both sides, so both servers need 1.0.0.

## `multi`

`transport = "multi"` is several tunnels in one: you pick the transports, and the tunnel runs
all of them at the same time, each on a port of its own. It is the `spread` of `auto` with the
list in your hands.

```toml
[tunnel]
transport = "multi"
listen = "0.0.0.0:8443"        # the dialing side: remote = "ENTRY_SERVER_IP:8443"

[tunnel.multi]
transports = ["tcp", "ws", "xhttp"]
# ports = [8443, 8080, 2053]   # optional, one per transport
```

| Transport | Port (from the list above) |
|---|---|
| `tcp` | TCP 8443, the tunnel's port |
| `ws` | TCP 8444, the next one |
| `xhttp` | TCP 8445, the one after |

Each transport takes the tunnel's port plus its place in the list, unless `ports` lists them
(one per transport, all different). From 1.5.0 the dialing side keeps **at least two mux sessions
per member** whenever `mux.connections >= 2` (sharing larger values across all members) so every
healthy transport contributes full aggregate bandwidth, and scores sessions with **fuzzy
multi-metric health**: smoothed RTT, RTT jitter (`rttvar`), in-flight unanswered pings,
exponentially decaying recent drop strikes, a warmup caution penalty on brand-new sessions, a live
throughput bonus, and `±15%` randomized jitter so concurrent video/reel bursts spread evenly across
healthy paths instead of herding onto one link or getting stuck on a flapping transport.

If a selected session drops or stalls for `3 s` before any response arrives, Wormhole transparently
**replays up to `64 KiB` of the client's initial request** onto another healthy session without
dropping the user's connection. Keepalives use an 8-slot in-flight ping ring with a `20 s`
`idle_timeout`, avoiding false timeout kills under heavy video bursts while still quarantining
truly dead paths within seconds. The status shows all live members sorted, for example
`tcpmux+ws+xhttp`.

- **What can be in the list:** two to eight of `tcp`, `tcpmux`, `ws`, `wss`, `quic`, `kcp`,
  `dns`, `grpc`, `xhttp` and `shadowtls`, each once. `tcp` is `tcpmux` here: a multi tunnel
  always multiplexes (`[tunnel.mux] enabled = false` is refused). The raw-socket ones (`paqet`,
  `spoof`, `icmp`) and `auto` cannot be members.
- **Settings:** each member reads its own table as it would alone — `[tunnel.ws]` for `ws` /
  `wss` (one path for both), `[tunnel.tls]` for `wss`, `[tunnel.quic]` for `quic`,
  `[tunnel.kcp]` for `kcp` and `dns`, `[tunnel.shadowtls]` for `shadowtls`, and
  `[tunnel.sockopt]` on its TCP-based members — and a table that
  no member reads is refused. `encryption` applies to every member except `quic`, which
  has TLS 1.3 of its own. `mux.spread` belongs to `auto` and is refused here.
- **Both sides** must have the same list (and `ports`). Open every port on the listening
  side, UDP for `quic`, `kcp` and `dns`. `wormhole check` prints each member with its address.
- As with `spread`, the unit is one connection or flow, not packets: one download runs over
  one path, and many users together use all of them.

In the panel, pick `multi` as the transport in the wizard or the tunnel editor and tap the
transports to run; their ports are listed under the port field. Both servers need 1.2.0.
Sample configs: `configs/entry-multi.toml`, `configs/exit-multi.toml`.

## `spoof`

`transport = "spoof"` is `paqet` (encrypted KCP over a raw IPv4 socket) with **mutual source-IP
spoofing** and selectable carrier protocols, modeled on
[`ParsaKSH/spoof-tunnel`](https://github.com/ParsaKSH/spoof-tunnel). It is for Layer-3 whitelist
firewalls where servers may only receive traffic claiming to come from whitelisted IPv4 addresses or
subnets.

```toml
[tunnel]
transport = "spoof"
listen = "0.0.0.0:443"         # acceptor: the port (or ICMP identifier) it listens on
# remote = "203.0.113.5:443"   # dialer: the peer's real IPv4 address and port

[tunnel.spoof]
spoof_ip      = "5.6.7.0/24"   # single IPv4, A-B range, or CIDR (or spoof_ips = [...] / spoof_ips_file)
peer_ip       = "203.0.113.9"  # the peer's real IPv4 address (required on the listening side)
# peer_spoof_ip = "9.10.11.0/24" # optional receive filter (IPv4, range, or CIDR)
# protocol      = "tcp"        # tcp (SYN, default), udp, icmp, icmpv6 (proto 58), or tcp-ack
# send_protocol = "tcp"        # optional directional carrier override (e.g. tcp one way …
# recv_protocol = "icmpv6"     # … and icmpv6 or udp back)
# recv_port     = 35001        # dialer only: separate local receive port (avoids port 443 conflicts)
# peer_port     = 35001        # acceptor only: matches the dialer's recv_port
# port          = 443          # optional forged TCP/UDP source port (default: the receive port)
```

Each side sends packets with a forged whitelisted source IP (cycled round-robin across your list,
ranges, or CIDRs) to the other server's **real** IPv4 address; replies come back with the other's
forged source IP. Every packet is still encrypted and authenticated with the tunnel token, so stray
or third-party forged packets are dropped immediately.

- **Carrier protocols & asymmetric paths (1.5.0+):** by default `protocol = "tcp"` sends **TCP SYN**
  segments (`0x02`) with `DF = 0` and IPv4 fragmentation when needed, so stateful middleboxes do not
  drop unestablished `ACK` packets and `< 1500` MTU links do not blackhole ICMP `Fragmentation
  Needed` replies to the forged IP. You can also choose `udp`, `icmp`, `icmpv6` (ICMPv6 Echo
  Request, IP protocol `58`, carried directly inside IPv4), or `tcp-ack`, and set different
  `send_protocol` / `recv_protocol` per direction when a firewall filters protocols asymmetrically.
- **No port collision with `[[forward]]` (1.5.0+):** when an entry server forwards port `443` for
  users and also dials an exit `spoof` listener on `443`, set `recv_port = 35001` on the dialer (and
  `peer_port = 35001` on the listener, or fill **Dialer receive port** once in the panel). All
  `mux.connections` sessions share that single carrier socket cleanly by KCP conversation ID.
- **Automatic firewall & `rp_filter` management:** Wormhole installs scoped `iptables` rules
  (`CT --notrack`, `INPUT ACCEPT`, and kernel `RST` / `SYN,ACK` / `ICMP echo-reply` suppression so
  forged whitelisted hosts never get flooded with kernel resets) and temporarily relaxes Linux
  strict reverse-path filtering (`rp_filter`), restoring everything on shutdown.
- **Built-in IP scanner (`wormhole spoof-scan`, 1.5.0+):** before building the tunnel, test which
  candidate IPs or `/24` subnets actually pass unspoofed/un-NATed between your two servers:

```bash
# 1. On the receiving server:
sudo wormhole spoof-scan recv --protocol tcp --port 8090 --timeout 30 --save /etc/wormhole/spoof-ok.txt

# 2. On the sending server (file or inline IP / A-B range / CIDR):
sudo wormhole spoof-scan send --sources 5.6.7.0/24 --dst RECEIVER_REAL_IP --protocol tcp --port 8090
```

  Run it in the reverse direction as well, then pass `--save`'s file to `spoof_ips_file` or paste
  its lines directly into the panel.

Requires a network that permits egress source spoofing (most providers block it with BCP38/uRPF),
Linux with root or `CAP_NET_RAW`, IPv4, and Wormhole 1.5.0+ on both servers for ranges/CIDRs,
carrier protocols, and `recv_port`. Source spoofing violates most providers' terms of service.

## Separate download

From 1.4.0 Wormhole supports **Use separate download** in two ways — inside the server-to-server
tunnel itself (`Entry ↔ Exit`, across almost every transport), and directly from the exit server to
end-user Xray / `3x-ui` clients (`User → Entry → Exit` for upload, `Exit → User` direct for
download). Both can be ticked independently in the tunnel wizard and editor, or combined.

### 1. Server-to-server separate download (`[tunnel] separate_download = true`)

When a path filters direct uplink traffic (requiring a CDN or HTTP disguise such as `xhttp`, `ws`,
`wss` or `grpc`) while return or direct downlink traffic passes freely — or when a proxy buffers or
throttles full-duplex HTTP streams — `separate_download = true` splits every multiplexed session
into **two paired connections**:

- **Uplink leg (`entry -> exit`):** carries only bytes flowing from entry to exit.
- **Downlink leg (`exit -> entry`):** carries only bytes flowing from exit to entry.

Each leg runs the full token handshake and AEAD session independently, paired by a 0-RTT 16-byte
session identifier inside early data, while the idle half of each transport stays alive to answer
transport control frames (such as WebSocket pings) without sending a TCP/KCP half-close (`FIN`).

- **Works with any single-connection transport:** `tcp`, `tcpmux`, `ws`, `wss`, `kcp`, `paqet`,
  `spoof`, `icmp`, `dns`, `grpc`, `xhttp` and `shadowtls`, in both `direct` and `reverse` modes.
  (`quic` multiplexes streams natively over UDP, and `auto` / `multi` manage multi-leg pools of
  their own, so they do not use `separate_download`.)
- **Same port or separate download address, port & transport:** leave `download_remote`,
  `download_listen` and `download_transport` unset to pair both legs on the same listener, or give
  the downlink leg its own address (for example direct exit IP while `remote` is a CDN domain), its
  own port, or even a faster transport (`tcpmux` or `kcp` for download while upload uses `xhttp` or
  `wss`).

```toml
# entry (direct mode): upload via CDN over xhttp, download direct from exit over tcpmux
role = "entry"
mode = "direct"

[tunnel]
transport = "xhttp"
remote = "cdn.example.com:80"
separate_download = true
download_transport = "tcpmux"
download_remote = "203.0.113.9:8444"
token = "same-secret-token-on-both-sides"

# exit (direct mode): listens on 8080 for xhttp upload and 8444 for tcpmux download
# [tunnel]
# transport = "xhttp"
# listen = "0.0.0.0:8080"
# separate_download = true
# download_transport = "tcpmux"
# download_listen = "0.0.0.0:8444"
```

Needs 1.4.0 on both servers. In the panel: tick **Use separate download** in the **Address** step of
the tunnel wizard or on a tunnel's edit page.

### 2. Client direct download from exit (`3x-ui` / Xray XHTTP `downloadSettings`)

In Xray-core and `3x-ui`, an **XHTTP (`splithttp`)** inbound can split a user's connection across
two servers using `extra.downloadSettings`: the client sends small HTTP `POST` uploads to the
entry server (which Wormhole forwards through *any* Wormhole transport — `kcp`, `quic`, `paqet`,
`wss`, `xhttp`, `smart`, `multi`, etc. — to the exit's Xray inbound), while the client opens its
heavy `GET` download stream **directly to the exit server**, saving 80–90% of the entry server's
bandwidth when the ISP allows incoming/direct connections to the exit on that port.

1. On the exit server (`3x-ui` / Xray), create an **XHTTP** inbound (with **TLS** or **REALITY**;
   plain HTTP without encryption is rejected by Xray for `downloadSettings`) listening on
   `0.0.0.0:PORT` and open `PORT` in the exit server's firewall. (Leave `3x-ui`'s own *Use separate
   download* toggle off if you want to paste normal links into Wormhole's converter, or copy its
   generated link directly.)
2. In Wormhole, forward a port on the entry to that exit Xray port (keeping `target` on
   `127.0.0.1:PORT`) and tick **Use separate download from exit (`3x-ui` / Xray XHTTP)** in the
   **Ports** step (`direct_download = true` on `[[forward]]`).
3. Open the tunnel in the panel: the **Direct download (`3x-ui` / Xray XHTTP)** card shows the
   ready-to-copy upload (`ENTRY_IP:LISTEN_PORT`) and direct download (`EXIT_IP:TARGET_PORT`)
   endpoints, plus an instant converter for `vless://`, `trojan://` and `ss://` XHTTP share links or
   base64 subscription blocks that sets the entry address for upload, injects
   `extra.downloadSettings` pointing at the exit server (preserving your TLS/REALITY parameters,
   XHTTP path/host/headers and upgrading `mode=stream-one` to `auto`), and gives you the converted
   links in one click. From 1.5.0 every tunnel also has a dedicated **Half tunnel** tab with a live
   **Check the download path** button; see [Half tunnel](direct-download.md).

## Modes and transports

Every transport works in both modes. The listening side needs its port reachable:
TCP for `tcp`, `tcpmux`, `ws`, `wss`, `paqet`, `grpc` and `xhttp`, UDP for `quic`, `kcp` and `dns`,
and ICMP echo for `icmp` (no port at all). For `paqet` and `icmp`, Wormhole opens its own
host firewall; a firewall in front of the server still has to let the TCP port (or ICMP)
through.
