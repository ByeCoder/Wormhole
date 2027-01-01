# Wormhole documentation

For Wormhole **v1.5.0**; what changed in each version is in the [changelog](../CHANGELOG.md). Start with
[Getting started](getting-started.md) and come back to the reference pages when you need a specific
setting. The same pages are a website, with search,
animated diagrams and a live demo of the panel, in English and Persian:
<https://byecoder.github.io/Wormhole/> (built from these files; see [`site/`](../site/README.md)).

| Page | What it covers |
|---|---|
| [Getting started](getting-started.md) | The quick way (the panel), and by hand: a token, two configs, systemd |
| [Using the panel](using-the-panel.md) | A walk through the web panel: sign in, add servers, make a tunnel, watch it, keep it safe |
| [The manager script](manager.md) | One-line install of Wormhole and the panel on a server, and connecting a server to a panel |
| [Without GitHub](offline.md) | When the servers cannot reach GitHub: install and update from a file, or your own mirror |
| [Configuration reference](configuration.md) | Every setting, its default and its limits |
| [Speed test](speedtest.md) | The panel's button and `wormhole speedtest`: speed, latency and UDP through the live tunnel |
| [Telegram alerts](telegram.md) | A bot that tells you when a server or tunnel goes down, and answers `/status`; if Telegram is blocked |
| [The web panel](panel.md) | Install the panel, sign in, connect servers with agents, what it shows |
| [Status](status.md) | `wormhole status`: connection, round trip, last error and traffic per port, on either side; the JSON document |
| [Accessibility](accessibility.md) | what is checked on every change (axe, keyboard, motion) and what is checked by hand |
| [Security review](security-review.md) | who is assumed to attack the panel, what was checked and fixed for 1.0, what is left |
| [Fuzzing](fuzzing.md) | random bytes thrown at every wire parser and the replay window, and how to run them |
| [فارسی: مستندات به زبان فارسی](fa/README.md) | every page of this documentation in Persian |
| [Private networks (GRE, VXLAN, IPIP, Geneve, WireGuard)](networks.md) | private addresses between your servers, made by the panel, never repeated |
| [Transports](transports.md) | `auto` (*smart*), `multi`, `tcp`, `tcpmux`, `ws`, `wss`, `quic`, `kcp`, `paqet`, `spoof`, `icmp`, `dns`, `grpc`, `xhttp`, `shadowtls` |
| [Paqet setup](paqet.md) | Raw TCP requirements, firewall rules and KCP tuning |
| [Profiles](profiles.md) | `balanced`, `ultraspeed`, `gaming`, and overriding their values |
| [Half tunnel](direct-download.md) | XHTTP users upload through the tunnel and download straight from the exit server |
| [VPNs](vpn.md) | Forwarding OpenVPN, WireGuard, AmneziaWG, L2TP/IPsec, IKEv2 and VLESS / Xray, and the MTU |
| [UDP forwarding and games](udp-and-games.md) | UDP rules, the datagram path, packet duplication, DSCP |
| [Performance](performance.md) | Measurements, tuning for speed, running the benchmarks |
| [Profiling](profiling.md) | Where the CPU time goes, flamegraphs, and measuring a change before and after |
| [Running behind a CDN](CDN.md) | `ws` / `wss` through Cloudflare or ArvanCloud |
| [Security](security.md) | What the token protects, encryption, what is visible on the wire |
| [Troubleshooting](troubleshooting.md) | `wormhole check` warnings, common errors, logs |

How it is built: [design and protocol](ROADMAP.md). To help the project go on: [Support Wormhole](support.md).


In Persian: [README_FA.md](../README_FA.md) covers the same ground in short.
