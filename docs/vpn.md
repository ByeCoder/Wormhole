# VPNs through Wormhole: IKEv2, L2TP/IPsec, L2TP, WireGuard, OpenVPN and OpenConnect

**English** · [فارسی](fa/vpn.md)

The VPN server (strongSwan, xl2tpd, WireGuard, OpenVPN, ocserv, MikroTik, or a panel that runs
them) lives on the exit side, and its clients connect to the entry side. Wormhole forwards the
VPN's ports like any other port; nothing inside Wormhole changes for a VPN.

## Ports

| VPN | Forward (UDP) |
|---|---|
| IKEv2 | `500, 4500` |
| L2TP/IPsec | `500, 4500` (L2TP's 1701 rides inside IPsec) |
| L2TP without IPsec | `1701` (not encrypted by itself) |
| WireGuard | `51820` (AmneziaWG: its own port) |
| OpenVPN over UDP | `1194` |
| OpenVPN over TCP | `1194`, TCP |
| OpenConnect (ocserv) | `443`, TCP and UDP (DTLS is on UDP; without it, TCP only and slower) |

These are the default ports; if your server listens on others, forward those instead. In the
panel's tunnel wizard (and on a tunnel's edit page), **Fill in for a VPN** under the ports field
fills them in and sets the protocol; the ports remain editable. A tunnel has one protocol setting
for all its ports, so OpenVPN on UDP and on TCP are two tunnels (or one with TCP+UDP). In a config
file:

```toml
[[forward]]
listen = "0.0.0.0:500"
target = "127.0.0.1:500"
protocol = "udp"

[[forward]]
listen = "0.0.0.0:4500"
target = "127.0.0.1:4500"
protocol = "udp"
```

## Why IPsec works: NAT traversal

IPsec's data (ESP) is IP protocol 50, not UDP, and Wormhole does not carry it. However, the VPN
server sees clients arriving from the exit server's address, as if they were behind NAT. IKE
notices this (NAT detection) and wraps ESP inside UDP 4500 (NAT-T), which Wormhole forwards like
any other UDP port.

- **On the server, always encapsulate:** set `forceencaps = yes` in strongSwan's connection (or
  `encapsulation = yes` in `swanctl.conf`), so nothing depends on detection.
- **Windows clients of L2TP/IPsec** refuse to connect to a server behind NAT (as it looks here)
  until one registry value is set and Windows is restarted:

  ```
  reg add HKLM\SYSTEM\CurrentControlSet\Services\PolicyAgent /v AssumeUDPEncapsulationContextOnSendRule /t REG_DWORD /d 2 /f
  ```

  IKEv2 on Windows, Android, iOS and macOS needs nothing.
- **A client without NAT-T** (rare) needs raw ESP: carry it over a private network between the two
  servers ([GRE, VXLAN, IPIP, Geneve, WireGuard](networks.md)) and add your own DNAT rule for
  protocol 50.

## WireGuard, OpenVPN and OpenConnect

Nothing special is needed: the server sees clients arriving from the exit server's address, each on
its own port, and these protocols handle that cleanly. Lower the clients' MTU inside a tunnel
(WireGuard `1280`, OpenVPN `tun-mtu 1400` and `mssfix`), and keep OpenVPN on UDP wherever clients
allow it: OpenVPN over TCP inside a TCP-based tunnel means TCP-over-TCP twice.

## The tunnel

- **Transport:** `quic`, `kcp` (or `paqet`, `spoof`, `icmp`, `dns`, `smart`). They carry each
  packet on its own, so one lost packet does not hold back the ones behind it. A VPN inside a
  TCP-based tunnel (`tcp`, `ws`, `wss`, `grpc`, `xhttp`, `shadowtls`) puts TCP over TCP for all its
  traffic and slows down sharply on a lossy path. On heavy loss, the `gaming` profile and packet
  duplication help ([UDP and games](udp-and-games.md)).
- **MTU:** both the VPN and the tunnel add headers. If the VPN connects but pages stall halfway,
  lower MTU or clamp MSS on the VPN server (`1300` is a safe start), and turn fragmentation on in
  IKEv2 (`fragmentation = yes`), since certificate messages are large.
- **Keepalive:** a UDP flow expires after 60 seconds with no packets (`tuning.udp_timeout_secs`).
  NAT-T's own keepalive (every 20 seconds by default) keeps it open; do not turn it off.
- **Many clients** all appear with the exit server's address, each on its own source port, and
  NAT-T tells them apart. If more than 4,096 clients connect at once, raise **UDP clients per port**
  in the wizard.

## Checking

On the VPN server, clients appear from the exit server's address on port 4500: `swanctl --list-sas`
(or `ipsec statusall`). In the panel, the tunnel's UDP flow count is the connected clients.
