# Half tunnel: uploads through the tunnel, downloads straight from abroad

A tunnel carries both ways of a user's traffic through the entry server, and most of it is
download. With XHTTP the two ways can take different roads, so the entry server only pays for the
uploads:

```text
upload:    user ──▶ entry server ══ Wormhole ══▶ exit server (Xray)
download:  user ◀─────────────────────────────── exit server (Xray)
```

XHTTP sends uploads and downloads as separate HTTP requests with one session number, and Xray
puts them together again on the server. The client is told where to download from with
`downloadSettings`. The tunnel is an ordinary Wormhole tunnel (over any Wormhole transport) with a
forwarded TCP port; nothing inside the tunnel protocol needs to change. (For splitting the
*server-to-server* tunnel link itself across two connections, see
[Separate download](transports.md#separate-download).)

## When it fits

- **The exit server's address is open for your users**, or there is a CDN in front of it that is.
  If the address is filtered for them, the download does not come and nothing works: keep the
  ordinary link for those users.
- **VLESS, Trojan or Shadowsocks over XHTTP**, in an app built on Xray that knows
  `downloadSettings` (Xray 24.11 or newer). TCP, WebSocket and gRPC inbounds, WireGuard, OpenVPN
  and games have one connection for both ways, so they stay on the ordinary tunnel.
- **Mind your users' own bill:** the direct download is international traffic for them, which some
  operators count at a higher price than traffic to a server in the country.
- **The exit server's address becomes known** to users and their operators. The ordinary tunnel
  hides it.

Ordinary and half-tunnel links work side by side on the same inbound and tunnel, so you can
give each user the one that works for them.

## Set it up

1. **The inbound**, on the exit server: VLESS, transport **XHTTP**, mode **auto**, with **REALITY** or
   **TLS**. Leave *Listen IP* empty, because users reach this port directly, and open the port in
   the server's firewall. Without REALITY or TLS the download crosses the border unencrypted.
2. **The tunnel**, in the Wormhole panel: forward a TCP port of the entry server to the inbound's
   port, as for any inbound. Leave **PROXY protocol off**: the direct download has no such header,
   and an inbound that expects one refuses it. It is not needed either: with XHTTP, Xray takes the
   user's address from the download request, which comes straight from the user.
3. **The link:** open the tunnel, then the **Half tunnel** tab, and paste a user's link. The new
   link is under it. The panel finds the tunnel's port that leads to the inbound; both addresses can
   be changed, for a domain or a CDN. The links are made in the page and not sent to the panel.
4. **Check the download path** asks the exit server whether the inbound listens on a public address,
   and the entry server whether it can reach it (both servers need Wormhole 1.5 or newer for that).
   That is the view from a data center: try one link on your users' own internet too.

## For every user: subscriptions from 3x-ui

With 3x-ui 3.12 or newer the panel can hand out the split link by itself:

1. In the inbound, turn on **External Proxy** and enter the entry server's address and the tunnel's
   port.
2. In the XHTTP settings, turn on **Use separate download** and enter the exit server's address and the
   inbound's port, with the same security, SNI, fingerprint and path (for REALITY also the public
   key and short ID).
3. Save, and have users update their subscription.

The *Half tunnel* tab shows these values ready to copy. For another panel, or a config written by
hand, it also shows the `downloadSettings` block for `xhttpSettings.extra`:

```json
{
  "downloadSettings": {
    "address": "203.0.113.9",
    "port": 443,
    "network": "xhttp",
    "security": "reality",
    "xhttpSettings": { "path": "/up" },
    "realitySettings": {
      "serverName": "www.example.com",
      "fingerprint": "chrome",
      "publicKey": "…",
      "shortId": "ab12"
    }
  }
}
```

## When it does not work

| What you see | Why, and what to do |
|---|---|
| The ordinary link works, the half-tunnel one does not | The user's internet does not reach the exit server's address or port. Try another port, another address, or a CDN for the download |
| Works on one operator and not on another | The address is filtered on that operator. Give those users the ordinary link |
| *stream-one* in the panel | The inbound's mode is stream-one, one request for both ways. Set it to auto |
| *open only to the server itself* | The inbound listens on `127.0.0.1`. Empty its *Listen IP* |
| The entry server still carries a lot of download | Some users still have the ordinary link. *Usage* on the tunnel's page shows both ways |
