import { useApp } from "./store";

/** Ports filled in one click for a VPN, with their default ports. Each can still be edited. */
const PRESETS: { id: string; ports: string; protocol: "udp" | "tcp" | "tcp+udp" }[] = [
  // IKE (500) and NAT-T (4500): IKEv2, and L2TP/IPsec, whose L2TP (1701) rides inside IPsec.
  { id: "ipsec", ports: "500, 4500", protocol: "udp" },
  // L2TP without IPsec.
  { id: "l2tp", ports: "1701", protocol: "udp" },
  { id: "wireguard", ports: "51820", protocol: "udp" },
  { id: "openvpn-udp", ports: "1194", protocol: "udp" },
  { id: "openvpn-tcp", ports: "1194", protocol: "tcp" },
  // ocserv: TLS on TCP 443 and DTLS on UDP 443 (without UDP it falls back to TCP only).
  { id: "openconnect", ports: "443", protocol: "tcp+udp" },
];

const PROTOCOL_LABEL = { udp: "UDP", tcp: "TCP", "tcp+udp": "TCP+UDP" } as const;

/** The same port list, whatever its spacing. */
const same = (a: string, b: string) => a.replace(/\s+/g, "") === b.replace(/\s+/g, "");

/** Transports that carry a packet without waiting for an earlier lost one. */
export const DATAGRAM = ["quic", "kcp", "paqet", "spoof", "icmp", "dns", "auto", "multi"];

/**
 * One-click port sets for VPNs (IKEv2, L2TP/IPsec, L2TP, WireGuard, OpenVPN, OpenConnect) under the
 * ports field. With a UDP VPN on a TCP-based transport, a note: the VPN then waits behind every lost
 * packet.
 */
export function PortPresets({
  ports,
  protocol,
  transport,
  onPick,
}: {
  ports: string;
  protocol: string;
  transport: string;
  onPick: (ports: string, protocol: string) => void;
}) {
  const { t, lang } = useApp();
  const active = PRESETS.find((p) => same(p.ports, ports) && protocol === p.protocol);
  return (
    <div className="field">
      <span className="label">{t("preset.title")}</span>
      <div className="addr-chips" style={{ marginTop: 0 }}>
        {PRESETS.map((p) => (
          <button
            key={p.id}
            type="button"
            className={`pchip as-btn ${active?.id === p.id ? "on" : ""}`}
            aria-pressed={active?.id === p.id}
            onClick={() => onPick(p.ports, p.protocol)}
          >
            {t(`preset.${p.id}`)}
            <small dir="ltr">
              {PROTOCOL_LABEL[p.protocol]} {p.ports}
            </small>
          </button>
        ))}
      </div>
      {active && (
        <span className="help">
          {t(`preset.${active.id}.d`)} {active.protocol !== "tcp" && !DATAGRAM.includes(transport) && t("preset.transport")}{" "}
          <a href={`https://byecoder.github.io/Wormhole/${lang === "fa" ? "fa/" : ""}docs/vpn/`} target="_blank" rel="noopener noreferrer">
            {t("preset.guide")}
          </a>
        </span>
      )}
    </div>
  );
}
