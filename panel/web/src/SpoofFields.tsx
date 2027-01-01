import type { SpoofPair, SpoofProto, SpoofSpec } from "./api";
import { useApp } from "./store";

export const SPOOF_PROTOS: readonly SpoofProto[] = ["tcp", "udp", "icmp", "icmpv6", "tcp-ack"];

/** The spoof addresses and directional carriers as the form holds them, per side, as text. */
export interface SpoofForm {
  /** The entry side's forged source addresses, ranges (`A-B`), CIDRs, or `spoof-scan` lines. */
  entrySources: string;
  /** The exit side's forged source addresses, ranges (`A-B`), CIDRs, or `spoof-scan` lines. */
  exitSources: string;
  /** The entry side's real address (where the exit sends replies). */
  entryReal: string;
  /** The exit side's real address (where the entry sends replies). */
  exitReal: string;
  /** Carrier protocol from entry to exit (`tcp` SYN by default). */
  entryToExitProto: SpoofProto;
  /** Carrier protocol from exit to entry (`tcp` SYN by default). */
  exitToEntryProto: SpoofProto;
  /** Dialer's local receive port (`recv_port` on dialer, `peer_port` on acceptor); empty: tunnel port. */
  recvPort: string;
  /** Forged TCP/UDP source port (both sides); empty: receive port. */
  port: string;
}

export const emptySpoof = (): SpoofForm => ({
  entrySources: "",
  exitSources: "",
  entryReal: "",
  exitReal: "",
  entryToExitProto: "tcp",
  exitToEntryProto: "tcp",
  recvPort: "",
  port: "",
});

const normProto = (p?: string | null): SpoofProto =>
  p && (SPOOF_PROTOS as readonly string[]).includes(p) ? (p as SpoofProto) : "tcp";

export function spoofFromPair(p?: SpoofPair | null): SpoofForm {
  const sources = (s?: SpoofSpec) =>
    s?.spoof_ips?.length ? s.spoof_ips.join("\n") : s?.spoof_ip ?? "";
  const rp = p?.entry.recv_port ?? p?.exit.recv_port ?? p?.entry.peer_port ?? p?.exit.peer_port;
  // Each side stores the PEER's real address: the entry side's `peer_ip` is the exit's
  // real address, so the entry's own real address comes from the exit side's `peer_ip`.
  return {
    entrySources: sources(p?.entry),
    exitSources: sources(p?.exit),
    entryReal: p?.exit.peer_ip ?? "",
    exitReal: p?.entry.peer_ip ?? "",
    entryToExitProto: normProto(p?.entry.send_protocol ?? p?.entry.protocol ?? p?.exit.recv_protocol),
    exitToEntryProto: normProto(p?.exit.send_protocol ?? p?.exit.protocol ?? p?.entry.recv_protocol),
    recvPort: rp ? String(rp) : "",
    port: p?.entry.port ? String(p.entry.port) : p?.exit.port ? String(p.exit.port) : "",
  };
}

const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
export const parseIpv4 = (s: string): number | null => {
  const m = IPV4.exec(s.trim());
  if (!m) return null;
  const octets = m.slice(1).map(Number);
  if (!octets.every((o) => o >= 0 && o <= 255)) return null;
  return ((octets[0] * 256 + octets[1]) * 256 + octets[2]) * 256 + octets[3];
};
export const okIp = (s: string) => parseIpv4(s) !== null;

/** Validates a single IPv4, inclusive `A-B` IPv4 range (up to /8), or IPv4 CIDR (`/8`..`/32`). */
export function okSourceToken(token: string): boolean {
  if (token.includes("/")) {
    const parts = token.split("/");
    if (parts.length !== 2 || !/^\d{1,2}$/.test(parts[1])) return false;
    const prefix = +parts[1];
    return parseIpv4(parts[0]) !== null && prefix >= 8 && prefix <= 32;
  }
  if (token.includes("-")) {
    const parts = token.split("-");
    if (parts.length !== 2) return false;
    const a = parseIpv4(parts[0]);
    const b = parseIpv4(parts[1]);
    return a !== null && b !== null && a <= b && b - a <= 16_777_215;
  }
  return parseIpv4(token) !== null;
}

/** Extracts IPv4 / range / CIDR tokens, stripping `#` comments and trailing `spoof-scan` stats. */
const list = (text: string): string[] =>
  text
    .split("\n")
    .flatMap((line) => line.split("#")[0].split(","))
    .map((chunk) => chunk.trim().split(/\s+/)[0] ?? "")
    .filter(Boolean);

const okPort = (s: string) => /^\d{1,5}$/.test(s) && +s >= 1 && +s <= 65535;

/** A side's SpoofSpec: its own sources, the OTHER side's real address, ports, and protocols. */
function sideSpec(
  sources: string[],
  peerReal: string,
  port: string,
  sendProto: SpoofProto,
  recvProto: SpoofProto,
  isDialer: boolean,
  recvPort: string,
): SpoofSpec {
  const spec: SpoofSpec = {};
  if (sources.length === 1) spec.spoof_ip = sources[0];
  else if (sources.length > 1) spec.spoof_ips = sources;
  if (peerReal.trim()) spec.peer_ip = peerReal.trim();
  if (port.trim()) spec.port = +port.trim();
  if (recvPort.trim()) {
    if (isDialer) spec.recv_port = +recvPort.trim();
    else spec.peer_port = +recvPort.trim();
  }
  if (sendProto === recvProto) {
    if (sendProto !== "tcp") spec.protocol = sendProto;
  } else {
    spec.send_protocol = sendProto;
    spec.recv_protocol = recvProto;
  }
  return spec;
}

/** The form as the `spoof` request field, or the key of the first field that is wrong. */
export function spoofToPair(f: SpoofForm, mode = "reverse"): { spoof?: SpoofPair; bad?: keyof SpoofForm } {
  const entry = list(f.entrySources);
  const exit = list(f.exitSources);
  if (entry.length === 0) return { bad: "entrySources" };
  if (exit.length === 0) return { bad: "exitSources" };
  if (!entry.every(okSourceToken)) return { bad: "entrySources" };
  if (!exit.every(okSourceToken)) return { bad: "exitSources" };
  // The listening side cannot learn the dialer's real IP from forged packets, so the
  // dialer's real IPv4 address is always required.
  const entryIsDialer = mode === "direct";
  if (entryIsDialer && !f.entryReal.trim()) return { bad: "entryReal" };
  if (!entryIsDialer && !f.exitReal.trim()) return { bad: "exitReal" };
  if (f.entryReal.trim() && !okIp(f.entryReal)) return { bad: "entryReal" };
  if (f.exitReal.trim() && !okIp(f.exitReal)) return { bad: "exitReal" };
  if (f.recvPort.trim() && !okPort(f.recvPort.trim())) return { bad: "recvPort" };
  if (f.port.trim() && !okPort(f.port.trim())) return { bad: "port" };
  return {
    spoof: {
      entry: sideSpec(entry, f.exitReal, f.port, f.entryToExitProto, f.exitToEntryProto, entryIsDialer, f.recvPort),
      exit: sideSpec(exit, f.entryReal, f.port, f.exitToEntryProto, f.entryToExitProto, !entryIsDialer, f.recvPort),
    },
  };
}

/** Collects a spoof tunnel's forged source pools, real peer IPs, directional carrier
 * protocols, and optional dialer receive port / forged source port. */
export function SpoofFields({
  value,
  onChange,
  entryName,
  exitName,
  mode = "reverse",
  listenPort = "",
  entryChoices = [],
  exitChoices = [],
}: {
  value: SpoofForm;
  onChange: (v: SpoofForm) => void;
  entryName: string;
  exitName: string;
  mode?: string;
  listenPort?: string;
  entryChoices?: string[];
  exitChoices?: string[];
}) {
  const { t } = useApp();
  const bad = spoofToPair(value, mode).bad;
  const dialerName = mode === "direct" ? entryName : exitName;
  const area = (key: "entrySources" | "exitSources", server: string) => (
    <div className="field">
      <label htmlFor={`spoof-${key}`}>{t("spoof.sources", { server })}</label>
      <textarea
        className={`text mono ${bad === key ? "is-bad" : ""}`}
        id={`spoof-${key}`}
        dir="ltr"
        rows={2}
        value={value[key]}
        placeholder={"5.6.7.0/24\n10.20.30.1-10.20.30.50"}
        aria-invalid={bad === key}
        onChange={(e) => onChange({ ...value, [key]: e.target.value })}
      />
      <span className="help">{t("spoof.sources.d")}</span>
    </div>
  );
  const ip = (key: "entryReal" | "exitReal", server: string, choices: string[]) => {
    const v4 = choices.filter(okIp);
    return (
      <div className="field">
        <label htmlFor={`spoof-${key}`}>{t("spoof.real", { server })}</label>
        <input
          className={`text mono ${bad === key ? "is-bad" : ""}`}
          id={`spoof-${key}`}
          dir="ltr"
          value={value[key]}
          placeholder={v4[0] ?? "203.0.113.5"}
          aria-invalid={bad === key}
          onChange={(e) => onChange({ ...value, [key]: e.target.value.trim() })}
        />
        <span className="help">{t("spoof.real.d")}</span>
        {v4.length > 0 && (
          <span className="addr-chips">
            {v4.map((a) => (
              <button
                key={a}
                type="button"
                className={`pchip as-btn ${a === value[key] ? "on" : ""}`}
                dir="ltr"
                onClick={() => onChange({ ...value, [key]: a })}
              >
                {a}
              </button>
            ))}
          </span>
        )}
      </div>
    );
  };
  const protoSelect = (key: "entryToExitProto" | "exitToEntryProto", label: string) => (
    <div className="field">
      <label htmlFor={`spoof-${key}`}>{label}</label>
      <select
        className="select mono"
        id={`spoof-${key}`}
        value={value[key]}
        onChange={(e) => onChange({ ...value, [key]: e.target.value as SpoofProto })}
      >
        {SPOOF_PROTOS.map((p) => (
          <option key={p} value={p}>
            {t(`spoof.proto.${p}`)}
          </option>
        ))}
      </select>
    </div>
  );
  return (
    <div className="spoof-fields">
      <p className="muted small">{t("spoof.lead")}</p>
      <p className="help">{t("spoof.scanHint")}</p>
      <div className="grid-2">
        {area("entrySources", entryName)}
        {area("exitSources", exitName)}
        {ip("entryReal", entryName, entryChoices)}
        {ip("exitReal", exitName, exitChoices)}
        {protoSelect("entryToExitProto", t("spoof.proto.e2x", { entry: entryName, exit: exitName }))}
        {protoSelect("exitToEntryProto", t("spoof.proto.x2e", { entry: entryName, exit: exitName }))}
      </div>
      <p className="help">{t("spoof.proto.d")}</p>
      <div className="grid-2">
        <div className="field">
          <label htmlFor="spoof-recvPort">{t("spoof.recvPort", { server: dialerName })}</label>
          <input
            className={`text mono ${bad === "recvPort" ? "is-bad" : ""}`}
            id="spoof-recvPort"
            dir="ltr"
            inputMode="numeric"
            value={value.recvPort}
            placeholder={listenPort || t("spoof.port.ph")}
            aria-invalid={bad === "recvPort"}
            onChange={(e) => onChange({ ...value, recvPort: e.target.value.trim() })}
          />
          <span className="help">{t("spoof.recvPort.d", { server: dialerName, port: listenPort || "443" })}</span>
        </div>
        <div className="field">
          <label htmlFor="spoof-port">{t("spoof.port")}</label>
          <input
            className={`text mono ${bad === "port" ? "is-bad" : ""}`}
            id="spoof-port"
            dir="ltr"
            inputMode="numeric"
            value={value.port}
            placeholder={t("spoof.port.ph")}
            aria-invalid={bad === "port"}
            onChange={(e) => onChange({ ...value, port: e.target.value.trim() })}
          />
          <span className="help">{t("spoof.port.d")}</span>
        </div>
      </div>
    </div>
  );
}
