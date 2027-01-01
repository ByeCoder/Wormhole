import type { MuxSpec } from "./api";

/** The transports a person chooses from. `tcp` with mux on is the core's `tcpmux`; with mux off, plain `tcp`. */
export const TRANSPORTS = ["auto", "multi", "tcp", "ws", "wss", "quic", "kcp", "paqet", "spoof", "icmp", "dns", "grpc", "xhttp", "shadowtls"] as const;

/** What a new tunnel starts with for the shadowtls handshake site and the wss SNI: real,
 *  common HTTPS names (the panel uses the same handshake site when the field is empty). */
export const DEFAULT_HANDSHAKE = "www.microsoft.com:443";
export const DEFAULT_SNI = "www.microsoft.com";

/** The transports a `multi` tunnel can run together (`tcp` is the core's `tcpmux`: every member is multiplexed). The raw-socket ones (paqet, spoof, icmp) stay single. */
export const MULTI_MEMBERS = ["tcp", "ws", "wss", "quic", "kcp", "dns", "grpc", "xhttp", "shadowtls"] as const;

/** Whether a tunnel of `transport` (with `multi` members) runs `x`, alone or as a member. */
export const runsTransport = (transport: string, members: readonly string[], x: string) => transport === x || (transport === "multi" && members.includes(x));

/** The ports a `multi` tunnel listens on from `port`: each member on its own, in order (UDP for quic, kcp and dns). */
export function multiPorts(port: number, members: readonly string[]): { transport: string; proto: "TCP" | "UDP"; port: number }[] {
  return members.map((m, i) => ({ transport: m, proto: m === "quic" || m === "kcp" || m === "dns" ? "UDP" : "TCP", port: port + i }));
}

/** Transports where mux can be turned off (`auto` and `quic` always multiplex). */
export const MUX_OPTIONAL = ["tcp", "ws", "wss", "kcp", "paqet", "icmp", "dns", "grpc", "xhttp", "shadowtls"];

/** Transports that ride a raw IPv4 TCP carrier (IPv4 only, listen on 0.0.0.0, no GRE). */
export const RAW_TCP = ["paqet", "spoof"];

/** Transports on a raw IPv4 carrier: IPv4 only, listen on every address, no GRE. `icmp` rides raw ICMP, the others raw TCP. */
export const RAW_IP = ["paqet", "spoof", "icmp"];

/** A tunnel's core transport (and mux settings) as the form shows them: a transport and whether mux is on. */
export function splitTransport(core: string, mux?: MuxSpec | null): { transport: string; mux: boolean } {
  if (core === "tcpmux") return { transport: "tcp", mux: true };
  if (core === "tcp") return { transport: "tcp", mux: false };
  return { transport: core, mux: mux?.enabled ?? true };
}

/** The form's transport and mux switch as the core's transport, and the `enabled` to write (left out where the default is right). */
export function joinTransport(transport: string, mux: boolean): { core: string; enabled?: boolean } {
  if (transport === "tcp") return { core: mux ? "tcpmux" : "tcp" };
  if (!mux && MUX_OPTIONAL.includes(transport)) return { core: transport, enabled: false };
  return { core: transport };
}

/** The ports a management link uses on `port` (TCP and UDP, and the next one), for a firewall: all of them for auto, else the one transport's. */
export function linkPorts(port: number, transport: string): string {
  if (transport === "auto") return `TCP ${port}, UDP ${port}, TCP ${port + 1}, UDP ${port + 1}`;
  if (transport === "kcp" || transport === "dns") return `UDP ${port}`;
  if (transport === "quic") return `UDP ${port + 1}`;
  if (transport === "wss") return `TCP ${port + 1}`;
  if (transport === "icmp") return `ICMP echo (IP protocol 1)`;
  return `TCP ${port}`;
}

/** Whether `host` and `port` can be where the panel dials a server (reverse): an IP address or a host name, and a port with one after it. */
export function reverseOk(host: string, port: string): boolean {
  const h = host.trim();
  return /^[A-Za-z0-9.\-:\[\]]{1,253}$/.test(h) && /^\d{1,5}$/.test(port.trim()) && +port >= 1 && +port <= 65534;
}

/** The transports of a smart tunnel that names none (the core's own list). */
export const SMART_CORE = ["tcpmux", "kcp", "ws"];

/** Where a smart tunnel on `port` has each of its transports, like `UDP 3081`. */
export const smartPort = (kind: string, port: number): string => `${["kcp", "quic"].includes(kind) ? "UDP" : "TCP"} ${port + smartOffset(kind)}`;
const smartOffset = (kind: string): number => (kind === "wss" ? 2 : ["ws", "quic"].includes(kind) ? 1 : 0);

/** How many ports after its own a tunnel takes (`auto` by its chosen transports, `multi` by its members). */
export const portsAfter = (transport: string, kinds: string[] = [], multiCount = 0): number =>
  transport === "auto" ? Math.max(...(kinds.length ? kinds : SMART_CORE).map(smartOffset)) : transport === "multi" ? Math.max(0, multiCount - 1) : 0;

/** The ports of a smart tunnel, for a firewall. */
export const smartPorts = (kinds: string[], port: string, lang: string): string =>
  (kinds.length ? kinds : SMART_CORE).map((k) => `\u2066${smartPort(k, +port)}\u2069`).join(lang === "fa" ? "، " : ", ");

/** Whether a version is `min` or newer (`1.5.0-beta.1`, `v1.5.0`); a beta is older than its release, and what is not a version is not. */
export function releaseAtLeast(version: string, min: string): boolean {
  const parts = (v: string) => {
    const m = /^v?(\d+)\.(\d+)\.(\d+)(?:-\D*(\d+))?/.exec(v.trim());
    return m && [+m[1], +m[2], +m[3], m[4] === undefined ? Infinity : +m[4]];
  };
  const [a, b] = [parts(version), parts(min)];
  if (!a || !b) return false;
  const at = a.findIndex((x, i) => x !== b[i]);
  return at < 0 || a[at] > b[at];
}

/** `host:port`, an IPv6 address in brackets. */
export const hostPort = (host: string, port: number | string) => (host.includes(":") && !host.startsWith("[") ? `[${host}]:${port}` : `${host}:${port}`);

/** What the panel calls the core's `auto`: the tunnel that picks its own transport and address. */
export const SMART = "smart";

/** A transport's name on a button. */
export const transportName = (transport: string): string => (transport === "auto" ? SMART : transport);

/** The transport as a list shows it: `tcpmux` is just tcp, and a smart (`auto`) or `multi` tunnel says what it uses now. */
export function transportLabel(core: string, via?: string | null): string {
  if (core === "auto") return via ? `${SMART} → ${via.replace(/tcpmux/g, "tcp")}` : SMART;
  if (core === "multi") return via ? `multi → ${via.replace(/tcpmux/g, "tcp")}` : "multi";
  return core === "tcpmux" ? "tcp" : core === "tcp" ? "tcp · no mux" : core;
}
