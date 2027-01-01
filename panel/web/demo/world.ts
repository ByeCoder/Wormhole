// The demo's world: a few servers and tunnels that live in the page and nowhere else. Traffic
// is a function of time, so the live numbers, the charts and the usage tell one story, and
// what a visitor changes (a tunnel stopped, a server added) stays changed until a reload.
import type {
  EventRow,
  Link,
  LinkKind,
  LogLine,
  Network,
  PairRequest,
  Quota,
  ScheduleRow,
  ServerInfo,
  SessionRow,
  Spec,
  TelegramView,
  TunnelInfo,
  TunnelMeta,
  UsageRow,
} from "../src/api";
import type { UsageSettings } from "../src/calendar";

declare const __WORMHOLE_VERSION__: string;
export const VERSION = __WORMHOLE_VERSION__;
const OLD_VERSION = "1.2.5";

export const now = () => Date.now() / 1000;
const HOUR = 3600;
const DAY = 86400;
const BOOT = now();

/** The same number from 0 to 1 for the same text, so a reload draws the same history. */
export function pick(text: string): number {
  let h = 2166136261;
  for (let i = 0; i < text.length; i++) h = Math.imul(h ^ text.charCodeAt(i), 16777619);
  h = Math.imul(h ^ (h >>> 15), 2246822507);
  return ((h ^ (h >>> 13)) >>> 0) / 4294967296;
}

// ---------------------------------------------------------------- servers

export interface Server {
  id: string;
  name: string;
  version: string;
  arch: string;
  ip4: string | null;
  ip6: string | null;
  addr: string | null;
  addr6: string | null;
  cpu: number;
  /** Memory in GiB: all of it, and the part in use. */
  mem: [number, number];
  /** When it last started (unix seconds). */
  booted: number;
  net: { link: string; network: string; kind: LinkKind } | null;
}

const server = (id: string, name: string, ip4: string, ip6: string | null, cpu: number, mem: [number, number], days: number, more: Partial<Server> = {}): Server => ({
  id,
  name,
  version: VERSION,
  arch: "x86_64",
  ip4,
  ip6,
  addr: null,
  addr6: null,
  cpu,
  mem,
  booted: BOOT - days * DAY,
  net: null,
  ...more,
});

// The addresses are the ones kept for documentation (RFC 5737 and 3849): nobody's.
export let servers: Server[] = [
  server("local", "tehran-1", "203.0.113.5", null, 21, [4, 1.6], 47),
  server("tabriz", "tabriz-edge", "203.0.113.18", "2001:db8:18::1", 11, [2, 0.6], 31),
  server("fra", "frankfurt", "198.51.100.7", "2001:db8:7::7", 28, [8, 2.9], 112),
  server("hel", "helsinki", "198.51.100.41", "2001:db8:41::1", 8, [4, 0.9], 63, { arch: "aarch64" }),
  server("ams", "amsterdam", "198.51.100.90", "2001:db8:90::2", 5, [2, 0.4], 12, { version: OLD_VERSION }),
];
export const setServers = (list: Server[]) => (servers = list);
export const serverOf = (id: string) => servers.find((s) => s.id === id);

// ---------------------------------------------------------------- tunnels

export interface Tunnel {
  req: PairRequest;
  /** Mbit/s it carries on an ordinary evening. */
  base: number;
  rtt: number;
  conns: number;
  active: boolean;
  linked: boolean;
  /** What the dialing side said last, while it is not linked. */
  error: string | null;
  /** When it last linked, and when it last stopped being linked (unix seconds). */
  upAt: number;
  downAt: number;
  created: number;
  /** A smart tunnel: the transport it has settled on. */
  via: string | null;
}

const forward = (listen: number, target: number, protocol = "tcp") => ({ listen: `0.0.0.0:${listen}`, target: `127.0.0.1:${target}`, protocol });

const tunnel = (req: Omit<PairRequest, "listen" | "dial"> & { port: number }, base: number, rtt: number, conns: number, upHours: number, more: Partial<Tunnel> = {}): Tunnel => {
  const { port, ...rest } = req;
  const acceptor = req.mode === "reverse" ? req.entry : req.exit;
  return {
    req: { ...rest, listen: `${req.fallbacks ? "[::]" : "0.0.0.0"}:${port}`, dial: `${serverOf(acceptor)?.ip4}:${port}` },
    base,
    rtt,
    conns,
    active: true,
    linked: true,
    error: null,
    upAt: BOOT - upHours * HOUR,
    downAt: 0,
    created: BOOT - 47 * DAY,
    via: null,
    ...more,
  };
};

export let tunnels: Tunnel[] = [
  tunnel({ name: "main", entry: "local", exit: "fra", mode: "reverse", transport: "tcpmux", profile: "ultraspeed", port: 3080, forwards: [forward(443, 443), forward(8443, 8443), forward(2053, 2053)] }, 186, 71, 412, 212),
  tunnel({ name: "games", entry: "local", exit: "hel", mode: "reverse", transport: "kcp", profile: "gaming", port: 3081, forwards: [forward(27015, 27015, "tcp+udp"), forward(3074, 3074, "udp")] }, 14, 84, 96, 90),
  tunnel({ name: "cdn", entry: "tabriz", exit: "fra", mode: "direct", transport: "wss", profile: "balanced", ws_path: "/live", tls_sni: "www.example.com", port: 8443, forwards: [forward(443, 443), forward(2096, 2096)] }, 64, 78, 173, 39),
  tunnel({ name: "mobile", entry: "tabriz", exit: "hel", mode: "reverse", transport: "auto", profile: "balanced", port: 3080, fallbacks: ["[2001:db8:18::1]:3080"], forwards: [forward(8080, 8080), forward(8880, 8880)] }, 38, 88, 121, 17, { via: "kcp" }),
  tunnel({ name: "backup", entry: "tabriz", exit: "ams", mode: "reverse", transport: "tcpmux", profile: "balanced", port: 3085, forwards: [forward(9443, 443)] }, 22, 81, 40, 0, {
    linked: false,
    error: "connect to 203.0.113.18:3085 timed out",
    downAt: BOOT - 0.4 * HOUR,
  }),
  tunnel({ name: "office", entry: "local", exit: "ams", mode: "reverse", transport: "quic", profile: "balanced", quic_obfs: true, port: 3090, forwards: [forward(51820, 51820, "udp")] }, 9, 79, 12, 0, { active: false, linked: false, downAt: BOOT - 30 * HOUR }),
];
export const setTunnels = (list: Tunnel[]) => (tunnels = list);
export const tunnelOf = (name: string) => tunnels.find((x) => x.req.name === name);
export const meta: Record<string, TunnelMeta> = {};
/** Each backup tunnel's main one. */
export const backups: Record<string, string> = {};
export const backupFor = (main: string) => Object.keys(backups).find((name) => backups[name] === main);

/** Quiet before dawn, busy in the evening, by the visitor's clock. */
function hourly(ts: number): number {
  const d = new Date(ts * 1000);
  const h = d.getHours() + d.getMinutes() / 60;
  return 0.72 + 0.28 * Math.cos(((h - 21) / 24) * 2 * Math.PI);
}

const wave = (seed: number, ts: number) => 1 + 0.13 * Math.sin(ts / 11 + seed * 40) + 0.08 * Math.sin(ts / 29 + seed * 90) + 0.05 * Math.sin(ts / 3.7 + seed * 15);
const wasDown = (x: Tunnel, ts: number) => ts < x.created || (x.linked ? ts > x.downAt && ts < x.upAt && x.downAt > 0 : ts > x.downAt);

export function rateAt(x: Tunnel, ts: number): number {
  return wasDown(x, ts) ? 0 : x.base * hourly(ts) * wave(pick(x.req.name), ts);
}
export function connsAt(x: Tunnel, ts: number): number {
  return wasDown(x, ts) ? 0 : Math.round(x.conns * hourly(ts) * (1 + (wave(pick(`${x.req.name}c`), ts / 4) - 1) / 2));
}
export function rttAt(x: Tunnel, ts: number): number {
  return x.rtt + 5 * (wave(pick(`${x.req.name}r`), ts / 2) - 1) * 4;
}

/** Whether a tunnel's two servers are both still in the panel. */
export const isPaired = (x: Tunnel) => !!serverOf(x.req.entry) && !!serverOf(x.req.exit);

/** One side of a tunnel as its server keeps it. */
export function specOf(x: Tunnel, role: "entry" | "exit"): Spec {
  const r = x.req;
  const accepts = (r.mode === "reverse") === (role === "entry");
  return {
    name: r.name,
    role,
    mode: r.mode,
    transport: r.transport,
    profile: r.profile,
    ...(accepts
      ? { listen: r.listen, download_listen: r.separate_download ? r.download_listen : undefined, tls_cert: r.tls_cert, tls_key: r.tls_key }
      : { remote: r.dial, download_remote: r.separate_download ? r.download_dial : undefined, fallback_remotes: r.fallbacks, tls_sni: r.tls_host ?? r.tls_sni }),
    separate_download: r.separate_download,
    download_transport: r.separate_download ? r.download_transport : undefined,
    direct_download: role === "entry" ? r.direct_download : undefined,
    pool: r.pool,
    ws_path: r.ws_path,
    ws_mode: r.ws_mode,
    ws_host: r.ws_host,
    shadowtls_handshake: r.shadowtls_handshake,
    multi: r.multi,
    dns_domain: r.dns_domain,
    dns_resolvers: r.dns_resolvers,
    dns_duplicate: r.dns_duplicate,
    dns: r.dns,
    mux: r.mux,
    kcp: r.kcp,
    spoof: r.spoof?.[role],
    encryption: r.encryption,
    quic_obfs: r.quic_obfs,
    auto_transports: r.auto_transports,
    max_conns_per_ip: r.max_conns_per_ip,
    udp_max_flows: r.udp_max_flows,
    sockopt: role === "entry" ? r.entry_sockopt : r.exit_sockopt,
    proxy_protocol: r.proxy_protocol,
    forwards: r.forwards,
  };
}

function tunnelInfo(x: Tunnel, role: "entry" | "exit", ts: number): TunnelInfo {
  const spec = specOf(x, role);
  const dials = !!spec.remote;
  const rate = rateAt(x, ts);
  const conns = connsAt(x, ts);
  const moved = (x.base / 8) * 1e6 * 0.4 * Math.max(0, ts - x.upAt);
  const muxed = !["tcp", "quic"].includes(x.req.transport);
  return {
    name: spec.name,
    role,
    mode: spec.mode,
    transport: spec.transport,
    profile: spec.profile ?? "balanced",
    encryption: spec.encryption ?? "auto",
    listen: spec.listen ?? null,
    remote: spec.remote ?? null,
    fallback_remotes: spec.fallback_remotes,
    auto_transports: spec.auto_transports,
    multi: spec.multi,
    separate_download: spec.separate_download,
    download_listen: spec.download_listen ?? null,
    download_remote: spec.download_remote ?? null,
    download_transport: spec.download_transport ?? null,
    direct_download: spec.direct_download,
    forwards: spec.forwards,
    active: x.active,
    error: null,
    rate_mbps: x.linked ? rate : null,
    status: !x.active
      ? null
      : {
          uptime_secs: Math.round(ts - (x.linked ? x.upAt : x.downAt)),
          peer: {
            connected: x.linked,
            connected_secs: x.linked ? Math.round(ts - x.upAt) : null,
            transport: x.linked ? x.via : null,
            remote: dials && x.linked ? (spec.remote ?? null) : null,
            sessions: x.linked ? 4 : 0,
            rtt_ms: x.linked ? rttAt(x, ts) : null,
            last_error: x.linked || !x.error ? null : { secs_ago: Math.round(ts % 9), text: x.error },
            streams: muxed && x.linked ? conns : null,
            streams_max: muxed && x.linked ? 1024 : null,
          },
          totals: {
            bytes_up: x.linked ? Math.round(moved * 0.14) : 0,
            bytes_down: x.linked ? Math.round(moved * 0.86) : 0,
            tcp_open: Math.round(conns * 0.9),
            udp_flows: conns - Math.round(conns * 0.9),
          },
          probe:
            role === "entry" && x.linked
              ? {
                  outcome: "ok",
                  ms: Math.round(rttAt(x, ts) + 3),
                  target: spec.forwards.find((f) => f.protocol !== "udp")?.target ?? "",
                  error: null,
                  fails: 0,
                  target_fails: 0,
                  ok_total: Math.max(1, Math.floor((ts - x.upAt) / 15)),
                  failed_total: 0,
                  secs_ago: Math.floor(ts % 15),
                }
              : null,
        },
  };
}

export function serverInfo(s: Server): ServerInfo {
  const ts = now();
  const mine = tunnels.flatMap((x) => [...(x.req.entry === s.id ? [tunnelInfo(x, "entry", ts)] : []), ...(x.req.exit === s.id ? [tunnelInfo(x, "exit", ts)] : [])]);
  const mbps = mine.reduce((n, x) => n + (x.rate_mbps ?? 0), 0);
  const seed = pick(s.id);
  return {
    id: s.id,
    name: s.name,
    local: s.id === "local",
    online: true,
    version: s.version,
    arch: s.arch,
    hostname: s.name,
    addr: s.addr,
    addr_default: s.ip4 ?? s.ip6,
    addr6: s.addr6,
    addr6_default: s.ip6,
    seen_secs: 0,
    last_seen: ts,
    last_error: null,
    gre: s.net,
    reverse: null,
    agent_port: null,
    link: s.id === "local" ? null : "tcpmux",
    ip4: s.ip4,
    ip6: s.ip6,
    health: {
      cpu_pct: s.cpu * wave(seed, ts / 3) + mbps / 40,
      mem_total: s.mem[0] * 2 ** 30,
      mem_used: s.mem[1] * 2 ** 30 * (1 + (wave(seed, ts / 20) - 1) / 4),
      rx_bps: ((mbps * 1.05) / 8) * 1e6 + 9000,
      tx_bps: ((mbps * 1.04) / 8) * 1e6 + 7000,
      uptime_secs: Math.round(ts - s.booted),
      load1: s.cpu / 40,
      routes: [],
    },
    tunnels: mine,
  };
}

// ---------------------------------------------------------------- history and usage

const RANGES: Record<string, [span: number, step: number]> = { "1h": [HOUR, 30], "24h": [DAY, 300], "7d": [7 * DAY, 1800], "30d": [30 * DAY, 7200] };

/** A chart's points: `tun:NAME:rate`, `rtt` or `conns`. */
export function historyOf(key: string, range: string): [number, number][] {
  const [, name, what] = key.split(":");
  const x = tunnelOf(name);
  const [span, step] = RANGES[range] ?? RANGES["1h"];
  if (!x) return [];
  const end = Math.floor(now() / step) * step;
  const points: [number, number][] = [];
  for (let ts = Math.max(end - span, x.created); ts <= end; ts += step) {
    if (what === "rtt" && wasDown(x, ts)) continue;
    const mood = 0.86 + 0.28 * pick(`${key}${Math.floor(ts / Math.max(step, 600))}`);
    points.push([ts, what === "rtt" ? rttAt(x, ts) * (0.98 + 0.04 * mood) : (what === "conns" ? connsAt(x, ts) : rateAt(x, ts)) * mood]);
  }
  return points;
}

const QUARTER = 900;
const MEAN = 0.16;

function carried(x: Tunnel, from: number, to: number): number {
  let sum = 0;
  for (let q = Math.floor(Math.max(from, x.created) / QUARTER) * QUARTER; q < to; q += QUARTER) {
    if (wasDown(x, q + QUARTER / 2)) continue;
    const part = Math.min(to, q + QUARTER) - Math.max(from, x.created, q);
    const mood = (0.7 + 0.6 * pick(`${x.req.name}d${Math.floor(q / DAY)}`)) * (0.85 + 0.3 * pick(`${x.req.name}q${q}`));
    if (part > 0) sum += (x.base / 8) * 1e6 * MEAN * hourly(q) * mood * part;
  }
  return sum;
}

const rowOf = (x: Tunnel, bytes: number, legs = 1): UsageRow => {
  const lossy = ["kcp", "auto", "paqet", "spoof", "icmp", "dns"].includes(x.req.transport);
  const data = 2 * bytes * legs;
  const proto = data * 0.011;
  const resend = data * (lossy ? 0.034 : 0.006);
  const headers = data * 0.041;
  const all = data + proto + resend + headers;
  const r = Math.round;
  return { rx: r(all * 0.503), tx: r(all * 0.497), data: r(data), proto: r(proto), resend: r(resend), headers: r(headers), up: r(bytes * 0.14), down: r(bytes * 0.86), est: 0 };
};

const ZERO: UsageRow = { rx: 0, tx: 0, data: 0, proto: 0, resend: 0, headers: 0, up: 0, down: 0, est: 0 };
const addRows = (rows: UsageRow[]) => rows.reduce((a, b) => Object.fromEntries(Object.entries(a).map(([k, v]) => [k, v + b[k as keyof UsageRow]])) as unknown as UsageRow, ZERO);

export const counted: Record<string, number> = {};
export const sinceOf = (key: string, created: number) => counted[key] ?? created;
export const tunnelUsage = (x: Tunnel, from: number, to: number, legs = 2) => rowOf(x, carried(x, Math.max(from, sinceOf(`t:${x.req.name}`, x.created)), to), legs);

export function serverUsage(id: string, from: number, to: number, own: boolean): UsageRow {
  const start = Math.max(from, sinceOf(`${own ? "s" : "st"}:${id}`, 0));
  const sum = addRows(tunnels.filter((x) => x.req.entry === id || x.req.exit === id).map((x) => rowOf(x, carried(x, start, to))));
  return own ? { ...sum, rx: Math.round(sum.rx * 1.05), tx: Math.round(sum.tx * 1.02) } : sum;
}

export let usageSettings: UsageSettings = { calendar: "jalali", offset: 210 };
export const setUsageSettings = (s: UsageSettings) => (usageSettings = s);
export const quotas: Record<string, Quota> = { local: { limit: 20 * 2 ** 40, count: "both", reset_day: 1, warn: 80 } };

// ---------------------------------------------------------------- logs and events

const stamp = (ts: number) => new Date(ts * 1000).toISOString().replace(/\.\d+Z$/, "+0000");
const logs = new Map<string, { at: number; line: LogLine }[]>();

function say(x: Tunnel, role: "entry" | "exit", at: number, level: string, text: string) {
  const id = role === "entry" ? x.req.entry : x.req.exit;
  const list = logs.get(x.req.name) ?? [];
  const pid = 700 + Math.floor(pick(x.req.name + role) * 9000);
  list.push({ at, line: { server: id, role, text: `${stamp(at)} ${serverOf(id)?.name ?? id} wormhole[${pid}]: ${level.padStart(5)} ${text}` } });
  logs.set(x.req.name, list);
}

const portOf = (addr: string) => addr.slice(addr.lastIndexOf(":") + 1);

export function sayLinked(x: Tunnel, at: number) {
  const dialer = x.req.mode === "reverse" ? "exit" : "entry";
  const acceptor = dialer === "exit" ? "entry" : "exit";
  const from = serverOf(dialer === "exit" ? x.req.exit : x.req.entry)?.ip4 ?? "192.0.2.1";
  const kind = x.via ?? x.req.transport;
  if (dialer === "exit") for (const f of x.req.forwards) say(x, "entry", at - 2, "INFO", `forwarding listen=${f.listen} target=${f.target} protocol=${f.protocol}`);
  for (let i = 0; i < 4; i++) {
    say(x, dialer, at + i * 0.3, "INFO", `${kind} session to ${x.req.dial} established`);
    say(x, acceptor, at + i * 0.3, "INFO", `mux session from the ${dialer} side established peer=${from}:${40000 + Math.floor(pick(`${at}${i}`) * 20000)}`);
  }
}

function sayMinute(x: Tunnel, at: number) {
  if (!x.active) return;
  const dialer = x.req.mode === "reverse" ? "exit" : "entry";
  if (!x.linked) return say(x, dialer, at, "WARN", `could not connect to ${x.req.dial} error=${x.error}`);
  const dice = pick(`${x.req.name}${Math.floor(at)}`);
  if (dice < 0.5) say(x, "entry", at, "INFO", `health probe ok target=${x.req.forwards[0]?.target} ms=${Math.round(rttAt(x, at) + 3)}`);
  else if (dice < 0.72) say(x, dialer, at, "INFO", `${x.via ?? x.req.transport} session to ${x.req.dial} closed, reconnecting reason=reached its lifetime`);
  else if (dice < 0.94) say(x, dialer, at, "INFO", `${x.via ?? x.req.transport} session to ${x.req.dial} established`);
  else say(x, "exit", at, "WARN", `could not connect to the target target=127.0.0.1:${portOf(x.req.forwards[0]?.target ?? ":443")} error=Connection refused (os error 111)`);
}

export function logsOf(name: string, limit: number): LogLine[] {
  const x = tunnelOf(name);
  if (!x) return [];
  const ts = now();
  if (!logs.has(name)) {
    if (x.linked) sayLinked(x, Math.max(x.upAt, ts - 5400));
    for (let at = ts - 5300; at < ts - 20; at += 95) if (x.linked ? at > x.upAt : at > x.downAt) sayMinute(x, at);
  }
  const list = logs.get(name) ?? [];
  const last = list[list.length - 1]?.at ?? 0;
  if (ts - last > (x.linked ? 14 : 6)) sayMinute(x, ts);
  return (logs.get(name) ?? [])
    .sort((a, b) => a.at - b.at)
    .slice(-limit)
    .map((l) => l.line);
}

let nextEvent = 1;
const event = (hoursAgo: number, kind: string, subject: string): EventRow => ({ id: nextEvent++, at: BOOT - hoursAgo * HOUR, kind, subject, detail: "" });
export const events: EventRow[] = [
  event(39, "tunnel_up", "cdn"),
  event(30, "change", "office"),
  event(17.1, "tunnel_down", "mobile"),
  event(17, "tunnel_up", "mobile"),
  event(9, "auto_restart", "games"),
  event(3.2, "server_down", "ams"),
  event(3.1, "server_up", "ams"),
  event(0.4, "tunnel_down", "backup"),
].reverse();
export function tell(kind: string, subject: string) {
  events.unshift({ id: nextEvent++, at: now(), kind, subject, detail: "" });
}

export function setLinked(x: Tunnel, on: boolean) {
  if (x.linked === on) return;
  x.linked = on;
  if (on) {
    x.error = null;
    x.upAt = now();
    sayLinked(x, x.upAt);
  } else x.downAt = now();
  tell(on ? "tunnel_up" : "tunnel_down", x.req.name);
}

// ---------------------------------------------------------------- the rest

export let networks: Network[] = [{ id: "core", name: "core", cidr: "10.77.0.0/16", kind: "gre", port: 0, ipv6: false, created: BOOT - 30 * DAY, links: 0, capacity: 16384 }];
export let links: Link[] = [
  { id: "a41c9", network: "core", a: "local", b: "fra", subnet: "10.77.0.0/30", addr_a: "10.77.0.1", addr_b: "10.77.0.2", gre_key: 1101, ifname: "kz-a41c9", kind: "gre", port: 0, mtu: 1476, mtu_how: "measured", ipv6: false },
  { id: "7be20", network: "core", a: "tabriz", b: "fra", subnet: "10.77.0.4/30", addr_a: "10.77.0.5", addr_b: "10.77.0.6", gre_key: 1102, ifname: "kz-7be20", kind: "gre", port: 0, mtu: 1476, mtu_how: "measured", ipv6: false },
];
export const setNetworks = (list: Network[]) => (networks = list);
export const setLinks = (list: Link[]) => (links = list);

export let schedules: ScheduleRow[] = [
  { kind: "tunnel", subject: "games", mode: "daily", every_secs: 0, daily_min: 90, enabled: true, since: BOOT - 20 * DAY, last_run: BOOT - 9 * HOUR, last_result: "ok", next_run: BOOT + 15 * HOUR },
];
export const setSchedules = (list: ScheduleRow[]) => (schedules = list);

export let sessions: SessionRow[] = [
  { id: 1, ip: "192.0.2.10", agent: navigator.userAgent, created: BOOT, last_seen: BOOT, current: true },
  { id: 2, ip: "192.0.2.77", agent: "Mozilla/5.0 (Linux; Android 16) AppleWebKit/537.36 Chrome/143.0 Mobile Safari/537.36", created: BOOT - 6 * DAY, last_seen: BOOT - 2 * HOUR, current: false },
  { id: 3, ip: "192.0.2.140", agent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/26.1 Safari/605.1.15", created: BOOT - 19 * DAY, last_seen: BOOT - 5 * DAY, current: false },
];
export const setSessions = (list: SessionRow[]) => (sessions = list);

export let telegram: TelegramView = {
  enabled: true,
  token_set: true,
  token_tail: "demo",
  chats: [{ id: 100200300, name: "Wormhole admin" }],
  lang: "fa",
  servers: true,
  tunnels: true,
  server_grace: 60,
  tunnel_grace: 60,
  digest_hours: 24,
  api_base: "",
  proxy: "",
  connect_via: "",
  muted_until: null,
  pair: null,
  last_ok: BOOT - 40,
  last_error: null,
};
export const setTelegram = (v: TelegramView) => (telegram = v);
