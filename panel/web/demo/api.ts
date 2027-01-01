// The panel's API, answered in the page from the demo's world. It has the type of the real one
// (`typeof api`), so a call the panel gains, or an answer whose shape changes, is a type error
// here until the demo has it too. Nothing leaves the browser.
import { ApiError, api, isPrivatePath } from "../src/api";
import type { Bench, BenchCandidate, GreJoin, LinkKind, Op, PairRequest, Quota, QuotaState, SpeedReport, Step, UpdateStatus, UsageTotals } from "../src/api";
import * as cal from "../src/calendar";
import * as w from "./world";

export const PASSWORD = "wormhole";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const no = (code: string, status = 400) => new ApiError(status, { error: code });
const between = (a: number, b: number) => a + Math.random() * (b - a);
let made = 0;
const newId = (kind: string) => `${kind}-${++made}`;

let signedIn = false;
let wrong = 0;

// ---------------------------------------------------------------- operations

const ops = new Map<string, Op>();

function operate(kind: Op["kind"], name: string, steps: string[], during: (step: string) => void, end: () => void): { op: string } {
  if ([...ops.values()].some((o) => o.name === name && o.state === "running")) throw no("busy", 409);
  const op: Op = { id: newId("op"), kind, name, state: "running", steps: [], error: null, undone: null };
  ops.set(op.id, op);
  void (async () => {
    for (const id of steps) {
      const step: Step = { id, state: "run", detail: null };
      op.steps.push(step);
      during(id);
      await sleep(id === "connect" || id === "net_up" ? 1400 : between(350, 650));
      step.state = "ok";
    }
    end();
    op.state = "done";
  })();
  return { op: op.id };
}

function find(name: string): w.Tunnel {
  const x = w.tunnelOf(name);
  if (!x) throw no("no_such_tunnel", 404);
  return x;
}

const settle = (r: PairRequest) => (r.transport === "auto" ? "tcpmux" : r.transport === "multi" ? (r.multi ?? ["tcpmux", "kcp"]).join("+") : null);

const portOf = (addr: string) => addr.slice(addr.lastIndexOf(":") + 1);

function conflicts(r: PairRequest, role: "entry" | "exit") {
  const id = r[role];
  const accepts = (r.mode === "reverse") === (role === "entry");
  const wanted = [
    ...(accepts ? [r.listen, ...(r.separate_download && r.download_listen ? [r.download_listen] : [])] : []),
    ...(role === "entry" ? r.forwards.map((f) => f.listen) : []),
  ].map(portOf);
  const taken = new Map<string, string>([["22", "sshd"]]);
  for (const x of w.tunnels) {
    if (x.req.name === r.name) continue;
    if ((x.req.mode === "reverse" ? x.req.entry : x.req.exit) === id) taken.set(portOf(x.req.listen), `wormhole (${x.req.name})`);
    if (x.req.entry === id) for (const f of x.req.forwards) taken.set(portOf(f.listen), `wormhole (${x.req.name})`);
  }
  const hit = wanted.filter((p) => taken.has(p)).map((p) => ({ proto: "tcp", addr: "0.0.0.0", port: +p, process: taken.get(p) ?? null, pid: 812 }));
  return { ok: hit.length === 0, warnings: [], conflicts: hit };
}

// ---------------------------------------------------------------- servers that join

const JOIN_SECONDS = 6;

function join(name: string | undefined, net?: { ip: string; network: string; kind: LinkKind }): GreJoin {
  const id = newId("srv");
  let title = name || "istanbul-1";
  for (let n = 2; w.servers.some((s) => s.name === title); n++) title = `${name || "istanbul"}-${n}`;
  const link = net ? linkUp(net.network, "local", id, false) : null;
  setTimeout(() => {
    w.setServers([
      ...w.servers,
      {
        id,
        name: title,
        version: w.VERSION,
        arch: "x86_64",
        ip4: net?.ip.includes(".") ? net.ip : `192.0.2.${20 + (made % 200)}`,
        ip6: null,
        addr: null,
        addr6: null,
        cpu: 6,
        mem: [2, 0.3],
        booted: w.now() - 5400,
        net: link ? { link: link.id, network: link.network, kind: link.kind } : null,
      },
    ]);
    w.tell("server_up", id);
  }, JOIN_SECONDS * 1000);
  return { code: "kz1_DEMO-this-code-is-a-sample", valid_for: 600, id, name: title, network: link?.network ?? "", panel_addr: link?.addr_a ?? "", server_addr: link?.addr_b ?? "", kind: net?.kind };
}

// ---------------------------------------------------------------- private networks

const ipOf = (n: number) => [24, 16, 8, 0].map((s) => (n >>> s) & 255).join(".");
const numberOf = (ip: string) => ip.split(".").reduce((n, x) => n * 256 + +x, 0);

const defaultNetPort = (kind: LinkKind, port?: number) =>
  kind === "vxlan" ? (port ?? 4789) : kind === "geneve" ? (port ?? 6081) : kind === "wireguard" ? (port ?? 51821) : 0;

function networkFor(id: string | undefined, kind: LinkKind): string {
  const found = w.networks.find((n) => (id ? n.id === id : n.kind === kind));
  if (found) return found.id;
  const name = kind === "vxlan" ? "vx" : kind;
  w.setNetworks([...w.networks, { id: newId("net"), name, cidr: "10.88.0.0/16", kind, port: defaultNetPort(kind), ipv6: false, created: w.now(), links: 0, capacity: 16384 }]);
  return w.networks[w.networks.length - 1].id;
}

function linkUp(network: string, a: string, b: string, ipv6: boolean) {
  const net = w.networks.find((n) => n.id === network);
  if (!net) throw no("no_such_network", 404);
  const used = new Set(w.links.filter((l) => l.network === network).map((l) => l.subnet));
  const first = numberOf(net.cidr.split("/")[0]);
  let at = first;
  while (used.has(`${ipOf(at)}/30`)) at += 4;
  const id = Math.floor(w.pick(`${network}${at}${made}`) * 0xfffff).toString(16).padStart(5, "0");
  const link = { id, network, a, b, subnet: `${ipOf(at)}/30`, addr_a: ipOf(at + 1), addr_b: ipOf(at + 2), gre_key: 1100 + w.links.length + 1, ifname: `kz-${id}`, kind: net.kind, port: net.port, mtu: mtuOf(net.kind, ipv6), mtu_how: "measured" as const, ipv6 };
  w.setLinks([...w.links, link]);
  return link;
}

const mtuOf = (kind: LinkKind, ipv6: boolean | undefined) =>
  1500 - (kind === "vxlan" || kind === "geneve" ? 50 : kind === "wireguard" ? 60 : kind === "ipip" ? 20 : 24) - (ipv6 ? 20 : 0);

// ---------------------------------------------------------------- the speed test and the benchmark

interface Speed {
  lines: string[];
  done: boolean;
  stopped: boolean;
  report: SpeedReport | null;
}
const speeds = new Map<string, Speed>();

const latency = (p50: number, seconds: number) => {
  const sent = Math.round(seconds * 20);
  return { sent, received: sent, p50_ms: p50, p99_ms: p50 * 1.35 + 2, jitter_ms: p50 * 0.018 + 0.4 };
};

function speedOf(name: string, seconds: number, streams: number, udp: boolean): string {
  const x = find(name);
  const id = newId("speed");
  const s: Speed = { lines: [], done: false, stopped: false, report: null };
  speeds.set(id, s);
  const top = (160 + 620 * w.pick(`${name}speed`)) * (1 - 0.35 / streams);
  void (async () => {
    const goes = async (ms: number) => {
      await sleep(ms);
      return !s.stopped;
    };
    const transfer = async (arrow: string, phase: string, peak: number) => {
      s.lines.push(`${phase}, ${streams} streams`);
      let best = 0;
      const rates: number[] = [];
      const ticks = Math.round(seconds * 2);
      for (let i = 1; i <= ticks; i++) {
        if (!(await goes(500))) return null;
        const mbps = peak * Math.min(1, 0.35 + i / 5) * between(0.93, 1.05);
        best = Math.max(best, mbps);
        rates.push(mbps);
        s.lines.push(`${arrow} ${mbps.toFixed(0)} Mbit/s`);
      }
      // The best five seconds, as the core reports it.
      const mbps = Math.max(...rates.map((_, i) => rates.slice(i, i + 10)).filter((x, i) => i === 0 || x.length === 10).map((x) => x.reduce((n, v) => n + v, 0) / x.length));
      const rate = { mbps, peak_mbps: best, bytes: Math.round((mbps / 8) * 1e6 * seconds) };
      s.lines.push(`@${phase} ${JSON.stringify(rate)}`);
      return rate;
    };
    s.lines.push("latency, idle");
    if (await goes(Math.min(seconds, 2) * 1000)) {
      const idle = latency(x.rtt, 2);
      s.lines.push(`@idle ${JSON.stringify(idle)}`);
      const download = await transfer("↓", "download", top);
      const upload = download && (await transfer("↑", "upload", top * 0.46));
      const seconds2 = Math.min(seconds, 5);
      if (upload && udp && !s.stopped) s.lines.push("UDP datagrams");
      if (download && upload && (!udp || (await goes(seconds2 * 1000)))) {
        const datagrams = udp ? { ...latency(x.rtt + 1, seconds2), received: Math.round(seconds2 * 20) - (x.req.transport === "kcp" ? 0 : 1) } : null;
        if (datagrams) s.lines.push(`@udp ${JSON.stringify(datagrams)}`);
        s.report = { seconds, streams, idle, download, download_latency: latency(x.rtt * 1.3, seconds), upload, upload_latency: latency(x.rtt * 1.18, seconds), udp: datagrams, notes: [] };
      }
    }
    s.done = true;
  })();
  return id;
}

const benches = new Map<string, Bench>();
const REACH: Record<string, number> = { tcpmux: 0.94, kcp: 0.71, ws: 0.82, wss: 0.86, quic: 1, grpc: 0.84, xhttp: 0.81, shadowtls: 0.91 };

function bench(entry: string, exit: string, profile: string, port: number, sni: string | undefined): string {
  const [a, b] = [w.serverOf(entry), w.serverOf(exit)];
  if (!a || !b) throw no("no_such_server", 404);
  if ([...benches.values()].some((x) => x.state === "probe" || x.state === "speed")) throw no("busy", 409);
  const link = w.links.find((l) => [l.a, l.b].includes(entry) && [l.a, l.b].includes(exit));
  const candidates = (["reverse", "direct"] as const).flatMap((mode) => {
    const [listener, other] = mode === "reverse" ? [a, b] : [b, a];
    const one = (transport: string, path: BenchCandidate["path"], host: string, name: string | null = null): BenchCandidate => ({
      key: `${mode}-${transport}-${path}${name ? "-sni" : ""}`,
      transport,
      path,
      sni: name,
      network: isPrivatePath(path) ? (link?.network ?? null) : null,
      mode,
      listener: listener.id,
      host,
      port: port || 3080,
      state: "wait",
      connect_ms: null,
      latency: null,
      download_mbps: null,
      upload_mbps: null,
      loaded: null,
      score: null,
      parts: null,
      error: null,
    });
    return [
      ...Object.keys(REACH).map((t) => one(t, "public", listener.ip4 ?? "")),
      ...(sni ? [one("wss", "public", listener.ip4 ?? "", sni)] : []),
      ...(listener.ip6 && other.ip6 ? [one("tcpmux", "ipv6", listener.ip6)] : []),
      ...(link ? [one("tcpmux", link.kind, link.a === listener.id ? link.addr_a : link.addr_b)] : []),
    ];
  });
  const missing = [a, b].find((s) => !s.ip6);
  const run: Bench = { id: newId("bench"), entry, exit, profile, state: "probe", started: Date.now(), finished: null, candidates, best: null, error: null, ipv6: missing ? `missing:${missing.id}` : "tested" };
  benches.set(run.id, run);
  const seed = `${entry}${exit}`;
  const rtt = 66 + 30 * w.pick(seed);
  const top = 240 + 420 * w.pick(`${seed}top`);
  const stopped = () => (run.state as Bench["state"]) === "stopped";
  void (async () => {
    await Promise.all(
      candidates.map(async (c) => {
        await sleep(between(200, 1500));
        c.state = "probe";
        const lost = c.transport === "kcp" && c.mode === "direct";
        await sleep(lost ? 2600 : between(500, 1900));
        if (stopped()) return;
        c.state = lost ? "fail" : "ok";
        if (lost) c.error = "handshake timed out";
        else {
          c.connect_ms = Math.round(rtt * (c.transport === "quic" ? 1.1 : 2.1));
          c.latency = latency(rtt * between(0.99, 1.06), 2);
        }
      }),
    );
    if (stopped()) return;
    run.state = "speed";
    const power = (c: BenchCandidate) => (REACH[c.transport] ?? 0.8) * (c.mode === "reverse" ? 1 : 0.9) * (c.path === "public" ? 1 : 0.93) * (c.sni ? 0.99 : 1);
    const best = candidates.filter((c) => c.state === "ok").sort((x, y) => power(y) - power(x));
    for (const [i, c] of best.slice(0, run.ipv6 === "tested" ? 4 : 3).entries()) {
      c.state = "speed";
      await sleep(2200);
      if (stopped()) return;
      c.state = "ok";
      c.download_mbps = top * power(c) * between(0.97, 1.02);
      c.upload_mbps = c.download_mbps * 0.48;
      c.loaded = latency(rtt * 1.25, 2);
      const parts = { speed: Math.round(100 * power(c)), latency: 92 - i * 2, stability: 95 - i * 3 };
      c.parts = parts;
      c.score = Math.round(0.5 * parts.speed + 0.3 * parts.latency + 0.2 * parts.stability);
    }
    run.best = best[0]?.key ?? null;
    run.state = "done";
    run.finished = Date.now();
  })();
  return run.id;
}

// ---------------------------------------------------------------- usage

function totals(since: number, marks: number[], usage: (from: number, to: number) => UsageTotals["all"]): UsageTotals {
  const to = w.now();
  return { since, all: usage(0, to), marks: marks.map((m) => usage(m, to)) };
}

function quotaState(id: string, q: Quota | undefined): QuotaState | null {
  if (!q) return null;
  const s = w.usageSettings;
  const day = cal.today(s);
  const { y, m, d } = cal.dateOf(s.calendar, day);
  const on = ([yy, mm]: [number, number]) => cal.dayOf(s.calendar, yy, mm, Math.min(q.reset_day, cal.monthLen(s.calendar, yy, mm)));
  const passed = d >= Math.min(q.reset_day, cal.monthLen(s.calendar, y, m));
  const period_start = cal.dayStart(s, on(passed ? [y, m] : cal.prevMonth(y, m)));
  const period_end = cal.dayStart(s, on(passed ? cal.nextMonth(y, m) : [y, m]));
  const row = w.serverUsage(id, period_start, w.now(), true);
  return { ...q, used: q.count === "both" ? row.rx + row.tx : row[q.count], period_start, period_end };
}

const FIRST = () => Math.min(...w.tunnels.map((x) => x.created), w.now());

// ---------------------------------------------------------------- updates

let channel: UpdateStatus["channel"] = "stable";
let auto = false;
const update = (): UpdateStatus => ({
  current: w.VERSION,
  configured: true,
  channel,
  auto,
  state: "same",
  major: false,
  latest: { tag: `v${w.VERSION}`, version: w.VERSION, notes: "", prerelease: false },
  checked_at: w.now() - 1800,
  error: null,
  last_result: null,
  busy: false,
  outdated: w.servers.filter((s) => s.version !== w.VERSION).map((s) => ({ id: s.id, name: s.name, version: s.version, online: true })),
});

const DONE = {};

const fake: typeof api = {
  // ---- signing in
  session: async () => ({ authenticated: signedIn, has_password: true, csrf: signedIn ? "demo" : undefined }),
  login: async (password) => {
    await sleep(350);
    if (password !== PASSWORD) throw new ApiError(401, { error: "wrong", tries_left: Math.max(1, 4 - wrong++) });
    signedIn = true;
    return { csrf: "demo" };
  },
  loginWithLink: async () => {
    await sleep(350);
    signedIn = true;
    return { csrf: "demo" };
  },
  logout: async () => {
    signedIn = false;
    return DONE;
  },
  sessions: async () => ({ sessions: w.sessions }),
  revoke: async (id) => {
    w.setSessions(w.sessions.filter((s) => s.id !== id));
    return DONE;
  },
  changePassword: async (current) => {
    if (current !== PASSWORD) throw no("wrong", 401);
    return DONE;
  },
  newLink: async () => ({ token: Array.from({ length: 64 }, () => Math.floor(Math.random() * 16).toString(16)).join(""), valid_for: 600 }),

  // ---- servers
  servers: async () => ({ servers: w.servers.map(w.serverInfo), agents: true, tunnel_meta: w.meta, tunnel_backups: { ...w.backups } }),
  joinCode: async (name) => join(name),
  joinGre: async (name, ip, network, _transport, kind = "gre") => join(name, { ip, network: networkFor(network, kind), kind }),
  joinReverse: async (name, host, _port, _transport, gre) => join(name, gre && { ip: gre.ip || host, network: networkFor(gre.network, gre.kind ?? "gre"), kind: gre.kind ?? "gre" }),
  reconnectServer: async () => ({ code: "WORMHOLE-DEMO-this-code-is-a-sample", valid_for: 600 }),
  panelAddresses: async () => {
    const panel = w.serverOf("local");
    const gre = w.links
      .filter((l) => l.a === "local" || l.b === "local")
      .map((l) => {
        const [server, addr, peer_addr] = l.a === "local" ? [l.b, l.addr_a, l.addr_b] : [l.a, l.addr_b, l.addr_a];
        return { link: l.id, network: w.networks.find((n) => n.id === l.network)?.name ?? l.network, server, addr, peer_addr, kind: l.kind };
      });
    return { v4: panel?.ip4 ?? null, v6: panel?.ip6 ?? null, agent_port: 28444, gre, gre_local: panel?.ip4 ?? null, gre_local6: panel?.ip6 ?? null };
  },
  removeServer: async (id) => {
    w.setServers(w.servers.filter((s) => s.id !== id));
    w.setLinks(w.links.filter((l) => l.a !== id && l.b !== id));
    w.setTunnels(w.tunnels.filter((x) => w.serverOf(x.req.entry) || w.serverOf(x.req.exit)));
    for (const x of w.tunnels) if (!w.isPaired(x)) w.setLinked(x, false);
    return {};
  },
  renameServer: async (id, name) => {
    w.setServers(w.servers.map((s) => (s.id === id ? { ...s, name } : s)));
    return DONE;
  },
  orderServers: async (ids) => {
    w.setServers([...w.servers].sort((a, b) => ids.indexOf(a.id) - ids.indexOf(b.id)));
    return DONE;
  },
  setAddress: async (id, addr, v6 = false) => {
    w.setServers(w.servers.map((s) => (s.id === id ? { ...s, [v6 ? "addr6" : "addr"]: addr || null } : s)));
    return DONE;
  },
  ports: async (server) => ({
    ports: [
      { proto: "tcp", addr: "0.0.0.0", port: 22, process: "sshd", pid: 812 },
      // what the tunnels that end here lead to
      ...w.tunnels
        .filter((x) => x.req.exit === server)
        .flatMap((x) => x.req.forwards)
        .map((f) => ({ proto: "tcp", addr: "::", port: +portOf(f.target), process: "xray", pid: 903 })),
    ],
  }),

  // ---- tunnels
  reach: async (name) => {
    const x = find(name);
    await sleep(700);
    return { ok: true, ms: Math.round((x.rtt ?? 80) * 10) / 10, error: null };
  },
  tunnelCheck: async (body) => {
    await sleep(500);
    return { entry: conflicts(body, "entry"), exit: conflicts(body, "exit") };
  },
  createTunnel: async (body) => {
    if (w.tunnelOf(body.name)) throw no("name_taken", 409);
    return operate("create", body.name, ["look", "check_entry", "check_exit", "write_entry", "write_exit", "start_entry", "start_exit", "connect"], () => {}, () => {
      const at = w.now();
      const seed = w.pick(body.name);
      const x: w.Tunnel = { req: body, base: 12 + 50 * seed, rtt: 68 + 30 * seed, conns: Math.round(30 + 90 * seed), active: true, linked: false, error: null, upAt: at, downAt: 0, created: at, via: settle(body) };
      w.setTunnels([...w.tunnels, x]);
      w.setLinked(x, true);
    });
  },
  editTunnel: async (body) => {
    const x = find(body.name);
    const { rotate: _rotate, ...req } = body;
    const gone = [x.req.entry, x.req.exit].filter((id) => id !== body.entry && id !== body.exit);
    const spare = w.tunnelOf(w.backupFor(body.name) ?? "");
    const steps = ["look", "check_entry", "check_exit", "write_entry", "write_exit", "restart_entry", "restart_exit", "connect", ...gone.map((id) => `drop_exit:${w.serverOf(id)?.name ?? id}`), ...(spare ? ["backup_ports"] : [])];
    return operate(
      "edit",
      body.name,
      steps,
      (step) => step === "restart_entry" && w.setLinked(x, false),
      () => {
        if (x.req.transport !== req.transport || x.req.multi?.join() !== req.multi?.join()) x.via = settle(req);
        x.req = req;
        if (spare) spare.req = { ...spare.req, forwards: req.forwards };
        x.active = true;
        w.setLinked(x, true);
        w.tell("change", body.name);
      },
    );
  },
  controlTunnel: async (name, action) => {
    const x = find(name);
    const steps = [`${action}_entry`, `${action}_exit`, ...(action === "stop" ? [] : ["connect"])];
    return operate(
      "control",
      name,
      steps,
      () => action !== "start" && w.setLinked(x, false),
      () => {
        x.active = action !== "stop";
        x.error = null;
        if (action !== "stop") w.setLinked(x, true);
      },
    );
  },
  deleteTunnel: async (name) => {
    find(name);
    const spare = w.backupFor(name);
    return operate("delete", name, ["delete_entry", "delete_exit", ...(spare ? ["look_backup", "delete_entry", "delete_exit"] : [])], () => {}, () => {
      w.setTunnels(w.tunnels.filter((x) => x.req.name !== name && x.req.name !== spare));
      delete w.backups[name];
      if (spare) delete w.backups[spare];
    });
  },
  addBackup: async ({ main, name, entry, dial, port }) => {
    const { req } = find(main);
    if (w.backupFor(main)) throw no("has_backup", 409);
    if (req.transport === "spoof" || req.separate_download) throw no("backup_unsupported", 400);
    const host = req.mode === "reverse" ? dial : req.dial.slice(0, req.dial.lastIndexOf(":"));
    const r = await fake.createTunnel({ ...req, name, entry, fallbacks: undefined, listen: `0.0.0.0:${port}`, dial: `${host}:${port}` });
    w.backups[name] = main;
    return r;
  },
  changeBackup: async (name, action) => {
    const spare = w.backupFor(name);
    if (!spare) throw no("no_backup", 409);
    delete w.backups[spare];
    if (action === "swap") w.backups[name] = spare;
    return DONE;
  },
  syncBackup: async (name) => {
    const [x, spare] = [find(name), find(w.backupFor(name) ?? "")];
    return operate("edit", spare.req.name, ["backup_ports"], () => {}, () => (spare.req = { ...spare.req, forwards: x.req.forwards }));
  },
  labelTunnel: async (name, label) => {
    w.meta[name] = { ...w.meta[name], label: label || undefined };
    return DONE;
  },
  orderTunnels: async (names) => {
    names.forEach((name, position) => (w.meta[name] = { ...w.meta[name], position }));
    return DONE;
  },
  tunnelSpec: async (server, name) => {
    const x = find(name);
    return w.specOf(x, x.req.entry === server ? "entry" : "exit");
  },
  tunnelCert: async (_server, host) => {
    await sleep(2500);
    return { ok: true, error: null, cert: `/etc/letsencrypt/live/${host}/fullchain.pem`, key: `/etc/letsencrypt/live/${host}/privkey.pem` };
  },
  op: async (id) => {
    const op = ops.get(id);
    if (!op) throw no("not_found", 404);
    return op;
  },

  // ---- what is measured
  history: async (key, range) => ({ points: w.historyOf(key, range) }),
  events: async (limit = 100) => ({ events: w.events.slice(0, limit) }),
  logs: async (name, lines = 200) => ({ lines: w.logsOf(name, lines) }),
  benchStart: async (entry, exit, profile, port, sni) => ({ id: bench(entry, exit, profile, port, sni) }),
  benchState: async (id) => {
    const b = benches.get(id);
    if (!b) throw no("not_found", 404);
    return b;
  },
  benchStop: async (id) => {
    const b = benches.get(id);
    if (b && b.state !== "done") Object.assign(b, { state: "stopped", finished: Date.now() });
    return DONE;
  },
  benchLast: async (entry, exit) => ({ bench: [...benches.values()].reverse().find((b) => b.entry === entry && b.exit === exit && b.state === "done") ?? null }),
  speedtestStart: async (name, seconds, streams, udp) => ({ ok: true, error: null, id: speedOf(name, seconds, streams, udp) }),
  speedtestStop: async (_name, id) => {
    const s = speeds.get(id);
    if (s) s.stopped = true;
    return { ok: !!s };
  },
  speedtestPoll: async (_name, id, after) => {
    const s = speeds.get(id);
    if (!s) return { ok: false, error: "no such test", lines: [], next: after, done: true, report: null };
    return { ok: true, error: s.done && s.stopped ? "stopped" : null, lines: s.lines.slice(after), next: s.lines.length, done: s.done, report: s.report };
  },
  speedtest: async (name, seconds, streams, udp) => {
    const s = speeds.get(speedOf(name, seconds, streams, udp))!;
    while (!s.done) await sleep(200);
    return { ok: true, error: null, text: "", report: s.report };
  },

  // ---- usage
  usage: async (of, id, from, to, step) => {
    const x = of === "tunnel" ? w.tunnelOf(id) : undefined;
    const read = (a: number, b: number) => (of === "tunnel" ? (x ? w.tunnelUsage(x, a, b) : w.serverUsage("", a, b, true)) : w.serverUsage(id, a, b, of === "server"));
    const size = step === "quarter" ? 900 : 86400;
    const since = Math.max(from, FIRST());
    const end = Math.min(to, w.now());
    const rows: [number, UsageTotals["all"]][] = [];
    for (let at = from; at < end; at += size) if (at + size > since) rows.push([at, read(at, Math.min(end, at + size))]);
    return { since: FIRST(), all: read(from, end), settings: w.usageSettings, rows };
  },
  usageSummary: async (marks) => ({
    settings: w.usageSettings,
    servers: Object.fromEntries(
      w.servers.map((s) => [
        s.id,
        {
          own: totals(w.sinceOf(`s:${s.id}`, FIRST()), marks, (a, b) => w.serverUsage(s.id, a, b, true)),
          tunnels: totals(w.sinceOf(`st:${s.id}`, FIRST()), marks, (a, b) => w.serverUsage(s.id, a, b, false)),
          quota: quotaState(s.id, w.quotas[s.id]),
        },
      ]),
    ),
    tunnels: Object.fromEntries(w.tunnels.map((x) => [x.req.name, totals(w.sinceOf(`t:${x.req.name}`, x.created), marks, (a, b) => w.tunnelUsage(x, a, b))])),
    sides: Object.fromEntries(
      w.tunnels.map((x) => [x.req.name, Object.fromEntries([x.req.entry, x.req.exit].map((id) => [id, totals(w.sinceOf(`t:${x.req.name}`, x.created), marks, (a, b) => w.tunnelUsage(x, a, b, 1))]))]),
    ),
  }),
  usageReset: async (body) => {
    if ("tunnel" in body) w.counted[`t:${body.tunnel}`] = w.now();
    else {
      w.counted[`s:${body.server}`] = w.now();
      if (body.tunnels) w.counted[`st:${body.server}`] = w.now();
    }
    return DONE;
  },
  usageQuota: async (server, quota) => {
    if (quota.limit > 0) w.quotas[server] = quota;
    else delete w.quotas[server];
    return { quota: quotaState(server, w.quotas[server]) };
  },
  usageSettings: async () => w.usageSettings,
  setUsageSettings: async (s) => {
    w.setUsageSettings(s);
    return s;
  },

  // ---- private networks
  networks: async () => ({ networks: w.networks.map((n) => ({ ...n, links: w.links.filter((l) => l.network === n.id).length })), links: w.links }),
  createNetwork: async (name, cidr, kind = "gre", port, ipv6 = false) => {
    if (w.networks.some((n) => n.name === name)) throw no("name_taken", 409);
    const same = w.networks.find((n) => n.cidr === cidr);
    if (same) throw no(`overlaps_network:${same.name}`, 409);
    const net = { id: newId("net"), name, cidr, kind, port: defaultNetPort(kind, port), ipv6, created: w.now(), links: 0, capacity: 2 ** (30 - +cidr.split("/")[1]) };
    w.setNetworks([...w.networks, net]);
    return net;
  },
  deleteNetwork: async (id) => {
    w.setLinks(w.links.filter((l) => l.network !== id));
    w.setNetworks(w.networks.filter((n) => n.id !== id));
    return { later: [] };
  },
  createLinks: async (network, servers, hub, ipv6) => {
    const net = w.networks.find((n) => n.id === network);
    if (!net) throw no("no_such_network", 404);
    const pairs = hub ? servers.filter((s) => s !== hub).map((s) => [hub, s]) : servers.flatMap((a, i) => servers.slice(i + 1).map((b) => [a, b]));
    const linked = (a: string, b: string) => w.links.some((l) => l.network === network && [l.a, l.b].includes(a) && [l.a, l.b].includes(b));
    return operate("create", net.name, ["net_check", "net_alloc", "net_up", "net_mtu"], () => {}, () => pairs.forEach(([a, b]) => linked(a, b) || linkUp(network, a, b, ipv6 ?? !!net.ipv6)));
  },
  setLinkFamily: async (id, ipv6) =>
    operate("edit", id, ["net_check", "net_up", "net_mtu"], () => {}, () => w.setLinks(w.links.map((l) => (l.id === id ? { ...l, ipv6, mtu: mtuOf(l.kind, ipv6), mtu_how: "measured" } : l)))),
  deleteLink: async (id) => {
    w.setLinks(w.links.filter((l) => l.id !== id));
    return { later: [] };
  },
  setLinkMtu: async (id, choice) => {
    const link = w.links.find((l) => l.id === id);
    if (!link) throw no("not_found", 404);
    const most = mtuOf(link.kind, link.ipv6);
    if ("measure" in choice) await sleep(1200);
    const mtu = "measure" in choice ? most : choice.mtu || most;
    const how = "measure" in choice ? "measured" : choice.mtu ? "set" : "";
    w.setLinks(w.links.map((l) => (l.id === id ? { ...l, mtu, mtu_how: how } : l)));
    return { mtu, how, path: "measure" in choice ? 1500 : null, later: [] };
  },

  // ---- automatic restarts
  schedules: async () => ({ schedules: w.schedules }),
  setSchedule: async (b) => {
    const at = w.now();
    const daily = (b.daily_min ?? 0) * 60;
    const next = b.mode === "every" ? at + (b.every_secs ?? 0) : Math.floor(at / 86400) * 86400 + daily + (at % 86400 >= daily ? 86400 : 0);
    const rest = w.schedules.filter((s) => s.kind !== b.kind || s.subject !== b.subject);
    w.setSchedules([...rest, { ...b, every_secs: b.every_secs ?? 0, daily_min: b.daily_min ?? 0, since: at, last_run: 0, last_result: "", next_run: b.enabled ? next : null }]);
    return DONE;
  },
  deleteSchedule: async (kind, subject) => {
    w.setSchedules(w.schedules.filter((s) => s.kind !== kind || s.subject !== subject));
    return DONE;
  },
  runSchedule: async (kind, subject) => {
    const mine = w.tunnels.filter((x) => x.active && (kind === "tunnel" ? x.req.name === subject : x.req.entry === subject || x.req.exit === subject));
    for (const x of mine) {
      w.setLinked(x, false);
      setTimeout(() => w.setLinked(x, true), 1500);
    }
    w.tell(kind === "tunnel" ? "auto_restart" : "auto_restart_server", subject);
    w.setSchedules(w.schedules.map((s) => (s.kind === kind && s.subject === subject ? { ...s, last_run: w.now(), last_result: kind === "tunnel" ? "ok" : `ok:${mine.length}` } : s)));
    return DONE;
  },

  // ---- the settings
  update: async () => update(),
  checkUpdate: async () => {
    await sleep(700);
    return update();
  },
  updateSettings: async (body) => {
    channel = body.channel ?? channel;
    auto = body.auto ?? auto;
    return update();
  },
  applyUpdate: async () => {
    throw no("no_update");
  },
  updateServers: async (restart) => {
    const old = w.servers.filter((s) => s.version !== w.VERSION);
    const steps = ["upd_release", ...old.flatMap((s) => [`upd_send:${s.name}`, `upd_back:${s.name}`, ...(restart ? w.tunnels.filter((x) => x.active && x.req.exit === s.id).map((x) => `upd_tunnel:${s.name}/${x.req.name}`) : [])])];
    return operate("edit", "update", steps, () => {}, () => w.setServers(w.servers.map((s) => ({ ...s, version: w.VERSION }))));
  },
  telegram: async () => w.telegram,
  telegramSet: async ({ token, remove_token, ...change }) => {
    const t = { ...w.telegram, ...change };
    if (token) Object.assign(t, { token_set: true, token_tail: token.slice(-4) });
    if (remove_token) Object.assign(t, { token_set: false, token_tail: "", enabled: false, chats: [], pair: null });
    w.setTelegram(t);
    return t;
  },
  telegramPair: async () => {
    w.setTelegram({ ...w.telegram, pair: { code: "DEMO-4821", expires_in: 600 } });
    return w.telegram;
  },
  telegramRemoveChat: async (id) => {
    w.setTelegram({ ...w.telegram, chats: w.telegram.chats.filter((c) => c.id !== id) });
    return w.telegram;
  },
  telegramTest: async () => {
    await sleep(600);
    return { ok: true, bot: "wormhole_demo_bot" };
  },
  backup: async (passphrase) => {
    if (passphrase.length < 10) throw no("short_passphrase");
    return { data: btoa("A sample file from the Wormhole demo. It is not a backup.\n") };
  },
  restore: async () => {
    throw no("not_a_backup");
  },
};

export function install() {
  for (const [name, answer] of Object.entries(fake) as [keyof typeof api, (...args: unknown[]) => Promise<unknown>][]) {
    Object.assign(api, {
      [name]: async (...args: unknown[]) => {
        await sleep(between(30, 90));
        return structuredClone(await answer(...args));
      },
    });
  }
}
