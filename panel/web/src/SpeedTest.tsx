// The speed test of a tunnel: one test, the most the tunnel carries. The gauge is the brick
// curb of a well seen from above, and its bricks light up to what is measured. Nothing is made
// up: the entry server runs the test in the background and the panel follows its progress lines
// (the phase it is in, a rate twice a second, the result of each phase as it ends). An agent
// older than 1.2 cannot be followed: the test then runs as one request and the numbers come at
// the end.
import { useEffect, useRef, useState } from "react";
import { ApiError, api } from "./api";
import type { SpeedReport, SpeedResult } from "./api";
import { clamp } from "./draw";
import type { Tunnel } from "./derive";
import { useApp } from "./store";
import { Icon, useAgo } from "./ui";

type Phase = "ready" | "ping" | "down" | "up" | "udp" | "done" | "failed";

/** The test: long enough for the speed to settle on a long path, and the most streams a server
 *  takes (an older one lowers it to its own most). */
const SECONDS = 15;
const STREAMS = 64;
/** About how long a whole test takes: the phases, and the pauses in which the path empties. */
const TOTAL = 2 + 2 * SECONDS + 7 + 2;

/** What the gauge reads at each eighth of its arc: slow tunnels get room too. */
const SCALES = [
  [0, 5, 10, 50, 100, 250, 500, 750, 1000],
  [0, 10, 50, 100, 500, 1000, 2500, 5000, 10000],
];
function fraction(mbps: number, scale: number[]): number {
  const i = scale.findIndex((s) => s >= mbps);
  if (i < 0) return 1;
  if (i === 0) return 0;
  return (i - 1 + (mbps - scale[i - 1]) / (scale[i] - scale[i - 1])) / (scale.length - 1);
}

/** The rates seen in each direction, two a second. */
interface Samples {
  down: number[];
  up: number[];
}
const NONE: Samples = { down: [], up: [] };

interface Last {
  at: number;
  d: number;
  u: number;
}

/** What a running test has reported so far. */
interface Partial {
  idle?: { p50_ms: number; p99_ms: number; jitter_ms: number };
  download?: { mbps: number; peak_mbps: number };
  upload?: { mbps: number; peak_mbps: number };
  udp?: { sent: number; received: number };
}

const lastKey = (name: string) => `wormhole.speed.${name}`;
function readLast(name: string): Last | null {
  try {
    const v = JSON.parse(localStorage.getItem(lastKey(name)) ?? "null");
    return v && typeof v.d === "number" ? v : null;
  } catch {
    return null;
  }
}
function saveLast(name: string, r: SpeedReport) {
  try {
    localStorage.setItem(lastKey(name), JSON.stringify({ at: Date.now(), d: r.download.mbps, u: r.upload.mbps }));
  } catch {
    // private window: no memory of the last test, nothing else changes
  }
}

/** A number that runs up to `target` when it changes. */
function useCountUp(target: number, ms: number, low: boolean): number {
  const [v, setV] = useState(target);
  const from = useRef(target);
  useEffect(() => {
    if (low) {
      setV(target);
      from.current = target;
      return;
    }
    const start = performance.now();
    const a = from.current;
    let raf = 0;
    const step = (now: number) => {
      const k = clamp((now - start) / ms, 0, 1);
      const e = 1 - Math.pow(1 - k, 4);
      const x = a + (target - a) * e;
      setV(x);
      from.current = x;
      if (k < 1) raf = requestAnimationFrame(step);
    };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
  }, [target, ms, low]);
  return v;
}

/** The number in the middle, running to its new value. */
function Count({ value, low }: { value: number; low: boolean }) {
  const { num } = useApp();
  return <>{num(useCountUp(value, 600, low), value >= 100 ? 0 : 1)}</>;
}

/** The arc of the gauge: 240 degrees, open at the bottom, where the button is. */
const ARC = { cx: 160, cy: 150, start: 150, sweep: 240 };
const BRICKS = 48;
function at(r: number, frac: number): string {
  const a = ((ARC.start + ARC.sweep * frac) * Math.PI) / 180;
  return `${(ARC.cx + r * Math.cos(a)).toFixed(2)} ${(ARC.cy + r * Math.sin(a)).toFixed(2)}`;
}
/** The bricks of one ring, between two radii. */
const ring = (inner: number, outer: number) =>
  Array.from({ length: BRICKS }, (_, i) => {
    const a = (i + 0.11) / BRICKS;
    const b = (i + 0.89) / BRICKS;
    return `M${at(outer, a)} A${outer} ${outer} 0 0 1 ${at(outer, b)} L${at(inner, b)} A${inner} ${inner} 0 0 0 ${at(inner, a)}Z`;
  });
const OUTER = ring(114, 134);
const INNER = ring(101, 109);

/** Download on the outer ring, upload on the inner one. */
function Curb({ down, up, scale }: { down: number; up: number; scale: number[] }) {
  const { num } = useApp();
  const lit = (v: number) => (v > 0 ? Math.max(1, Math.round(fraction(v, scale) * BRICKS)) : 0);
  const [d, u] = [lit(down), lit(up)];
  return (
    <svg className="sp-curb" viewBox="0 -16 320 252" aria-hidden="true">
      {OUTER.map((path, i) => (
        <path key={i} className={`sp-brick down ${i < d ? "on" : ""} ${i === d - 1 ? "tip" : ""}`} d={path} />
      ))}
      {INNER.map((path, i) => (
        <path key={i} className={`sp-brick up ${i < u ? "on" : ""} ${i === u - 1 ? "tip" : ""}`} d={path} />
      ))}
      {scale.map((v, i) => {
        const [x, y] = at(148, i / (scale.length - 1)).split(" ").map(Number);
        return (
          <text key={i} className="sp-scale" x={x} y={y + 4} textAnchor="middle">
            {v >= 1000 ? `${num(v / 1000, v % 1000 ? 1 : 0)}k` : num(v)}
          </text>
        );
      })}
    </svg>
  );
}

/** One direction: its speed, and how it went over the test. */
function Way({ way, mbps, peak, samples, top, active }: { way: "down" | "up"; mbps: number; peak: number; samples: number[]; top: number; active: boolean }) {
  const { t, num } = useApp();
  const fmt = (v: number) => num(v, v >= 100 ? 0 : 1);
  // The first rate comes after a second, then two a second.
  const step = 100 / (SECONDS * 2 - 2);
  const points = samples.map((v, i) => `${(i * step).toFixed(2)},${(38 - (v / Math.max(1, top)) * 35).toFixed(2)}`);
  return (
    <div className={`sp-way ${way} ${active ? "is-active" : ""}`}>
      <span className="label">
        <Icon name={way === "down" ? "download" : "upload"} size={16} /> {t(`sp.phase.${way}`)}
      </span>
      <p className="sp-way-value">
        <b className="num">{mbps > 0 ? fmt(mbps) : "—"}</b> <bdi dir="ltr">Mbps</bdi>
      </p>
      <svg className="sp-way-chart" viewBox="0 0 100 38" preserveAspectRatio="none" aria-hidden="true">
        {points.length > 1 && (
          <>
            <path className="area" d={`M0,38 L${points.join(" L")} L${((points.length - 1) * step).toFixed(2)},38Z`} />
            <polyline points={points.join(" ")} />
          </>
        )}
      </svg>
      <small>{peak > 0 ? t("sp.peak", { v: fmt(peak) }) : " "}</small>
    </div>
  );
}

export function SpeedTest({ tunnel }: { tunnel: Tunnel }) {
  const { t, num, low } = useApp();
  const ago = useAgo();
  const [phase, setPhase] = useState<Phase>("ready");
  // The rate right now, what each phase has measured so far, and the rates of each direction.
  const [live, setLive] = useState(0);
  const [partial, setPartial] = useState<Partial>({});
  const [samples, setSamples] = useState<Samples>(NONE);
  const [result, setResult] = useState<SpeedResult | null>(null);
  const [error, setError] = useState("");
  const [last, setLast] = useState<Last | null>(() => readLast(tunnel.name));
  const [elapsed, setElapsed] = useState(0);
  const alive = useRef(true);
  // The test that runs, to stop it: by the button, or when this page is left.
  const job = useRef<string | null>(null);
  const live_ = useRef(false);
  const [stopping, setStopping] = useState(false);
  const [stopped, setStopped] = useState(false);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
      if (job.current && live_.current) void api.speedtestStop(tunnel.name, job.current).catch(() => {});
    };
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const running = phase !== "ready" && phase !== "done" && phase !== "failed";
  live_.current = running;
  // The time spent, for what is left of it (the phase itself comes from the test).
  useEffect(() => {
    if (!running) return;
    const start = performance.now();
    const id = setInterval(() => setElapsed((performance.now() - start) / 1000), 500);
    return () => clearInterval(id);
  }, [running]);

  // The button in use goes away as the test starts and ends: its focus goes to the next one.
  const button = useRef<HTMLButtonElement>(null);
  const used = useRef(false);
  useEffect(() => {
    if (used.current && document.activeElement === document.body) button.current?.focus({ preventScroll: true });
  }, [running]);

  /** One progress line of the test: a phase starts, a rate, or the result of a phase. */
  const apply = (line: string) => {
    if (line.startsWith("@")) {
      const [key, ...rest] = line.slice(1).split(" ");
      try {
        const data = JSON.parse(rest.join(" "));
        setPartial((p) => ({ ...p, [key]: data }));
      } catch {
        // a line this panel does not know: ignored
      }
      return;
    }
    if (line.startsWith("latency")) setPhase("ping");
    else if (line.startsWith("download")) {
      setPhase("down");
      setLive(0);
    } else if (line.startsWith("upload")) {
      setPhase("up");
      setLive(0);
    } else if (line.startsWith("UDP")) setPhase("udp");
    else {
      const m = /^[↓↑] (\d+(?:\.\d+)?) Mbit\/s/.exec(line);
      if (m) {
        const v = +m[1];
        setLive(v);
        const way = line.startsWith("↓") ? "down" : "up";
        setSamples((s) => ({ ...s, [way]: [...s[way], v] }));
      }
    }
  };

  const finish = (r: SpeedResult) => {
    setResult(r);
    if (!r.ok) {
      setError(r.error ?? t("speed.failed"));
      setPhase("failed");
      return;
    }
    if (r.report) {
      setLast(readLast(tunnel.name));
      saveLast(tunnel.name, r.report);
    }
    setPhase("done");
  };

  /** An agent that cannot be followed: one request, and the numbers come at the end. */
  const goBlocking = async () => {
    setPhase("ping");
    const r = await api.speedtest(tunnel.name, SECONDS, STREAMS, true);
    if (alive.current) finish(r);
  };

  /** The test is stopped: back to ready, with a note. */
  const wasStopped = () => {
    job.current = null;
    setStopping(false);
    setStopped(true);
    setPartial({});
    setLive(0);
    setSamples(NONE);
    setPhase("ready");
  };

  const stop = async () => {
    if (!job.current || stopping) return;
    setStopping(true);
    try {
      await api.speedtestStop(tunnel.name, job.current);
    } catch {
      // It may have just ended: the poll tells.
      setStopping(false);
    }
  };

  const go = async () => {
    used.current = true;
    setError("");
    setStopped(false);
    setStopping(false);
    job.current = null;
    setResult(null);
    setElapsed(0);
    setLive(0);
    setPartial({});
    setSamples(NONE);
    setPhase("ping");
    try {
      const started = await api.speedtestStart(tunnel.name, SECONDS, STREAMS, true);
      if (!alive.current) return;
      if (!started.ok) {
        if (/unknown request/i.test(started.error ?? "")) return await goBlocking();
        setError(started.error === "busy" ? t("sp.busy") : started.error ?? t("speed.failed"));
        setPhase("failed");
        return;
      }
      job.current = started.id;
      let after = 0;
      for (let misses = 0; ; ) {
        let p;
        try {
          p = await api.speedtestPoll(tunnel.name, started.id, after);
          misses = 0;
        } catch (e) {
          // A poll that fails now and then is not the end of the test.
          if (++misses > 5) throw e;
          await new Promise((r) => setTimeout(r, 600));
          continue;
        }
        if (!alive.current) return;
        after = p.next;
        p.lines.forEach(apply);
        if (!p.ok) {
          setError(p.error ?? t("speed.failed"));
          setPhase("failed");
          return;
        }
        if (p.done) {
          job.current = null;
          setStopping(false);
          if (p.error === "stopped") return wasStopped();
          finish({ ok: !p.error, error: p.error, text: "", report: p.report });
          return;
        }
        await new Promise((r) => setTimeout(r, 400));
      }
    } catch (e) {
      if (!alive.current) return;
      setError(e instanceof ApiError ? e.code : String(e));
      setPhase("failed");
    }
  };

  const report = result?.report ?? null;
  // What the gauge shows: the report, else the rate right now in the phase that runs, else what the finished phases measured.
  const down = report?.download.mbps ?? (phase === "down" ? live : partial.download?.mbps ?? 0);
  const up = report?.upload.mbps ?? (phase === "up" ? live : partial.upload?.mbps ?? 0);
  const top = Math.max(down, up, ...samples.down, ...samples.up);
  const scale = SCALES[top > 1000 ? 1 : 0];
  const fmt = (v: number) => num(v, v >= 100 ? 0 : 1);
  const peakOf = (way: "down" | "up") => {
    const measured = way === "down" ? (report?.download ?? partial.download) : (report?.upload ?? partial.upload);
    return measured?.peak_mbps ?? Math.max(0, ...samples[way]);
  };
  const idle = report?.idle ?? partial.idle;
  const datagrams = report?.udp ?? partial.udp;
  const facts: [string, string, string][] = [
    [t("sp.ping"), idle ? num(idle.p50_ms, 0) : "—", "ms"],
    [t("sp.loaded"), report ? num(Math.max(report.download_latency.p50_ms, report.upload_latency.p50_ms), 0) : "—", "ms"],
    [t("sp.jitter"), idle ? num(idle.jitter_ms, 1) : "—", "ms"],
    [t("sp.loss"), datagrams ? num(lossOf(datagrams), 1) : "—", report && !datagrams ? t("sp.noUdp") : "%"],
  ];
  const canRun = tunnel.state === "up" && !!tunnel.entry;
  const left = Math.ceil(TOTAL - elapsed);
  const moving = phase === "down" || phase === "up";
  const shown = phase === "up" ? up : down;
  const finished = phase === "done" && !!report;

  return (
    <div className={`speed ${low ? "is-low" : ""}`}>
      <div className={`sp-stage phase-${phase}`}>
        <div className="sp-dial">
          {running && (
            <div className="sp-ripples" aria-hidden="true">
              <i />
              <i />
              <i />
            </div>
          )}
          <Curb down={down} up={up} scale={scale} />
          <div className="sp-core">
            {running || finished ? (
              <>
                <span className="sp-label">{t(finished ? "sp.phase.down" : `sp.phase.${phase}`)}</span>
                <span className="sp-value num" aria-hidden={running}>
                  {finished || (moving && shown > 0) ? <Count key={phase === "up" ? "up" : "down"} value={shown} low={low} /> : <span className="sp-wait">···</span>}
                </span>
                <span className="sp-unit" dir="ltr">
                  {finished || moving ? "Mbps" : ""}
                </span>
                <span className="sp-under num">
                  {finished ? <bdi dir="ltr">↑ {fmt(up)} Mbps</bdi> : left > 0 ? t("sp.left", { s: num(left) }) : t("sp.ending")}
                </span>
              </>
            ) : (
              <button ref={button} className="sp-start" type="button" disabled={!canRun} onClick={() => void go()}>
                <Icon name="bolt" size={26} />
                {phase === "ready" ? t("sp.go") : t("sp.again")}
              </button>
            )}
          </div>
        </div>
        <div className="sp-foot">
          {running && (
            <button ref={button} className="btn btn-ghost" type="button" disabled={stopping} aria-disabled={!job.current} onClick={() => void stop()}>
              <Icon name="x" size={16} />
              {stopping ? t("sp.stopping") : t("sp.stop")}
            </button>
          )}
          {finished && (
            <button ref={button} className="btn btn-primary" type="button" disabled={!canRun} onClick={() => void go()}>
              <Icon name="bolt" size={16} />
              {t("sp.again")}
            </button>
          )}
          {!running && !finished && t("sp.about", { s: num(Math.round(TOTAL / 5) * 5) })}
        </div>
      </div>

      {/* Said once a phase and at the end, not at every new rate. */}
      <div className="sp-live" role="status">
        {finished ? `${t("sp.phase.done")}: ↓ ${fmt(down)} Mbps, ↑ ${fmt(up)} Mbps` : running ? t(`sp.phase.${phase}`) : ""}
      </div>
      {phase === "failed" && (
        <p className="err small sp-note" role="alert">
          {t("sp.failed", { why: error })}
        </p>
      )}
      {stopped && phase === "ready" && (
        <p className="muted small sp-note" role="status">
          {t("sp.stoppedNote")}
        </p>
      )}
      {running && !job.current && elapsed > 3 && <p className="muted small sp-note">{t("sp.cannotStop")}</p>}

      <div className="sp-ways">
        <Way way="down" mbps={down} peak={peakOf("down")} samples={samples.down} top={top} active={phase === "down"} />
        <Way way="up" mbps={up} peak={peakOf("up")} samples={samples.up} top={top} active={phase === "up"} />
      </div>
      <dl className="sp-facts">
        {facts.map(([name, value, unit]) => (
          <div key={name}>
            <dt>{name}</dt>
            <dd>
              <b className="num">{value}</b> {value !== "—" || unit.length > 2 ? <bdi>{unit}</bdi> : null}
            </dd>
          </div>
        ))}
      </dl>

      {phase === "done" && result && !report && (
        <>
          <p className="muted small">{t("sp.old")}</p>
          <pre className="code" dir="ltr">
            {result.text}
          </pre>
        </>
      )}
      <p className="muted small sp-note">
        {canRun ? t("sp.idle") : t("sp.off")}
        {last && ` ${t("sp.last", { ago: ago((Date.now() - last.at) / 1000), d: fmt(last.d), u: fmt(last.u) })}`}
      </p>
    </div>
  );
}

function lossOf(l: { sent: number; received: number }): number {
  return l.sent ? (100 * Math.max(0, l.sent - Math.min(l.received, l.sent))) / l.sent : 0;
}
