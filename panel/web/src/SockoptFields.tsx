import type { SockoptSpec } from "./api";
import { useApp } from "./store";

/** What one server's end of the tunnel has of its own: text, so a field can be empty (the system's value). */
export interface SockoptSide {
  congestion: string;
  iface: string;
  mark: string;
}

/** The TCP socket options as the form holds them. The segment size and the timeout go to both servers. */
export interface SockoptForm {
  mss: string;
  timeout: string;
  entry: SockoptSide;
  exit: SockoptSide;
  /** Options by number, which only the config file can set: kept as they are. */
  custom: { entry: SockoptSpec["custom"]; exit: SockoptSpec["custom"] };
}

type Side = "entry" | "exit";

const emptySide = (): SockoptSide => ({ congestion: "", iface: "", mark: "" });
export const emptySockopt = (): SockoptForm => ({ mss: "", timeout: "", entry: emptySide(), exit: emptySide(), custom: { entry: undefined, exit: undefined } });

/** The transports that run over TCP, whole or (smart / multi) in part. */
export const hasSockopt = (transport: string) => ["tcp", "tcpmux", "ws", "wss", "grpc", "xhttp", "shadowtls", "auto", "multi"].includes(transport);

const MSS = [536, 8960] as const;
const TIMEOUT = [5, 3600] as const;
const CONGESTION = ["bbr", "cubic", "reno"];

export function sockoptFromSpecs(entry?: SockoptSpec | null, exit?: SockoptSpec | null): SockoptForm {
  const s = (v?: number | null) => (v == null ? "" : String(v));
  const side = (o?: SockoptSpec | null): SockoptSide => ({ congestion: o?.congestion ?? "", iface: o?.interface ?? "", mark: s(o?.mark) });
  return {
    mss: s(entry?.mss ?? exit?.mss),
    timeout: s(entry?.user_timeout_secs ?? exit?.user_timeout_secs),
    entry: side(entry),
    exit: side(exit),
    custom: { entry: entry?.custom, exit: exit?.custom },
  };
}

const whole = (text: string, lo: number, hi: number) => /^\d{1,10}$/.test(text) && +text >= lo && +text <= hi;

/** The first field that is wrong, if one is. */
export function sockoptBad(f: SockoptForm): "mss" | "timeout" | "iface" | "mark" | undefined {
  if (f.mss && !whole(f.mss, ...MSS)) return "mss";
  if (f.timeout && !whole(f.timeout, ...TIMEOUT)) return "timeout";
  for (const s of [f.entry, f.exit]) {
    if (s.iface && !/^[A-Za-z0-9_\-.:@]{1,15}$/.test(s.iface)) return "iface";
    if (s.mark && !whole(s.mark, 1, 4294967295)) return "mark";
  }
  return undefined;
}

/** One side's options to send; `undefined` when it has none, or the transport takes none. */
export function sockoptOf(f: SockoptForm, side: Side, transport: string): SockoptSpec | undefined {
  if (!hasSockopt(transport)) return undefined;
  const s = f[side];
  const spec: SockoptSpec = {};
  if (f.mss) spec.mss = +f.mss;
  if (f.timeout) spec.user_timeout_secs = +f.timeout;
  if (s.congestion) spec.congestion = s.congestion;
  if (s.iface) spec.interface = s.iface;
  if (s.mark) spec.mark = +s.mark;
  if (f.custom[side]?.length) spec.custom = f.custom[side];
  return Object.keys(spec).length ? spec : undefined;
}

/** An interface and a mark are a server's own: a side that gets another server starts without them. */
export function sockoptMoved(f: SockoptForm, entryMoved: boolean, exitMoved: boolean): SockoptForm {
  const fresh = (s: SockoptSide, moved: boolean) => (moved ? { ...s, iface: "", mark: "" } : s);
  return { ...f, entry: fresh(f.entry, entryMoved), exit: fresh(f.exit, exitMoved) };
}

/** The two servers change places: what was each one's own goes with it. */
export const sockoptSwapped = (f: SockoptForm): SockoptForm => ({ ...f, entry: f.exit, exit: f.entry, custom: { entry: f.custom.exit, exit: f.custom.entry } });

/** `[tunnel.sockopt]`: kernel options for the tunnel's TCP connections, all optional. */
export function SockoptFields({ value, onChange, transport, entryName, exitName }: { value: SockoptForm; onChange: (v: SockoptForm) => void; transport: string; entryName: string; exitName: string }) {
  const { t } = useApp();
  const field = (id: string, label: string, help: string, text: string, bad: boolean, set: (v: string) => void, numeric = true) => (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <input
        className={`text mono ${bad ? "is-bad" : ""}`}
        id={id}
        dir="ltr"
        inputMode={numeric ? "numeric" : undefined}
        autoCapitalize="none"
        spellCheck={false}
        value={text}
        placeholder={t("sockopt.default")}
        aria-invalid={bad}
        onChange={(e) => set(e.target.value.trim())}
      />
      <span className={`help ${bad ? "err" : ""}`}>{help}</span>
    </div>
  );
  const sideFields = (side: Side, name: string) => {
    const s = value[side];
    const set = (part: Partial<SockoptSide>) => onChange({ ...value, [side]: { ...s, ...part } });
    // One the file has that is not in the list stays a choice.
    const names = s.congestion && !CONGESTION.includes(s.congestion) ? [...CONGESTION, s.congestion] : CONGESTION;
    const count = value.custom[side]?.length ?? 0;
    return (
      <div role="group" aria-label={name}>
        <h5 className="sockopt-side">
          <bdi>{name}</bdi>
        </h5>
        <div className="grid-3">
          <div className="field">
            <label htmlFor={`so-${side}-cc`}>{t("sockopt.congestion")}</label>
            <select className="select" id={`so-${side}-cc`} value={s.congestion} onChange={(e) => set({ congestion: e.target.value })}>
              <option value="">{t("sockopt.default")}</option>
              {names.map((n) => (
                <option key={n} value={n}>
                  {n}
                </option>
              ))}
            </select>
            <span className="help">{t("sockopt.congestion.d", { server: name })}</span>
          </div>
          {field(`so-${side}-if`, t("sockopt.iface"), t("sockopt.iface.d"), s.iface, !!s.iface && !/^[A-Za-z0-9_\-.:@]{1,15}$/.test(s.iface), (v) => set({ iface: v }), false)}
          {field(`so-${side}-mark`, t("sockopt.mark"), t("sockopt.mark.d"), s.mark, !!s.mark && !whole(s.mark, 1, 4294967295), (v) => set({ mark: v }))}
        </div>
        {count > 0 && <p className="help">{t("sockopt.custom", { n: count })}</p>}
      </div>
    );
  };
  return (
    <div className="mux-fields">
      <p className="muted small">{t(transport === "auto" || transport === "multi" ? "sockopt.leadSmart" : "sockopt.lead")}</p>
      <div className="grid-2">
        {field("so-mss", t("sockopt.mss"), t("sockopt.mss.d", { lo: MSS[0], hi: MSS[1] }), value.mss, !!value.mss && !whole(value.mss, ...MSS), (v) => onChange({ ...value, mss: v }))}
        {field("so-timeout", t("sockopt.timeout"), t("sockopt.timeout.d", { lo: TIMEOUT[0], hi: TIMEOUT[1] }), value.timeout, !!value.timeout && !whole(value.timeout, ...TIMEOUT), (v) => onChange({ ...value, timeout: v }))}
      </div>
      {sideFields("entry", entryName)}
      {sideFields("exit", exitName)}
      <button className="btn btn-quiet btn-sm" type="button" onClick={() => onChange({ ...emptySockopt(), custom: value.custom })}>
        {t("sockopt.reset")}
      </button>
    </div>
  );
}
