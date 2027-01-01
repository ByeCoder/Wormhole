import type { PairRequest, Spec } from "./api";
import { hostOf, portOf } from "./ports";
import { useApp } from "./store";
import { hostPort, transportName } from "./transport";

/** Transports that can carry the server-to-server separate-download leg. */
export const SEPARATE_TRANSPORTS = ["tcpmux", "xhttp", "ws", "wss", "kcp", "grpc", "shadowtls"] as const;

export interface SeparateState {
  on: boolean;
  host: string;
  port: string;
  /** Empty means same transport as the upload leg. */
  transport: string;
}

export const emptySeparate = (): SeparateState => ({
  on: false,
  host: "",
  port: "",
  transport: "",
});

/** Reads separate-download state back from the accepting and dialing side specs. */
export function readSeparate(acc: Spec, dia: Spec): SeparateState {
  if (!acc.separate_download && !dia.separate_download) return emptySeparate();
  return {
    on: true,
    host: hostOf(dia.download_remote) || hostOf(dia.remote),
    port: portOf(acc.download_listen) || portOf(dia.download_remote) || "",
    transport: acc.download_transport ?? dia.download_transport ?? "",
  };
}

const normCore = (tr: string) => (tr === "tcp" ? "tcpmux" : tr);

/** Validates the server-to-server separate-download inputs; returns an i18n key or "". */
export function separateProblem(state: SeparateState, mainTransport: string, listenPort: string): string {
  if (!state.on) return "";
  if (["quic", "auto", "multi"].includes(mainTransport)) return "sep.err.transport";
  if (!state.host.trim()) return "sep.err.host";
  const p = state.port.trim() || listenPort.trim();
  if (!/^\d{1,5}$/.test(p) || +p < 1 || +p > 65535) return "sep.err.port";
  const sameTr = !state.transport || normCore(state.transport) === normCore(mainTransport);
  if (!sameTr && (!state.port.trim() || state.port.trim() === listenPort.trim())) {
    const isUdp = (k: string) => k === "kcp" || k === "dns";
    if (isUdp(normCore(state.transport)) === isUdp(normCore(mainTransport))) return "sep.err.diffPort";
  }
  return "";
}

/** Builds the `PairRequest` fields for server-to-server separate download. */
export function separateFields(
  state: SeparateState,
  mainTransport: string,
  listenHost: string,
  listenPort: string,
): Pick<PairRequest, "separate_download" | "download_dial" | "download_listen" | "download_transport"> {
  if (!state.on || ["quic", "auto", "multi"].includes(mainTransport)) return {};
  const coreMain = normCore(mainTransport);
  const coreDl = state.transport ? normCore(state.transport) : coreMain;
  const diffTr = coreDl !== coreMain;
  const dlPort = state.port.trim() || listenPort;
  const needListen = diffTr || dlPort !== listenPort;
  const dlHost = state.host.trim();
  const dlListenHost = dlHost.includes(":") && !dlHost.startsWith("[") ? "[::]" : dlHost.startsWith("[") ? "[::]" : listenHost;
  return {
    separate_download: true,
    download_dial: hostPort(dlHost, dlPort),
    download_listen: needListen ? `${dlListenHost}:${dlPort}` : undefined,
    download_transport: diffTr ? coreDl : undefined,
  };
}

/**
 * Server-to-server separate-download checkbox & endpoint picker (`[tunnel] separate_download`).
 * Splits uplink (`entry -> exit`) and downlink (`exit -> entry`) across two connections/addresses.
 */
export function SeparateDownloadFields({
  id,
  value,
  onChange,
  transport,
  listenPort,
  choices,
  acceptorName,
  onRequireMux,
}: {
  id: string;
  value: SeparateState;
  onChange: (v: SeparateState) => void;
  transport: string;
  listenPort: string;
  choices: string[];
  acceptorName: string;
  onRequireMux?: () => void;
}) {
  const { t } = useApp();
  const unsupported = ["quic", "auto", "multi"].includes(transport);
  const toggle = (checked: boolean) => {
    if (checked && onRequireMux) onRequireMux();
    const nextPort = value.port || "";
    const nextHost = value.host || choices[0] || "";
    onChange({ ...value, on: checked, host: nextHost, port: nextPort });
  };
  return (
    <div className="field">
      <label className="check">
        <input
          type="checkbox"
          id={`${id}-on`}
          checked={!unsupported && value.on}
          disabled={unsupported}
          onChange={(e) => toggle(e.target.checked)}
        />{" "}
        {t("sep.label")}
      </label>
      <span className="help">{t(unsupported ? "sep.unsupported" : "sep.help")}</span>
      {!unsupported && value.on && (
        <div className="grid-2" style={{ marginTop: 10 }}>
          <div className="field">
            <label htmlFor={`${id}-host`}>{t("sep.host", { server: acceptorName })}</label>
            <input
              className="text mono"
              id={`${id}-host`}
              dir="ltr"
              value={value.host}
              placeholder={choices[0] || "198.51.100.7"}
              onChange={(e) => onChange({ ...value, host: e.target.value.trim() })}
            />
            {choices.length > 0 && (
              <span className="addr-chips">
                {choices.map((a) => (
                  <button
                    key={a}
                    type="button"
                    className={`pchip as-btn ${a === value.host ? "on" : ""}`}
                    dir="ltr"
                    onClick={() => onChange({ ...value, host: a })}
                  >
                    {a}
                  </button>
                ))}
              </span>
            )}
          </div>
          <div className="field">
            <label htmlFor={`${id}-tr`}>{t("sep.transport")}</label>
            <select
              className="select mono"
              id={`${id}-tr`}
              value={value.transport}
              onChange={(e) => {
                const tr = e.target.value;
                const autoPort =
                  tr && normCore(tr) !== normCore(transport) && (!value.port || value.port === listenPort) && /^\d+$/.test(listenPort)
                    ? String(Math.min(65535, +listenPort + 1))
                    : value.port;
                onChange({ ...value, transport: tr, port: autoPort });
              }}
            >
              <option value="">{t("sep.sameTransport", { tr: transportName(transport) })}</option>
              {SEPARATE_TRANSPORTS.map((tr) => (
                <option key={tr} value={tr}>
                  {transportName(tr === "tcpmux" ? "tcp" : tr)}
                </option>
              ))}
            </select>
            <label htmlFor={`${id}-port`} style={{ marginTop: 8 }}>
              {t("sep.port")}
            </label>
            <input
              className="text mono"
              id={`${id}-port`}
              dir="ltr"
              inputMode="numeric"
              value={value.port}
              placeholder={listenPort || "3080"}
              onChange={(e) => onChange({ ...value, port: e.target.value.trim() })}
            />
            <span className="help">{t("sep.portHelp", { port: listenPort || "3080" })}</span>
          </div>
        </div>
      )}
    </div>
  );
}

/**
 * Checkbox on the Ports step for 3x-ui / Xray XHTTP client direct-from-exit download
 * (`[[forward]] direct_download = true`).
 */
export function DirectDownloadToggle({
  value,
  onChange,
  protocol,
}: {
  value: boolean;
  onChange: (v: boolean) => void;
  protocol: string;
}) {
  const { t } = useApp();
  const udpOnly = protocol === "udp";
  return (
    <div className="field">
      <label className="check">
        <input
          type="checkbox"
          checked={!udpOnly && value}
          disabled={udpOnly}
          onChange={(e) => onChange(e.target.checked)}
        />{" "}
        {t("dd.label")}
      </label>
      <span className="help">{t(udpOnly ? "dd.udpOnly" : "dd.help")}</span>
    </div>
  );
}
