import { useMemo, useState } from "react";
import type { PairRequest, ServerInfo, Spec } from "./api";
import { copyText } from "./clipboard";
import type { Tunnel } from "./derive";
import { hostOf, portOf } from "./ports";
import { useApp } from "./store";
import { hostPort, transportName } from "./transport";
import { Card, CopyValue, Icon } from "./ui";
import { addressesOf } from "./Wizard";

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

/** XHTTP listener-enforced keys that `downloadSettings.xhttpSettings` must inherit from outer `extra`. */
const XHTTP_SHARED_KEYS = [
  "sessionIDPlacement",
  "sessionIDKey",
  "sessionIDTable",
  "sessionIDLength",
  "sessionPlacement",
  "sessionKey",
  "seqPlacement",
  "seqKey",
  "xPaddingBytes",
  "xPaddingObfsMode",
  "xPaddingKey",
  "xPaddingHeader",
  "xPaddingPlacement",
  "xPaddingMethod",
  "headers",
  "xmux",
  "noGRPCHeader",
  "scMaxEachPostBytes",
  "scMinPostsIntervalMs",
] as const;

const bracketHost = (h: string) => (h.includes(":") && !h.startsWith("[") ? `[${h}]` : h);

/**
 * Rewrites a single `vless://` / `trojan://` / `ss://` XHTTP share link from `3x-ui` / Xray so:
 * - Outer upload endpoint becomes `entryHost:entryPort` (going through Wormhole's tunnel).
 * - `extra.downloadSettings` points directly at `exitHost:exitPort` (preserving TLS / REALITY
 *   keys, path, host, and XHTTP session/padding rules).
 */
export function convertOneXhttpLink(
  rawLine: string,
  entryHost: string,
  entryPort: number,
  exitHost: string,
  exitPort?: number,
): { link?: string; error?: string } {
  const line = rawLine.trim();
  const m = line.match(/^(vless|trojan|ss):\/\/([^?#]+)(\?[^#]*)?(#.*)?$/i);
  if (!m) return { error: "dd.err.scheme" };
  const scheme = m[1].toLowerCase();
  const authority = m[2];
  const query = m[3] ?? "";
  const hash = m[4] ?? "";
  const at = authority.lastIndexOf("@");
  if (at <= 0) return { error: "dd.err.format" };
  const userinfo = authority.slice(0, at);
  const hostAndPort = authority.slice(at + 1);
  const origHost = hostOf(hostAndPort);
  const origPort = Number(portOf(hostAndPort));
  if (!origHost || !origPort || origPort < 1 || origPort > 65535) return { error: "dd.err.format" };

  const params = new URLSearchParams(query.startsWith("?") ? query.slice(1) : query);
  const net = (params.get("type") || "").toLowerCase();
  if (net && net !== "xhttp" && net !== "splithttp") return { error: "dd.err.notXhttp" };
  if (!net) params.set("type", "xhttp");

  // Xray's `downloadSettings` cannot run in `stream-one` mode (3x-ui enforces this too).
  if ((params.get("mode") || "").toLowerCase() === "stream-one") {
    params.set("mode", "auto");
  }

  let extra: Record<string, unknown> = {};
  const rawExtra = params.get("extra");
  if (rawExtra) {
    try {
      const parsed = JSON.parse(rawExtra);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        extra = { ...(parsed as Record<string, unknown>) };
      }
    } catch {
      return { error: "dd.err.badExtra" };
    }
  }
  if (extra.mode === "stream-one") extra.mode = "auto";

  const dlAddress = (exitHost.trim() || origHost).replace(/^\[|\]$/g, "");
  const dlPort = exitPort && exitPort >= 1 && exitPort <= 65535 ? exitPort : origPort;
  const security = (params.get("security") || "none").toLowerCase();

  const xhttpSettings: Record<string, unknown> = {
    path: params.get("path") || "/",
    mode: params.get("mode") || "auto",
  };
  const hostHeader = params.get("host");
  if (hostHeader) xhttpSettings.host = hostHeader;
  const flatPad = params.get("x_padding_bytes");
  if (flatPad && extra.xPaddingBytes === undefined) {
    xhttpSettings.xPaddingBytes = flatPad;
  }
  for (const key of XHTTP_SHARED_KEYS) {
    if (extra[key] !== undefined) xhttpSettings[key] = extra[key];
  }

  const downloadSettings: Record<string, unknown> = {
    address: dlAddress,
    port: dlPort,
    network: "xhttp",
    security,
    xhttpSettings,
  };

  if (security === "reality") {
    const reality: Record<string, unknown> = {
      show: false,
      serverName: params.get("sni") || "",
      fingerprint: params.get("fp") || "chrome",
      publicKey: params.get("pbk") || "",
      shortId: params.get("sid") || "",
      spiderX: params.get("spx") || "/",
    };
    const pqv = params.get("pqv");
    if (pqv) reality.mldsa65Verify = pqv;
    downloadSettings.realitySettings = reality;
  } else if (security === "tls") {
    const tls: Record<string, unknown> = {
      serverName: params.get("sni") || hostHeader || dlAddress,
    };
    const fp = params.get("fp");
    if (fp) tls.fingerprint = fp;
    const alpn = params.get("alpn");
    if (alpn) {
      const list = alpn.split(",").map((x) => x.trim()).filter(Boolean);
      if (list.length) tls.alpn = list;
    }
    if (params.get("allowInsecure") === "1" || params.get("allowInsecure") === "true" || params.get("insecure") === "1") {
      tls.allowInsecure = true;
    }
    const pcs = params.get("pcs");
    if (pcs) tls.pinnedPeerCertSha256 = pcs;
    const vcn = params.get("vcn");
    if (vcn) tls.verifyPeerCertByName = vcn;
    downloadSettings.tlsSettings = tls;
  }

  extra.downloadSettings = downloadSettings;
  params.set("extra", JSON.stringify(extra));

  const cleanEntry = entryHost.trim().replace(/^\[|\]$/g, "");
  return {
    link: `${scheme}://${userinfo}@${bracketHost(cleanEntry)}:${entryPort}?${params.toString()}${hash}`,
  };
}

/** Converts one or more XHTTP share links (plain lines or base64 subscription text). */
export function convertXhttpBatch(
  input: string,
  entryHost: string,
  entryPort: number,
  exitHost: string,
  exitPort?: number,
): { output: string; count: number; error?: string } {
  const trimmed = input.trim();
  if (!trimmed) return { output: "", count: 0 };
  if (!entryHost.trim()) return { output: "", count: 0, error: "dd.err.entryHost" };
  if (!entryPort || entryPort < 1 || entryPort > 65535) return { output: "", count: 0, error: "dd.err.entryPort" };

  let source = trimmed;
  let wasBase64 = false;
  if (!source.includes("://")) {
    try {
      const bin = atob(source.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/"));
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      const decoded = new TextDecoder().decode(bytes);
      if (decoded.includes("://")) {
        source = decoded.trim();
        wasBase64 = true;
      }
    } catch {
      // Not base64; fall through and report line error.
    }
  }

  const lines = source.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const out: string[] = [];
  for (const line of lines) {
    const res = convertOneXhttpLink(line, entryHost, entryPort, exitHost, exitPort);
    if (res.error) return { output: "", count: 0, error: res.error };
    if (res.link) out.push(res.link);
  }
  const joined = out.join("\n");
  let encoded = joined;
  if (wasBase64) {
    const bytes = new TextEncoder().encode(joined);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    encoded = btoa(bin);
  }
  return {
    output: encoded,
    count: out.length,
  };
}

/**
 * Tunnel detail card for 3x-ui / Xray XHTTP Direct Download:
 * shows ready-to-copy Entry (upload) & Exit (download) endpoints and an instant `vless://`
 * XHTTP link converter.
 */
export function DirectDownloadCard({ tunnel, servers }: { tunnel: Tunnel; servers: ServerInfo[] }) {
  const { t, num, toast } = useApp();
  const entrySrv = tunnel.entry ? servers.find((s) => s.id === tunnel.entry!.server.id) ?? tunnel.entry.server : undefined;
  const exitSrv = tunnel.exit ? servers.find((s) => s.id === tunnel.exit!.server.id) ?? tunnel.exit.server : undefined;
  const entryChoices = entrySrv ? addressesOf(entrySrv) : [];
  const exitChoices = exitSrv ? addressesOf(exitSrv) : [];

  const tcpForwards = (tunnel.entry?.tunnel.forwards ?? []).filter((f) => f.protocol !== "udp");
  const [ruleIdx, setRuleIdx] = useState(0);
  const rule = tcpForwards[ruleIdx] ?? tcpForwards[0];

  const [entryHost, setEntryHost] = useState(() => entryChoices[0] ?? "");
  const [exitHost, setExitHost] = useState(() => exitChoices[0] ?? "");
  const [rawLinks, setRawLinks] = useState("");
  const [copied, setCopied] = useState(false);

  const effectiveEntry = entryHost || entryChoices[0] || "";
  const effectiveExit = exitHost || exitChoices[0] || "";
  const listenPort = Number(portOf(rule?.listen)) || 443;
  const targetPort = Number(portOf(rule?.target)) || listenPort;

  const converted = useMemo(
    () => convertXhttpBatch(rawLinks, effectiveEntry, listenPort, effectiveExit, targetPort),
    [rawLinks, effectiveEntry, listenPort, effectiveExit, targetPort],
  );

  const copyOut = async () => {
    if (!converted.output) return;
    if (await copyText(converted.output)) {
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
      toast(t("dd.copied", { n: num(converted.count) }), "ok");
    }
  };

  if (!tcpForwards.length) return null;

  return (
    <Card title={t("dd.cardTitle")} sub={t("dd.cardSub")}>
      {tcpForwards.length > 1 && (
        <div className="field">
          <span className="label">{t("dd.portRule")}</span>
          <div className="addr-chips" style={{ marginTop: 0 }}>
            {tcpForwards.map((f, i) => (
              <button
                key={`${f.listen}-${f.target}`}
                type="button"
                className={`pchip as-btn ${i === ruleIdx ? "on" : ""}`}
                dir="ltr"
                onClick={() => setRuleIdx(i)}
              >
                {portOf(f.listen)} → {portOf(f.target)}
              </button>
            ))}
          </div>
        </div>
      )}

      <div className="grid-2">
        <div className="field">
          <label htmlFor={`dd-entry-${tunnel.name}`}>{t("dd.uploadAddr")}</label>
          <input
            className="text mono"
            id={`dd-entry-${tunnel.name}`}
            dir="ltr"
            value={effectiveEntry}
            placeholder="203.0.113.5"
            onChange={(e) => setEntryHost(e.target.value.trim())}
          />
          {entryChoices.length > 1 && (
            <span className="addr-chips">
              {entryChoices.map((a) => (
                <button key={a} type="button" className={`pchip as-btn ${a === effectiveEntry ? "on" : ""}`} dir="ltr" onClick={() => setEntryHost(a)}>
                  {a}
                </button>
              ))}
            </span>
          )}
          {effectiveEntry && <CopyValue what={t("dd.uploadAddr")} value={hostPort(effectiveEntry, String(listenPort))} />}
        </div>

        <div className="field">
          <label htmlFor={`dd-exit-${tunnel.name}`}>{t("dd.downloadAddr")}</label>
          <input
            className="text mono"
            id={`dd-exit-${tunnel.name}`}
            dir="ltr"
            value={effectiveExit}
            placeholder="198.51.100.7"
            onChange={(e) => setExitHost(e.target.value.trim())}
          />
          {exitChoices.length > 1 && (
            <span className="addr-chips">
              {exitChoices.map((a) => (
                <button key={a} type="button" className={`pchip as-btn ${a === effectiveExit ? "on" : ""}`} dir="ltr" onClick={() => setExitHost(a)}>
                  {a}
                </button>
              ))}
            </span>
          )}
          {effectiveExit && <CopyValue what={t("dd.downloadAddr")} value={hostPort(effectiveExit, String(targetPort))} />}
        </div>
      </div>

      <div className="field" style={{ marginTop: 12 }}>
        <label htmlFor={`dd-in-${tunnel.name}`}>{t("dd.pasteLabel")}</label>
        <textarea
          className="text mono"
          id={`dd-in-${tunnel.name}`}
          dir="ltr"
          rows={3}
          value={rawLinks}
          placeholder="vless://uuid@exit:443?type=xhttp&security=reality&pbk=...#3x-ui"
          onChange={(e) => setRawLinks(e.target.value)}
        />
        <span className="help">{t("dd.pasteHelp")}</span>
      </div>

      {converted.error && (
        <p className="err small" role="alert">
          {t(converted.error)}
        </p>
      )}

      {converted.output && (
        <div className="field" style={{ marginTop: 10 }}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
            <label htmlFor={`dd-out-${tunnel.name}`}>{t("dd.outLabel", { n: num(converted.count) })}</label>
            <button className="btn btn-primary btn-sm" type="button" onClick={() => void copyOut()}>
              <Icon name={copied ? "check" : "copy"} size={15} />
              {t(copied ? "dd.copiedBtn" : "dd.copyBtn")}
            </button>
          </div>
          <textarea className="text mono" id={`dd-out-${tunnel.name}`} dir="ltr" rows={3} readOnly value={converted.output} />
        </div>
      )}
    </Card>
  );
}
