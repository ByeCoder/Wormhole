import { useEffect, useState } from "react";
import { ApiError, api } from "./api";
import type { ServerInfo } from "./api";
import { More, noteOf } from "./Choice";
import type { Tunnel } from "./derive";
import { LinkError, directLink, joinAddress, parseLink, validHost, validPort } from "./direct";
import type { Address, Direct, LinkWarning } from "./direct";
import { hostOf, portOf } from "./ports";
import { useApp } from "./store";
import { CodeBlock, CopyValue, Icon } from "./ui";

const bare = (host: string) => host.replace(/^\[|\]$/g, "");
const isLoopback = (host: string) => /^(::ffff:)?(127\.|::1$|localhost$)/.test(bare(host));
const isPrivate = (host: string) => isLoopback(host) || /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|0\.0\.0\.0$|f[cd]|fe80)/i.test(bare(host));
const publicOf = (s: ServerInfo | undefined) => s?.ip4 ?? s?.ip6 ?? s?.addr ?? s?.addr_default ?? "";

/** What a check found: `ok`, `bad` (it will not work) or `note` (it could not be told). */
interface Finding {
  tone: "ok" | "bad" | "note";
  text: string;
}

/** An address in two fields. `needed`: an empty one is an error (a link is waiting for it). */
function AddressFields({ id, label, help, needed, value, onChange }: { id: string; label: string; help: string; needed: boolean; value: { host: string; port: string }; onChange: (v: { host: string; port: string }) => void }) {
  const { t } = useApp();
  const badHost = (needed || !!value.host) && !validHost(value.host.trim());
  const badPort = (needed || !!value.port) && !validPort(+value.port);
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <div className="dd-addr" dir="ltr">
        <input className="text mono" id={id} spellCheck={false} autoComplete="off" autoCapitalize="off" value={value.host} aria-invalid={badHost} onChange={(e) => onChange({ ...value, host: e.target.value })} />
        <input className="text mono" inputMode="numeric" aria-label={`${label} · ${t("dd.port")}`} value={value.port} aria-invalid={badPort} onChange={(e) => onChange({ ...value, port: e.target.value.replace(/\D/g, "").slice(0, 5) })} />
      </div>
      {badHost || badPort ? <span className="err">{t("dd.badAddress")}</span> : <span className="help">{help}</span>}
    </div>
  );
}

/**
 * Half tunnel ("direct download" in the code): XHTTP links whose uploads go through this tunnel and whose downloads come
 * straight from the exit side, so they do not cost the entry side any traffic. The links are made
 * in the page; only the address that is checked goes to the panel.
 */
export function DirectDownload({ tunnel }: { tunnel: Tunnel }) {
  const { t, num, lang } = useApp();
  const entry = tunnel.entry;
  const exit = tunnel.exit;
  const forwards = (entry?.tunnel.forwards ?? []).filter((f) => f.protocol !== "udp");
  const [text, setText] = useState("");
  const [picked, setPicked] = useState<string | null>(null);
  // What was typed over the addresses the tunnel gives.
  const [upload, setUpload] = useState<{ host: string; port: string } | null>(null);
  const [from, setFrom] = useState<{ host: string; port: string } | null>(null);
  const [proxy, setProxy] = useState(false);
  const [checking, setChecking] = useState(false);
  const [findings, setFindings] = useState<Finding[] | null>(null);

  const lines = text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);

  // The port the pasted link belongs to: the one that leads to its inbound, or the one it already uses.
  const linkPort = (() => {
    try {
      return lines.length ? parseLink(lines[0]).port : null;
    } catch {
      return null;
    }
  })();
  const matched = linkPort === null ? undefined : (forwards.find((f) => +portOf(f.target) === linkPort) ?? forwards.find((f) => +portOf(f.listen) === linkPort));
  const forward = forwards.find((f) => f.listen === picked) ?? matched ?? forwards[0];

  const target = forward ? hostOf(forward.target) : "";
  const up = upload ?? { host: publicOf(entry?.server), port: portOf(forward?.listen) };
  const down = from ?? { host: target && !isPrivate(target) ? bare(target) : publicOf(exit?.server), port: portOf(forward?.target) };
  const address = (a: { host: string; port: string }): Address | null => (validHost(a.host.trim()) && validPort(+a.port) ? { host: bare(a.host.trim()), port: +a.port } : null);
  const upAddress = address(up);
  const downAddress = address(down);

  // A PROXY header goes with what comes through the tunnel and not with what comes straight, and an
  // inbound takes either all of its connections with one or none.
  const entryId = entry?.server.id;
  useEffect(() => {
    if (!entryId) return;
    let alive = true;
    api
      .tunnelSpec(entryId, tunnel.name)
      .then((s) => alive && setProxy(!!s.proxy_protocol))
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [entryId, tunnel.name]);

  // A check is about the address it was made for.
  const key = `${down.host}:${down.port}`;
  useEffect(() => setFindings(null), [key]);

  if (!entry || !exit) return <p className="muted small">{t("dd.oneSide")}</p>;
  if (!forwards.length) return <p className="muted small">{t("dd.noPorts")}</p>;

  const made: Direct[] = [];
  const problems: string[] = [];
  const warnings = new Set<LinkWarning>();
  if (upAddress && downAddress) {
    lines.forEach((line, i) => {
      try {
        const one = directLink(parseLink(line), upAddress, downAddress);
        made.push(one);
        one.warnings.forEach((w) => warnings.add(w));
      } catch (e) {
        const why = t(`dd.err.${e instanceof LinkError ? e.code : "format"}`);
        problems.push(lines.length > 1 ? t("dd.errLine", { n: num(i + 1), why }) : why);
      }
    });
  }

  const check = async () => {
    if (!downAddress) return;
    setChecking(true);
    const found: Finding[] = [];
    // What listens on the exit side: only when the inbound is on that server.
    if (isLoopback(target) || bare(target) === downAddress.host) {
      try {
        const { ports } = await api.ports(exit.server.id);
        const mine = ports.filter((p) => p.proto.startsWith("tcp") && p.port === downAddress.port);
        if (!mine.length) found.push({ tone: "bad", text: t("dd.check.none", { server: exit.server.name, port: String(downAddress.port) }) });
        else if (mine.every((p) => isLoopback(p.addr))) found.push({ tone: "bad", text: t("dd.check.loopback", { server: exit.server.name, port: String(downAddress.port) }) });
        else found.push({ tone: "ok", text: t("dd.check.listens", { server: exit.server.name, port: String(downAddress.port) }) });
      } catch {
        found.push({ tone: "note", text: t("dd.check.noAnswer", { server: exit.server.name }) });
      }
    }
    try {
      const r = await api.reach(tunnel.name, downAddress.host, downAddress.port);
      if (r.ok) found.push({ tone: "ok", text: t("dd.check.reached", { server: entry.server.name, ms: num(Math.round(r.ms ?? 0)) }) });
      else {
        const known = ["timeout", "refused", "resolve"].includes(r.error ?? "") ? t(`dd.why.${r.error}`) : (r.error ?? "");
        found.push({ tone: "bad", text: t("dd.check.blocked", { server: entry.server.name, why: known }) });
      }
    } catch (e) {
      found.push({ tone: "note", text: t(e instanceof ApiError && e.code === "old_agent" ? "dd.check.old" : "dd.check.noAnswer", { server: entry.server.name }) });
    }
    setFindings(found);
    setChecking(false);
  };

  const shown = made[0]?.download;
  const guide = `https://byecoder.github.io/Wormhole/${lang === "fa" ? "fa/" : ""}docs/direct-download/`;
  return (
    <div className="dd">
      <ul className="dd-ways">
        <li>
          <Icon name="upload" size={18} />
          <b>{t("dd.up")}</b>
          <span>{t("dd.user")}</span>
          <Icon name="arrow" size={14} />
          <span>{entry.server.name}</span>
          <Icon name="arrow" size={14} />
          <span>{exit.server.name}</span>
        </li>
        <li>
          <Icon name="download" size={18} />
          <b>{t("dd.down")}</b>
          <span>{exit.server.name}</span>
          <Icon name="arrow" size={14} />
          <span>{t("dd.user")}</span>
        </li>
      </ul>
      <More title={t("dd.before")} note={t("dd.beforeNote")}>
        <ul className="dd-notes">
          <li>{t("dd.note.xhttp")}</li>
          <li>{t("dd.note.open")}</li>
          <li>{t("dd.note.data")}</li>
          <li>{t("dd.note.ip")}</li>
        </ul>
        <a className="small" href={guide} target="_blank" rel="noopener noreferrer">
          {t("dd.guide")}
        </a>
      </More>
      {proxy && (
        <div className="banner warn" role="alert">
          <Icon name="alert" size={18} />
          <span>{t("dd.proxy")}</span>
        </div>
      )}

      <div className="field">
        <label htmlFor="dd-links">{t("dd.links")}</label>
        <textarea className="text mono" id="dd-links" dir="ltr" rows={3} spellCheck={false} autoComplete="off" autoCapitalize="off" placeholder="vless://…?type=xhttp&…" value={text} onChange={(e) => setText(e.target.value)} />
        {problems.length ? (
          problems.slice(0, 5).map((p) => (
            <span className="err" role="alert" key={p}>
              {p}
            </span>
          ))
        ) : (
          <span className="help">{t("dd.linksHelp")}</span>
        )}
      </div>

      {forwards.length > 1 && (
        <div className="field">
          <label htmlFor="dd-port">{t("dd.forward")}</label>
          <select
            className="select mono"
            id="dd-port"
            dir="ltr"
            value={forward.listen}
            onChange={(e) => {
              setPicked(e.target.value);
              setUpload(null);
              setFrom(null);
            }}
          >
            {forwards.map((f) => (
              <option key={f.listen} value={f.listen}>
                {f.listen} → {f.target}
              </option>
            ))}
          </select>
          {linkPort !== null && !matched && !picked && <span className="help warn-text">{t("dd.noMatch", { port: String(linkPort) })}</span>}
        </div>
      )}

      <div className="grid-2">
        <AddressFields id="dd-up" label={t("dd.upTo")} help={t("dd.upHelp")} needed={lines.length > 0} value={up} onChange={setUpload} />
        <AddressFields id="dd-from" label={t("dd.downFrom")} help={t("dd.downHelp")} needed={lines.length > 0} value={down} onChange={setFrom} />
      </div>

      <div className="dd-check">
        <button className="btn btn-ghost btn-sm" type="button" disabled={checking || !downAddress} onClick={() => void check()}>
          <Icon name="pulse" size={18} />
          {t(checking ? "dd.checking" : "dd.check")}
        </button>
        <ul aria-live="polite">
          {findings?.map((f) => (
            <li key={f.text} className={f.tone}>
              <Icon name={f.tone === "ok" ? "check" : f.tone === "bad" ? "alert" : "info"} size={16} />
              <span>{f.text}</span>
            </li>
          ))}
          {findings?.length && findings.every((f) => f.tone === "ok") ? <li className="muted">{t("dd.check.still")}</li> : null}
        </ul>
      </div>

      {[...warnings].map((w) => (
        <div className="banner warn" role="status" key={w}>
          <Icon name="alert" size={18} />
          <span>{t(`dd.warn.${w}`)}</span>
        </div>
      ))}

      {made.length > 0 && upAddress && downAddress && (
        <>
          <div className="field">
            <span className="label">{t(made.length > 1 ? "dd.results" : "dd.result")}</span>
            <CodeBlock text={made.map((m) => m.link).join("\n")} />
            <span className="help">{t("dd.resultHelp")}</span>
          </div>
          <More title={t("dd.panel")} note={noteOf([], [t("dd.panelNote")])}>
            <ol className="dd-notes">
              <li>
                {t("dd.panel1")} <CopyValue what={t("dd.up")} value={joinAddress(upAddress)} />
              </li>
              <li>
                {t("dd.panel2")} <CopyValue what={t("dd.down")} value={joinAddress(downAddress)} />
              </li>
              <li>{t("dd.panel3")}</li>
            </ol>
            <p className="muted small">{t("dd.panelJson")}</p>
            <CodeBlock text={JSON.stringify({ downloadSettings: shown }, null, 2)} />
          </More>
        </>
      )}
    </div>
  );
}
