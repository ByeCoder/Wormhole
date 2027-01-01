import { useState } from "react";
import { kindLabel } from "./api";
import type { Link, Network } from "./api";
import { ArrangeList } from "./Arrange";
import { isV6 } from "./Benchmark";
import { linkWithAddress } from "./GreChoice";
import { useApp } from "./store";
import { MUX_OPTIONAL, RAW_IP } from "./transport";
import { Icon } from "./ui";

/** The most addresses a tunnel tries (the core's `remote` and three more). */
export const MAX_PATHS = 4;

/** Why a tunnel can have one address only (a text's key), or "" when it can have more. */
export function onePathWhy(
  transport: string,
  mux: boolean,
  opts?: { spread?: boolean; separate?: boolean; dnsResolvers?: boolean },
): string {
  if (transport === "multi") return "paths.multi";
  if (transport === "spoof") return "paths.spoof";
  if (transport === "auto" && opts?.spread) return "paths.spread";
  if (transport === "dns" && opts?.dnsResolvers) return "paths.dnsResolvers";
  if (opts?.separate) return "paths.separate";
  if (!mux && MUX_OPTIONAL.includes(transport)) return "paths.needMux";
  return "";
}

/** The addresses that raw-IPv4 transports (Paqet, ICMP) can dial: not IPv6 ones, and not those of a private network. */
export const paqetPaths = (hosts: string[], links: Link[]): string[] => hosts.filter((h) => !isV6(h) && !linkWithAddress(links, h));

/** The addresses of a tunnel, the preferred one first: none empty, none twice. */
export const pathsOf = (first: string, others: string[]): string[] => [...new Set([first, ...others].map((x) => x.trim().replace(/^\[(.*)\]$/, "$1")).filter(Boolean))];

/** An address as it was typed, cleaned: an IPv4 or IPv6 one, or a host name, with no port; null for anything else. */
export function cleanHost(text: string): string | null {
  const h = text.trim().replace(/^\[(.*)\]$/, "$1");
  const ok = (h.match(/:/g) ?? []).length >= 2 ? /^[0-9a-f:.]+$/i.test(h) : /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/i.test(h);
  return ok ? h : null;
}

/** Gives a tunnel with one address a list of them. Where it cannot have one, the button is off and `why` says so. */
export function AddPath({ why, onAdd }: { why?: string; onAdd: () => void }) {
  const { t } = useApp();
  return (
    <div className="add-path">
      <button className="btn btn-ghost btn-sm" type="button" disabled={!!why} aria-describedby="add-path-help" onClick={onAdd}>
        <Icon name="plus" size={16} />
        {t("paths.backup")}
      </button>
      <span className="help" id="add-path-help">
        {why || t("paths.backupHelp")}
      </span>
    </div>
  );
}

/**
 * The ways a tunnel may reach the accepting server, to put in order: its IPv4 and IPv6 addresses, and
 * its end of a private network between the two servers. The first that works is used, and the tunnel goes back
 * to an earlier one when that works again.
 */
export function Paths({
  value,
  onChange,
  known,
  links,
  networks,
  entry,
  exit,
  acceptor,
  serverName,
  id,
  transport,
}: {
  value: string[];
  onChange: (paths: string[]) => void;
  /** The accepting server's public addresses. */
  known: string[];
  links: Link[];
  networks: Network[];
  entry: string;
  exit: string;
  acceptor: string;
  serverName: (id: string) => string;
  id: string;
  transport: string;
}) {
  const { t, num } = useApp();
  const [typed, setTyped] = useState("");
  const [bad, setBad] = useState("");
  const rawIp = RAW_IP.includes(transport);
  // Raw-IPv4 transports go over the public IPv4 addresses only.
  const between = links.filter((l) => [l.a, l.b].includes(entry) && [l.a, l.b].includes(exit));
  const mine = between.map((l) => (l.a === acceptor ? l.addr_a : l.addr_b));
  const about = (host: string): string => {
    const link = linkWithAddress(between, host);
    if (link) return t("paths.net", { name: networks.find((n) => n.id === link.network)?.name ?? "", kind: kindLabel(link.kind), v: link.ipv6 ? "IPv6" : "IPv4" });
    if (isV6(host)) return "IPv6";
    return /^[\d.]+$/.test(host) ? "IPv4" : t("paths.name");
  };
  const more = [...new Set(rawIp ? paqetPaths(known, links) : [...known, ...mine])].filter((a) => !value.includes(a));
  const full = value.length >= MAX_PATHS;
  const add = () => {
    const host = cleanHost(typed);
    if (!host || value.includes(host)) return setBad("paths.bad");
    if (rawIp && paqetPaths([host], links).length === 0) return setBad(transport === "icmp" ? "paths.icmp" : "paths.paqet");
    onChange([...value, host]);
    setTyped("");
  };
  // A private network runs over one of the servers' own addresses, and stops with it.
  const carried = value.map((h) => linkWithAddress(between, h)).find((l) => !!l);
  return (
    <div className="field paths">
      <span className="label">{t("paths.title", { server: serverName(acceptor) })}</span>
      {value.length > 0 && (
        <ArrangeList
          items={value.map((host) => ({ id: host, name: host, mono: true, sub: about(host), remove: () => onChange(value.filter((x) => x !== host)) }))}
          order={value}
          onOrder={onChange}
          hint={t(value.length > 1 ? "paths.hint" : "paths.hintOne")}
        />
      )}
      {!full && (
        <>
          {more.length > 0 && (
            <span className="addr-chips" aria-label={t("wz.dialSeen", { server: serverName(acceptor) })}>
              {more.map((a) => (
                <button key={a} type="button" className="pchip as-btn" dir="ltr" title={about(a)} aria-label={t("paths.addOne", { addr: a })} onClick={() => onChange([...value, a])}>
                  <span aria-hidden="true">+</span> {a}
                </button>
              ))}
            </span>
          )}
          <div className="paths-add">
            <input
              className="text mono"
              id={id}
              dir="ltr"
              value={typed}
              placeholder="203.0.113.5"
              aria-label={t("paths.other")}
              aria-invalid={!!bad}
              onChange={(e) => {
                setTyped(e.target.value);
                setBad("");
              }}
              onKeyDown={(e) => {
                if (e.key !== "Enter") return;
                e.preventDefault();
                add();
              }}
            />
            <button className="btn btn-ghost" type="button" disabled={!typed.trim()} onClick={add}>
              <Icon name="plus" size={16} />
              {t("paths.add")}
            </button>
          </div>
          {bad ? (
            <span className="err small" role="alert">
              {t(bad)}
            </span>
          ) : (
            <span className="help">{t("wz.dialHelp")}</span>
          )}
        </>
      )}
      {!rawIp && networks.length > 0 && mine.length === 0 && <span className="help">{t("paths.noLink")}</span>}
      {full && <span className="help">{t("paths.full", { n: num(MAX_PATHS) })}</span>}
      {carried && value.length > 1 && <span className="help">{t("paths.carried", { v: carried.ipv6 ? "IPv6" : "IPv4" })}</span>}
      {value.length > 1 && <span className="help">{t("paths.version", { v: transport === "auto" ? "1.3.0" : "1.5.0", server: serverName(acceptor === entry ? exit : entry) })}</span>}
    </div>
  );
}
