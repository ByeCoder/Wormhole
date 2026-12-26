import { useState } from "react";
import { kindLabel } from "./api";
import type { Link, Network } from "./api";
import { ArrangeList } from "./Arrange";
import { isV6 } from "./Benchmark";
import { linkWithAddress } from "./GreChoice";
import { useApp } from "./store";
import { Icon } from "./ui";

/** The most addresses a smart tunnel tries (the core's `remote` and three more). */
export const MAX_PATHS = 4;

/** The addresses of a smart tunnel, the preferred one first: none empty, none twice. */
export const pathsOf = (first: string, others: string[]): string[] => [...new Set([first, ...others].map((x) => x.trim().replace(/^\[(.*)\]$/, "$1")).filter(Boolean))];

/** An address as it was typed, cleaned: an IPv4 or IPv6 one, or a host name, with no port; null for anything else. */
export function cleanHost(text: string): string | null {
  const h = text.trim().replace(/^\[(.*)\]$/, "$1");
  const ok = (h.match(/:/g) ?? []).length >= 2 ? /^[0-9a-f:.]+$/i.test(h) : /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/i.test(h);
  return ok ? h : null;
}

/**
 * The ways a smart tunnel may reach the accepting server, to put in order: its IPv4 and IPv6 addresses, and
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
}) {
  const { t, num } = useApp();
  const [typed, setTyped] = useState("");
  const [bad, setBad] = useState(false);
  const between = links.filter((l) => [l.a, l.b].includes(entry) && [l.a, l.b].includes(exit));
  const mine = between.map((l) => (l.a === acceptor ? l.addr_a : l.addr_b));
  const about = (host: string): string => {
    const link = linkWithAddress(between, host);
    if (link) return t("paths.net", { name: networks.find((n) => n.id === link.network)?.name ?? "", kind: kindLabel(link.kind), v: link.ipv6 ? "IPv6" : "IPv4" });
    if (isV6(host)) return "IPv6";
    return /^[\d.]+$/.test(host) ? "IPv4" : t("paths.name");
  };
  const more = [...new Set([...known, ...mine])].filter((a) => !value.includes(a));
  const full = value.length >= MAX_PATHS;
  const add = () => {
    const host = cleanHost(typed);
    if (!host || value.includes(host)) return setBad(true);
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
              aria-invalid={bad}
              onChange={(e) => {
                setTyped(e.target.value);
                setBad(false);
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
              {t("paths.bad")}
            </span>
          ) : (
            <span className="help">{t("wz.dialHelp")}</span>
          )}
        </>
      )}
      {full && <span className="help">{t("paths.full", { n: num(MAX_PATHS) })}</span>}
      {carried && value.length > 1 && <span className="help">{t("paths.carried", { v: carried.ipv6 ? "IPv6" : "IPv4" })}</span>}
      {value.length > 1 && <span className="help">{t("paths.version", { server: serverName(acceptor === entry ? exit : entry) })}</span>}
    </div>
  );
}
