import type { ServerInfo } from "./api";
import { ArrangeList } from "./Arrange";
import { SMART_CORE, releaseAtLeast, smartPort } from "./transport";
import { useApp } from "./store";

/** Everything a smart tunnel can use, in the order a new one tries them; `wss` only when it is added. */
const ALL = [...SMART_CORE, "quic", "wss"];
/** What a new smart tunnel gets. */
export const SMART_NEW = [...SMART_CORE, "quic"];
/** The first version where the transports of a smart tunnel can be chosen. */
const SINCE = "1.5.0";

/** The servers of a tunnel that are too old for a choice: it has the core's own transports then. */
export const tooOldForChoice = (servers: ServerInfo[], ids: string[]): ServerInfo[] => servers.filter((s) => ids.includes(s.id) && !releaseAtLeast(s.version, SINCE));

/** The transports to send: none for another transport, and none for the core's own list. */
export const smartOf = (kinds: string[], transport: string): string[] | undefined => (transport !== "auto" || kinds.join() === SMART_CORE.join() ? undefined : kinds);

const nameOf = (kind: string) => (kind === "tcpmux" ? "tcp" : kind);

/** The transports of a smart tunnel, to choose and to put in the order they are tried. */
export function SmartChoice({ value, onChange, old, port }: { value: string[]; onChange: (kinds: string[]) => void; old: ServerInfo[]; port: string }) {
  const { t } = useApp();
  // The port first: it is what a narrow screen must not cut off.
  const about = (kind: string) => `⁦${smartPort(kind, +port)}⁩ · ${t(`smart.${kind}`)}`;
  const more = ALL.filter((k) => !value.includes(k));
  return (
    <div className="field paths">
      <span className="label">{t("smart.title")}</span>
      {old.length > 0 ? (
        <span className="help">{t("smart.old", { server: old.map((s) => s.name).join(", "), v: SINCE })}</span>
      ) : (
        <>
          <ArrangeList
            items={value.map((k) => ({ id: k, name: nameOf(k), mono: true, sub: about(k), remove: value.length > 1 ? () => onChange(value.filter((x) => x !== k)) : undefined }))}
            order={value}
            onOrder={onChange}
            hint={t("smart.hint")}
          />
          {more.length > 0 && (
            <span className="addr-chips" aria-label={t("smart.more")}>
              {more.map((k) => (
                <button key={k} type="button" className="pchip as-btn" dir="ltr" title={about(k)} aria-label={t("paths.addOne", { addr: nameOf(k) })} onClick={() => onChange([...value, k])}>
                  <span aria-hidden="true">+</span> {nameOf(k)}
                </button>
              ))}
            </span>
          )}
        </>
      )}
    </div>
  );
}
