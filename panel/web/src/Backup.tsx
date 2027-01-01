// A tunnel's backup server: a second tunnel from another entry server to the same exit, with
// the same user ports, connected all the time (`crate::standby` in the panel).
import { useEffect, useMemo, useState } from "react";
import { ApiError, api } from "./api";
import type { PairRequest, ServerInfo } from "./api";
import type { Tunnel } from "./derive";
import { More } from "./Choice";
import { Checklist, opError, useOp } from "./ops";
import { freeTunnelPort, portOf, portsInUse } from "./ports";
import { useApp } from "./store";
import { RAW_IP, hostPort, multiPorts, portsAfter, smartPorts } from "./transport";
import { Card, Dialog, Icon } from "./ui";
import { NAME, Picker, addressesOf, suggestName } from "./Wizard";

/** The part of a tunnel its backup is made from. */
export type BackupOf = Pick<PairRequest, "entry" | "exit" | "mode" | "transport" | "auto_transports" | "multi" | "forwards" | "listen">;

/** Whether a tunnel can have a backup server (`spoof` and `separate_download` cannot). */
export const canHaveBackup = (transport: string, separateDownload?: boolean) => transport !== "spoof" && !separateDownload;

/** Where a backup listens and what the other side dials: the first address and the first free port of the server that accepts it. */
export function backupSpot(main: BackupOf, entry: string, servers: ServerInfo[]): { acceptor?: ServerInfo; host: string; port: string } {
  const acceptor = servers.find((s) => s.id === (main.mode === "reverse" ? entry : main.exit));
  const used = portsInUse(acceptor);
  const multiLen = main.multi?.length ?? 0;
  // The backup opens the main tunnel's user ports on its entry server; a direct one is beside the main tunnel on
  // the exit, which may be too new to be in the server's list.
  if (main.mode === "reverse") for (const f of main.forwards) used.add(+portOf(f.listen));
  else for (let i = 0; i <= portsAfter(main.transport, main.auto_transports, multiLen); i++) used.add(+portOf(main.listen) + i);
  const hosts = acceptor ? addressesOf(acceptor).filter((a) => !RAW_IP.includes(main.transport) || !a.includes(":")) : [];
  return { acceptor, host: hosts[0] ?? "", port: String(freeTunnelPort(used, main.transport, main.auto_transports, multiLen)) };
}

/** A free name for the backup, made of its two servers like any tunnel's. */
export function backupName(entry: string, exit: string, taken: Set<string>): string {
  const base = NAME.test(suggestName(entry, exit)) ? suggestName(entry, exit) : "backup";
  let name = base;
  for (let n = 2; taken.has(name); n++) name = `${base.slice(0, 31 - String(n).length)}-${n}`;
  return name;
}

/** The servers that can be the backup entry of a tunnel between these two. */
export const backupServers = (servers: ServerInfo[], entry: string, exit: string) => servers.filter((s) => s.id !== entry && s.id !== exit);

/** Which ports the backup needs open: its own on the accepting server, and the users' on its entry. */
export function BackupPorts({ main, acceptor, port, entry }: { main: BackupOf; acceptor: string; port: string; entry: string }) {
  const { t, lang } = useApp();
  const own =
    main.transport === "auto"
      ? t("wz.autoPorts", { server: acceptor, ports: smartPorts(main.auto_transports ?? [], port, lang) })
      : main.transport === "multi"
        ? t("wz.multiPorts", { server: acceptor, ports: multiPorts(+port, main.multi ?? []).map((m) => `${m.transport} ${m.proto} ${m.port}`).join(" · ") })
        : main.transport === "icmp"
          ? ""
          : t(["quic", "kcp", "dns"].includes(main.transport) ? "wz.openUdp" : "wz.openTcp", { server: acceptor, port });
  return (
    <span className="help">
      {own ? `${own} ` : ""}
      {t("bs.openUsers", { server: entry })}
    </span>
  );
}

/** Gives a tunnel a backup server. */
export function AddBackup({ tunnel, servers, onClose }: { tunnel: Tunnel; servers: ServerInfo[]; onClose: (done: boolean) => void }) {
  const { t } = useApp();
  const entrySide = tunnel.entry!;
  const exit = tunnel.exit!.server;
  const main: BackupOf = {
    entry: entrySide.server.id,
    exit: exit.id,
    mode: entrySide.tunnel.mode,
    transport: tunnel.transport,
    auto_transports: entrySide.tunnel.auto_transports,
    multi: entrySide.tunnel.multi,
    forwards: entrySide.tunnel.forwards,
    listen: (entrySide.tunnel.listen ?? tunnel.exit!.tunnel.listen) || "",
  };
  const choices = backupServers(servers, main.entry, main.exit);
  const online = choices.filter((s) => s.online);
  const [entry, setEntry] = useState(online.length === 1 ? online[0].id : "");
  const [host, setHost] = useState("");
  const [port, setPort] = useState("");
  const [name, setName] = useState("");
  const [error, setError] = useState("");
  const [id, setId] = useState<string | null>(null);
  const op = useOp(id);
  const picked = servers.find((s) => s.id === entry);
  const taken = useMemo(() => new Set(servers.flatMap((s) => s.tunnels.map((x) => x.name))), [servers]);
  const spot = backupSpot(main, entry, servers);
  // Another server: what was filled in for the last one goes.
  useEffect(() => {
    if (!picked) return;
    setHost(spot.host);
    setPort(spot.port);
    setName(backupName(picked.name, exit.name, taken));
  }, [entry]); // eslint-disable-line react-hooks/exhaustive-deps

  const badPort = !/^\d{1,5}$/.test(port) || +port < 1 || +port > 65535;
  const problem = !host.trim() ? t("bs.needHost") : badPort ? t("bs.badPort") : !NAME.test(name) ? t("wz.nameBad") : taken.has(name) && !id ? t("wz.nameTaken") : "";
  const names = new Map(servers.map((x) => [x.id, x.name]));
  const running = !!id && (!op || op.state === "running");
  const done = op?.state === "done";
  const start = async () => {
    setError("");
    try {
      setId((await api.addBackup({ main: tunnel.name, name, entry, dial: host.trim(), port: +port })).op);
    } catch (e) {
      setError(e instanceof ApiError ? opError(t, e.code, names) : String(e));
    }
  };
  return (
    <Dialog
      title={t("bs.add")}
      onClose={running ? () => {} : () => onClose(done)}
      footer={
        <>
          <button className="btn btn-ghost btn-sm" type="button" disabled={running} onClick={() => onClose(done)}>
            {done ? t("wz.close") : t("cancel")}
          </button>
          {!id && (
            <button className="btn btn-primary btn-sm" type="button" disabled={!picked || !!problem} onClick={() => void start()}>
              {t("bs.make")}
            </button>
          )}
          {op?.state === "failed" && (
            <button className="btn btn-primary btn-sm" type="button" onClick={() => setId(null)}>
              {t("wz.retry")}
            </button>
          )}
        </>
      }
    >
      {!id && (
        <>
          <p className="muted">{t("bs.what", { exit: exit.name })}</p>
          <Picker label={t("bs.pick")} note={t("bs.pickNote")} servers={choices} value={entry} onPick={setEntry} />
          {picked && (
            <>
              <div className="given">
                <Icon name="link" size={18} />
                <div>
                  <span className="label">{t("wz.lead3", { acceptor: spot.acceptor?.name ?? "", dialer: main.mode === "reverse" ? exit.name : picked.name })}</span>
                  <b className="mono" dir="ltr">
                    {host ? hostPort(host, port) : "—"}
                  </b>
                </div>
              </div>
              <BackupPorts main={main} acceptor={spot.acceptor?.name ?? ""} port={port} entry={picked.name} />
              <More title={t("bs.change")} show={!!problem}>
                {main.mode === "reverse" && (
                  <div className="field">
                    <label htmlFor="bs-host">{t("wz.dial", { server: picked.name, other: exit.name })}</label>
                    <input className="text mono" id="bs-host" dir="ltr" autoComplete="off" value={host} placeholder="203.0.113.5" onChange={(e) => setHost(e.target.value.trim())} />
                    <span className="help">{t("wz.dialHelp")}</span>
                  </div>
                )}
                <div className="field">
                  <label htmlFor="bs-port">{t("wz.port", { server: spot.acceptor?.name ?? "" })}</label>
                  <input className="text mono" id="bs-port" dir="ltr" inputMode="numeric" autoComplete="off" value={port} aria-invalid={badPort} onChange={(e) => setPort(e.target.value.trim())} />
                </div>
                <div className="field">
                  <label htmlFor="bs-name">{t("wz.name")}</label>
                  <input className="text mono" id="bs-name" dir="ltr" autoComplete="off" autoCapitalize="none" spellCheck={false} value={name} onChange={(e) => setName(e.target.value.toLowerCase())} />
                </div>
              </More>
              {problem && (
                <p className="err small" role="alert">
                  {problem}
                </p>
              )}
            </>
          )}
        </>
      )}
      {error && (
        <p className="err small" role="alert">
          {error}
        </p>
      )}
      <Checklist op={op} />
      {done && picked && <BackupReady server={picked} />}
      {op?.state === "failed" && (
        <>
          <p className="err small">{t("tun.failed", { why: opError(t, op.error, names) })}</p>
          <p className="muted small">{t(op.undone ? "tun.undone" : "tun.notUndone")}</p>
        </>
      )}
    </Dialog>
  );
}

/** The backup is up: what is left to do is in the users' hands. */
export function BackupReady({ server }: { server: ServerInfo }) {
  const { t } = useApp();
  return (
    <div className="banner info" role="status">
      <Icon name="shield" size={18} />
      <span>{t("bs.ready", { server: server.name, addr: addressesOf(server)[0] ?? server.name })}</span>
    </div>
  );
}

const rules = (x: Tunnel) =>
  (x.entry?.tunnel.forwards ?? [])
    .map((f) => `${portOf(f.listen)} ${f.target} ${f.protocol}`)
    .sort()
    .join();

/** On a tunnel's page: its backup server, or whose backup it is. */
export function BackupCard({
  tunnel,
  tunnels,
  servers,
  onOpen,
  onAdd,
  onChanged,
}: {
  tunnel: Tunnel;
  tunnels: Tunnel[];
  servers: ServerInfo[];
  onOpen: (name: string) => void;
  onAdd: () => void;
  onChanged: () => void;
}) {
  const { t, toast } = useApp();
  const [parting, setParting] = useState(false);
  const [busy, setBusy] = useState(false);
  const [sync, setSync] = useState<string | null>(null);
  const op = useOp(sync);
  const names = new Map(servers.map((x) => [x.id, x.name]));
  const other = tunnels.find((x) => x.name === (tunnel.backup ?? tunnel.backupOf));
  const main = tunnel.backupOf ? other : tunnel;
  const spare = tunnel.backupOf ? tunnel : other;

  useEffect(() => {
    if (op?.state === "done") onChanged();
  }, [op?.state]); // eslint-disable-line react-hooks/exhaustive-deps

  if (!other || !main || !spare) {
    const supported = canHaveBackup(tunnel.transport, tunnel.separateDownload);
    const hasThird = tunnel.paired && backupServers(servers, tunnel.entry!.server.id, tunnel.exit!.server.id).some((s) => s.online);
    const free = supported && hasThird;
    return (
      <Card title={t("bs.title")} sub={t("bs.sub")}>
        {!supported ? <p className="muted small">{t("bs.unsupported")}</p> : !hasThird ? <p className="muted small">{t("bs.needThird")}</p> : null}
        <div className="bs-actions">
          <button className="btn btn-ghost btn-sm" type="button" disabled={!free} onClick={onAdd}>
            <Icon name="plus" size={18} />
            {t("bs.add")}
          </button>
        </div>
      </Card>
    );
  }

  const change = async (action: "swap" | "unlink") => {
    setBusy(true);
    try {
      await api.changeBackup(main.name, action);
      toast(t(action === "swap" ? "bs.swapped" : "bs.unlinked", { name: spare.title }), "ok");
      setParting(false);
      onChanged();
    } catch (e) {
      toast(t("tun.failed", { why: e instanceof ApiError ? opError(t, e.code, names) : String(e) }), "err");
    }
    setBusy(false);
  };
  const align = async () => {
    try {
      setSync((await api.syncBackup(main.name)).op);
    } catch (e) {
      toast(t("tun.failed", { why: e instanceof ApiError ? opError(t, e.code, names) : String(e) }), "err");
    }
  };
  const server = spare.entry?.server;
  const differ = !!main.entry && !!spare.entry && rules(main) !== rules(spare);
  const state = spare.state === "up" ? "bs.up" : spare.state === "off" ? "bs.off" : "bs.down";
  return (
    <Card title={t("bs.title")} sub={tunnel.backupOf ? t("bs.isBackup", { name: main.title }) : t("bs.sub")}>
      <div className="given">
        <i className={`dot ${spare.state}`} aria-hidden="true" />
        <div>
          <span className="label">
            {server?.name ?? spare.title} · {t(state)}
          </span>
          <b className="mono" dir="ltr">
            {(server && addressesOf(server)[0]) ?? "—"}
          </b>
        </div>
        <button className="btn btn-ghost btn-sm" type="button" onClick={() => onOpen(other.name)}>
          {t(tunnel.backupOf ? "bs.openMain" : "bs.open")}
        </button>
      </div>
      <p className="muted small">{t("bs.users")}</p>
      {differ && (
        <div className="banner warn" role="status">
          <Icon name="alert" size={18} />
          <span className="grow">{t("bs.differ")}</span>
          <button className="btn btn-ghost btn-sm" type="button" disabled={op?.state === "running"} onClick={() => void align()}>
            {t("bs.sync")}
          </button>
        </div>
      )}
      {op && op.state !== "done" && <Checklist op={op} />}
      {op?.state === "failed" && <p className="err small">{t("tun.failed", { why: opError(t, op.error, names) })}</p>}
      <div className="bs-actions">
        <button className="btn btn-ghost btn-sm" type="button" disabled={busy} onClick={() => void change("swap")}>
          <Icon name="arrange" size={18} />
          {t("bs.swap")}
        </button>
        <button className="btn btn-quiet btn-sm" type="button" disabled={busy} onClick={() => setParting(true)}>
          {t("bs.unlink")}
        </button>
      </div>
      {parting && (
        <Dialog
          title={t("bs.unlink")}
          onClose={() => setParting(false)}
          footer={
            <>
              <button className="btn btn-ghost btn-sm" type="button" onClick={() => setParting(false)}>
                {t("cancel")}
              </button>
              <button className="btn btn-primary btn-sm" type="button" disabled={busy} onClick={() => void change("unlink")}>
                {t("bs.unlink")}
              </button>
            </>
          }
        >
          <p className="muted">{t("bs.unlinkText", { a: main.title, b: spare.title })}</p>
        </Dialog>
      )}
    </Card>
  );
}
