import { useCallback, useEffect, useMemo, useState } from "react";
import { ApiError, api, setCsrf } from "./api";
import type { ServerInfo, SessionInfo } from "./api";
import { Login, loginError, tokenIn } from "./Login";
import { MapPage, ServersPage, SETTINGS, SettingsPage } from "./pages";
import { LogsPage } from "./Logs";
import { NetworksPage } from "./Networks";
import { PAGES, Shell } from "./Shell";
import type { Live, PageId } from "./Shell";
import { TunnelsPage } from "./Tunnels";
import { ServersDialog, UpdateDialog, UpdatePill, UpdatesSection, useUpdate } from "./Update";
import { pairTunnels, withMeta } from "./derive";
import { useApp } from "./store";
import { bootDone, bootRetry, bootSay } from "./boot";

type Screen = "boot" | "login" | "app";

// A login link in the address (`#t=...`) is read once, when the page loads, and taken out of
// the address at once: it must not stay in the history, and it works only once anyway.
const bootLink = tokenIn(location.hash);
if (bootLink) history.replaceState(null, "", location.pathname + location.search);

export interface Route {
  page: PageId;
  /** A tunnel's own page, under Tunnels. */
  tunnel?: string;
  /** A part of the settings. */
  section?: string;
}

/** `#/tunnels/main` as a route; anything else is the map. */
function readRoute(): Route {
  const [, page, sub] = location.hash.split("/");
  const name = sub ? decodeURIComponent(sub) : undefined;
  if (!(PAGES as string[]).includes(page)) return { page: "map" };
  return { page: page as PageId, tunnel: page === "tunnels" ? name : undefined, section: page === "settings" ? name : undefined };
}

export function App() {
  const { t, num, toast } = useApp();
  const [screen, setScreen] = useState<Screen>("boot");
  const [info, setInfo] = useState<SessionInfo | null>(null);
  const [loginError0, setLoginError0] = useState("");
  const [route, setRoute] = useState<Route>(readRoute);
  const [servers, setServers] = useState<ServerInfo[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [live, setLive] = useState<Live>({ state: "ok", at: 0 });
  const [agentsOn, setAgentsOn] = useState(false);
  const [reload, setReload] = useState(0);
  const [updating, setUpdating] = useState(false);
  const [updatingServers, setUpdatingServers] = useState(false);
  const update = useUpdate(screen === "app");
  const [rising, setRising] = useState(false);
  const [loginKey, setLoginKey] = useState(0);

  // The address follows the page, so Back works and a reload keeps it.
  const navigate = useCallback((to: Route, replace = false) => {
    const sub = to.tunnel ?? to.section;
    const hash = `#/${to.page}${sub ? `/${encodeURIComponent(sub)}` : ""}`;
    if (location.hash !== hash) history[replace ? "replaceState" : "pushState"](null, "", hash);
    setRoute(to);
  }, []);

  useEffect(() => {
    const onPop = () => setRoute(readRoute());
    addEventListener("popstate", onPop);
    return () => removeEventListener("popstate", onPop);
  }, []);

  const enter = useCallback((csrf: string | undefined, rise = false) => {
    setCsrf(csrf);
    setRising(rise);
    setScreen("app");
  }, []);

  // The inline loading screen (boot.ts) is up until this knows where to go. A panel that does
  // not answer is asked again; a link in the address signs in right here without flashing the form.
  useEffect(() => {
    let cancelled = false;
    void (async () => {
      let s: SessionInfo | null = null;
      for (let tries = 1; !s; tries++) {
        const late = new Promise<null>((r) => setTimeout(() => r(null), 10_000));
        s = await Promise.race([api.session().catch(() => null), late]);
        if (!s && !cancelled) await bootRetry(t("boot.noAnswer"), t("boot.again"), Math.min(tries * 2000, 10_000));
        if (cancelled) return;
      }
      setInfo(s);
      if (bootLink) {
        bootSay(t("login.checking"));
        try {
          const { csrf } = await api.loginWithLink(bootLink);
          const kept = await api.session().then((x) => x.authenticated, () => false);
          if (cancelled) return;
          if (!kept) {
            setLoginError0(t("login.noCookie"));
            setScreen("login");
            return;
          }
          void api.session().then(setInfo).catch(() => {});
          enter(csrf);
          setTimeout(() => toast(t("welcome"), "ok"), 500);
        } catch (e) {
          if (cancelled) return;
          setLoginError0(loginError(e, true, t, num));
          setScreen("login");
        }
        return;
      }
      if (s.authenticated) enter(s.csrf);
      else setScreen("login");
    })();
    return () => {
      cancelled = true;
    };
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const signOut = useCallback(() => {
    setCsrf(undefined);
    setServers([]);
    setLoaded(false);
    setLoginError0("");
    void api.session().then(setInfo).catch(() => {});
    setLoginKey((k) => k + 1);
    setScreen("login");
  }, []);

  // The servers, kept fresh while the dashboard is open. A session that ended (a revoked
  // one, a new password elsewhere) takes the panel back to the sign-in page; a panel that
  // does not answer is said so at the top, and the page keeps the last numbers it had.
  useEffect(() => {
    if (screen !== "app") return;
    let alive = true;
    let misses = 0;
    const load = () =>
      api
        .servers()
        .then((r) => {
          if (!alive) return;
          misses = 0;
          setServers(withMeta(r.servers, r.tunnel_meta, r.tunnel_backups));
          setAgentsOn(r.agents);
          setLoaded(true);
          setLive({ state: "ok", at: Date.now() });
        })
        .catch((e) => {
          if (!alive) return;
          if (e instanceof ApiError && e.status === 401) return signOut();
          misses++;
          if (misses >= 2) setLive((l) => ({ ...l, state: "lost" }));
        });
    void load();
    const id = setInterval(load, 2500);
    return () => {
      alive = false;
      clearInterval(id);
    };
  }, [screen, signOut, reload]);

  const tunnels = useMemo(() => pairTunnels(servers), [servers]);
  const tunnelTitles = useMemo(() => tunnels.map((x) => [x.name, x.title] as const), [tunnels]);
  const attention = { servers: servers.filter((s) => !s.online).length, tunnels: tunnels.filter((x) => x.state === "down").length };
  const tunnelCount = tunnelTitles.length;
  const items = useMemo(
    () => [
      ...tunnelTitles.map(([name, title]) => ({ label: t("pal.openTunnel", { name: title }), icon: "tunnels", run: () => navigate({ page: "tunnels", tunnel: name }) })),
      ...SETTINGS.map(([section, label, icon]) => ({ label: `${t("page.settings")}: ${t(label)}`, icon, run: () => navigate({ page: "settings", section }) })),
    ],
    [tunnelTitles.join(), t, navigate], // eslint-disable-line react-hooks/exhaustive-deps
  );
  const tunnelTitle = tunnelTitles.find(([name]) => name === route.tunnel)?.[1];
  const waiting = !loaded && ["map", "servers", "tunnels"].includes(route.page);
  const subtitle = waiting
    ? "…"
    : route.page === "map"
      ? t("page.mapSub", { s: num(servers.length), t: num(tunnelCount) })
      : route.page === "servers"
        ? t("srv.sub", { n: num(servers.length) })
        : route.page === "tunnels"
          ? t("tun.sub", { n: num(tunnelCount) })
          : route.page === "networks"
            ? t("net.sub")
            : route.page === "logs"
              ? t("logs.sub")
              : t("set.sub");
  const changed = () => setReload((n) => n + 1);

  useEffect(() => {
    if (screen === "boot") return;
    if (screen === "login" || !waiting) return void bootDone(screen);
    const id = setTimeout(() => void bootDone("app"), 600);
    return () => clearTimeout(id);
  }, [screen, waiting]);

  return (
    <>
      {screen === "login" && info && (
        <Login
          key={loginKey}
          hasPassword={info.has_password}
          initialError={loginError0}
          onSignedIn={(csrf) => {
            void api.session().then(setInfo).catch(() => {});
            enter(csrf, true);
          }}
        />
      )}
      {screen === "app" && (
        <Shell
          route={route}
          tunnelTitle={tunnelTitle}
          navigate={navigate}
          subtitle={subtitle}
          rising={rising}
          live={live}
          items={items}
          attention={attention}
          onLogout={() => {
            void api.logout().finally(signOut);
          }}
          notice={<UpdatePill status={update.status} onOpen={() => setUpdating(true)} onServers={() => setUpdatingServers(true)} />}
        >
          {route.page === "map" && <MapPage servers={servers} loaded={loaded} navigate={navigate} outdated={update.status?.outdated.length ?? 0} onUpdateServers={() => setUpdatingServers(true)} />}
          {route.page === "servers" && <ServersPage servers={servers} loaded={loaded} agentsOn={agentsOn} onChanged={changed} />}
          {route.page === "tunnels" && (
            <TunnelsPage
              servers={servers}
              loaded={loaded}
              open={route.tunnel ?? null}
              setOpen={(name) => navigate({ page: "tunnels", tunnel: name ?? undefined })}
              onChanged={changed}
            />
          )}
          {route.page === "networks" && <NetworksPage servers={servers} onChanged={changed} onOpenTunnel={(name) => navigate({ page: "tunnels", tunnel: name })} />}
          {route.page === "logs" && <LogsPage servers={servers} />}
          {route.page === "settings" && (
            <SettingsPage
              section={route.section}
              onSection={(section) => navigate({ page: "settings", section })}
              hasPassword={info?.has_password ?? false}
              onPasswordSet={() => setInfo((i) => (i ? { ...i, has_password: true } : i))}
              updates={<UpdatesSection status={update.status} reload={update.reload} />}
            />
          )}
          {updating && update.status && <UpdateDialog status={update.status} onClose={() => setUpdating(false)} />}
          {updatingServers && update.status && (
            <ServersDialog
              status={update.status}
              onClose={() => {
                setUpdatingServers(false);
                update.reload();
              }}
            />
          )}
        </Shell>
      )}
    </>
  );
}
