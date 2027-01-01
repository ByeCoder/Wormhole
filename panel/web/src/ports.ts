import type { ServerInfo } from "./api";
import { portsAfter } from "./transport";

/** The port part of an address like `0.0.0.0:3080`. */
export const portOf = (addr: string | undefined) => addr?.split(":").pop() ?? "";
export const hostOf = (addr: string | undefined) => (addr ? addr.slice(0, addr.lastIndexOf(":")) : "");

/** The port a new tunnel starts from. */
export const FIRST_TUNNEL_PORT = 3080;
/** Paqet's raw TCP port is better kept high and on its own, away from the ports people know. */
export const FIRST_PAQET_PORT = 44300;

/** The first port a new tunnel of this transport tries. */
export const firstTunnelPort = (transport: string) => (transport === "paqet" ? FIRST_PAQET_PORT : FIRST_TUNNEL_PORT);

/** The ports on a server that its tunnels hold: the one a tunnel listens on (and the extra ports for `auto` or `multi`) and the forwarded ones. */
export function portsInUse(server: Pick<ServerInfo, "tunnels"> | undefined): Set<number> {
  const used = new Set<number>();
  for (const tunnel of server?.tunnels ?? []) {
    const own = +portOf(tunnel.listen ?? "");
    if (own) {
      const after = portsAfter(tunnel.transport, tunnel.auto_transports, tunnel.multi?.length ?? 0);
      for (let p = own; p <= own + after; p++) used.add(p);
    }
    const dl = +portOf(tunnel.download_listen ?? "");
    if (dl) used.add(dl);
    for (const f of tunnel.forwards ?? []) {
      const fwd = +portOf(f.listen);
      if (fwd) used.add(fwd);
    }
  }
  return used;
}

/** The first port from the transport's start that none of the server's tunnels holds, so the second tunnel gets the next one, and none of them meets an error for a port that is taken. */
export function freeTunnelPort(used: Set<number>, transport: string, kinds?: string[], multiCount = 0): number {
  const after = portsAfter(transport, kinds, multiCount);
  const free = (p: number) => ![...Array(after + 1).keys()].some((i) => used.has(p + i));
  let port = firstTunnelPort(transport);
  while (port < 65535 - after && !free(port)) port++;
  return port;
}
