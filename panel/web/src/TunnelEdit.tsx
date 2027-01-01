import { useEffect, useMemo, useState } from "react";
import { ApiError, api } from "./api";
import type { PairRequest, Spec, TunnelInfo } from "./api";
import type { ServerInfo } from "./api";
import type { Tunnel } from "./derive";
import { useApp } from "./store";
import { Icon, Seg } from "./ui";
import { Checklist, describeError, opError, useOp } from "./ops";
import { MuxFields, MuxToggle, SpreadToggle, muxFromSpec, muxSpecOf, muxToSpec } from "./MuxFields";
import { TlsChoice, emptyTls, isLetsEncrypt, tlsReady } from "./TlsChoice";
import { EncryptionChoice, cipherOf, cipherReady } from "./EncryptionChoice";
import { QuicObfs, obfsOf } from "./QuicObfs";
import { SMART_NEW, SmartChoice, smartOf, tooOldForChoice } from "./SmartChoice";
import { DnsResolvers, NO_DNS_PATH, dnsFields, dnsProblem, readDnsPath } from "./DnsResolvers";
import type { DnsPath } from "./DnsResolvers";
import { MultiPicker, membersReady, readMembers } from "./MultiPicker";
import { KcpFields, emptyKcp, kcpFromSpec, kcpSpecOf, kcpToSpec } from "./PaqetFields";
import { SpoofFields, emptySpoof, spoofFromPair, spoofToPair } from "./SpoofFields";
import { PerIpLimit, perIpOf } from "./PerIpLimit";
import { PortPresets } from "./PortPresets";
import { UdpFlows, udpFlowsOf } from "./UdpFlows";
import { SockoptFields, emptySockopt, hasSockopt, sockoptBad, sockoptFromSpecs, sockoptMoved, sockoptOf, sockoptSwapped } from "./SockoptFields";
import { ProxyProtocol, proxyFromSpec, proxyOf } from "./ProxyProtocol";
import type { ProxyChoice } from "./ProxyProtocol";
import { GreChoice, linkBetween, linkWithAddress } from "./GreChoice";
import { useNetworks } from "./Networks";
import { AddPath, Paths, onePathWhy, paqetPaths, pathsOf } from "./Paths";
import { DEFAULT_HANDSHAKE, DEFAULT_SNI, MUX_OPTIONAL, SMART_CORE, TRANSPORTS, hostPort, joinTransport, multiPorts, runsTransport, smartPorts, splitTransport, transportName } from "./transport";
import { WsModeChoice, readWsMode, wsModeField } from "./WsMode";
import type { WsMode } from "./WsMode";
import { PROFILES, addressesOf, hostOf, parsePorts, portOf } from "./Wizard";
import { Choice, More, noteOf, pairOf } from "./Choice";
import { benchLabel, isV6 } from "./Benchmark";
import type { BenchChoice } from "./Benchmark";
import { DirectDownloadToggle, SeparateDownloadFields, emptySeparate, readSeparate, separateFields, separateProblem } from "./SeparateDownload";

/** What the panel last saw of a side it cannot ask now (its server is offline), as a spec to start from. */
function specOf(name: string, info: TunnelInfo): Spec {
  return {
    name,
    role: info.role,
    mode: info.mode,
    transport: info.transport,
    profile: info.profile,
    listen: info.listen ?? undefined,
    remote: info.remote ?? undefined,
    fallback_remotes: info.fallback_remotes,
    auto_transports: info.auto_transports,
    multi: info.multi,
    encryption: info.encryption || undefined,
    separate_download: info.separate_download,
    download_listen: info.download_listen ?? undefined,
    download_remote: info.download_remote ?? undefined,
    download_transport: info.download_transport ?? undefined,
    direct_download: info.direct_download,
    forwards: info.forwards,
  };
}

/** Editing a tunnel: everything about it on one page, no steps. */
export function TunnelEdit({ tunnel, servers, preset, onBack }: { tunnel: Tunnel; servers: ServerInfo[]; preset?: BenchChoice | null; onBack: () => void }) {
  const { t, lang } = useApp();
  // The servers it is on now, and the ones it is to be on (another server moves that side there).
  const wasEntry = tunnel.entry?.server.id ?? "";
  const wasExit = tunnel.exit?.server.id ?? "";
  const [entry, setEntry] = useState(wasEntry);
  const [exit, setExit] = useState(wasExit);
  const online = (id: string) => !!servers.find((s) => s.id === id)?.online;
  // A side whose server is offline was read from what the panel last saw of it.
  const [away, setAway] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  // The tunnel cannot be edited now (a server is away, or it has one side only): say why.
  const [blocked, setBlocked] = useState(false);
  // The servers did not say what the tunnel has (it is not that it cannot be edited): they can be asked again.
  const [retry, setRetry] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const [mode, setMode] = useState("reverse");
  const [transport, setTransport] = useState("tcp");
  // A multi tunnel's transports, in port order.
  const [members, setMembers] = useState<string[]>(readMembers(undefined));
  const multi = transport === "multi";
  // dns through real resolvers ([tunnel.dns]): the listening side then answers on port 53.
  const [dnsPath, setDnsPathState] = useState<DnsPath>(NO_DNS_PATH);
  // Resolvers ask on port 53: turning the path on moves a dns tunnel there.
  const setDnsPath = (v: DnsPath) => {
    if (v.on && !dnsPath.on && transport === "dns") setListenPort("53");
    setDnsPathState(v);
  };
  // Whether the tunnel runs `x`: as its transport, or as one of a multi tunnel's.
  const has = (x: string) => runsTransport(transport, members, x);
  const [muxOn, setMuxOn] = useState(true);
  const [profile, setProfile] = useState("balanced");
  const [listenHost, setListenHost] = useState("0.0.0.0");
  const [listenPort, setListenPort] = useState("");
  const [dialHost, setDialHost] = useState("");
  // The addresses the tunnel tries after `dialHost`, in order; `listing`: they are asked for, so the one
  // address is shown as a list too.
  const [others, setOthers] = useState<string[]>([]);
  const [listing, setListing] = useState(false);
  const [wsPath, setWsPath] = useState("/");
  const [wsMode, setWsMode] = useState<WsMode>("websocket");
  const [wsHost, setWsHost] = useState("");
  const [sni, setSni] = useState("");
  const [stHandshake, setStHandshake] = useState("");
  const [pool, setPool] = useState<number | undefined>();
  const [ports, setPorts] = useState("");
  const [protocol, setProtocol] = useState("tcp");
  const [target, setTarget] = useState("127.0.0.1");
  const [mux, setMux] = useState(muxFromSpec());
  const [kcp, setKcp] = useState(emptyKcp());
  const [spoof, setSpoof] = useState(emptySpoof());
  const [tls, setTls] = useState(emptyTls());
  const [enc, setEnc] = useState("auto");
  const [encAck, setEncAck] = useState(false);
  const [obfs, setObfs] = useState(false);
  // The transports of a smart tunnel. One that is smart already keeps what it has; one that becomes smart
  // starts like a new one.
  const [kinds, setKinds] = useState(SMART_CORE);
  const [perIp, setPerIp] = useState("");
  const [udpFlows, setUdpFlows] = useState("");
  const [sockopt, setSockopt] = useState(emptySockopt());
  const [proxy, setProxy] = useState<ProxyChoice>("off");
  const [separate, setSeparate] = useState(emptySeparate());
  const [directDl, setDirectDl] = useState(false);
  // The private GRE network the tunnel runs over (its id), or none: found from the address the
  // tunnel listens on once the networks have come in.
  const [netId, setNetId] = useState("");
  const [loadedHost, setLoadedHost] = useState<string | null>(null);
  const [netReady, setNetReady] = useState(false);
  const { networks, links, loaded: netsLoaded } = useNetworks();
  const [rotate, setRotate] = useState(false);
  const [error, setError] = useState("");
  const [opId, setOpId] = useState<string | null>(null);
  const [initial, setInitial] = useState("");
  const op = useOp(opId);
  const running = !!opId && (!op || op.state === "running");

  const serverName = (id: string) => servers.find((s) => s.id === id)?.name ?? id;
  const spoofOn = transport === "spoof";
  const rawIp4 = transport === "paqet" || transport === "spoof" || transport === "icmp";
  const acceptor = mode === "reverse" ? entry : exit;
  const dialer = mode === "reverse" ? exit : entry;
  const parsed = useMemo(() => parsePorts(ports, protocol, target.trim() || "127.0.0.1"), [ports, protocol, target]);
  const isWs = has("ws") || has("wss");
  const entryServer = servers.find((x) => x.id === entry);
  const exitServer = servers.find((x) => x.id === exit);
  const entryChoices = entryServer ? addressesOf(entryServer) : [];
  const exitChoices = exitServer ? addressesOf(exitServer) : [];
  const choices = (() => {
    const s = servers.find((x) => x.id === acceptor);
    return s ? addressesOf(s) : [];
  })();

  // What the two servers hold now.
  useEffect(() => {
    if (!tunnel.entry || !tunnel.exit) {
      setError(t("wz.oneSide"));
      setBlocked(true);
      setLoading(false);
      return;
    }
    // One side offline: the tunnel can still be edited, to move that side to a server that is there.
    const off = [wasEntry, wasExit].filter((id) => !online(id));
    if (off.length === 2) {
      setError(t("te.offline", { servers: off.map(serverName).join(", ") }));
      setBlocked(true);
      setLoading(false);
      return;
    }
    setAway(off);
    setError("");
    setBlocked(false);
    setRetry(false);
    setLoading(true);
    let alive = true;
    const read = (side: typeof tunnel.entry, id: string) => (online(id) || !side ? api.tunnelSpec(id, tunnel.name) : Promise.resolve(specOf(tunnel.name, side.tunnel)));
    void Promise.all([read(tunnel.entry, wasEntry), read(tunnel.exit, wasExit)])
      .then(([a, b]) => {
        if (!alive) return;
        const acc = a.mode === "reverse" ? a : b;
        const dia = a.mode === "reverse" ? b : a;
        setMode(a.mode);
        const split = splitTransport(a.transport || b.transport, a.mux ?? b.mux);
        setTransport(split.transport);
        setMembers(readMembers(a.multi ?? b.multi));
        setDnsPathState(readDnsPath([a, b]));
        setMuxOn(split.mux);
        setProfile(a.profile ?? "balanced");
        setLoadedHost(hostOf(acc.listen));
        setListenHost(hostOf(acc.listen) || "0.0.0.0");
        setListenPort(portOf(acc.listen));
        setDialHost(hostOf(dia.remote));
        setOthers((dia.fallback_remotes ?? []).map(hostOf));
        setWsPath(a.ws_path ?? b.ws_path ?? "/");
        setWsMode(readWsMode(a.ws_mode ?? b.ws_mode));
        setWsHost(a.ws_host ?? b.ws_host ?? "");
        const real = acc.tls_cert && acc.tls_key ? { cert: acc.tls_cert, key: acc.tls_key } : null;
        // With a real certificate the server name is the certificate's own (not one to edit).
        setSni(real ? "" : (dia.tls_sni ?? ""));
        setStHandshake(dia.shadowtls_handshake ?? "");
        setPool(a.pool ?? b.pool);
        const list = a.forwards;
        setPorts(list.map((f) => (portOf(f.listen) === portOf(f.target) ? portOf(f.listen) : `${portOf(f.listen)}=${portOf(f.target)}`)).join(", "));
        setProtocol(list[0]?.protocol ?? "tcp");
        setTarget(hostOf(list[0]?.target) || "127.0.0.1");
        setMux(muxFromSpec(a.mux ?? b.mux));
        setKcp(kcpFromSpec(a.kcp ?? b.kcp));
        setSpoof(spoofFromPair({ entry: a.spoof ?? {}, exit: b.spoof ?? {} }));
        setEnc(a.encryption ?? "auto");
        setObfs(!!(a.quic_obfs ?? b.quic_obfs));
        setKinds(split.transport === "auto" ? (a.auto_transports ?? b.auto_transports ?? SMART_CORE) : SMART_NEW);
        setPerIp(String(a.max_conns_per_ip ?? b.max_conns_per_ip ?? ""));
        setUdpFlows(String(a.udp_max_flows ?? b.udp_max_flows ?? ""));
        setSockopt(sockoptFromSpecs(a.sockopt, b.sockopt));
        setProxy(proxyFromSpec(a.proxy_protocol ?? b.proxy_protocol));
        setSeparate(readSeparate(acc, dia));
        setDirectDl(!!(a.direct_download || b.direct_download));
        // A tunnel that has no encryption already was confirmed when it was made.
        setEncAck((a.encryption ?? "auto") === "none");
        setTls(real ? { mode: isLetsEncrypt(real.cert) ? "real" : "own", host: dia.tls_sni || hostOf(dia.remote), email: "", ...real } : emptyTls());
        setInitial("");
      })
      .catch((e) => {
        if (!alive) return;
        // The server's own reason (which server, and why), not a guess that the tunnel is gone.
        const names = new Map(servers.map((s) => [s.id, s.name]));
        setError(t("tun.failed", { why: e instanceof ApiError ? describeError(t, e.code, names) : String(e) }));
        setRetry(!(e instanceof ApiError && e.code.startsWith("spec_missing")));
        setBlocked(true);
      })
      .finally(() => alive && setLoading(false));
    return () => {
      alive = false;
    };
  }, [tunnel.name, attempt]); // eslint-disable-line react-hooks/exhaustive-deps

  // A tunnel that listens on the private address of a link runs over that link's network.
  useEffect(() => {
    if (loadedHost === null || !netsLoaded || netReady) return;
    const link = linkWithAddress(links, loadedHost);
    if (link) setNetId(link.network);
    setNetReady(true);
  }, [loadedHost, netsLoaded, netReady, links]);

  // Off the network, the tunnel goes back to the public addresses: it listens on every address and
  // dials the one the panel knows the accepting server by (changeable below).
  const chooseNetwork = (id: string) => {
    if (!id && netId) {
      setListenHost("0.0.0.0");
      setDialHost(choices[0] ?? "");
    }
    setNetId(id);
    setListing(false);
  };

  // Another server for a side: the tunnel moves there (the other side follows it). The accepting
  // server's address and certificate were that server's, so they start again for the new one.
  const moved = entry !== wasEntry || exit !== wasExit;
  const wasAcceptor = mode === "reverse" ? wasEntry : wasExit;
  const [certMoved, setCertMoved] = useState(false);
  const pick = (side: "entry" | "exit", id: string) => {
    const next = side === "entry" ? { entry: id, exit } : { entry, exit: id };
    const nextAcceptor = mode === "reverse" ? next.entry : next.exit;
    if (nextAcceptor !== acceptor) refit(nextAcceptor);
    setSockopt((o) => sockoptMoved(o, next.entry !== entry, next.exit !== exit));
    setEntry(next.entry);
    setExit(next.exit);
  };
  const swap = () => {
    refit(dialer);
    setSockopt(sockoptSwapped);
    setEntry(exit);
    setExit(entry);
  };
  const refit = (to: string) => {
    const s = servers.find((x) => x.id === to);
    if (!netId) setDialHost(s ? (addressesOf(s)[0] ?? "") : "");
    setOthers([]);
    if (!["0.0.0.0", "[::]"].includes(listenHost)) setListenHost("0.0.0.0");
    if (tls.mode !== "self") {
      setTls(emptyTls());
      setCertMoved(true);
    }
  };
  // The servers the tunnel leaves (none when the two only swap).
  const left = [wasEntry, wasExit].filter((id) => id && id !== entry && id !== exit);
  // A side left on an offline server cannot be saved: it has to move.
  const stuck = away.filter((id) => id === entry || id === exit);

  const oldForChoice = tooOldForChoice(servers, [entry, exit]);
  const smartKinds = oldForChoice.length ? SMART_CORE : kinds;
  const onePath = onePathWhy(transport, muxOn, {
    spread: !!mux.spread,
    separate: !netId && separate.on && !["quic", "auto", "multi"].includes(transport),
    dnsResolvers: has("dns") && dnsPath.on,
  });
  const more = rawIp4 ? paqetPaths(others, links) : others;
  const listed = !onePath && !netId && (listing || more.length > 0);
  const paths = listed ? pathsOf(dialHost, more) : [dialHost];
  const netLink = netId ? linkBetween(links, netId, entry, exit) : undefined;
  // One address becomes a list of them; the private network the tunnel runs over is its first.
  const addPath = () => {
    if (netLink) {
      setListenHost("0.0.0.0");
      setDialHost(netLink.a === acceptor ? netLink.addr_a : netLink.addr_b);
      setNetId("");
    }
    setListing(true);
  };
  // Reached at more than one address, the accepting side listens on every one it has.
  const everywhere = ["0.0.0.0", "[::]"].includes(listenHost) ? listenHost : paths.some(isV6) ? "[::]" : "0.0.0.0";

  const muxSpec = muxToSpec(mux);
  const kcpSpec = kcpToSpec(kcp, profile);
  const request = (): PairRequest => ({
    name: tunnel.name,
    entry,
    exit,
    mode,
    transport: joinTransport(transport, muxOn).core,
    profile,
    // Paqet, spoof and icmp listen on every IPv4 address (the panel gives an older paqet listening agent its own one).
    listen: `${rawIp4 ? "0.0.0.0" : paths.length > 1 ? everywhere : listenHost}:${listenPort}`,
    dial: hostPort(paths[0] ?? "", listenPort),
    fallbacks: paths.length > 1 ? paths.slice(1).map((h) => hostPort(h, listenPort)) : undefined,
    network: netId || undefined,
    pool,
    ws_path: isWs ? wsPath : undefined,
    ws_mode: wsModeField(transport, wsMode),
    ws_host: isWs && wsHost.trim() ? wsHost.trim() : undefined,
    tls_sni: has("wss") && tls.mode === "self" && sni.trim() ? sni.trim() : undefined,
    shadowtls_handshake: has("shadowtls") && stHandshake.trim() ? stHandshake.trim() : undefined,
    mux: muxSpecOf(mux, transport, muxOn),
    kcp: kcpSpecOf(kcp, transport, profile),
    spoof: spoofOn ? spoofToPair(spoof, mode).spoof : undefined,
    encryption: cipherOf(enc, transport),
    quic_obfs: obfsOf(obfs, has("quic") ? "quic" : transport),
    auto_transports: smartOf(smartKinds, transport),
    max_conns_per_ip: perIpOf(perIp).value,
    udp_max_flows: protocol.includes("udp") ? udpFlowsOf(udpFlows).value : undefined,
    entry_sockopt: sockoptOf(sockopt, "entry", transport),
    exit_sockopt: sockoptOf(sockopt, "exit", transport),
    proxy_protocol: proxyOf(proxy, protocol),
    tls_cert: has("wss") && tls.mode !== "self" && tls.cert ? tls.cert : undefined,
    tls_key: has("wss") && tls.mode !== "self" && tls.key ? tls.key : undefined,
    tls_host: has("wss") && tls.mode !== "self" && tls.cert && tls.host ? tls.host.toLowerCase() : undefined,
    rotate: rotate ? true : undefined,
    forwards: parsed.forwards,
    multi: multi ? members : undefined,
    ...(has("dns") ? dnsFields(dnsPath) : {}),
    ...(!netId ? separateFields(separate, transport, listenHost, listenPort) : {}),
    direct_download: protocol !== "udp" && directDl ? true : undefined,
  });

  // What was loaded, to tell whether anything changed.
  const ready = !loading && (blocked || netReady);
  const now = ready ? JSON.stringify(request()) : "";
  useEffect(() => {
    if (ready && !initial) setInitial(now);
  }, [ready, now]); // eslint-disable-line react-hooks/exhaustive-deps
  const dirty = !!initial && now !== initial;

  // Dialed at an IPv6 address, the accepting side listens on every address, IPv6 too (on every IPv4 one it
  // would never answer).
  useEffect(() => {
    if (!rawIp4 && !netId && paths.some(isV6) && listenHost === "0.0.0.0") setListenHost("[::]");
  }, [paths.join(), netId, listenHost, rawIp4]); // eslint-disable-line react-hooks/exhaustive-deps

  // Paqet, spoof and icmp run over the public IPv4 addresses only: a private network is let go (back to the public
  // addresses), and an IPv6 address to dial gives way to the accepting server's IPv4 one.
  const ipv4Choices = choices.filter((a) => !isV6(a));
  // (Once, when a raw IPv4 transport is chosen, the tunnel is loaded or the accepting server changes: an IPv6 address typed
  // afterwards is not replaced under the cursor, it gets the IPv4-only error.)
  useEffect(() => {
    if (!rawIp4 || !netReady) return;
    if (netId) {
      // Back to the public addresses, at the accepting server's IPv4 one.
      setNetId("");
      setListenHost("0.0.0.0");
      setDialHost(ipv4Choices[0] ?? "");
    } else if (dialHost && paqetPaths([dialHost], links).length === 0 && ipv4Choices[0]) {
      setDialHost(ipv4Choices[0]);
    }
  }, [transport, netReady, acceptor]); // eslint-disable-line react-hooks/exhaustive-deps

  // Opened from a benchmark result: once what the tunnel has is known, its direction, transport, network, the
  // IPv6 address of an IPv6 result and the server name of a wss one are put in, as changes to look over and save.
  const [presetDone, setPresetDone] = useState(false);
  useEffect(() => {
    if (!preset || presetDone || !initial || blocked) return;
    setMode(preset.mode);
    setTransport(preset.transport === "tcpmux" ? "tcp" : preset.transport);
    setMuxOn(true);
    chooseNetwork(preset.network ?? "");
    if (preset.host && (preset.path === "ipv6" || isV6(dialHost))) setDialHost(preset.host);
    if (preset.sni) setSni(preset.sni);
    setPresetDone(true);
  }, [initial]); // eslint-disable-line react-hooks/exhaustive-deps

  const problem = (): string => {
    if (entry === exit) return t("te.sameServer");
    if (stuck.length) return t("te.awayStay", { server: serverName(stuck[0]) });
    if (moved && [entry, exit].some((id) => !online(id))) return t("te.moveOffline");
    if (!/^\d{1,5}$/.test(listenPort) || +listenPort < 1 || +listenPort > 65535) return t("wz.port", { server: serverName(acceptor) });
    if (!dialHost.trim() && !netId) return t("wz.dial", { server: serverName(acceptor), other: serverName(dialer) });
    if (rawIp4 && isV6(dialHost)) return t("paqet.ip");
    if (isWs && !wsPath.startsWith("/")) return t("wz.wsPath");
    if (multi && !membersReady(members)) return t("wz.multi.need2");
    if (has("dns") && dnsProblem(dnsPath)) return t(dnsProblem(dnsPath)!);
    if (has("wss") && !tlsReady(tls)) return t(tls.mode === "own" ? "tls.needOwn" : "tls.needCert");
    if (!netId) {
      const sepErr = separateProblem(separate, transport, listenPort);
      if (sepErr) return t(sepErr);
    }
    if (!cipherReady(enc, transport, encAck)) return t("enc.needAck");
    if (parsed.bad !== undefined) return parsed.bad ? t("wz.badPorts", { bit: parsed.bad }) : t("wz.ports");
    if (muxSpec.bad) return `${t(`mux.${muxSpec.bad}`)}: ${t("mux.badValue")}`;
    if (transport === "paqet") {
      const bad = kcpToSpec(kcp, profile).bad;
      if (bad) return t(`kcp.bad.${bad}`);
    }
    if (spoofOn && spoofToPair(spoof, mode).bad) return t("spoof.bad");
    if (hasSockopt(transport) && sockoptBad(sockopt)) return t(`sockopt.bad.${sockoptBad(sockopt)}`);
    if (perIpOf(perIp).bad) return t("perip.bad");
    if (protocol.includes("udp") && udpFlowsOf(udpFlows).bad) return t("udpflows.bad");
    return "";
  };

  const save = async () => {
    const p = problem();
    if (p) return setError(p);
    setError("");
    try {
      setOpId((await api.editTunnel(request())).op);
    } catch (e) {
      setError(e instanceof ApiError && e.code === "busy" ? t("wz.busy") : e instanceof ApiError ? opError(t, e.code, new Map(servers.map((x) => [x.id, x.name]))) : String(e));
    }
  };

  const names = new Map(servers.map((x) => [x.id, x.name]));
  const locked = running || op?.state === "done";
  // The folded card: what is set in it (or what it holds), and whether the error is about one of its fields.
  const udpPorts = protocol.includes("udp");
  const sockoptSet = !!(sockoptOf(sockopt, "entry", transport) || sockoptOf(sockopt, "exit", transport));
  const moreNote = noteOf(
    [
      transport !== "quic" && enc !== "auto" && t(`enc.${enc}`),
      has("quic") && obfs && "obfs",
      MUX_OPTIONAL.includes(transport) && !muxOn && pairOf("mux", t("mux.off")),
      !!muxSpec.spec && t("mux.title"),
      transport === "paqet" && !!kcpSpec.spec && pairOf(t("kcp.title"), t("kcp.custom")),
      sockoptSet && t("sockopt.title"),
      isWs && wsPath !== "/" && pairOf(t("wz.wsPath"), wsPath),
      isWs && wsHost && pairOf("Host", wsHost),
      has("wss") && tls.mode === "self" && sni && pairOf("SNI", sni),
      transport === "tcp" && !muxOn && pool !== undefined && pairOf(t("wz.pool"), pool),
      perIp && pairOf(t("perip.title"), perIp),
      udpPorts && udpFlows && pairOf(t("udpflows.title"), udpFlows),
      !!proxyOf(proxy, protocol) && pairOf(t("proxy.short"), proxy),
      rotate && t("te.rotateOn"),
    ],
    [t("enc.title"), "mux", t("perip.title"), protocol !== "udp" && t("proxy.short"), t("te.token")],
  );
  const moreBad =
    !cipherReady(enc, transport, encAck) ||
    !!muxSpec.bad ||
    (transport === "paqet" && !!kcpSpec.bad) ||
    (hasSockopt(transport) && !!sockoptBad(sockopt)) ||
    !!perIpOf(perIp).bad ||
    (udpPorts && !!udpFlowsOf(udpFlows).bad) ||
    (isWs && !wsPath.startsWith("/"));

  return (
    <div className="page is-on tunnel-edit">
      <section className="card edit-head">
        <button className="icon-square td-back" type="button" onClick={onBack} disabled={running} aria-label={t("td.back")} title={t("td.back")}>
          <Icon name="back" size={18} />
        </button>
        <div className="td-title">
          <h2 className="td-name mono">{tunnel.name}</h2>
          <p className="muted small">{t("te.lead", { entry: serverName(wasEntry), exit: serverName(wasExit) })}</p>
        </div>
      </section>
      {preset && !blocked && !loading && (
        <div className="banner info">
          <Icon name="gauge" size={18} />
          <span>{t("te.fromBench", { t: benchLabel(preset.transport), mode: t(`bench.mode.${preset.mode}`) })}</span>
        </div>
      )}

      {blocked ? (
        <section className="card edit-sec">
          <p className="err small" role="alert">
            {error}
          </p>
          <div className="edit-bar">
            <button className="btn btn-ghost" type="button" onClick={onBack}>
              {t("td.back")}
            </button>
            {retry && (
              <button className="btn btn-primary" type="button" onClick={() => setAttempt((n) => n + 1)}>
                {t("te.retry")}
              </button>
            )}
          </div>
        </section>
      ) : loading ? (
        <section className="card">
          <p className="muted">…</p>
        </section>
      ) : (
        <>
          <fieldset className="card edit-sec" disabled={locked}>
            <legend>{t("te.servers")}</legend>
            <p className="muted small">{t("te.serversLead")}</p>
            <div className="te-servers">
              {(["entry", "exit"] as const).map((side) => {
                const value = side === "entry" ? entry : exit;
                const other = side === "entry" ? exit : entry;
                const was = side === "entry" ? wasEntry : wasExit;
                return (
                  <div className="field" key={side}>
                    <label htmlFor={`te-${side}`}>{t(side === "entry" ? "te.entry" : "te.exit")}</label>
                    <select className="select" id={`te-${side}`} value={value} onChange={(e) => pick(side, e.target.value)}>
                      {servers.map((s) => (
                        <option key={s.id} value={s.id} disabled={s.id === other || (!s.online && s.id !== was)}>
                          {s.name}
                          {!s.online ? ` (${t("te.offlineTag")})` : ""}
                        </option>
                      ))}
                    </select>
                    {value !== was && <span className="help">{t("te.from", { server: serverName(was) })}</span>}
                  </div>
                );
              })}
              <button className="btn btn-ghost btn-sm te-swap" type="button" onClick={swap} title={t("te.swap")}>
                <Icon name="arrange" size={16} />
                {t("te.swap")}
              </button>
            </div>
            {stuck.length > 0 && (
              <div className="banner warn">
                <Icon name="alert" size={18} />
                <span>{t("te.awayStay", { server: serverName(stuck[0]) })}</span>
              </div>
            )}
            {away.includes(wasEntry) && <p className="help">{t("te.fromInfo", { server: serverName(wasEntry) })}</p>}
            {moved && (
              <div className="banner info">
                <Icon name="info" size={18} />
                <span>
                  {t(left.length ? "te.moveText" : "te.swapText", {
                    from: left.map(serverName).join(", "),
                    entry: serverName(entry),
                    exit: serverName(exit),
                  })}
                  {away.some((id) => id !== entry && id !== exit) && ` ${t("te.moveAway")}`}
                </span>
              </div>
            )}
            {certMoved && wasAcceptor !== acceptor && <p className="help warn-text">{t("te.certMoved", { server: serverName(acceptor) })}</p>}
          </fieldset>

          <fieldset className="card edit-sec" disabled={locked}>
            <legend>{t("te.how")}</legend>
            <Choice
              label={t("wz.modeLabel")}
              value={mode}
              options={[["reverse", t("wz.mode.reverse")], ["direct", t("wz.mode.direct")]]}
              onChange={(m) => {
                setMode(m);
                if (m !== mode) setOthers([]);
              }}
              hint={t(`wz.mode.${mode}.d`)}
            />
            <Choice label={t("wz.transport")} mono value={transport} options={TRANSPORTS.map((x) => [x, transportName(x)])} onChange={setTransport} hint={t(`wz.tr.${transport}`)}>
              {joinTransport(transport, muxOn).core !== tunnel.transport && <span className="help warn-text">{t("te.transportChange")}</span>}
            </Choice>
            {multi && <MultiPicker value={members} onChange={setMembers} port={listenPort} />}
            {has("dns") && <DnsResolvers value={dnsPath} onChange={setDnsPath} listener={serverName(acceptor)} dialer={serverName(dialer)} />}
            {spoofOn && (
              <SpoofFields
                value={spoof}
                onChange={setSpoof}
                entryName={serverName(entry)}
                exitName={serverName(exit)}
                mode={mode}
                listenPort={listenPort}
                entryChoices={entryChoices}
                exitChoices={exitChoices}
              />
            )}
            <WsModeChoice transport={transport} value={wsMode} onChange={setWsMode} />
            <Choice label={t("wz.profile")} value={profile} options={PROFILES.map((x) => [x, t(`wz.pf.${x}`)])} onChange={setProfile} hint={t(`wz.pf.${profile}.d`)} />
          </fieldset>

          <fieldset className="card edit-sec" disabled={locked}>
            <legend>{t("te.where")}</legend>
            <p className="muted small">{t("wz.lead3", { acceptor: serverName(acceptor), dialer: serverName(dialer) })}</p>
            {/* In a list of addresses a private network is one of them. */}
            {paths.length < 2 && (
              <GreChoice value={netId} onChange={chooseNetwork} networks={networks} links={links} entry={entry} exit={exit} acceptor={acceptor} port={listenPort} serverName={serverName} blocked={transport === "icmp" ? t("icmp.noNetwork") : transport === "spoof" ? t("spoof.noNetwork") : transport === "paqet" ? t("paqet.noNetwork") : undefined} />
            )}
            {!netId && loadedHost !== null && !!linkWithAddress(links, loadedHost) && !paths.includes(loadedHost) && <p className="help warn-text">{t("te.greOff")}</p>}
            <div className="grid-2">
              <div className="field">
                <label htmlFor="te-port">{t("wz.port", { server: serverName(acceptor) })}</label>
                <input className="text mono" id="te-port" dir="ltr" inputMode="numeric" value={listenPort} onChange={(e) => setListenPort(e.target.value.trim())} />
                {transport === "auto" && <span className="help">{t("wz.autoPorts", { server: serverName(acceptor), ports: smartPorts(smartKinds, listenPort, lang) })}</span>}
                {multi && (
                  <span className="help" dir="auto">
                    {t("wz.multiPorts", { server: serverName(acceptor), ports: multiPorts(+listenPort, members).map((m) => `${m.transport} ${m.proto} ${m.port}`).join(" · ") })}
                  </span>
                )}
                {(transport === "quic" || transport === "kcp" || transport === "dns") && <span className="help">{t("wz.portUdp")}</span>}
              </div>
              {!listed && (
                <div className="field" hidden={!!netId}>
                  <label htmlFor="te-dial">{t("wz.dial", { server: serverName(acceptor), other: serverName(dialer) })}</label>
                  <input className="text mono" id="te-dial" dir="ltr" value={dialHost} placeholder="203.0.113.5" onChange={(e) => setDialHost(e.target.value.trim())} />
                  {rawIp4 && <span className="help">{transport === "icmp" ? t("icmp.ipv4Only") : transport === "spoof" ? t("spoof.ipv4Only") : t("paqet.ipv4Only")}</span>}
                  {(rawIp4 ? ipv4Choices : choices).length > 0 && (
                    <span className="addr-chips">
                      {(rawIp4 ? ipv4Choices : choices).map((a) => (
                        <button key={a} type="button" className={`pchip as-btn ${a === dialHost ? "on" : ""}`} dir="ltr" onClick={() => setDialHost(a)}>
                          {a}
                        </button>
                      ))}
                    </span>
                  )}
                  {mode === "direct" && <span className="help">{t("wz.directHelp", { server: serverName(acceptor), port: listenPort })}</span>}
                </div>
              )}
            </div>
            {listed ? (
              <Paths
                id="te-path"
                transport={transport}
                value={paths}
                onChange={(list) => {
                  setDialHost(list[0] ?? "");
                  setOthers(list.slice(1));
                }}
                known={choices}
                links={links}
                networks={networks}
                entry={entry}
                exit={exit}
                acceptor={acceptor}
                serverName={serverName}
              />
            ) : (
              <AddPath why={onePath ? t(onePath) : netId && !netLink ? t("paths.needLink") : undefined} onAdd={addPath} />
            )}
            {!netId && (
              <SeparateDownloadFields
                id="te-sep"
                value={separate}
                onChange={setSeparate}
                transport={transport}
                listenPort={listenPort}
                choices={rawIp4 ? ipv4Choices : choices}
                acceptorName={serverName(acceptor)}
                onRequireMux={() => setMuxOn(true)}
              />
            )}
            {has("wss") && <TlsChoice value={tls} onChange={setTls} server={acceptor} serverName={serverName(acceptor)} onHost={(h) => !listed && setDialHost(h)} />}
          </fieldset>

          <fieldset className="card edit-sec" disabled={locked}>
            <legend>{t("te.ports")}</legend>
            <p className="muted small">{t("wz.lead4")}</p>
            <div className="field wz-narrow">
              {(tunnel.backupOf || tunnel.backup) && <p className="help">{t(tunnel.backupOf ? "bs.editBackup" : "bs.editMain", { name: tunnel.backupOf ?? tunnel.backup ?? "" })}</p>}
              <label htmlFor="te-ports">{t("wz.ports")}</label>
              <input className="text mono" id="te-ports" dir="ltr" value={ports} placeholder="443, 8080-8090" onChange={(e) => setPorts(e.target.value)} />
              <span className="help">{t("wz.portsHelp")}</span>
            </div>
            <div className="wz-narrow">
              <PortPresets
                ports={ports}
                protocol={protocol}
                transport={transport}
                onPick={(p, proto) => {
                  setPorts(p);
                  setProtocol(proto);
                }}
              />
            </div>
            <div className="port-chips" aria-live="polite">
              {parsed.forwards.slice(0, 40).map((f) => (
                <span className="pchip" key={f.listen + f.target}>
                  {f.listen.split(":").pop()}
                  <small>→ {f.target.split(":").pop()}</small>
                </span>
              ))}
              {parsed.forwards.length > 40 && <span className="pchip">+{parsed.forwards.length - 40}</span>}
              {parsed.bad && <span className="pchip bad">{parsed.bad}</span>}
            </div>
            <div className="grid-2 wz-narrow">
              <div className="field">
                <span className="label">{t("wz.protocol")}</span>
                <Seg value={protocol} options={[["tcp", "TCP"], ["udp", "UDP"], ["tcp+udp", "TCP+UDP"]]} onChange={setProtocol} label={t("wz.protocol")} />
              </div>
              <div className="field">
                <label htmlFor="te-target">{t("wz.targetHost")}</label>
                <input className="text mono" id="te-target" dir="ltr" value={target} onChange={(e) => setTarget(e.target.value.trim())} />
              </div>
            </div>
            <div className="wz-narrow">
              <DirectDownloadToggle value={directDl} onChange={setDirectDl} protocol={protocol} />
            </div>
          </fieldset>

          {/* What most tunnels never change, folded into one card. */}
          <fieldset className="card edit-sec edit-more" disabled={locked}>
            <legend className="sr-only">{t("more.title")}</legend>
            <More title={t("more.title")} note={moreNote} show={!!error && moreBad}>
              <div className="more-group">
                <h4 className="more-h">{t("te.how")}</h4>
                <EncryptionChoice value={enc} onChange={setEnc} transport={transport} ack={encAck} onAck={setEncAck} />
                {has("quic") && <QuicObfs value={obfs} onChange={setObfs} />}
                {transport === "auto" && <SmartChoice value={smartKinds} onChange={setKinds} old={oldForChoice} port={listenPort} />}
                <MuxToggle transport={transport} value={muxOn} onChange={setMuxOn} />
                <SpreadToggle transport={transport} value={mux} onChange={setMux} />
                {(muxOn || !MUX_OPTIONAL.includes(transport)) && (
                  <More title={t("mux.title")} note={muxSpec.spec ? t("mux.custom") : t("mux.fromProfile")} show={!!muxSpec.bad}>
                    <MuxFields value={mux} onChange={setMux} profile={profile} transport={transport} />
                  </More>
                )}
                {hasSockopt(transport) && (
                  <More title={t("sockopt.title")} note={t(sockoptSet ? "sockopt.set" : "sockopt.unset")} show={!!error && !!sockoptBad(sockopt)}>
                    <SockoptFields value={sockopt} onChange={setSockopt} transport={transport} entryName={serverName(entry)} exitName={serverName(exit)} />
                  </More>
                )}
                {transport === "paqet" && (
                  <More title={t("kcp.title")} note={kcpSpec.spec ? t("kcp.custom") : t("kcp.fromProfile")} show={!!error && !!kcpSpec.bad}>
                    <KcpFields value={kcp} onChange={setKcp} profile={profile} />
                  </More>
                )}
              </div>
              {(isWs || (transport === "tcp" && !muxOn) || has("shadowtls")) && (
                <div className="more-group">
                  <h4 className="more-h">{t("te.where")}</h4>
                  <div className="grid-2">
                    {isWs && (
                      <div className="field">
                        <label htmlFor="te-ws">{t("wz.wsPath")}</label>
                        <input className="text mono" id="te-ws" dir="ltr" value={wsPath} onChange={(e) => setWsPath(e.target.value.trim())} />
                      </div>
                    )}
                    {isWs && (
                      <div className="field">
                        <label htmlFor="te-wshost">{t("wz.wsHost")}</label>
                        <input className="text mono" id="te-wshost" dir="ltr" value={wsHost} placeholder={dialHost || "cdn.example.com"} onChange={(e) => setWsHost(e.target.value.trim())} />
                        <span className="help">{t("wz.wsHostHelp")}</span>
                      </div>
                    )}
                    {has("wss") && tls.mode === "self" && (
                      <div className="field">
                        <label htmlFor="te-sni">{t("wz.sni")}</label>
                        <input className="text mono" id="te-sni" dir="ltr" value={sni} placeholder={DEFAULT_SNI} onChange={(e) => setSni(e.target.value.trim())} />
                        <span className="help">{t("wz.sniHelp")}</span>
                      </div>
                    )}
                    {has("shadowtls") && (
                      <div className="field">
                        <label htmlFor="te-sths">{t("wz.shadowtls.handshake")}</label>
                        <input className="text mono" id="te-sths" dir="ltr" value={stHandshake} placeholder={DEFAULT_HANDSHAKE} onChange={(e) => setStHandshake(e.target.value.trim())} />
                        <span className="help">{t("wz.shadowtls.handshakeHelp")}</span>
                      </div>
                    )}
                    {transport === "tcp" && !muxOn && (
                      <div className="field">
                        <label htmlFor="te-pool">{t("wz.pool")}</label>
                        <input
                          className="text mono"
                          id="te-pool"
                          dir="ltr"
                          inputMode="numeric"
                          value={pool ?? ""}
                          placeholder="8"
                          onChange={(e) => setPool(/^\d{1,3}$/.test(e.target.value.trim()) ? +e.target.value.trim() : undefined)}
                        />
                        <span className="help">{t("wz.poolHelp")}</span>
                      </div>
                    )}
                  </div>
                </div>
              )}
              <div className="more-group more-fields wz-narrow">
                <h4 className="more-h">{t("te.ports")}</h4>
                <PerIpLimit id="te-perip" value={perIp} onChange={setPerIp} />
                <UdpFlows id="te-udpflows" value={udpFlows} onChange={setUdpFlows} protocol={protocol} />
                <ProxyProtocol value={proxy} onChange={setProxy} protocol={protocol} />
              </div>
              <div className="more-group">
                <h4 className="more-h">{t("te.security")}</h4>
                <label className="check">
                  <input type="checkbox" checked={rotate || moved} disabled={moved} onChange={(e) => setRotate(e.target.checked)} /> {t("wz.rotate")}
                </label>
                {moved && <span className="help">{t("te.moveToken")}</span>}
              </div>
            </More>
          </fieldset>

          {(opId || error) && (
            <section className="card edit-sec" aria-live="polite">
              {error && (
                <p className="err small" role="alert">
                  {error}
                </p>
              )}
              <Checklist op={op} />
              {op?.state === "done" && <p className="ok small">{t("tun.done")}</p>}
              {op?.state === "done" && !!op.offline?.length && (
                <p className="warn-text small" role="status">
                  {t("te.movedLater", { servers: op.offline.map((id) => names.get(id) ?? id).join(", ") })}
                </p>
              )}
              {op?.state === "failed" && (
                <>
                  <p className="err small">{t("tun.failed", { why: opError(t, op.error, names) })}</p>
                  <p className="muted small">{op.undone ? t("tun.undone") : t("tun.notUndone")}</p>
                </>
              )}
            </section>
          )}

          <div className="edit-bar">
            <button className="btn btn-ghost" type="button" disabled={running} onClick={onBack}>
              {op?.state === "done" ? t("wz.close") : t("cancel")}
            </button>
            <span className="grow" />
            {op?.state === "failed" && (
              <button className="btn btn-ghost" type="button" onClick={() => setOpId(null)}>
                {t("wz.retry")}
              </button>
            )}
            {!opId && (
              <button className="btn btn-primary" type="button" disabled={!dirty} onClick={() => void save()}>
                <span className="shine" />
                {t("wz.save")}
              </button>
            )}
          </div>
        </>
      )}
    </div>
  );
}
