// Direct download: a user's XHTTP link whose uploads go through the tunnel (to the entry side's
// port) and whose downloads come straight from the exit side. XHTTP sends the two as separate HTTP
// requests with one session id, and Xray takes them on different addresses (`downloadSettings`).
// Everything here runs in the page: a user's link never leaves the browser.

export interface Address {
  host: string;
  port: number;
}

type Json = Record<string, unknown>;

/** A share link in parts; its query stays in order, so nothing the page does not know is lost. */
export interface Link {
  scheme: "vless" | "trojan";
  user: string;
  host: string;
  port: number;
  params: [string, string][];
  /** `#...` as it was written. */
  fragment: string;
}

export type LinkProblem =
  /** Not a link this page can read (or a kind that has no XHTTP query, like vmess://). */
  | "format"
  /** Another transport than XHTTP: it has one connection for both ways. */
  | "transport"
  /** The inbound only takes stream-one, which is one request for both ways. */
  | "stream_one"
  /** HTTP/3 only: QUIC, so UDP. */
  | "h3"
  /** `extra` is not JSON. */
  | "extra";

export type LinkWarning =
  /** Neither TLS nor REALITY: the direct download is readable on the way. */
  | "plain"
  /** `allowInsecure`, which Xray has removed. */
  | "insecure";

export class LinkError extends Error {
  code: LinkProblem;
  constructor(code: LinkProblem) {
    super(code);
    this.code = code;
  }
}

const decode = (s: string) => {
  try {
    return decodeURIComponent(s.replace(/\+/g, "%20"));
  } catch {
    return s;
  }
};

const bare = (host: string) => host.replace(/^\[|\]$/g, "");
const isIp = (host: string) => host.includes(":") || /^\d+(\.\d+){3}$/.test(host);

/** `host:port` as a URL has it: an IPv6 address in brackets. */
export const joinAddress = (a: Address) => `${a.host.includes(":") ? `[${bare(a.host)}]` : a.host}:${a.port}`;

export function parseLink(text: string): Link {
  const m = /^(vless|trojan):\/\/([^@/?#]+)@(\[[0-9a-f:.]+\]|[^:/?#[\]]+):(\d{1,5})\/?(?:\?([^#]*))?(#.*)?$/i.exec(text.trim());
  if (!m || !validPort(+m[4])) throw new LinkError("format");
  return {
    scheme: m[1].toLowerCase() as Link["scheme"],
    user: m[2],
    host: bare(m[3]),
    port: +m[4],
    params: (m[5] ?? "")
      .split("&")
      .filter(Boolean)
      .map((pair) => {
        const at = pair.indexOf("=");
        return at < 0 ? [decode(pair), ""] : [decode(pair.slice(0, at)), decode(pair.slice(at + 1))];
      }),
    fragment: m[6] ?? "",
  };
}

export const validPort = (n: number) => Number.isInteger(n) && n > 0 && n < 65536;

/** An IP address or a host name, as it can stand in a link. */
export const validHost = (host: string) => /^(?=.{1,253}$)[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/i.test(host) || /^[0-9a-f:.]*:[0-9a-f:.]*:[0-9a-f:.]*$/i.test(bare(host));

const get = (link: Link, key: string) => link.params.find(([k]) => k === key)?.[1] ?? "";

function set(params: [string, string][], key: string, value: string): [string, string][] {
  if (!params.some(([k]) => k === key)) return [...params, [key, value]];
  return params.map(([k, v]) => [k, k === key ? value : v]);
}

const drop = (o: Json): Json => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined && v !== ""));

/**
 * What the inbound checks on every request, the download's too: the download side has to be told
 * the same session, sequence and padding rules as the upload side.
 */
const REQUEST_SHAPE = [
  "headers",
  "sessionIDPlacement",
  "sessionIDKey",
  "sessionIDTable",
  "sessionIDLength",
  "seqPlacement",
  "seqKey",
  "xPaddingBytes",
  "xPaddingObfsMode",
  "xPaddingKey",
  "xPaddingHeader",
  "xPaddingPlacement",
  "xPaddingMethod",
];

export interface Direct {
  link: string;
  /** Xray's `downloadSettings`, for a config or an inbound written by hand. */
  download: Json;
  warnings: LinkWarning[];
}

/** The link with its uploads sent to `upload` and its downloads taken from `from`. */
export function directLink(link: Link, upload: Address, from: Address): Direct {
  const network = get(link, "type").toLowerCase();
  if (network !== "xhttp" && network !== "splithttp") throw new LinkError("transport");
  const mode = get(link, "mode").toLowerCase();
  if (mode === "stream-one") throw new LinkError("stream_one");

  let extra: Json = {};
  if (get(link, "extra")) {
    try {
      extra = JSON.parse(get(link, "extra")) as Json;
    } catch {
      throw new LinkError("extra");
    }
    if (!extra || typeof extra !== "object" || Array.isArray(extra)) throw new LinkError("extra");
  }

  const warnings: LinkWarning[] = [];
  const security = get(link, "security").toLowerCase() || "none";
  const host = get(link, "host");
  // The name the connection asks for. A link may leave it out, and then the address it dials is the
  // name; both addresses change here, so it is written down.
  const sni = get(link, "sni") || host || (isIp(link.host) ? "" : link.host);

  const xhttp: Json = drop({ path: get(link, "path") || "/", host });
  for (const key of REQUEST_SHAPE) if (extra[key] !== undefined) xhttp[key] = extra[key];
  if (xhttp.xPaddingBytes === undefined && get(link, "x_padding_bytes")) xhttp.xPaddingBytes = get(link, "x_padding_bytes");

  const download: Json = { address: bare(from.host), port: from.port, network: "xhttp", security, xhttpSettings: xhttp };
  if (security === "tls") {
    const alpn = get(link, "alpn")
      .split(",")
      .map((x) => x.trim())
      .filter(Boolean);
    if (alpn.length === 1 && alpn[0] === "h3") throw new LinkError("h3");
    if (/^(1|true)$/i.test(get(link, "allowInsecure") || get(link, "insecure"))) warnings.push("insecure");
    download.tlsSettings = drop({
      serverName: sni,
      alpn: alpn.length ? alpn : undefined,
      fingerprint: get(link, "fp"),
      pinnedPeerCertSha256: get(link, "pcs"),
      verifyPeerCertByName: get(link, "vcn"),
      echConfigList: get(link, "ech"),
    });
  } else if (security === "reality") {
    download.realitySettings = drop({
      serverName: get(link, "sni"),
      fingerprint: get(link, "fp") || "chrome",
      publicKey: get(link, "pbk"),
      shortId: get(link, "sid"),
      spiderX: get(link, "spx"),
      mldsa65Verify: get(link, "pqv"),
    });
  } else {
    warnings.push("plain");
  }

  let params = link.params;
  // Left on auto, a REALITY client sends its uploads as one long request once the ways are apart;
  // short ones do better through a tunnel, and an inbound on auto takes both.
  if (!mode || mode === "auto") params = set(params, "mode", "packet-up");
  if (security === "tls" && sni) params = set(params, "sni", sni);
  params = set(params, "extra", JSON.stringify({ ...extra, downloadSettings: download }));
  const query = params.map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join("&");
  return { link: `${link.scheme}://${link.user}@${joinAddress(upload)}?${query}${link.fragment}`, download, warnings };
}
