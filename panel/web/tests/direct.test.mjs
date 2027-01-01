// The direct-download link maker (src/direct.ts). Run with `node --test` (Node 24 reads the types away).
import assert from "node:assert/strict";
import { test } from "node:test";
import { LinkError, directLink, joinAddress, parseLink, validHost } from "../src/direct.ts";

const ID = "7a4f6c1e-2f0b-4b39-9c56-0a1b2c3d4e5f";
const UP = { host: "198.51.100.7", port: 8443 };
const DOWN = { host: "203.0.113.9", port: 443 };
const make = (link, up = UP, down = DOWN) => directLink(parseLink(link), up, down);
const query = (link) => new URLSearchParams(link.slice(link.indexOf("?") + 1, link.includes("#") ? link.indexOf("#") : undefined));
const code = (fn) => {
  try {
    fn();
  } catch (e) {
    assert.ok(e instanceof LinkError, String(e));
    return e.code;
  }
  return "none";
};

test("a REALITY link: uploads to the entry, downloads from the exit", () => {
  const r = make(`vless://${ID}@203.0.113.9:443?type=xhttp&security=reality&sni=www.example.com&fp=firefox&pbk=KEY&sid=ab12&spx=%2F&path=%2Fup%2Fx&mode=auto&encryption=none#My%20user`);
  assert.ok(r.link.startsWith(`vless://${ID}@198.51.100.7:8443?`));
  assert.ok(r.link.endsWith("#My%20user"));
  const q = query(r.link);
  assert.equal(q.get("mode"), "packet-up");
  assert.equal(q.get("sni"), "www.example.com");
  assert.equal(q.get("encryption"), "none");
  assert.deepEqual(JSON.parse(q.get("extra")).downloadSettings, r.download);
  assert.deepEqual(r.download, {
    address: "203.0.113.9",
    port: 443,
    network: "xhttp",
    security: "reality",
    xhttpSettings: { path: "/up/x" },
    realitySettings: { serverName: "www.example.com", fingerprint: "firefox", publicKey: "KEY", shortId: "ab12", spiderX: "/" },
  });
  assert.deepEqual(r.warnings, []);
});

test("a TLS link without an SNI keeps the name it was reached by", () => {
  const r = make(`vless://${ID}@vpn.example.com:443?type=xhttp&security=tls&alpn=h2%2Chttp%2F1.1&path=%2F&mode=packet-up`);
  assert.equal(query(r.link).get("sni"), "vpn.example.com");
  assert.deepEqual(r.download.tlsSettings, { serverName: "vpn.example.com", alpn: ["h2", "http/1.1"] });
});

test("the download side gets the inbound's padding and session rules, and extra keeps the rest", () => {
  const extra = { xPaddingBytes: "200-400", sessionIDKey: "sid", xmux: { maxConcurrency: 8 }, downloadSettings: { address: "old" } };
  const r = make(`vless://${ID}@203.0.113.9:443?type=xhttp&security=tls&sni=a.example&extra=${encodeURIComponent(JSON.stringify(extra))}`);
  assert.deepEqual(r.download.xhttpSettings, { path: "/", sessionIDKey: "sid", xPaddingBytes: "200-400" });
  const got = JSON.parse(query(r.link).get("extra"));
  assert.deepEqual(got.xmux, { maxConcurrency: 8 });
  assert.equal(got.downloadSettings.address, "203.0.113.9");
});

test("stream-up stays, and a link made here can be made again", () => {
  const once = make(`trojan://p%40ss@203.0.113.9:443?type=splithttp&security=tls&sni=a.example&mode=stream-up`);
  assert.equal(query(once.link).get("mode"), "stream-up");
  assert.equal(make(once.link).link, once.link);
});

test("IPv6 addresses", () => {
  assert.equal(parseLink(`vless://${ID}@[2001:db8::1]:443?type=xhttp`).host, "2001:db8::1");
  const r = make(`vless://${ID}@[2001:db8::1]:443?type=xhttp&security=none`, { host: "2001:db8::2", port: 80 }, { host: "[2001:db8::1]", port: 443 });
  assert.ok(r.link.startsWith(`vless://${ID}@[2001:db8::2]:80?`));
  assert.equal(r.download.address, "2001:db8::1");
  assert.equal(joinAddress({ host: "a.example", port: 1 }), "a.example:1");
});

test("what cannot be split says why", () => {
  assert.equal(code(() => parseLink("vmess://eyJ2IjoiMiJ9")), "format");
  assert.equal(code(() => parseLink("hello")), "format");
  assert.equal(code(() => parseLink(`vless://${ID}@a.example:70000?type=xhttp`)), "format");
  assert.equal(code(() => make(`vless://${ID}@a.example:443?type=ws`)), "transport");
  assert.equal(code(() => make(`vless://${ID}@a.example:443?type=xhttp&mode=stream-one`)), "stream_one");
  assert.equal(code(() => make(`vless://${ID}@a.example:443?type=xhttp&security=tls&alpn=h3`)), "h3");
  assert.equal(code(() => make(`vless://${ID}@a.example:443?type=xhttp&extra=%7Bno`)), "extra");
});

test("warnings: no encryption on the way, and allowInsecure", () => {
  assert.deepEqual(make(`vless://${ID}@a.example:80?type=xhttp`).warnings, ["plain"]);
  assert.deepEqual(make(`vless://${ID}@a.example:443?type=xhttp&security=tls&allowInsecure=1`).warnings, ["insecure"]);
});

test("hosts", () => {
  for (const ok of ["1.2.3.4", "a.example", "2001:db8::1", "[2001:db8::1]"]) assert.ok(validHost(ok), ok);
  for (const no of ["", "a b", "https://a.example", "a.example:443", "-a.example"]) assert.ok(!validHost(no), no);
});
