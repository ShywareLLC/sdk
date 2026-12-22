// Thumbprint's web OHTTP tests (Consumers/POP-U-LIST/webapp/test/ohttp.test.mjs),
// against the SDK's own gateway and with Thumbprint's routes passed in.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { sealedFetch, preferredConfig, parseKeyConfig } from "../clients/utilities/ohttp.js";
import { installSealedFetch, serverRoute, originRoute, hostRoute, routeFor } from "../clients/utilities/sealedFetch.js";

const require = createRequire(import.meta.url);
const server = require("../adapters/server/ohttpGateway.cjs");

test("a sealed request round-trips through the gateway", async () => {
  const pair = await server.generateKeyPair();
  const config = server.keyConfig(7, pair.publicKey).toString("hex");
  const gateway = server.createGateway([{ keyId: 7, privateKey: pair.privateKey }]);
  let seen;
  const fetchImpl = async (url, init) => {
    assert.equal(url, "/ohttp");
    assert.equal(init.headers["Content-Type"], "message/ohttp-req");
    const opened = await gateway.open(Buffer.from(init.body));
    seen = server.decodeRequest(opened.request);
    return new Response(opened.seal(server.encodeResponse({ status: 201, headers: [["content-type", "application/json"]], body: Buffer.from('{"ok":true}') })), { status: 200 });
  };
  const response = await sealedFetch("/api/x", { method: "post", headers: { Authorization: "Bearer t" }, body: '{"a":1}' }, { fetchImpl, config, authority: "app.example" });
  assert.equal(seen.method, "POST");
  assert.equal(seen.authority, "app.example");
  assert.equal(seen.path, "/api/x");
  assert.deepEqual(seen.headers, [["authorization", "Bearer t"]]);
  assert.equal(seen.body.toString(), '{"a":1}');
  assert.equal(response.status, 201);
  assert.deepEqual(await response.json(), { ok: true });
});

test("sealedFetch refuses without a pinned key or an authority", async () => {
  await assert.rejects(sealedFetch("/api/x", {}, { config: null, authority: "a" }), /pinned key configuration/);
  await assert.rejects(sealedFetch("/api/x", {}, { config: "01", authority: "" }), /authority/);
});

test("an X-Wing (post-quantum) seal round-trips and is preferred", async () => {
  const xwing = await server.generateKeyPair("xwing"), x25519 = await server.generateKeyPair();
  const gateway = server.createGateway([{ keyId: 2, privateKey: xwing.privateKey, kem: "xwing" }, { keyId: 1, privateKey: x25519.privateKey }]);
  const configs = [server.keyConfig(2, xwing.publicKey, server.SUITES.xwing).toString("hex"), server.keyConfig(1, x25519.publicKey).toString("hex")];
  assert.equal(preferredConfig(["030041", ...configs]), configs[0]);
  assert.equal(parseKeyConfig(configs[0]).suite.name, "xwing");
  let suite;
  const fetchImpl = async (_url, init) => {
    const opened = await gateway.open(Buffer.from(init.body));
    suite = opened.suite;
    return new Response(opened.seal(server.encodeResponse({ status: 200, body: Buffer.from("pq") })), { status: 200 });
  };
  const response = await sealedFetch("/api/users/me", {}, { fetchImpl, config: preferredConfig(configs), authority: "app.example" });
  assert.equal(suite, "xwing");
  assert.equal(await response.text(), "pq");
});

// Thumbprint's sealing rules, expressed as routes.
const cfg = "01";
const thumbprint = [
  originRoute({ base: "https://attest.thumbprint.us:8443", config: cfg, endpoint: "/api/enclave/ohttp" }),
  hostRoute({ hosts: ["admin.thumbprint.us"], config: cfg }),
  serverRoute({ hosts: ["vote.thumbprint.us", "thumbprint.us", "civicledger.tech"], exclude: ["/api/me/bill-views", "/api/notifications", "/api/enclave/ohttp"], config: cfg, authority: "vote.thumbprint.us" }),
];
const kind = (url, headers = {}, origin = "https://vote.thumbprint.us") => {
  const route = routeFor(thumbprint, url, headers, origin);
  return route === thumbprint[0] ? "enclave" : route === thumbprint[1] ? "relay" : route === thumbprint[2] ? "server" : "plain";
};

test("what's sealed: the server's /api calls, the relay, the enclave; not edge calls or other hosts", () => {
  assert.equal(kind("/api/users/me"), "server");
  assert.equal(kind("/api/users/me", {}, "https://civicledger.tech"), "server");
  assert.equal(kind("https://vote.thumbprint.us/api/bills/1", {}, "https://thumbprint.us"), "server");
  assert.equal(kind("/api/users/me", {}, "http://localhost:5199"), "server", "development seals through the proxy too");
  assert.equal(kind("/api/me/bill-views?limit=5"), "plain", "the history Worker");
  assert.equal(kind("/api/notifications"), "plain");
  assert.equal(kind("/api/anything", { Authorization: "Edge abc" }), "plain");
  assert.equal(kind("/brand/logo.png"), "plain");
  assert.equal(kind("https://example.com/api/x"), "plain");
  assert.equal(kind("https://admin.thumbprint.us/dispatch"), "relay");
  assert.equal(kind("https://attest.thumbprint.us:8443/attest"), "enclave");
  assert.equal(kind("https://attest.thumbprint.us/attest"), "plain", "another port is another origin");
  assert.equal(kind("/api/enclave/ohttp"), "plain", "the relay carries ciphertext already");
});

test("a route without a key seals nothing", () => {
  assert.equal(routeFor([serverRoute({ hosts: ["a.example"], config: null })], "/api/x", {}, "https://a.example"), null);
});

test("a request with no body is sealed and sent, not refused", async () => {
  const sent = [];
  const pair = await server.generateKeyPair();
  const config = server.keyConfig(1, pair.publicKey).toString("hex");
  const win = {
    location: { origin: "https://app.example" },
    fetch: async (url, init) => { sent.push({ url, init }); return new Response(new Uint8Array(0), { status: 500 }); },
  };
  installSealedFetch({ routes: [serverRoute({ hosts: ["app.example"], config, authority: "app.example" })] }, win);
  const outcome = await win.fetch("/api/bills?limit=1").then(() => null, (error) => error);
  assert.notEqual(outcome?.message, "This request can't be sent sealed.");
  assert.equal(sent.length, 1);
  assert.equal(sent[0].url, "/ohttp");
  assert.equal(sent[0].init.headers["Content-Type"], "message/ohttp-req");
  await win.fetch("/static/x.js");
  assert.equal(sent[1].url, "/static/x.js", "unrouted requests go out plain");
});

test("the gateway serves only the routes it is given", async () => {
  const proof = "p";
  const route = server.firstRoute([
    server.localRoute({ hosts: ["app.example"], port: 8080, pick: (path) => (path.startsWith("/api/analytics/") ? 3000 : 8080) }),
    server.relayRoute({ host: "relay.example", upstream: "10.0.0.5:8080", locationProof: proof }),
  ]);
  assert.deepEqual(route({ authority: "app.example", path: "/api/x" }, {}), { host: "127.0.0.1", port: 8080, headers: {} });
  assert.equal(route({ authority: "APP.example", path: "/api/analytics/y" }, {}).port, 3000);
  assert.deepEqual(route({ authority: "relay.example", path: "/ballots" }, { ip: "1.2.3.4", country: "US" }).headers, {}, "not through Cloudflare: no country");
  assert.deepEqual(route({ authority: "relay.example", path: "/ballots" }, { ip: "104.16.0.1", country: "US" }).headers, { "x-shyware-country": "US", "x-shyware-location-proof": proof });
  assert.equal(route({ authority: "other.example", path: "/" }, {}), null);
  assert.throws(() => server.installOhttpGateway({ post() {} }, { keys: [{ keyId: 1 }] }), /route/);
});

test("mountEnclaveRelay forwards ciphertext to the enclave's /ohttp and back", async () => {
  const { mountEnclaveRelay } = require("../adapters/server/ohttpGateway.cjs");
  const routes = {};
  const app = { post: (path, ...handlers) => { routes[path] = handlers.at(-1); } };
  const express = { raw: () => (_q, _s, next) => next() };
  const seen = [];
  const fetchImpl = async (url, init) => { seen.push({ url, body: init.body }); return new Response(Buffer.from("sealed-reply"), { status: 200, headers: { "content-type": "message/ohttp-res" } }); };
  assert.throws(() => mountEnclaveRelay(app, { enclaveBase: "http://enclave", express }), /https/);
  mountEnclaveRelay(app, { enclaveBase: "https://enclave.example:8443/", express, limiter: (_q, _s, n) => n(), fetchImpl });
  const reply = () => { const r = { headers: {}, set(k, v) { r.headers[k] = v; return r; }, status(c) { r.code = c; return r; }, type(t) { r.ctype = t; return r; }, send(b) { r.body = b; return r; } }; return r; };
  const short = reply(); await routes["/api/enclave/ohttp"]({ body: Buffer.alloc(10) }, short);
  assert.equal(short.code, 400);
  assert.equal(seen.length, 0);
  const ok = reply(); const body = Buffer.alloc(80, 7);
  await routes["/api/enclave/ohttp"]({ body }, ok);
  assert.equal(seen[0].url, "https://enclave.example:8443/ohttp");
  assert.deepEqual(seen[0].body, body);
  assert.equal(ok.code, 200);
  assert.equal(ok.ctype, "message/ohttp-res");
  assert.equal(String(ok.body), "sealed-reply");
  assert.equal(ok.headers["Cache-Control"], "no-store");
});
