'use strict';

// Oblivious HTTP (RFC 9458) gateway with Binary HTTP (RFC 9292) messages.
//
// Cloudflare is the only way in to this server and terminates TLS, so it
// can read every request. The app therefore seals each request (method,
// path, headers, body) to this server's HPKE key, which it pins, and posts
// the sealed bytes to /ohttp; Cloudflare relays ciphertext. The gateway
// opens the request, serves it through the ordinary routes, and seals the
// response with a key only that request's sender can derive.
//
// Suites, by the KEM a key names (several keys may be live at once):
//   X-Wing (MLKEM768-X25519, 0x647a), HKDF-SHA256, AES-256-GCM: post-quantum,
//     so a recording of today's traffic stays sealed against a future quantum
//     computer as long as either ML-KEM-768 or X25519 holds.
//   DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM: classical.
// Clients seal to the first pinned configuration they support.
//
// This is Thumbprint's gateway (Consumers/POP-U-LIST/node/ohttp.cjs) with its
// host table taken out: a consumer passes `route`, which names the upstream
// for each opened request's authority. localRoute and relayRoute build the
// two kinds Thumbprint uses: this server's own routes, and a voting relay
// that receives the country Cloudflare saw with a location proof.

const crypto = require("node:crypto");
const {CipherSuite, DhkemX25519HkdfSha256, HkdfSha256, Aes128Gcm, Aes256Gcm} = require("@hpke/core");
const {XWing} = require("@hpke/hybridkem-x-wing");

const KDF_HKDF_SHA256 = 0x0001;
const NN = 12, TAG = 16;
const SUITES = {
  xwing: {name: "xwing", kem: 0x647a, kdf: KDF_HKDF_SHA256, aead: 0x0002, nk: 32, cipher: "aes-256-gcm", encSize: 1120, publicKeySize: 1216,
    hpke: new CipherSuite({kem: new XWing(), kdf: new HkdfSha256(), aead: new Aes256Gcm()})},
  x25519: {name: "x25519", kem: 0x0020, kdf: KDF_HKDF_SHA256, aead: 0x0001, nk: 16, cipher: "aes-128-gcm", encSize: 32, publicKeySize: 32,
    hpke: new CipherSuite({kem: new DhkemX25519HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes128Gcm()})},
};
const suiteForKem = (kem) => Object.values(SUITES).find((suite) => suite.kem === kem);
const REQUEST_LABEL = "message/bhttp request";
const RESPONSE_LABEL = "message/bhttp response";

// ── QUIC variable-length integers (RFC 9000 §16) ───────────────────────────

function writeVarint(value) {
  if (value < 0x40) return Buffer.from([value]);
  if (value < 0x4000) return Buffer.from([0x40 | (value >> 8), value & 0xff]);
  if (value < 0x40000000) { const b = Buffer.alloc(4); b.writeUInt32BE(value + 0x80000000); return b; }
  const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(value) | 0xc000000000000000n); return b;
}

function reader(buf) {
  let at = 0;
  const need = (n) => { if (at + n > buf.length) throw new Error("truncated message"); };
  const varint = () => {
    need(1);
    const length = 1 << (buf[at] >> 6);
    need(length);
    let value = BigInt(buf[at] & 0x3f);
    for (let i = 1; i < length; i++) value = (value << 8n) | BigInt(buf[at + i]);
    at += length;
    if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error("integer too large");
    return Number(value);
  };
  const bytes = () => { const n = varint(); need(n); const out = buf.subarray(at, at + n); at += n; return out; };
  return {varint, bytes, rest: () => buf.subarray(at), get done() { return at >= buf.length; }};
}

const withLength = (data) => Buffer.concat([writeVarint(data.length), data]);

// ── Binary HTTP, known-length form (RFC 9292) ──────────────────────────────

function encodeFields(fields) {
  return withLength(Buffer.concat(fields.flatMap(([name, value]) =>
    [withLength(Buffer.from(String(name).toLowerCase())), withLength(Buffer.from(String(value)))])));
}

function decodeFields(section) {
  const r = reader(section), fields = [];
  while (!r.done) fields.push([r.bytes().toString(), r.bytes().toString()]);
  return fields;
}

function decodeRequest(buf) {
  const r = reader(buf);
  if (r.varint() !== 0) throw new Error("not a known-length request");
  const method = r.bytes().toString(), scheme = r.bytes().toString(), authority = r.bytes().toString(), path = r.bytes().toString();
  // RFC 9292 §3.8: a message may end early; missing sections are empty.
  const headers = r.done ? [] : decodeFields(r.bytes());
  const body = r.done ? Buffer.alloc(0) : Buffer.from(r.bytes());
  return {method, scheme, authority, path, headers, body};
}

function encodeRequest({method, scheme = "https", authority = "", path, headers = [], body = Buffer.alloc(0)}) {
  return Buffer.concat([writeVarint(0), withLength(Buffer.from(method)), withLength(Buffer.from(scheme)),
    withLength(Buffer.from(authority)), withLength(Buffer.from(path)), encodeFields(headers), withLength(Buffer.from(body)), writeVarint(0)]);
}

function encodeResponse({status, headers = [], body = Buffer.alloc(0)}) {
  return Buffer.concat([writeVarint(1), writeVarint(status), encodeFields(headers), withLength(Buffer.from(body)), writeVarint(0)]);
}

function decodeResponse(buf) {
  const r = reader(buf);
  if (r.varint() !== 1) throw new Error("not a known-length response");
  let status = r.varint();
  while (status >= 100 && status < 200) { r.bytes(); status = r.varint(); }   // informational responses
  const headers = r.done ? [] : decodeFields(r.bytes());
  const body = r.done ? Buffer.alloc(0) : Buffer.from(r.bytes());
  return {status, headers, body};
}

// ── Oblivious HTTP ─────────────────────────────────────────────────────────

const header = (keyId, suite) => {
  const h = Buffer.alloc(7); h[0] = keyId; h.writeUInt16BE(suite.kem, 1); h.writeUInt16BE(suite.kdf, 3); h.writeUInt16BE(suite.aead, 5); return h;
};
const infoFor = (keyId, suite) => Buffer.concat([Buffer.from(REQUEST_LABEL), Buffer.from([0]), header(keyId, suite)]);
const hkdfExtract = (salt, ikm) => crypto.createHmac("sha256", salt).update(ikm).digest();
function expand(prk, info, length) {
  // HKDF-Expand (RFC 5869) for lengths up to one block, which is all OHTTP needs.
  return crypto.createHmac("sha256", prk).update(Buffer.concat([Buffer.from(info), Buffer.from([1])])).digest().subarray(0, length);
}
function responseKeys(suite, secret, enc, responseNonce) {
  const prk = hkdfExtract(Buffer.concat([enc, responseNonce]), secret);
  return {key: expand(prk, "key", suite.nk), iv: expand(prk, "nonce", NN)};
}

/** The key configuration clients pin: key ID, KEM, public key, then the one KDF/AEAD pair. */
function keyConfig(keyId, publicKey, suite = SUITES.x25519) {
  const pk = Buffer.from(publicKey);
  if (pk.length !== suite.publicKeySize) throw new Error("public key does not fit the suite");
  const c = Buffer.alloc(3 + pk.length + 6);
  c[0] = keyId; c.writeUInt16BE(suite.kem, 1); pk.copy(c, 3);
  c.writeUInt16BE(4, 3 + pk.length); c.writeUInt16BE(suite.kdf, 5 + pk.length); c.writeUInt16BE(suite.aead, 7 + pk.length);
  return c;
}

/** {keyId, suite, publicKey} of a key configuration this code speaks; throws otherwise. */
function parseKeyConfig(config) {
  const c = Buffer.from(config);
  if (c.length < 3) throw new Error("bad key configuration");
  const suite = suiteForKem(c.readUInt16BE(1));
  if (!suite || c.length < 3 + suite.publicKeySize + 2) throw new Error("unsupported key configuration");
  const at = 3 + suite.publicKeySize, listLength = c.readUInt16BE(at);
  if (listLength % 4 || c.length !== at + 2 + listLength) throw new Error("bad key configuration");
  let supported = false;
  for (let i = at + 2; i < c.length; i += 4) supported ||= c.readUInt16BE(i) === suite.kdf && c.readUInt16BE(i + 2) === suite.aead;
  if (!supported) throw new Error("unsupported key configuration");
  return {keyId: c[0], suite, publicKey: c.subarray(3, at)};
}

/** The first of `configs` (Buffers, most preferred first) this code can seal to, or null. */
function preferredConfig(configs) {
  return configs.find((config) => { try { parseKeyConfig(config); return true; } catch { return false; } }) || null;
}

/** A key pair for `kem` ("x25519" or "xwing"): {privateKey, publicKey} as Buffers (an X-Wing private key is its 32-byte seed). */
async function generateKeyPair(kem = "x25519") {
  const suite = SUITES[kem];
  if (!suite) throw new Error(`unknown KEM ${kem}`);
  const pair = await suite.hpke.kem.generateKeyPair();
  return {privateKey: Buffer.from(await suite.hpke.kem.serializePrivateKey(pair.privateKey)),
    publicKey: Buffer.from(await suite.hpke.kem.serializePublicKey(pair.publicKey))};
}

/**
 * keys: [{keyId, privateKey, kem = "x25519"}] (several during a rotation). open() returns the
 * Binary HTTP request and seal(response bytes) for its answer.
 */
function createGateway(keys, {nonce = (length) => crypto.randomBytes(length)} = {}) {
  const byId = new Map();
  for (const {keyId, privateKey, kem = "x25519"} of keys) {
    const suite = SUITES[kem];
    if (!suite) throw new Error(`unknown KEM ${kem}`);
    byId.set(keyId, {suite, privateKey: suite.hpke.kem.deserializePrivateKey(privateKey)});
  }
  return {
    async open(encapsulated) {
      const buf = Buffer.from(encapsulated);
      if (buf.length < 7) throw new Error("request too short");
      const keyId = buf[0], key = byId.get(keyId);
      if (!key) throw new Error("unknown key");
      const {suite} = key;
      if (buf.readUInt16BE(1) !== suite.kem || buf.readUInt16BE(3) !== suite.kdf || buf.readUInt16BE(5) !== suite.aead) throw new Error("unsupported suite");
      if (buf.length < 7 + suite.encSize + TAG) throw new Error("request too short");
      const enc = buf.subarray(7, 7 + suite.encSize), ciphertext = buf.subarray(7 + suite.encSize);
      const context = await suite.hpke.createRecipientContext({recipientKey: await key.privateKey, enc, info: infoFor(keyId, suite)});
      const request = Buffer.from(await context.open(ciphertext));
      const secret = Buffer.from(await context.export(Buffer.from(RESPONSE_LABEL), suite.nk));
      return {
        request,
        suite: suite.name,
        seal(response) {
          const responseNonce = nonce(Math.max(NN, suite.nk));
          const {key: aeadKey, iv} = responseKeys(suite, secret, enc, responseNonce);
          const cipher = crypto.createCipheriv(suite.cipher, aeadKey, iv);
          return Buffer.concat([responseNonce, cipher.update(response), cipher.final(), cipher.getAuthTag()]);
        }
      };
    }
  };
}

/** The client's side (enclaveFetch, tests, tools): seal a request, open its response. */
async function encapsulate(config, request) {
  const {keyId, suite, publicKey: raw} = parseKeyConfig(config);
  const publicKey = await suite.hpke.kem.deserializePublicKey(raw);
  const context = await suite.hpke.createSenderContext({recipientPublicKey: publicKey, info: infoFor(keyId, suite)});
  const enc = Buffer.from(context.enc);
  const sealed = Buffer.concat([header(keyId, suite), enc, Buffer.from(await context.seal(request))]);
  const secret = Buffer.from(await context.export(Buffer.from(RESPONSE_LABEL), suite.nk));
  const nonceLength = Math.max(NN, suite.nk);
  return {
    sealed,
    open(response) {
      const responseNonce = response.subarray(0, nonceLength), body = response.subarray(nonceLength);
      const {key, iv} = responseKeys(suite, secret, enc, responseNonce);
      const decipher = crypto.createDecipheriv(suite.cipher, key, iv);
      decipher.setAuthTag(body.subarray(body.length - TAG));
      return Buffer.concat([decipher.update(body.subarray(0, body.length - TAG)), decipher.final()]);
    }
  };
}

// ── The route ──────────────────────────────────────────────────────────────

const HOP_BY_HOP = new Set(["connection", "keep-alive", "transfer-encoding", "upgrade", "te", "trailer", "proxy-authorization",
  "proxy-connection", "content-length", "host", "x-forwarded-for", "x-forwarded-proto", "x-ohttp"]);

// Cloudflare's published ranges: a relay gets the country Cloudflare saw only
// when the outer request really came through Cloudflare.
const CLOUDFLARE_RANGES = ["173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
  "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14",
  "172.64.0.0/13", "131.0.72.0/22", "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
  "2a06:98c0::/29", "2c0f:f248::/32"];
const cloudflare = (() => {
  const list = new (require("node:net").BlockList)();
  for (const range of CLOUDFLARE_RANGES) {
    const [address, prefix] = range.split("/");
    list.addSubnet(address, Number(prefix), address.includes(":") ? "ipv6" : "ipv4");
  }
  return (ip) => { try { return list.check(String(ip || "").replace(/^::ffff:/, ""), String(ip).includes(":") && !String(ip).startsWith("::ffff:") ? "ipv6" : "ipv4"); } catch { return false; } };
})();

/**
 * A route to this server's own routes on `port` for the given hosts.
 * `pick(path)` may return another local port (Thumbprint's analytics service).
 */
function localRoute({hosts, port, pick = () => port}) {
  const names = new Set(hosts.map((h) => String(h).toLowerCase()));
  return (inner) => names.has(String(inner.authority || "").toLowerCase()) ? {host: "127.0.0.1", port: pick(inner.path), headers: {}} : null;
}

/**
 * A route to a voting relay (host:port) for `host`. The relay assesses hostile
 * networks from the country Cloudflare saw and a proof that the request came
 * through Cloudflare; both pass on only when the outer request did.
 */
function relayRoute({host, upstream, locationProof}) {
  const name = String(host).toLowerCase();
  const [upstreamHost, upstreamPort] = String(upstream).split(":");
  return (inner, outer) => {
    if (String(inner.authority || "").toLowerCase() !== name) return null;
    const viaCloudflare = cloudflare(outer.ip) && outer.country && locationProof;
    return {host: upstreamHost, port: Number(upstreamPort), headers: viaCloudflare
      ? {"x-shyware-country": outer.country, "x-shyware-location-proof": locationProof} : {}};
  };
}

/** The first of `routes` that names an upstream for the request, or null. */
const firstRoute = (routes) => (inner, outer) => {
  for (const r of routes) { const target = r(inner, outer); if (target) return target; }
  return null;
};

/** Replays an opened request to its upstream. */
function replay({upstream = "127.0.0.1", port, method, path, headers, body, clientIp, host, scheme = "https", extraHeaders = {}}) {
  const http = require("node:http");
  return new Promise((resolve, reject) => {
    const outgoing = {};
    for (const [name, value] of headers) if (!HOP_BY_HOP.has(name)) outgoing[name] = value;
    outgoing.host = host;
    outgoing["x-forwarded-for"] = clientIp;   // the same client IP the routes see without OHTTP (trust proxy 1)
    outgoing["x-ohttp"] = "1";
    outgoing["x-forwarded-proto"] = scheme === "https" ? "https" : "http";   // as Caddy sets it; the server redirects plain HTTP
    for (const name of ["x-shyware-country", "x-shyware-location-proof"]) delete outgoing[name];   // never from the client
    Object.assign(outgoing, extraHeaders);
    if (body.length) outgoing["content-length"] = String(body.length);
    const request = http.request({host: upstream, port, method, path, headers: outgoing}, (response) => {
      const chunks = [];
      response.on("data", (chunk) => chunks.push(chunk));
      response.on("end", () => resolve({status: response.statusCode,
        headers: Object.entries(response.headers).filter(([name]) => !HOP_BY_HOP.has(name) && name !== "set-cookie")
          .flatMap(([name, value]) => (Array.isArray(value) ? value : [value]).map((v) => [name, v])),
        body: Buffer.concat(chunks)}));
      response.on("error", reject);
    });
    request.setTimeout(60000, () => request.destroy(new Error("inner request timed out")));
    request.on("error", reject);
    request.end(body);
  });
}

/**
 * POST /ohttp: opens a sealed request, serves it through the app's routes,
 * and seals the response. keys: [{keyId, privateKey, kem}].
 */
function installOhttpGateway(app, {keys, express, limiter, route, log = (m) => console.warn(m)}) {
  if (typeof route !== "function") throw new Error("installOhttpGateway needs route(inner, outer)");
  if (!keys?.length) { log("Oblivious HTTP off: OHTTP_KEYS is not configured"); return null; }
  const gateway = createGateway(keys);
  app.post("/ohttp", limiter, express.raw({type: "message/ohttp-req", limit: "20mb"}), async (req, res) => {
    res.set("Cache-Control", "no-store");
    let opened, inner;
    try {
      opened = await gateway.open(req.body);
      inner = decodeRequest(opened.request);
    } catch { return res.status(400).type("text/plain").send("Bad encapsulated request"); }
    const seal = (response) => res.status(200).type("message/ohttp-res").send(opened.seal(encodeResponse(response)));
    if (!inner.path.startsWith("/") || inner.path.startsWith("/ohttp")) return seal({status: 400, body: Buffer.from("Bad path")});
    const target = route(inner, {ip: req.ip, country: req.get("cf-ipcountry")});
    if (!target) return seal({status: 421, body: Buffer.from("Unknown host")});
    try {
      seal(await replay({upstream: target.host, port: target.port, method: inner.method, path: inner.path, headers: inner.headers,
        body: inner.body, clientIp: req.ip, host: inner.authority, scheme: inner.scheme, extraHeaders: target.headers}));
    } catch (error) {
      log(`oblivious request failed: ${error.message}`);
      seal({status: 502, body: Buffer.from("Gateway error")});
    }
  });
  return gateway;
}

/**
 * POST <path>: relays a request the browser sealed to the IDV enclave's own
 * key (identity.attestation_service_ohttp_key_configs_hex) to the enclave's
 * /ohttp, as Thumbprint's server does. Browsers can't reach the enclave across
 * origins; this server forwards ciphertext only and can't read either way.
 * enclaveBase: identity.attestation_service_base_url.
 */
function mountEnclaveRelay(app, {enclaveBase, express, limiter, path = "/api/enclave/ohttp", fetchImpl = globalThis.fetch, log = (m) => console.warn(m)}) {
  if (!/^https:\/\//.test(enclaveBase || "")) throw new Error("mountEnclaveRelay needs an https enclaveBase");
  const target = enclaveBase.replace(/\/$/, "") + "/ohttp";
  app.post(path, limiter, express.raw({type: "message/ohttp-req", limit: "64kb"}), async (req, res) => {
    res.set("Cache-Control", "no-store");
    if (!Buffer.isBuffer(req.body) || req.body.length < 7 + 32 + 16) return res.status(400).type("text/plain").send("Bad encapsulated request");
    try {
      const relayed = await fetchImpl(target, {method: "POST", headers: {"Content-Type": "message/ohttp-req"}, body: req.body, signal: AbortSignal.timeout(30000)});
      res.status(relayed.status).type(relayed.headers.get("content-type") || "message/ohttp-res").send(Buffer.from(await relayed.arrayBuffer()));
    } catch (error) {
      log(`enclave relay failed: ${error.message}`);
      res.status(502).type("text/plain").send("The verification service is unreachable");
    }
  });
}

/**
 * OHTTP_KEYS: JSON [{"keyId": 1, "privateKey": "<base64 32-byte secret>", "kem": "x25519" | "xwing"}];
 * kem defaults to x25519 (an X-Wing private key is its 32-byte seed).
 */
function keysFromEnv(value = process.env.OHTTP_KEYS) {
  if (!value) return [];
  const keys = JSON.parse(value).map(({keyId, privateKey, kem = "x25519"}) => {
    const key = Buffer.from(privateKey, "base64");
    if (!Number.isInteger(keyId) || keyId < 0 || keyId > 255 || key.length !== 32 || !SUITES[kem]) throw new Error("invalid OHTTP_KEYS");
    return {keyId, privateKey: key, kem};
  });
  if (new Set(keys.map((k) => k.keyId)).size !== keys.length) throw new Error("invalid OHTTP_KEYS: duplicate key ID");
  return keys;
}

module.exports = {installOhttpGateway, mountEnclaveRelay, keysFromEnv, replay, localRoute, relayRoute, firstRoute, cloudflare, writeVarint, encodeRequest, decodeRequest, encodeResponse, decodeResponse, keyConfig, generateKeyPair,
  createGateway, encapsulate, parseKeyConfig, preferredConfig, SUITES};
