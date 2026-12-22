// Oblivious HTTP (RFC 9458) with Binary HTTP (RFC 9292), the browser's side:
// Thumbprint's web sealer (Consumers/POP-U-LIST/webapp/src/services/ohttp.js),
// as the iOS app seals its calls (sdk-ios ObliviousHTTP.swift), with the keys
// and host left to the caller. The server half is adapters/server/ohttpGateway.cjs.
//
// Cloudflare is the server's only ingress and terminates TLS, so it can read
// whatever a browser sends the server: sign-in tokens, which bills you open,
// what you bookmark. Each request (method, path, headers, body) is sealed to
// the server's HPKE key, which the app pins, and posted to /ohttp; Cloudflare relays
// ciphertext. The response comes back sealed with a key only this request can
// derive.
//
// Suites, by the KEM a key configuration names:
//   X-Wing (MLKEM768-X25519, 0x647a), HKDF-SHA256, AES-256-GCM: post-quantum,
//     so a recording of today's traffic stays sealed against a future quantum
//     computer as long as either ML-KEM-768 or X25519 holds.
//   DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM: classical.
// Requests are sealed to the first pinned configuration this code supports.
// @hpke loads on first use, so this module (and every SDK entry point) loads
// without it installed.
let hpkeModules;
const hpke = () => (hpkeModules ??= Promise.all([import("@hpke/core"), import("@hpke/hybridkem-x-wing")]));

const KDF = 0x0001, NN = 12;
const SUITES = [
  { name: "xwing", kem: 0x647a, aead: 0x0002, nk: 32, encSize: 1120, publicKeySize: 1216,
    hpke: async () => { const [{ CipherSuite, HkdfSha256, Aes256Gcm }, { XWing }] = await hpke(); return new CipherSuite({ kem: new XWing(), kdf: new HkdfSha256(), aead: new Aes256Gcm() }); } },
  { name: "x25519", kem: 0x0020, aead: 0x0001, nk: 16, encSize: 32, publicKeySize: 32,
    hpke: async () => { const [{ CipherSuite, DhkemX25519HkdfSha256, HkdfSha256, Aes128Gcm }] = await hpke(); return new CipherSuite({ kem: new DhkemX25519HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes128Gcm() }); } },
];
const ciphers = new Map();
const cipherSuite = (suite) => {
  if (!ciphers.has(suite.name)) ciphers.set(suite.name, suite.hpke());
  return ciphers.get(suite.name);
};
const text = new TextEncoder();
const fromHex = (hex) => Uint8Array.from(hex.match(/../g), (b) => parseInt(b, 16));
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
};

// ── QUIC variable-length integers and Binary HTTP ─────────────────────────

export function writeVarint(value) {
  if (value < 0x40) return Uint8Array.of(value);
  if (value < 0x4000) return Uint8Array.of(0x40 | (value >> 8), value & 0xff);
  if (value < 0x40000000) {
    const v = value + 0x80000000;
    return Uint8Array.of(v >>> 24, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff);
  }
  throw new Error("message too large");
}

const withLength = (bytes) => concat(writeVarint(bytes.length), bytes);

function encodeFields(fields) {
  return withLength(concat(...fields.flatMap(([name, value]) =>
    [withLength(text.encode(String(name).toLowerCase())), withLength(text.encode(String(value)))])));
}

/** A known-length Binary HTTP request. */
export function encodeRequest({ method, scheme = "https", authority, path, headers = [], body = new Uint8Array() }) {
  return concat(writeVarint(0), withLength(text.encode(method)), withLength(text.encode(scheme)),
    withLength(text.encode(authority)), withLength(text.encode(path)), encodeFields(headers), withLength(body), writeVarint(0));
}

function reader(buf) {
  let at = 0;
  const need = (n) => { if (at + n > buf.length) throw new Error("truncated message"); };
  const varint = () => {
    need(1);
    const length = 1 << (buf[at] >> 6);
    need(length);
    let value = buf[at] & 0x3f;
    for (let i = 1; i < length; i++) value = value * 256 + buf[at + i];
    at += length;
    return value;
  };
  const bytes = () => { const n = varint(); need(n); const out = buf.subarray(at, at + n); at += n; return out; };
  return { varint, bytes, get done() { return at >= buf.length; } };
}

/** {status, headers: [[name, value]], body} from a known-length Binary HTTP response. */
export function decodeResponse(buf) {
  const r = reader(buf);
  if (r.varint() !== 1) throw new Error("not a known-length response");
  let status = r.varint();
  while (status >= 100 && status < 200) { r.bytes(); status = r.varint(); }
  const headers = [];
  if (!r.done) {
    const fields = reader(r.bytes());
    const decoder = new TextDecoder();
    while (!fields.done) headers.push([decoder.decode(fields.bytes()), decoder.decode(fields.bytes())]);
  }
  const body = r.done ? new Uint8Array() : r.bytes().slice();
  return { status, headers, body };
}

// ── Oblivious HTTP ────────────────────────────────────────────────────────

const header = (keyId, suite) => Uint8Array.of(keyId, suite.kem >> 8, suite.kem & 0xff, KDF >> 8, KDF & 0xff, suite.aead >> 8, suite.aead & 0xff);
const infoFor = (keyId, suite) => concat(text.encode("message/bhttp request"), Uint8Array.of(0), header(keyId, suite));

/** {keyId, suite, publicKey} of a key configuration this code speaks, or null. */
export function parseKeyConfig(configHex) {
  const config = typeof configHex === "string" ? fromHex(configHex) : configHex;
  if (config.length < 3) return null;
  const suite = SUITES.find((s) => s.kem === ((config[1] << 8) | config[2]));
  if (!suite) return null;
  const at = 3 + suite.publicKeySize;
  if (config.length < at + 2) return null;
  const listLength = (config[at] << 8) | config[at + 1];
  if (listLength % 4 || config.length !== at + 2 + listLength) return null;
  let supported = false;
  for (let i = at + 2; i < config.length; i += 4) {
    supported ||= ((config[i] << 8) | config[i + 1]) === KDF && ((config[i + 2] << 8) | config[i + 3]) === suite.aead;
  }
  return supported ? { keyId: config[0], suite, publicKey: config.slice(3, at) } : null;
}

/** The first of `configs` (hex, most preferred first) this code can seal to, or null. */
export function preferredConfig(configs) {
  return (configs || []).find((config) => parseKeyConfig(config)) ?? null;
}

async function hmac(key, data) {
  const k = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, data));
}
// HKDF-Expand for one block, all OHTTP needs.
const expand = async (prk, info, length) => (await hmac(prk, concat(text.encode(info), Uint8Array.of(1)))).slice(0, length);

/** Seals `request` to the key configuration; open(response) reads the answer. */
export async function encapsulate(configHex, request) {
  const parsed = parseKeyConfig(configHex);
  if (!parsed) throw new Error("Unsupported Oblivious HTTP key configuration.");
  const { keyId, suite, publicKey: raw } = parsed;
  const hpke = await cipherSuite(suite);
  const publicKey = await hpke.kem.deserializePublicKey(raw.buffer);
  const context = await hpke.createSenderContext({ recipientPublicKey: publicKey, info: infoFor(keyId, suite).buffer });
  const enc = new Uint8Array(context.enc);
  const sealed = concat(header(keyId, suite), enc, new Uint8Array(await context.seal(request.buffer.slice(request.byteOffset, request.byteOffset + request.byteLength))));
  const secret = new Uint8Array(await context.export(text.encode("message/bhttp response").buffer, suite.nk));
  return {
    sealed,
    async open(response) {
      const nonceLength = Math.max(NN, suite.nk);
      const responseNonce = response.slice(0, nonceLength);
      const prk = await hmac(concat(enc, responseNonce), secret);
      const key = await crypto.subtle.importKey("raw", await expand(prk, "key", suite.nk), "AES-GCM", false, ["decrypt"]);
      const iv = await expand(prk, "nonce", NN);
      return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, response.slice(nonceLength)));
    },
  };
}

/**
 * fetch(), sealed: the request goes to `${gateway}/ohttp` as ciphertext and
 * comes back as an ordinary Response. No fallback to plain requests.
 * `config` is the pinned key configuration (hex) to seal to (preferredConfig
 * picks it from a pinned list); `authority` is the host the request names.
 */
export async function sealedFetch(path, { method = "GET", headers = {}, body } = {},
  { gateway = "", fetchImpl = fetch, config, authority, endpoint = `${gateway}/ohttp` } = {}) {
  if (!config || !authority) throw new Error("sealedFetch needs the pinned key configuration and the authority.");
  const bodyBytes = body == null ? new Uint8Array() : typeof body === "string" ? text.encode(body) : new Uint8Array(body);
  const inner = encodeRequest({
    method: method.toUpperCase(),
    authority,
    path,
    headers: Object.entries(headers),
    body: bodyBytes,
  });
  const { sealed, open } = await encapsulate(config, inner);
  const outer = await fetchImpl(endpoint, {
    method: "POST",
    headers: { "Content-Type": "message/ohttp-req" },
    body: sealed,
    cache: "no-store",
  });
  if (!outer.ok) throw new Error(`Sealed request failed (${outer.status}).`);
  const answer = decodeResponse(await open(new Uint8Array(await outer.arrayBuffer())));
  return new Response(answer.status === 204 || answer.status === 304 ? null : answer.body, {
    status: answer.status,
    headers: answer.headers.filter(([name]) => !/^(content-length|transfer-encoding|connection)$/i.test(name)),
  });
}
