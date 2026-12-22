// A browser borrowing the verification of the phone that approves it.
//
// A browser approved by the person's attested phone (relay web_session.go)
// needs no identity scan of its own: the phone asks the IDV enclave for a
// credential under its own verification that ends with the approval
// (POST /device-secret/delegate) and seals it to a key only this browser
// holds. The relay carries the sealed credential and can't open it. With it
// the browser attests its own ballot keys (attestWithEnclave), whose private
// halves never leave it.
//
// Wire format (identical in the iOS and Android SDKs):
//   browser_key  base64url(uncompressed P-256 point, 65 bytes), no padding
//   credential   base64url(ephemeral P-256 point (65) || nonce (12) || AES-256-GCM ciphertext+tag)
//   key          HKDF-SHA256(ECDH x-coordinate, salt = session id, info = "shyware-web-delegation-v1", 32 bytes)
//   aad          the session id (UTF-8)
//   plaintext    {"device_id","expires_at","identity_key_hex","secret_hex"} (sorted keys, no whitespace)
//
// v2, post-quantum (identical in the iOS and Android SDKs): a recording of the
// relay's traffic stays sealed against a future quantum computer.
//   browser key  an X-Wing (MLKEM768-X25519) key pair; the public key (1216
//                bytes, base64url) goes to the relay with the session
//                (browser_key_xwing), its SHA-256 (base64url, 43 chars) in the QR
//                code, so the phone accepts only the key on the browser's screen
//   credential   base64url(0x02 || HPKE enc (1120) || ciphertext+tag), HPKE base
//                mode, X-Wing / HKDF-SHA256 / AES-256-GCM,
//                info = "shyware-web-delegation-v2", aad = the session id
//   plaintext    as v1
// The v2 private key is a JS value, not a non-extractable CryptoKey: browsers
// have no native X-Wing yet.

export const DELEGATION_INFO = "shyware-web-delegation-v1";
export const DELEGATION_INFO_V2 = "shyware-web-delegation-v2";
const XWING_PUBLIC_KEY_SIZE = 1216, XWING_ENC_SIZE = 1120;

let v2SuitePromise = null;
/** HPKE X-Wing / HKDF-SHA256 / AES-256-GCM, loaded only when a v2 delegation is made or opened. */
function v2Suite() {
  v2SuitePromise ??= Promise.all([import("@hpke/core"), import("@hpke/hybridkem-x-wing")]).then(([core, xwing]) =>
    new core.CipherSuite({ kem: new xwing.XWing(), kdf: new core.HkdfSha256(), aead: new core.Aes256Gcm() }));
  return v2SuitePromise;
}

/** base64url(SHA-256(raw public key)): what the QR code carries for a v2 browser key. */
export async function browserKeyCommitment(publicKey) {
  const raw = typeof publicKey === "string" ? fromBase64url(publicKey) : publicKey;
  return base64url(new Uint8Array(await subtle().digest("SHA-256", raw)));
}

const subtle = () => {
  if (!globalThis.crypto?.subtle) throw new Error("Web Crypto API is required to open a delegated credential.");
  return globalThis.crypto.subtle;
};
const utf8 = (text) => new TextEncoder().encode(text);

export function base64url(bytes) {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromBase64url(text) {
  const padded = text.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((text.length + 3) % 4);
  return Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
}

const P256 = { name: "ECDH", namedCurve: "P-256" };

/// This browser's key for one approval.
/// v1: { version: 1, privateKey (non-extractable CryptoKey), publicKey (browser_key, in the QR code) }.
/// { postQuantum: true }: { version: 2, privateKey, publicKey (browser_key_xwing, sent to the relay),
/// commitment (in the QR code) }.
export async function createBrowserKey({ postQuantum = false } = {}) {
  if (postQuantum) {
    const suite = await v2Suite();
    const pair = await suite.kem.generateKeyPair();
    const raw = new Uint8Array(await suite.kem.serializePublicKey(pair.publicKey));
    return { version: 2, privateKey: pair.privateKey, publicKey: base64url(raw), commitment: await browserKeyCommitment(raw) };
  }
  const pair = await subtle().generateKey(P256, false, ["deriveBits"]);
  const raw = new Uint8Array(await subtle().exportKey("raw", pair.publicKey));
  return { version: 1, privateKey: pair.privateKey, publicKey: base64url(raw) };
}

async function aesKey(privateKey, peerRaw, sessionId, usage) {
  const peer = await subtle().importKey("raw", peerRaw, P256, false, []);
  const shared = await subtle().deriveBits({ name: "ECDH", public: peer }, privateKey, 256);
  const ikm = await subtle().importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  return subtle().deriveKey({ name: "HKDF", hash: "SHA-256", salt: utf8(sessionId), info: utf8(DELEGATION_INFO) },
    ikm, { name: "AES-GCM", length: 256 }, false, [usage]);
}

const HEX64 = /^[0-9a-f]{64}$/;

/// Opens the credential the approving phone sealed to this browser's key.
/// Resolves { userId, deviceId, secretHex, identityKeyHex, expiresAt } (expiresAt in ms).
export async function openDelegatedCredential({ privateKey, sessionId, sealed, userId }) {
  const bytes = fromBase64url(sealed);
  let plain;
  if (bytes[0] === 2) {
    if (bytes.length < 1 + XWING_ENC_SIZE + 16) throw new Error("Malformed delegated credential");
    const suite = await v2Suite();
    plain = await suite.open({ recipientKey: privateKey, enc: bytes.slice(1, 1 + XWING_ENC_SIZE).buffer, info: utf8(DELEGATION_INFO_V2).buffer },
      bytes.slice(1 + XWING_ENC_SIZE).buffer, utf8(sessionId).buffer);
  } else {
    if (bytes.length < 65 + 12 + 16 || bytes[0] !== 4) throw new Error("Malformed delegated credential");
    const key = await aesKey(privateKey, bytes.subarray(0, 65), sessionId, "decrypt");
    plain = await subtle().decrypt({ name: "AES-GCM", iv: bytes.subarray(65, 77), additionalData: utf8(sessionId) }, key, bytes.subarray(77));
  }
  const c = JSON.parse(new TextDecoder().decode(plain));
  const expiresAt = Date.parse(c.expires_at);
  if (typeof c.device_id !== "string" || !HEX64.test(c.secret_hex) || !HEX64.test(c.identity_key_hex) || !Number.isFinite(expiresAt)) {
    throw new Error("Malformed delegated credential");
  }
  return { userId, deviceId: c.device_id, secretHex: c.secret_hex, identityKeyHex: c.identity_key_hex, expiresAt };
}

/// The approving side (a JS approver, and the cross-platform test vectors):
/// seals `credential` (the enclave's /device-secret/delegate response) to
/// `browserKey`. `ephemeral` ({privateKey, publicRaw}) and `nonce` are for
/// deterministic tests only.
export async function sealDelegatedCredential({ browserKey, sessionId, credential, ephemeral, nonce }) {
  // Keys in sorted order, no whitespace: the same bytes on every platform.
  const body = JSON.stringify({ device_id: credential.device_id, expires_at: credential.expires_at,
    identity_key_hex: credential.identity_key_hex, secret_hex: credential.secret_hex });
  const peer = fromBase64url(browserKey);
  if (peer.length === XWING_PUBLIC_KEY_SIZE) {
    const suite = await v2Suite();
    const recipientPublicKey = await suite.kem.deserializePublicKey(peer.buffer);
    const { enc, ct } = await suite.seal({ recipientPublicKey, info: utf8(DELEGATION_INFO_V2).buffer }, utf8(body).buffer, utf8(sessionId).buffer);
    const out = new Uint8Array(1 + enc.byteLength + ct.byteLength);
    out[0] = 2; out.set(new Uint8Array(enc), 1); out.set(new Uint8Array(ct), 1 + enc.byteLength);
    return base64url(out);
  }
  let eph = ephemeral;
  if (!eph) {
    const pair = await subtle().generateKey(P256, false, ["deriveBits"]);
    eph = { privateKey: pair.privateKey, publicRaw: new Uint8Array(await subtle().exportKey("raw", pair.publicKey)) };
  }
  const iv = nonce ?? globalThis.crypto.getRandomValues(new Uint8Array(12));
  const key = await aesKey(eph.privateKey, peer, sessionId, "encrypt");
  const ct = new Uint8Array(await subtle().encrypt({ name: "AES-GCM", iv, additionalData: utf8(sessionId) }, key, utf8(body)));
  const out = new Uint8Array(65 + 12 + ct.length);
  out.set(eph.publicRaw, 0); out.set(iv, 65); out.set(ct, 77);
  return base64url(out);
}

// ─── The QR code the browser shows, and its receipt ─────────────────────────
// The phone takes the browser's key from the screen, never from the relay:
//   shyware-approve:v1:<session id>.<code>.<browser_key>
//   shyware-approve:v2:<session id>.<code>.<commitment>   (the key itself comes
//     through the relay, and the phone checks it against the commitment)
// (session id, key and commitment are base64url, the code two digits).

const QR_PREFIX = "shyware-approve:v1:";
const QR_PREFIX_V2 = "shyware-approve:v2:";

/// The QR code for a session: v2 when `commitment` (a v2 browser key's) is given.
export function encodeApprovalQr({ sessionId, code, browserKey, commitment }) {
  return commitment ? `${QR_PREFIX_V2}${sessionId}.${code}.${commitment}` : `${QR_PREFIX}${sessionId}.${code}.${browserKey}`;
}

/// { version, sessionId, code, browserKey } from a scanned code, or null.
/// For v2, browserKey is the commitment (43 characters); a phone passes it on
/// as is, and the SDK fetches the key it names.
export function parseApprovalQr(text) {
  if (typeof text !== "string") return null;
  const version = text.startsWith(QR_PREFIX) ? 1 : text.startsWith(QR_PREFIX_V2) ? 2 : 0;
  if (!version) return null;
  const [sessionId, code, browserKey, extra] = text.slice(QR_PREFIX.length).split(".");
  const keyPattern = version === 1 ? /^[A-Za-z0-9_-]{87}$/ : /^[A-Za-z0-9_-]{43}$/;
  if (extra !== undefined || !/^[A-Za-z0-9_-]{16,64}$/.test(sessionId || "") || !/^\d{2}$/.test(code || "") || !keyPattern.test(browserKey || "")) return null;
  return { version, sessionId, code, browserKey };
}

/// The browser's proof that it opened the credential: HMAC-SHA256 keyed with
/// the credential's secret over "shyware-delegation-received-v1\n<session id>".
/// The phone, which saw that secret, checks it; the relay can't produce it.
export async function delegationReceipt(secretHex, sessionId) {
  const raw = Uint8Array.from(secretHex.match(/../g), (h) => parseInt(h, 16));
  const key = await subtle().importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = new Uint8Array(await subtle().sign("HMAC", key, utf8(`shyware-delegation-received-v1\n${sessionId}`)));
  return Array.from(mac, (b) => b.toString(16).padStart(2, "0")).join("");
}
