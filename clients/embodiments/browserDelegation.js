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

export const DELEGATION_INFO = "shyware-web-delegation-v1";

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

/// This browser's key for one approval: { privateKey (non-extractable CryptoKey), publicKey (browser_key) }.
export async function createBrowserKey() {
  const pair = await subtle().generateKey(P256, false, ["deriveBits"]);
  const raw = new Uint8Array(await subtle().exportKey("raw", pair.publicKey));
  return { privateKey: pair.privateKey, publicKey: base64url(raw) };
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
  if (bytes.length < 65 + 12 + 16 || bytes[0] !== 4) throw new Error("Malformed delegated credential");
  const key = await aesKey(privateKey, bytes.subarray(0, 65), sessionId, "decrypt");
  const plain = await subtle().decrypt({ name: "AES-GCM", iv: bytes.subarray(65, 77), additionalData: utf8(sessionId) }, key, bytes.subarray(77));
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
  let eph = ephemeral;
  if (!eph) {
    const pair = await subtle().generateKey(P256, false, ["deriveBits"]);
    eph = { privateKey: pair.privateKey, publicRaw: new Uint8Array(await subtle().exportKey("raw", pair.publicKey)) };
  }
  const iv = nonce ?? globalThis.crypto.getRandomValues(new Uint8Array(12));
  const key = await aesKey(eph.privateKey, fromBase64url(browserKey), sessionId, "encrypt");
  // Keys in sorted order, no whitespace: the same bytes on every platform.
  const body = JSON.stringify({ device_id: credential.device_id, expires_at: credential.expires_at,
    identity_key_hex: credential.identity_key_hex, secret_hex: credential.secret_hex });
  const ct = new Uint8Array(await subtle().encrypt({ name: "AES-GCM", iv, additionalData: utf8(sessionId) }, key, utf8(body)));
  const out = new Uint8Array(65 + 12 + ct.length);
  out.set(eph.publicRaw, 0); out.set(iv, 65); out.set(ct, 77);
  return base64url(out);
}
