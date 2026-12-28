// deviceLink.js -- one of a person's devices hands keys to another of theirs
// (the server half is adapters/server/deviceLinkRoutes.cjs).
//
// For people with several devices, not for lost ones: the device that has
// the keys seals them to a key only the new device holds, through a relay
// that can't open them, as a phone approves a browser (browserDelegation.js).
// The link is permanent: both devices then hold the same keys. Wire notes no
// longer use it: every device derives the person's keys from the wire key's
// two halves (notesClient.js fetchWireKey).
//
//   1. The new device makes an ML-KEM-768 key, posts it to the relay, and
//      shows a QR code: "shyware-link:1:<link_id>:<commitment>", commitment =
//      base64url(SHA-256(public key)) (createDeviceLink).
//   2. The device with the keys scans it, fetches the key from the relay,
//      accepts it only if it matches the commitment, and posts the sealed
//      payload (sendDeviceLink).
//   3. The new device opens it (wait). Both show the same six-digit
//      confirmation, so a relay that sealed its own payload to the new key is
//      caught by eye.
//
// Wire format (identical in the iOS and Android SDKs):
//   link_key      base64url(ML-KEM-768 public key, 1184 bytes), no padding
//   sealed        base64url(kem_ct (1088) || nonce (12) || AES-256-GCM ciphertext+tag)
//   key           HKDF-SHA256(shared secret, salt = link id, info = "shyware-device-link-v1", 32 bytes)
//   aad           the link id (UTF-8)
//   confirmation  uint32 BE of SHA-256("shyware-device-link-confirm-v1\0" || shared secret)[0..4] mod 10^6, six digits
//   plaintext     the payload as JSON

export const LINK_INFO = "shyware-device-link-v1";
const KEM_PUBLIC = 1184, KEM_CT = 1088;
const encoder = new TextEncoder();

let kem;
const mlKem768 = async () => (kem ||= (await import("@noble/post-quantum/ml-kem.js")).ml_kem768);

const subtle = () => {
  if (!globalThis.crypto?.subtle) throw new Error("WebCrypto is required");
  return globalThis.crypto.subtle;
};

export function base64url(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
export function fromBase64url(text) {
  const padded = String(text).replace(/-/g, "+").replace(/_/g, "/") + "===".slice((String(text).length + 3) % 4);
  return Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
}

/** base64url(SHA-256(raw public key)): what the QR code carries. */
export async function linkKeyCommitment(publicKey) {
  return base64url(new Uint8Array(await subtle().digest("SHA-256", publicKey)));
}

/** The QR code's text. */
export const linkQr = (linkId, commitment) => `shyware-link:1:${linkId}:${commitment}`;

/** {linkId, commitment} from a scanned QR code, or null. */
export function parseLinkQr(text) {
  const m = /^shyware-link:1:([A-Za-z0-9_-]{16,64}):([A-Za-z0-9_-]{43})$/.exec(String(text || "").trim());
  return m ? { linkId: m[1], commitment: m[2] } : null;
}

async function aesKey(sharedSecret, linkId) {
  const ikm = await subtle().importKey("raw", sharedSecret, "HKDF", false, ["deriveKey"]);
  return subtle().deriveKey({ name: "HKDF", hash: "SHA-256", salt: encoder.encode(linkId), info: encoder.encode(LINK_INFO) }, ikm, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

/** The six digits both devices show. */
export async function linkConfirmation(sharedSecret) {
  const d = new Uint8Array(await subtle().digest("SHA-256", new Uint8Array([...encoder.encode("shyware-device-link-confirm-v1\0"), ...sharedSecret])));
  return String(new DataView(d.buffer).getUint32(0) % 1_000_000).padStart(6, "0");
}

/** Seals payload to a link key (raw bytes). Returns {sealed, confirmation}. */
export async function sealLink(linkKey, linkId, payload) {
  if (linkKey.length !== KEM_PUBLIC) throw new Error("not a link key");
  const { cipherText, sharedSecret } = (await mlKem768()).encapsulate(linkKey);
  const nonce = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const body = new Uint8Array(await subtle().encrypt({ name: "AES-GCM", iv: nonce, additionalData: encoder.encode(linkId) },
    await aesKey(sharedSecret, linkId), encoder.encode(JSON.stringify(payload))));
  const sealed = new Uint8Array(KEM_CT + 12 + body.length);
  sealed.set(cipherText, 0); sealed.set(nonce, KEM_CT); sealed.set(body, KEM_CT + 12);
  return { sealed: base64url(sealed), confirmation: await linkConfirmation(sharedSecret) };
}

/** Opens a sealed payload with the link's secret key. Returns {payload, confirmation}. */
export async function openLink(secretKey, linkId, sealedText) {
  const raw = fromBase64url(sealedText);
  if (raw.length < KEM_CT + 12 + 16) throw new Error("not a sealed link");
  const sharedSecret = (await mlKem768()).decapsulate(raw.subarray(0, KEM_CT), secretKey);
  const plain = await subtle().decrypt({ name: "AES-GCM", iv: raw.subarray(KEM_CT, KEM_CT + 12), additionalData: encoder.encode(linkId) },
    await aesKey(sharedSecret, linkId), raw.subarray(KEM_CT + 12));
  return { payload: JSON.parse(new TextDecoder().decode(plain)), confirmation: await linkConfirmation(sharedSecret) };
}

function relay({ base, fetchImpl = globalThis.fetch, getHeaders }) {
  const prefix = String(base || "").replace(/\/$/, "");
  return async (path, init = {}) => {
    const headers = { ...(init.body ? { "Content-Type": "application/json" } : {}), ...(getHeaders ? await getHeaders() : {}) };
    const res = await fetchImpl(prefix + path, { ...init, headers });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw Object.assign(new Error(body.error || `HTTP ${res.status}`), { status: res.status, code: body.code });
    return body;
  };
}

/**
 * The new device's half. base: where mountDeviceLinkRoutes is mounted.
 * Returns {linkId, qr, wait}: show qr, then `await wait()` for
 * {payload, confirmation} once the other device has sent it.
 */
export async function createDeviceLink({ base, fetchImpl, getHeaders }) {
  const call = relay({ base, fetchImpl, getHeaders });
  const { publicKey, secretKey } = (await mlKem768()).keygen(globalThis.crypto.getRandomValues(new Uint8Array(64)));
  const { link_id: linkId, pickup } = await call("/link", { method: "POST", body: JSON.stringify({ link_key: base64url(publicKey) }) });
  if (!/^[A-Za-z0-9_-]{16,64}$/.test(linkId || "") || typeof pickup !== "string") throw new Error("unexpected link response");
  const qr = linkQr(linkId, await linkKeyCommitment(publicKey));
  async function wait({ intervalMs = 1500, signal } = {}) {
    for (;;) {
      if (signal?.aborted) throw new Error("link cancelled");
      const { sealed } = await call(`/link/${linkId}/pickup`, { method: "POST", body: JSON.stringify({ pickup }) });
      if (typeof sealed === "string") return openLink(secretKey, linkId, sealed);
      await new Promise((r) => setTimeout(r, intervalMs));
    }
  }
  return { linkId, qr, wait };
}

/**
 * The device with the keys: seals payload to the device that shows qr.
 * Returns {confirmation}: show it, the new device shows the same.
 */
export async function sendDeviceLink({ base, qr, payload, fetchImpl, getHeaders }) {
  const parsed = parseLinkQr(qr);
  if (!parsed) throw new Error("not a device link code");
  const call = relay({ base, fetchImpl, getHeaders });
  const { link_key } = await call(`/link/${parsed.linkId}`);
  const key = fromBase64url(link_key || "");
  if (key.length !== KEM_PUBLIC || await linkKeyCommitment(key) !== parsed.commitment) throw new Error("the relay's key is not the one on the other device's screen");
  const { sealed, confirmation } = await sealLink(key, parsed.linkId, payload);
  await call(`/link/${parsed.linkId}/sealed`, { method: "POST", body: JSON.stringify({ sealed }) });
  return { confirmation };
}
