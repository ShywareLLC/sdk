// encoding.js -- the byte helpers every client shares (hex, base64, concat,
// SHA-256 over WebCrypto). One copy, so a fix lands everywhere.

const text = new TextEncoder();
const bytesOf = (value) => (typeof value === "string" ? text.encode(value) : new Uint8Array(value));

/** Lowercase hex of bytes (Uint8Array, any typed array view, ArrayBuffer or byte array). */
export const toHex = (bytes) => Array.from(bytesOf(bytes), (b) => b.toString(16).padStart(2, "0")).join("");

/** Bytes of a hex string; empty or missing input gives no bytes. */
export const fromHex = (hex) => Uint8Array.from(String(hex ?? "").match(/../g) || [], (h) => parseInt(h, 16));

/** Base64 of bytes, chunked so large inputs don't overflow the call stack. */
export function toBase64(bytes) {
  const b = bytesOf(bytes);
  let s = "";
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
  return btoa(s);
}

/** Bytes of a base64 string. */
export const fromBase64 = (b64) => Uint8Array.from(atob(String(b64 ?? "")), (c) => c.charCodeAt(0));

/** The parts, one after another. */
export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}

function subtle() {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new Error("WebCrypto is required");
  return s;
}

/** SHA-256 of bytes or a UTF-8 string. */
export const sha256 = async (value) => new Uint8Array(await subtle().digest("SHA-256", bytesOf(value)));

/** Hex SHA-256 of bytes or a UTF-8 string. */
export const sha256Hex = async (value) => toHex(await sha256(value));
