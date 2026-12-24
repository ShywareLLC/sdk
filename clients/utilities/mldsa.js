// mldsa.js -- the SDK's one signature scheme on the device: ML-DSA-65
// (FIPS 204, pure, empty context), as every Shyware ledger verifies it (core
// protocol/pqsig). A key is its 32-byte seed; nothing else needs storing.
//
// A key object is { algorithm, publicKey (1952 bytes), publicKeyHex (3904
// hex), sign(bytes) -> Promise<Uint8Array> (3309 bytes) }. Every client in
// this SDK signs through key.sign, so no caller handles a secret key.
//
// Browsers have no ML-DSA in Web Crypto yet, so this uses @noble/post-quantum
// (audited, pure JS), loaded on first use so the SDK imports with no
// dependencies installed.

export const ALGORITHM = "ML-DSA-65";
export const PUBLIC_KEY_BYTES = 1952;
export const SIGNATURE_BYTES = 3309;
export const PUBLIC_KEY_HEX = /^[0-9a-f]{3904}$/;

const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const fromHex = (hex) => Uint8Array.from(String(hex).match(/../g) || [], (h) => parseInt(h, 16));

let noble;
async function mlDsa65() {
  noble ||= (await import("@noble/post-quantum/ml-dsa.js")).ml_dsa65;
  return noble;
}

function seedBytes(seed) {
  const bytes = typeof seed === "string" ? fromHex(seed) : seed;
  if (!(bytes instanceof Uint8Array) || bytes.length !== 32) throw new Error("an ML-DSA-65 seed is 32 bytes");
  return bytes;
}

/** The ML-DSA-65 key for a 32-byte seed (Uint8Array or hex). Same seed, same key. */
export async function keyFromSeed(seed) {
  const ml = await mlDsa65();
  const { publicKey, secretKey } = ml.keygen(seedBytes(seed));
  return {
    algorithm: ALGORITHM,
    publicKey,
    publicKeyHex: toHex(publicKey),
    sign: async (message) => ml.sign(message, secretKey),
  };
}

/** A fresh key; seedHex is what to store (it is the private key). */
export async function generateKey() {
  const seed = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const key = await keyFromSeed(seed);
  return { ...key, seedHex: toHex(seed) };
}

/** Whether sig (bytes) is an ML-DSA-65 signature of message by publicKeyHex. */
export async function verify(publicKeyHex, message, sig) {
  if (!PUBLIC_KEY_HEX.test(String(publicKeyHex || "")) || !(sig instanceof Uint8Array) || sig.length !== SIGNATURE_BYTES) return false;
  try {
    return (await mlDsa65()).verify(sig, message, fromHex(publicKeyHex));
  } catch {
    return false;
  }
}
