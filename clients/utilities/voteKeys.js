// voteKeys.js -- per-poll hybrid signing keys (Ed25519 + ML-DSA-65) derived from one seed.
//
// HKDF-SHA256(seed, info "<infoPrefix>|<pollId>") is the private key. The same
// key every time for a poll, so retries and later changes sign as the
// ballot's own key: the enclave's per-poll replay guard and the relay's
// ownership check both expect that, and a fresh key per call orphans the
// vote. Nothing but the seed is stored; the private key is imported
// non-extractable. Same scheme as the iOS and Android SDKs' VoterKeyStore,
// which keep one stored key per poll instead.

const PKCS8_ED25519 = Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);

export const DEFAULT_VOTE_KEY_INFO = "shyware-vote-key-v1";

/** HKDF info for the ML-DSA-65 key's seed (same on iOS and Android). */
export const VOTER_PQ_SEED_INFO = "shyware-voter-mldsa65-v1";

const toHexString = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");

/**
 * The ML-DSA-65 (FIPS 204) key of a hybrid voter key pair, from the Ed25519
 * key's 32-byte seed: HKDF-SHA256(seed, info "shyware-voter-mldsa65-v1").
 * A quantum adversary holding the Ed25519 public key recovers its secret
 * scalar, which is SHA-512 of the seed, never the seed itself, so this key
 * stays out of reach. Returns {publicKeyHex, sign(bytes) -> base64}.
 */
export async function voterPqHalf(ed25519Seed) {
  if (!(ed25519Seed instanceof Uint8Array) || ed25519Seed.length !== 32) throw new Error("seed must be 32 bytes");
  const base = await subtle().importKey("raw", ed25519Seed, "HKDF", false, ["deriveBits"]);
  const seed = new Uint8Array(await subtle().deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: new TextEncoder().encode(VOTER_PQ_SEED_INFO) }, base, 256));
  // Loaded on first use, so the module imports with no dependencies installed.
  const { ml_dsa65 } = await import("@noble/post-quantum/ml-dsa.js");
  const { publicKey, secretKey } = ml_dsa65.keygen(seed);
  seed.fill(0);
  const sign = (message) => {
    const sig = ml_dsa65.sign(message, secretKey);
    let bin = "";
    for (const b of sig) bin += String.fromCharCode(b);
    return btoa(bin);
  };
  return { publicKeyHex: toHexString(publicKey), sign };
}

const subtle = () => {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new Error("Web Crypto is not available");
  return s;
};

/** A fresh 32-byte seed, hex. */
export function newSeedHex() {
  return Array.from(globalThis.crypto.getRandomValues(new Uint8Array(32)), (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * The keypair for one poll.
 * @param {Uint8Array} seed  32 bytes
 * @param {string} pollId
 * @param {object} [o]
 * @param {string} [o.infoPrefix]  default "shyware-vote-key-v1"; an app that
 *   already derived keys under another prefix keeps it, or its voters'
 *   existing ballots become orphans
 * @returns {Promise<{privateKey:CryptoKey, publicKey:CryptoKey, publicKeyHex:string, pq:{publicKeyHex:string, sign:function}}>}
 */
export async function deriveVoteKeypair(seed, pollId, { infoPrefix = DEFAULT_VOTE_KEY_INFO } = {}) {
  if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new Error("seed must be 32 bytes");
  if (!pollId) throw new Error("pollId is required");
  const base = await subtle().importKey("raw", seed, "HKDF", false, ["deriveBits"]);
  const privateBytes = new Uint8Array(await subtle().deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: new TextEncoder().encode(`${infoPrefix}|${pollId}`) }, base, 256));
  const pkcs8 = new Uint8Array(PKCS8_ED25519.length + 32);
  pkcs8.set(PKCS8_ED25519);
  pkcs8.set(privateBytes, PKCS8_ED25519.length);
  const exportable = await subtle().importKey("pkcs8", pkcs8, { name: "Ed25519" }, true, ["sign"]);
  const { x } = await subtle().exportKey("jwk", exportable);
  const publicKey = await subtle().importKey("jwk", { kty: "OKP", crv: "Ed25519", x, ext: true }, { name: "Ed25519" }, true, ["verify"]);
  const raw = new Uint8Array(await subtle().exportKey("raw", publicKey));
  const pq = await voterPqHalf(privateBytes);
  privateBytes.fill(0);
  return {
    privateKey: await subtle().importKey("pkcs8", pkcs8, { name: "Ed25519" }, false, ["sign"]),
    publicKey,
    publicKeyHex: Array.from(raw, (b) => b.toString(16).padStart(2, "0")).join(""),
    // The hybrid ML-DSA-65 key: {publicKeyHex, sign(bytes) -> base64}. Clients send
    // it with the attestation and the ballot (voter_pub_key_pq, voter_sig_pq).
    pq,
  };
}
