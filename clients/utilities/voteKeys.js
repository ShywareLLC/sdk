// voteKeys.js -- per-poll ML-DSA-65 signing keys derived from one seed.
//
// HKDF-SHA256(seed, info "<infoPrefix>|<pollId>") is the poll key's 32-byte
// ML-DSA-65 seed. The same key every time for a poll, so retries and later
// changes sign as the ballot's own key: the enclave's per-poll replay guard
// and the relay's ownership check both expect that, and a fresh key per call
// orphans the vote. Nothing but the seed is stored. Same scheme as the iOS
// and Android SDKs' VoterKeyStore, which keep one stored seed per poll instead.

import { keyFromSeed } from "./mldsa.js";

export const DEFAULT_VOTE_KEY_INFO = "shyware-vote-key-v1";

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
 * The ML-DSA-65 key for one poll.
 * @param {Uint8Array} seed  32 bytes
 * @param {string} pollId
 * @param {object} [o]
 * @param {string} [o.infoPrefix]  default "shyware-vote-key-v1"
 * @returns {Promise<{algorithm:string, publicKey:Uint8Array, publicKeyHex:string, sign:(bytes:Uint8Array)=>Promise<Uint8Array>}>}
 */
export async function deriveVoteKeypair(seed, pollId, { infoPrefix = DEFAULT_VOTE_KEY_INFO } = {}) {
  if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new Error("seed must be 32 bytes");
  if (!pollId) throw new Error("pollId is required");
  const base = await subtle().importKey("raw", seed, "HKDF", false, ["deriveBits"]);
  const pollSeed = new Uint8Array(await subtle().deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: new TextEncoder().encode(`${infoPrefix}|${pollId}`) }, base, 256));
  const key = await keyFromSeed(pollSeed);
  pollSeed.fill(0);
  return key;
}
