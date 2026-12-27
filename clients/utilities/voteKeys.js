// voteKeys.js -- per-poll ML-DSA-65 signing keys derived from one seed.
//
// HKDF-SHA256(seed, info "<infoPrefix>|<pollId>") is the poll key's 32-byte
// ML-DSA-65 seed. The same key every time for a poll, so retries and later
// changes sign as the ballot's own key: the enclave's per-poll replay guard
// and the relay's ownership check both expect that, and a fresh key per call
// orphans the vote. Nothing but the seed is stored. Same scheme as the iOS
// and Android SDKs. This is voting's case of scopeKeys.js (label "shyware-vote-key-v1").

import { deriveScopeKey } from "./scopeKeys.js";

export const DEFAULT_VOTE_KEY_INFO = "shyware-vote-key-v1";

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
  if (!pollId) throw new Error("pollId is required");
  return (await deriveScopeKey(seed, "voting", pollId, { label: infoPrefix })).keypair;
}
