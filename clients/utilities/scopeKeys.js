// scopeKeys.js -- every core's device keys from one device seed.
//
// Thumbprint's model, for every core: the device holds one 32-byte seed (kept
// with the Didit device credential, and only while the read cache is on; else
// in memory for this page). Each key is HKDF-SHA256(seed, info
// "<label>|<scope>[|<part>]"): the same key every time for a scope, so a retry
// or a later change signs as the entry's own key, and nothing but the seed is
// stored. A lost seed is a lost credential, not lost data: recovery (a Didit
// scan, the enclave and the RA) authorizes a new key to replace the entry.
//
// A core declares only its label (CORE_KEY_LABELS) and what its scope is.
// Voting's label is the one voteKeys.js has always used, so Thumbprint's keys
// are byte-identical.

import { keyFromSeed } from "./mldsa.js";

export const CORE_KEY_LABELS = Object.freeze({
  voting: "shyware-vote-key-v1",
  store: "shyware-store-key-v1",
  chat: "shyware-chat-key-v1",
  cam: "shyware-cam-key-v1",
  notes: "shyware-notes-key-v1",
  mail: "shyware-mail-key-v1",
});

const subtle = () => {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new Error("Web Crypto is not available");
  return s;
};

const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

/** The label a core derives under (CORE_KEY_LABELS). */
export function keyLabel(core) {
  const label = CORE_KEY_LABELS[core];
  if (!label) throw new Error(`no key label for core "${core}"`);
  return label;
}

/**
 * `length` bytes for one scope (and optional part) of one core.
 * @param {Uint8Array} seed  32 bytes
 * @param {string} core      a CORE_KEY_LABELS name
 * @param {string} scope
 * @param {{part?:string, length?:number, label?:string}} [o]  label overrides the core's
 *        (an app's own prefix, as voteKeys' infoPrefix)
 */
export async function deriveScopeBytes(seed, core, scope, { part, length = 32, label } = {}) {
  if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new Error("seed must be 32 bytes");
  if (!scope) throw new Error("scope is required");
  const info = `${label ?? keyLabel(core)}|${scope}${part ? `|${part}` : ""}`;
  const base = await subtle().importKey("raw", seed, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await subtle().deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: new TextEncoder().encode(info) }, base, length * 8));
}

/** The ML-DSA-65 key for one scope of one core: {keypair, devicePubHex}. */
export async function deriveScopeKey(seed, core, scope, { part, label } = {}) {
  const s = await deriveScopeBytes(seed, core, scope, { part, label });
  const keypair = await keyFromSeed(s);
  s.fill(0);
  return { keypair, devicePubHex: keypair.publicKeyHex };
}

/**
 * One core's keys over a seed source: what each client takes as `keys`.
 * @param {() => Uint8Array | Promise<Uint8Array>} seed  e.g. () => diditDevice.deviceSeed(owner)
 * @param {string} core
 * @returns {{core:string, keyFor:(scope:string, o?:{part?:string})=>Promise<{keypair, devicePubHex}>,
 *            bytesFor:(scope:string, o?:{part?:string, length?:number})=>Promise<Uint8Array>,
 *            hexFor:(scope:string, o?:{part?:string, length?:number})=>Promise<string>}}
 */
export function scopeKeys(seed, core, { label } = {}) {
  if (!label) keyLabel(core);
  if (typeof seed !== "function") throw new Error("scopeKeys: seed must be a function");
  return {
    core,
    keyFor: async (scope, o = {}) => deriveScopeKey(await seed(), core, scope, { label, ...o }),
    bytesFor: async (scope, o = {}) => deriveScopeBytes(await seed(), core, scope, { label, ...o }),
    hexFor: async (scope, o = {}) => toHex(await deriveScopeBytes(await seed(), core, scope, { label, ...o })),
  };
}
