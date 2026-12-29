// diditDevice.js -- a browser as a Didit-enrolled device: the steps every
// consumer repeats around its own server route.
//
//   start(owner, { openSession })  commits to a secret only this tab holds
//                                  (createEnrollmentCommitment), asks your
//                                  server for a Didit session carrying the
//                                  commitment, and keeps the secret in
//                                  sessionStorage across the trip to Didit
//   finish(owner, { checkStatus, idToken }) once approved (idToken: the
//   account's sign-in ID token, needed when the tenant names auth.oidc), trades the session (once)
//                                  for a device credential at the enclave
//   get / forget / isTabOnly       the stored credential
//   adopt(owner, device, until)    a credential another device sealed to this
//                                  tab (delegation), kept until `until`
//   keysFor(owner, core)           that core's keys (clients/scopeKeys) from
//                                  this device's one seed: every core, one seed
//   voteKeypair(owner, pollId)     voting's case: per-poll signing key from a seed
//                                  (clients/voteKeys): in memory for this page
//                                  only (write-only, the default), or kept with
//                                  the credential when the read cache is on
//   readCache / setReadCache       the persistent read cache, a switch: on keeps
//                                  the seed so this browser can show and change
//                                  its votes; off is the wipe (the seed goes and
//                                  the browser is write-only again). The choice
//                                  is kept with the credential; without one,
//                                  persistVoteKeys (receipts.local_key_persistence)
//
// Storage: on a shared or public computer (`tabOnly`) the credential lives in
// sessionStorage and the next session verifies again; otherwise localStorage,
// so later writes need no new scan. Default key names start with "shyware_",
// so erase({ origin:false }) removes them too.
//
// Your server's part (opening the Didit session, optionally reporting its
// status) stays yours: openSession and checkStatus are callbacks. No UI.

import { createEnrollmentCommitment, enrollDeviceSecret } from "./enrollment.js";
import { deriveVoteKeypair, newSeedHex } from "./voteKeys.js";
import { scopeKeys } from "./scopeKeys.js";

/**
 * The client half of the SDK's server route POST <base>/identity/didit-session
 * (adapters/server/diditSession, {deviceCommitment, platform}), as start's
 * openSession. base is where the route is mounted under /identity, e.g. "/api"
 * or "https://quorum.bigglom.com/api"; getHeaders adds the sign-in.
 * The twin of sdk-ios / sdk-android DiditSessionClient.
 */
export function diditSessionRoute({ base = "/api", getHeaders = async () => ({}), platform = "web", fetchImpl = globalThis.fetch } = {}) {
  const url = `${String(base).replace(/\/$/, "")}/identity/didit-session`;
  return async ({ commitmentHex }) => {
    const r = await fetchImpl(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...(await getHeaders()) },
      body: JSON.stringify({ deviceCommitment: commitmentHex, platform }),
    });
    const body = await r.json().catch(() => ({}));
    if (!r.ok || !body.sessionId || !body.url) throw new Error(body.error || "Verification couldn't start. Try again.");
    return { sessionId: body.sessionId, url: body.url, userId: body.userId };
  };
}

const HEX = /^[0-9a-f]+$/i;
const SEED = /^[0-9a-f]{64}$/;
const CHOICES = ["on", "off"];

/**
 * @param {object} [o]
 * @param {string} [o.gateBase]   the enclave's URL (for the default enroll)
 * @param {function} [o.enroll]   ({sessionId, userId, enrollmentSecretHex, idToken?}) => device;
 *                                default enrollDeviceSecret({gateBase, ...})
 * @param {{device:(owner:string)=>string, pending:(owner:string)=>string}} [o.keys]
 *                                storage key names (keep your existing ones)
 * @param {string} [o.voteKeyInfo] HKDF info prefix for voteKeypair (clients/voteKeys)
 * @param {boolean} [o.persistVoteKeys] keep the signing seed with the credential, so this
 *                                browser can find and change its votes later (opt-in:
 *                                pass shyconfig receipts.local_key_persistence). Off, the
 *                                seed lives in memory for this page and nothing stored
 *                                finds a ballot on the public ledger.
 * @param {{sessionStorage?:Storage, localStorage?:Storage}} [o.env]  default globalThis
 * @param {function} [o.now]
 */
export function createDiditDevice({ gateBase, enroll, keys, voteKeyInfo, persistVoteKeys = false, env = globalThis, now = Date.now } = {}) {
  const pageSeeds = new Map();
  const K = keys ?? { device: (o) => `shyware_didit_device:${o}`, pending: (o) => `shyware_didit_pending:${o}` };
  const session = () => env.sessionStorage;
  const local = () => env.localStorage;
  const stores = () => [session(), local()].filter(Boolean);
  const read = (store, key) => { try { return JSON.parse(store.getItem(key) || "null"); } catch { return null; } };
  const doEnroll = enroll ?? ((a) => enrollDeviceSecret({ gateBase, ...a }));

  function valid(device) {
    return Boolean(device && device.deviceId && HEX.test(device.secretHex || "") && device.identityKeyHex
      && !(device.expiresAt && device.expiresAt <= now()));
  }

  function storeOf(owner) {
    for (const store of stores()) if (valid(read(store, K.device(owner)))) return store;
    return null;
  }

  /** This browser's credential for `owner`, or null. */
  function get(owner) {
    if (!owner) return null;
    const store = storeOf(owner);
    return store ? read(store, K.device(owner)) : null;
  }

  /** Whether the credential is kept only for this tab. */
  const isTabOnly = (owner) => Boolean(owner && session() && valid(read(session(), K.device(owner))));

  /** Forgets the credential, its signing seed and any unfinished verification. */
  function forget(owner) {
    pageSeeds.delete(owner);
    for (const store of stores()) {
      try { store.removeItem(K.device(owner)); store.removeItem(K.pending(owner)); } catch { /* private mode */ }
    }
  }

  /** Keeps a credential another device sealed to this tab, until `until` (ms). Keeps this tab's seed. */
  function adopt(owner, device, until) {
    const prior = read(session(), K.device(owner));
    const choice = CHOICES.includes(prior?.readCache) ? prior.readCache : undefined;
    const voteSeedHex = SEED.test(prior?.voteSeedHex || "") ? prior.voteSeedHex : cacheOn(prior) ? newSeedHex() : null;
    const expiresAt = device.expiresAt ? Math.min(device.expiresAt, until) : until;
    const { voteSeedHex: _sealed, readCache: _choice, ...rest } = device;
    const record = { ...rest, expiresAt, delegated: true, ...(voteSeedHex ? { voteSeedHex } : {}), ...(choice ? { readCache: choice } : {}) };
    session().setItem(K.device(owner), JSON.stringify(record));
    return record;
  }

  /** Whether this browser keeps its signing seed (the person's choice, else the default). */
  function cacheOn(record) {
    if (record?.readCache === "on") return true;
    if (record?.readCache === "off") return false;
    return persistVoteKeys;
  }

  /** The persistent read cache for `owner`: true when this browser keeps its signing seed. */
  const readCache = (owner) => cacheOn(get(owner));

  /**
   * Turns the read cache on or off. On keeps this page's seed (so votes cast
   * this session can be shown and changed later) and every later one. Off is
   * the wipe: the seed goes from storage and memory, the credential stays,
   * and this browser is write-only again; a vote cast before is found again
   * through the reconciled read.
   */
  function setReadCache(owner, enabled) {
    const store = storeOf(owner);
    if (!store) throw Object.assign(new Error("Verify in this browser first."), { code: "not_enrolled" });
    const device = read(store, K.device(owner));
    if (enabled) {
      if (!SEED.test(device.voteSeedHex || "") && pageSeeds.has(owner)) device.voteSeedHex = pageSeeds.get(owner);
      device.readCache = "on";
    } else {
      delete device.voteSeedHex;
      device.readCache = "off";
    }
    pageSeeds.delete(owner);
    store.setItem(K.device(owner), JSON.stringify(device));
    return enabled;
  }

  const hasPending = (owner) => Boolean(owner && read(session(), K.pending(owner))?.secretHex);

  /**
   * Starts a Didit verification bound to a secret only this tab holds.
   * @param {function} o.openSession  ({commitmentHex}) => {sessionId, url, userId?}; your server's route.
   *   userId: the enclave's user id when it isn't `owner` (e.g. "<tenant>:<uid>")
   * @param {boolean} [o.tabOnly]     a shared or public computer
   * @returns {Promise<{sessionId:string, url:string}>}
   */
  async function start(owner, { openSession, tabOnly = false }) {
    if (!owner) throw new Error("owner is required");
    const { secretHex, commitmentHex } = await createEnrollmentCommitment();
    const opened = await openSession({ commitmentHex });
    if (!opened?.sessionId || !opened?.url) throw new Error("Verification couldn't start. Try again.");
    session().setItem(K.pending(owner), JSON.stringify({ secretHex, sessionId: opened.sessionId, userId: opened.userId || owner, tabOnly: Boolean(tabOnly) }));
    return { sessionId: opened.sessionId, url: opened.url };
  }

  /**
   * Checks once. Returns the enrolled device when approved, null while pending;
   * throws (error.code "declined", or the enclave's code) otherwise.
   * @param {function} [o.checkStatus]  (sessionId) => "approved" | "pending" | "declined".
   *   Without it the enclave decides: it refuses (403, no code) until Didit approves.
   */
  async function finish(owner, { checkStatus, idToken } = {}) {
    const pending = read(session(), K.pending(owner));
    if (!pending?.secretHex || !pending?.sessionId) throw Object.assign(new Error("Start verification again."), { code: "no_pending" });
    if (checkStatus) {
      const state = await checkStatus(pending.sessionId);
      if (state === "declined") {
        session().removeItem(K.pending(owner));
        throw Object.assign(new Error("Verification didn't go through. You can try again."), { code: "declined" });
      }
      if (state !== "approved") return null;
    }
    let device;
    try {
      device = await doEnroll({ sessionId: pending.sessionId, userId: pending.userId, enrollmentSecretHex: pending.secretHex, ...(idToken ? { idToken } : {}) });
    } catch (e) {
      if (e.code === "session_used" || e.code === "commitment_mismatch") session().removeItem(K.pending(owner));
      if (!checkStatus && e.status === 403 && !e.code) return null; // not approved yet
      throw e;
    }
    session().removeItem(K.pending(owner));
    const record = persistVoteKeys ? { ...device, voteSeedHex: newSeedHex() } : { ...device };
    (pending.tabOnly ? session() : local()).setItem(K.device(owner), JSON.stringify(record));
    return record;
  }

  /**
   * The signing seed: one already kept with the credential (so a retry is the
   * same voter), else, by default, one for this page only; with the read
   * cache on, created and kept with the credential.
   */
  function voteSeed(owner) {
    const store = storeOf(owner);
    if (!store) throw Object.assign(new Error("Verify in this browser first."), { code: "not_enrolled" });
    const device = read(store, K.device(owner));
    if (!SEED.test(device.voteSeedHex || "") && !cacheOn(device)) {
      if (!pageSeeds.has(owner)) pageSeeds.set(owner, newSeedHex());
      return Uint8Array.from(pageSeeds.get(owner).match(/../g), (h) => parseInt(h, 16));
    }
    if (!SEED.test(device.voteSeedHex || "")) {
      device.voteSeedHex = newSeedHex();
      store.setItem(K.device(owner), JSON.stringify(device));
    }
    return Uint8Array.from(device.voteSeedHex.match(/../g), (h) => parseInt(h, 16));
  }

  /** The ML-DSA-65 key this browser signs `pollId` with: the same every time. */
  const voteKeypair = async (owner, pollId) => deriveVoteKeypair(voteSeed(owner), pollId, voteKeyInfo ? { infoPrefix: voteKeyInfo } : {});

  /** One core's keys (clients/scopeKeys) from this device's seed: e.g. keysFor(owner, "cam").keyFor(scope). */
  const keysFor = (owner, core) => scopeKeys(() => voteSeed(owner), core, core === "voting" && voteKeyInfo ? { label: voteKeyInfo } : {});

  return { get, isTabOnly, forget, adopt, hasPending, start, finish, voteSeed, deviceSeed: voteSeed, voteKeypair, keysFor, readCache, setReadCache };
}
