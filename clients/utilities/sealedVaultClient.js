// sealedVaultClient.js -- the device side of adapters/server/sealedVault.cjs:
// one account's sealed vault in a store bucket, on a sign-in config.
//
// Keybox's flow (no key is stored): each open page makes a fresh device key in
// memory and enrolls it from the sign-in (POST /enroll/oidc; the identity hash
// is over the account and the bucket). A page whose key holds no entry yet
// takes the account's entry over through the shared recovery (the RA names it
// by id only, the enclave approves from the ID token, the RA co-signs), keeping
// the commitment it names, and then opens the vault with that key. Every save
// seals the vault here, under the store's default sealer: a key split between
// the enclave and the server's RA (splitKey.js, scope
// "<tenant>/store/<bucket>/seal"), fetched after sign-in and kept in memory, so
// neither the enclave nor the RA alone can read a vault. The server keeps the
// ciphertext; the entry names its commitment. The ledger sees a commitment,
// never the vault, the account or the key's owner.
//
// The owner factor (ownerFactor.js) is on by default in a browser: the seal key
// is the split key plus a part only the account's passkeys open, so an enclave
// and an RA together still can't read a vault. factor: null turns it off (a
// config that declares sealer.owner_factor "none"); a vault sealed before the
// factor opens with the split key once and is re-sealed with the factor.
//
//   const vault = createSealedVault({ tenant, bucket, domain, idToken })
//   await vault.load()   -> the vault object, or null (nothing saved yet)
//   await vault.save(v)  -> {content_commitment, submissionId}
//   await vault.erase()  -> drops the vault and withdraws the entry
//
// The recipient class (recipient: true; the server mounts o.recipient): the
// entry is one sealed item (grants.js) under its own item key; the account
// reaches that key through a wrap under its split key, and the recipient
// (an address in the ledger's key directory) through a grant this device
// signs. One copy; the recipient's answers are sealed under the same item key:
//   await vault.save({text, ...})  -> the account's entry, granted to the recipient
//   await vault.replies()          -> the recipient's answers, opened here
// The recipient's side is createVaultRecipient below: publish(), inbox(), reply().

import { buildEnvelope, createDeviceKey, createTwoListClient, recoverAndReplace } from "./twoListClient.js";
import { enrollWithAccount } from "./enrollment.js";
import { canonical } from "./ballotRules.js";
import { sha256, sha256Hex, toBase64, fromBase64, fromHex, concat } from "./encoding.js";
import { ownerKeysFor, storeSealScope } from "./splitKey.js";
import { passkeyFactor } from "./ownerFactor.js";
import { mailKeysFromSeed, rekeyMessage } from "./mailClient.js";
import { keyFromSeed } from "./mldsa.js";
import { createOrgKeys } from "./orgKeys.js";
import { accessMessage, addressOf, answerMessage, itemOf, makeGrant, newItem, openAnswer, openGrant, openItem, openOwnItem, sealAnswer, sealItem } from "./grants.js";
import { defaultAdmit } from "./browserDevice.js";

const encoder = new TextEncoder();
const now = () => Math.floor(Date.now() / 1000);

/** core/SDK sealedVault messages (adapters/server/sealedVault.cjs): a seal signs the sealed vault's commitment. */
export const sealMessage = (domain, tenant, bucket, timestamp, commitment, replaces) =>
  sha256(`${domain}-vault-seal-v2\0${tenant}\0${bucket}\0${timestamp}\0${replaces || ""}\0${commitment}`);
/** The commitment an entry names: sha256 of the sealed text (base64). */
export const commitmentOfSealed = (sealed) => sha256Hex(new TextEncoder().encode(sealed));

/** AES-256-GCM under the split seal key: base64(iv(12) || ciphertext || tag(16)), bound to the vault's scope. */
export async function sealVault(keyHex, scope, vault) {
  const key = await crypto.subtle.importKey("raw", fromHex(keyHex), "AES-GCM", false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: encoder.encode(`vault:${scope}`) }, key, encoder.encode(canonical(vault))));
  return toBase64(concat(iv, ct));
}
export async function openVault(keyHex, scope, sealed) {
  const b = fromBase64(sealed);
  const key = await crypto.subtle.importKey("raw", fromHex(keyHex), "AES-GCM", false, ["decrypt"]);
  let plain;
  try { plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b.subarray(0, 12), additionalData: encoder.encode(`vault:${scope}`) }, key, b.subarray(12)); }
  catch { throw Object.assign(new Error("This vault was not sealed under this account's key"), { code: "not_openable" }); }
  return JSON.parse(new TextDecoder().decode(plain));
}
export const keyMessage = (domain, op, tenant, bucket, timestamp) => `${domain}-vault-${op}-v1:${tenant}:${bucket}:${timestamp}`;

const sha512 = async (label, keyHex) => new Uint8Array(await crypto.subtle.digest("SHA-512", concat(encoder.encode(label), fromHex(keyHex))));
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

/** A recipient's directory keys, from its own key: {kemPubHex, ownerPubHex, mailboxId, decapsulate, owner, address}. */
export async function recipientKeys(sealKeyHex) {
  const kem = await mailKeysFromSeed(hex(await sha512("shyware-store-recipient-kem-v1\0", sealKeyHex)));
  const ownerSeedHex = hex((await sha512("shyware-store-recipient-owner-v1\0", sealKeyHex)).subarray(0, 32));
  const owner = await keyFromSeed(fromHex(ownerSeedHex));
  return { ...kem, owner, ownerPubHex: owner.publicKeyHex, address: await addressOf(kem.kemPubHex),
    mailboxId: "m-" + (await sha256Hex(fromHex(kem.kemPubHex))).slice(0, 32) };
}
const GRANT_PURPOSE = "recipient";

/**
 * @param {object} o
 * @param {string} o.tenant
 * @param {string} o.bucket
 * @param {string} o.domain                     the server's message prefix
 * @param {() => Promise<string|null>} o.idToken the signed-in account's ID token
 * @param {string} [o.items]                     route noun (default "vault")
 * @param {string} [o.base]                      the server's API root (default "/api")
 * @param {string} [o.gateBase]                  the enclave
 * @param {string[]} [o.ohttpConfigs]           the enclave's pinned key configurations (default: the shared enclave's)
 * @param {string} [o.ledger]                    default "community"
 * @param {Function} [o.fetchImpl]
 * @param {number} [o.publishTries]              polls for the gate's release (1.5 s apart)
 */
export function createSealedVault({ tenant, bucket, domain, idToken, items = "vault", base = "/api", gateBase = "https://attest.thumbprint.us:8443",
  ledger = "community", ohttpConfigs, fetchImpl = globalThis.fetch, publishTries = 20, waitMs = 1500, recipient = false, factor = defaultFactor(), browserDevice } = {}) {
  if (!tenant || !bucket || !domain || typeof idToken !== "function") throw new Error("createSealedVault: tenant, bucket, domain and idToken are required");
  const scope = { tenant, core: "store", scopingId: bucket };
  const scopeStr = `${tenant}/store/${bucket}`;
  const root = base.replace(/\/$/, "");
  // A browser writes as a registered device of the tenant (browserDevice.js).
  const admit = defaultAdmit({ browserDevice, tenant, ledger, gateBase, ohttpConfigs, fetchImpl, getIdToken: () => idToken(),
    getHeaders: async () => ({ Authorization: `Bearer ${await idToken()}` }) });
  const client = createTwoListClient({ base: `${root}/ledger`, fetchImpl, admit });
  let device = null, enrolling = null, owns = false, sealKey = null, splitOnly = null, item = null, resealed = false;
  const sealScope = storeSealScope(tenant, bucket);

  async function call(path, body) {
    const res = await fetchImpl(`${root}/${items}/${path}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const out = await res.json().catch(() => ({}));
    if (!res.ok) throw Object.assign(new Error(out.error || `HTTP ${res.status}`), { status: res.status, code: out.code });
    return out;
  }
  async function token() {
    const t = await idToken();
    if (!t) throw Object.assign(new Error("Sign in first."), { code: "signed_out" });
    return t;
  }

  /** This page's key, enrolled for the bucket from the sign-in (one per page). */
  async function enrolled() {
    if (device) return device;
    return (enrolling ||= (async () => {
      const { keypair, devicePubHex } = await createDeviceKey();
      const enrollment = await enrollWithAccount({ gateBase, ledger, scope: scopeStr, devicePubHex, idToken: await token(), fetchImpl, configs: ohttpConfigs });
      device = { keypair, devicePubHex, enrollment };
      return device;
    })().finally(() => { enrolling = null; }));
  }

  /** The account's seal key from the enclave's half and the RA's (in memory until forget()). */
  async function keyOf() {
    if (sealKey) return sealKey;
    const k = await accountSealKey({ ledger, tenant, sealScope, idToken: token, gateBase, ohttpConfigs, root, fetchImpl, factor });
    splitOnly = k.key === k.splitKey ? null : k.splitKey;
    return (sealKey = k.key);
  }
  const openWith = async (keyHex, sealed) => {
    if (!recipient) return openVault(keyHex, scopeStr, sealed);
    const own = await openOwnItem(keyHex, scopeStr, sealed);
    item = { itemId: own.itemId, itemKeyHex: own.itemKeyHex };
    return own.entry;
  };
  const opened = async (out) => {
    if (!out.sealed) return null;
    try { return await openWith(await keyOf(), out.sealed); } catch (e) {
      // Sealed before the owner factor: opens with the split key alone, and the next save re-seals it.
      if (!splitOnly) throw e;
      const v = await openWith(splitOnly, out.sealed);
      resealed = true;
      return v;
    }
  };
  async function recipientEntry() {
    const res = await fetchImpl(`${root}/${items}/recipient`);
    const to = await res.json().catch(() => ({}));
    if (!res.ok || !to.kem_pub) throw Object.assign(new Error(to.error || "The recipient has no key yet"), { status: res.status, code: to.code || "no_recipient" });
    return to;
  }
  /** The thread's item (kept across saves, so a grant stays valid), opened from the live entry when needed. */
  async function itemFor(previous) {
    if (item) return item;
    if (previous) await opened(await call("open", await signed("open")));
    return (item ||= newItem());
  }
  async function sealed(vault, previous) {
    if (!recipient) return sealVault(await keyOf(), scopeStr, vault);
    await recipientEntry();
    return sealItem(await keyOf(), scopeStr, await itemFor(previous), vault);
  }
  /** Grants the recipient this thread (idempotent on the server: one live grant per item and grantee). */
  async function grantRecipient(contentCommitment) {
    const to = await recipientEntry();
    const grant = await makeGrant(await keyOf(), scopeStr, item, to.kem_pub, GRANT_PURPOSE);
    return call("grants", { grant, content_commitment: contentCommitment });
  }

  /** A grant to the recipient's current key (its key may have changed since the last save). */
  async function regrant(contentCommitment) {
    try { return (await grantRecipient(contentCommitment))?.already ? null : "reshared"; }
    catch { return "save_again"; }
  }

  const signed = async (op) => {
    const d = await enrolled();
    const timestamp = now();
    const sig = await d.keypair.sign(encoder.encode(keyMessage(domain, op, tenant, bucket, timestamp)));
    return { device_pub_key: d.devicePubHex, timestamp, signature: toBase64(sig) };
  };

  /** Waits until the gate has published this key's write (or its withdrawal). */
  async function published(submissionId, gone = false) {
    for (let i = 0; i < publishTries; i++) {
      await new Promise((r) => setTimeout(r, waitMs));
      const own = await client.ownEntry({ scope, devicePubHex: device.devicePubHex });
      if (gone ? !own : own?.submission_id === submissionId) return true;
    }
    throw new Error("The ledger has not published this yet");
  }
  const payloadOf = (entry) => {
    let p = entry?.payload;
    if (typeof p === "string") { try { p = JSON.parse(p); } catch { p = null; } }
    return p || null;
  };

  /**
   * Makes this page's key the owner of the account's entry, if the account
   * has one: the entry is taken over with the commitment it already names.
   * @returns {Promise<string|null>} the live entry's commitment, or null (no entry)
   */
  async function takeOver() {
    const d = await enrolled();
    const own = await client.ownEntry({ scope, devicePubHex: d.devicePubHex });
    if (own) { owns = true; return payloadOf(own)?.content_commitment || null; }
    let kept = null;
    try {
      const out = await recoverAndReplace({ client, gateBase, ledger, scope, idToken: await token(), keypair: d.keypair, devicePubHex: d.devicePubHex,
        enrollment: d.enrollment, fetchImpl, payload: async (oldId) => {
          const { records } = await client.records(bucket);
          const old = (records?.submissions || []).find((s) => s.submission_id === oldId);
          kept = payloadOf(old)?.content_commitment || null;
          if (!kept) throw Object.assign(new Error("the account's entry names no vault"), { status: 404 });
          return { content_commitment: kept };
        } });
      await published(out.submissionId);
      owns = true;
      return kept;
    } catch (e) {
      if (e.status === 404) return null; // nothing saved by this account yet
      throw e;
    }
  }

  // One save at a time; saves made while one is in flight collapse into the newest.
  let inFlight = null, pending = null;
  function serialize(task) {
    if (inFlight) {
      const replaced = Boolean(pending);
      pending = task;
      return replaced ? Promise.resolve({ superseded: true }) : inFlight.catch(() => {}).then(() => { const t = pending; pending = null; return serialize(t); });
    }
    inFlight = task().finally(() => { inFlight = null; });
    return inFlight;
  }

  const api = {
    scope: scopeStr,
    /** The account's vault, or null when it has saved nothing yet. */
    async load() {
      api.recipientNotice = null;
      const commitment = await takeOver();
      if (!commitment) return null;
      const v = await opened(await call("open", await signed("open")));
      if (resealed && v) { resealed = false; await api.save(v); return v; } // now under the owner factor (and granted)
      if (recipient && v && item) api.recipientNotice = await regrant(commitment);
      return v;
    },
    /**
     * Recipient class, after load(): null when the recipient's grant was already current;
     * "reshared" when the recipient had changed its key since the last save and this load
     * granted the entry to the new key (nothing for the account to do); "save_again" when that
     * grant couldn't be made, so the recipient can't read the entry until the account saves it again.
     */
    recipientNotice: null,
    /** Adds another passkey (another ecosystem's) for this account's owner factor. */
    async addPasskey() {
      if (!factor) throw new Error("This vault has no owner factor");
      sealKey = null;
      await keyOf(); // a fresh ticket for the new wrap
      return factor.addPasskey();
    },
    /** The vault this page's key owns now, without taking anything over (null: this key holds no entry). */
    async peek() {
      try { return await opened(await call("open", await signed("open"))); }
      catch (e) { if (e.code === "no_entry") return null; throw e; }
    },
    /** Seals and saves the vault (the newest of overlapping saves wins). */
    save(vault) {
      return serialize(async () => {
        const d = await enrolled();
        const previous = owns ? payloadOf(await client.ownEntry({ scope, devicePubHex: d.devicePubHex }))?.content_commitment : await takeOver();
        const blob = await sealed(vault, previous);
        const timestamp = now();
        const sig = await d.keypair.sign(await sealMessage(domain, tenant, bucket, timestamp, await commitmentOfSealed(blob), previous || undefined));
        const { content_commitment } = await call("seal", { sealed: blob, device_pub_key: d.devicePubHex, identity_hash: d.enrollment.identity_hash,
          idv_attestation_sig: d.enrollment.idv_attestation_sig, timestamp, signature: toBase64(sig), ...(previous ? { replaces: previous } : {}) });
        const own = await client.ownEntry({ scope, devicePubHex: d.devicePubHex });
        const { envelope, submissionId } = await buildEnvelope({ op: own ? "replace" : "submit", scope, keypair: d.keypair, devicePubHex: d.devicePubHex,
          enrollment: d.enrollment, beacon: await client.beacon(), payload: { content_commitment }, oldSubmissionId: own?.submission_id });
        await client.submit(envelope);
        await published(submissionId);
        owns = true;
        if (recipient) await grantRecipient(content_commitment);
        return { content_commitment, submissionId };
      });
    },
    /** Drops the vault and withdraws the account's entry. */
    erase() {
      return serialize(async () => {
        if (!(await takeOver()) && !owns) return { erased: false };
        const d = await enrolled();
        await call("erase", await signed("erase"));
        item = null;
        const own = await client.ownEntry({ scope, devicePubHex: d.devicePubHex });
        if (own) {
          const { envelope } = await buildEnvelope({ op: "withdraw", scope, keypair: d.keypair, devicePubHex: d.devicePubHex,
            enrollment: d.enrollment, beacon: await client.beacon(), oldSubmissionId: own.submission_id });
          await client.submit(envelope);
          await published(null, true);
        }
        owns = false;
        return { erased: true };
      });
    },
    /** The recipient's answers to this account (recipient class), opened here: [{id, text, at}]. */
    async replies() {
      if (!recipient) throw new Error("replies are for the recipient class");
      if (!item) {
        if (!(await takeOver())) return [];
        await opened(await call("open", await signed("open")));
      }
      return answersOf({ fetchImpl, root, items, scope: scopeStr, itemId: item.itemId, itemKeyHex: item.itemKeyHex });
    },
    /** Forgets this page's key (sign-out). */
    forget() { device = null; owns = false; sealKey = null; splitOnly = null; item = null; factor?.forget?.(); },
  };
  return api;
}

/** An item's answers, opened with its key: [{id, text, at}]. */
async function answersOf({ fetchImpl, root, items, scope, itemId, itemKeyHex }) {
  const res = await fetchImpl(`${root}/${items}/answers/${itemId}`);
  const out = await res.json().catch(() => ({}));
  if (!res.ok) throw Object.assign(new Error(out.error || `HTTP ${res.status}`), { status: res.status, code: out.code });
  const list = [];
  for (const r of out.answers || []) {
    try {
      const m = await openAnswer(itemKeyHex, scope, itemId, r.sealed);
      if (typeof m?.text === "string") list.push({ id: r.id, text: m.text, at: m.at || r.at });
    } catch { /* not under this item's key */ }
  }
  return list;
}

/** The browser's passkeys as the owner factor (rpId: this site), or null where there are none (servers, tests). */
function defaultFactor() {
  const host = globalThis.location?.hostname;
  return globalThis.navigator?.credentials?.get && host ? passkeyFactor({ rpId: host }) : null;
}

/** An account's seal keys for a bucket: {key, splitKey} (enclave half + RA half after sign-in, plus the owner factor). */
async function accountSealKey({ ledger, tenant, sealScope, idToken, gateBase, ohttpConfigs, root, fetchImpl, factor }) {
  return ownerKeysFor({ gateBase, ohttpConfigs, raHalfUrl: `${root}/ledger/wire-half`, ledger, tenant, scope: sealScope, proof: { id_token: await idToken() }, fetchImpl, factor });
}

/**
 * The recipient's side of a recipient-class store (Informant's desk): its
 * directory keys come from its own account's split key, so it keeps nothing.
 * It reads only what was granted to its address, and answers under each
 * item's own key.
 *   const desk = createVaultRecipient({ tenant, bucket, idToken })
 *   await desk.publish()          -> its directory entry (keys on the ledger)
 *   await desk.inbox()            -> [{content_commitment, item_id, entry, replies}] opened here
 *   await desk.reply(item, text)  -> an answer sealed under that item's key
 * Same options as createSealedVault; getHeaders defaults to the ID token as a bearer.
 *
 * An org recipient (o.org = {id, base?}): the directory keys are the org's
 * own key D (orgKeys.js), made on a member's device and wrapped to each
 * member's personal key, which comes from that member's owner key (split key
 * plus passkey factor; required, so no operator component re-derives it).
 * Each member reads with the same D; publish() moves the directory onto the
 * org's current version, signed by a key the member holds (an earlier
 * version, or the account's own key from before the org); inbox() also opens
 * grants made to the desk's earlier keys, so a rekey loses no report.
 */
export function createVaultRecipient({ tenant, bucket, idToken, items = "vault", base = "/api", gateBase = "https://attest.thumbprint.us:8443",
  ledger = "community", ohttpConfigs, fetchImpl = globalThis.fetch, getHeaders, factor = defaultFactor(), org = null } = {}) {
  if (!tenant || !bucket || typeof idToken !== "function") throw new Error("createVaultRecipient: tenant, bucket and idToken are required");
  const root = base.replace(/\/$/, "");
  const scopeStr = `${tenant}/store/${bucket}`;
  const sealScope = storeSealScope(tenant, bucket);
  const token = async () => {
    const t = await idToken();
    if (!t) throw Object.assign(new Error("Sign in first."), { code: "signed_out" });
    return t;
  };
  const headers = async () => ({ "Content-Type": "application/json", ...(getHeaders ? await getHeaders() : { Authorization: `Bearer ${await token()}` }) });
  let keys = null, splitOnlyKey = null, accountKeys = null, held = [], orgState = null;
  const itemKeys = new Map();
  const itemOpener = new Map();
  const orgClient = org ? createOrgKeys({ base: (org.base || `${root}/orgs`).replace(/\/$/, ""), fetchImpl, headers: async () => {
    const { "Content-Type": _ct, ...h } = await headers(); return h; } }) : null;
  const keysOf = async () => {
    if (keys) return keys;
    const k = await accountSealKey({ ledger, tenant, sealScope, idToken: token, gateBase, ohttpConfigs, root, fetchImpl, factor });
    splitOnlyKey = k.key === k.splitKey ? null : k.splitKey;
    if (!org) return (keys = await recipientKeys(k.key));
    if (!splitOnlyKey) throw Object.assign(new Error("Add a passkey first: the desk's key is wrapped to a key only your passkeys open."), { code: "passkey_required" });
    accountKeys = await recipientKeys(k.key);
    const orgId = typeof org.id === "function" ? await org.id() : org.id;
    const memberKey = await sha256Hex(encoder.encode(`shyware-org-member-key-v1\0${tenant}\0${orgId}\0${k.key}`));
    const opened = await orgClient.open(orgId, memberKey, { manage: true });
    orgState = opened.state;
    if (!opened.current) throw Object.assign(new Error("You don't hold the desk's key yet: a desk member who holds it wraps it for you the next time they open the desk."), { code: "waiting_for_wrap" });
    held = [...opened.versions.values()].filter((v) => v.address !== opened.current.keys.address);
    return (keys = opened.current.keys);
  };
  async function call(method, path, body) {
    const res = await fetchImpl(`${root}/${items}/${path}`, { method, headers: await headers(), ...(body ? { body: JSON.stringify(body) } : {}) });
    const out = await res.json().catch(() => ({}));
    if (!res.ok) throw Object.assign(new Error(out.error || `HTTP ${res.status}`), { status: res.status, code: out.code });
    return out;
  }
  return {
    scope: scopeStr,
    /** Publishes this account's keys as the recipient (idempotent: the same keys every time). */
    async publish() {
      const k = await keysOf();
      if (org) {
        let have;
        try { have = await call("GET", "recipient"); } catch (e) {
          if (e.code !== "no_recipient") throw e;
          return call("POST", "recipient", { mailbox_id: k.mailboxId, kem_pub: k.kemPubHex, owner_pub: k.ownerPubHex });
        }
        if (have.kem_pub === k.kemPubHex && have.owner_pub === k.ownerPubHex) return have;
        // The directory holds an earlier key: one this member holds signs the move to the org's current version.
        const mine = [...held, accountKeys, splitOnlyKey ? await recipientKeys(splitOnlyKey) : null].filter(Boolean);
        const from = mine.find((m) => m.kemPubHex === have.kem_pub && m.ownerPubHex === have.owner_pub);
        if (!from) throw Object.assign(new Error("The desk's published key is not one you hold."), { code: "not_owner" });
        const dataJSON = JSON.stringify({ mailbox_id: have.mailbox_id, version: Number(have.version) + 1, kem_pub: k.kemPubHex, owner_pub: k.ownerPubHex });
        const signature = toBase64(await from.owner.sign(await rekeyMessage(dataJSON)));
        return call("POST", "recipient/rekey", { data: JSON.parse(dataJSON), signature });
      }
      try { return await call("POST", "recipient", { mailbox_id: k.mailboxId, kem_pub: k.kemPubHex, owner_pub: k.ownerPubHex }); } catch (e) {
        if (e.code !== "already_published" || !splitOnlyKey) throw e;
        // Published before the owner factor: replace those keys with these, signed by the published owner key.
        const have = await call("GET", "recipient");
        const old = await recipientKeys(splitOnlyKey);
        if (have.kem_pub !== old.kemPubHex || have.owner_pub !== old.ownerPubHex) throw e;
        const dataJSON = JSON.stringify({ mailbox_id: have.mailbox_id, version: Number(have.version) + 1, kem_pub: k.kemPubHex, owner_pub: k.ownerPubHex });
        const signature = toBase64(await old.owner.sign(await rekeyMessage(dataJSON)));
        return call("POST", "recipient/rekey", { data: JSON.parse(dataJSON), signature });
      }
    },
    /** This account's recipient keys, public parts only: {mailbox_id, kem_pub, owner_pub, address}. */
    async publicKeys() {
      const k = await keysOf();
      return { mailbox_id: k.mailboxId, kem_pub: k.kemPubHex, owner_pub: k.ownerPubHex, address: k.address };
    },
    /**
     * Replaces the published keys (which must be this one's) with next's: another recipient client for
     * the same address under a different key (a new owner factor, an org's new desk key), signed by the
     * published owner key. Accounts re-grant to the new key the next time they open their entry.
     */
    async rekeyTo(next) {
      const k = await keysOf();
      const have = await call("GET", "recipient");
      if (have.kem_pub !== k.kemPubHex || have.owner_pub !== k.ownerPubHex) throw Object.assign(new Error("The published key is not this one's"), { code: "not_owner" });
      const n = await next.publicKeys();
      const dataJSON = JSON.stringify({ mailbox_id: have.mailbox_id, version: Number(have.version) + 1, kem_pub: n.kem_pub, owner_pub: n.owner_pub });
      const signature = toBase64(await k.owner.sign(await rekeyMessage(dataJSON)));
      return call("POST", "recipient/rekey", { data: JSON.parse(dataJSON), signature });
    },
    /** Whether the published key is this account's. */
    async published() {
      const k = await keysOf();
      try { return (await call("GET", "recipient")).kem_pub === k.kemPubHex; } catch (e) { if (e.code === "no_recipient") return false; throw e; }
    },
    /** Every live item granted to this address, opened here (each read is logged by the server). */
    async inbox() {
      const current = await keysOf();
      // The current key, and for an org member the desk's earlier keys it holds that were ever the
      // directory's (grants made before a rekey): one request, each address signed by its own key.
      const dir = held.length ? await call("GET", "recipient/keys").catch(() => null) : null;
      const known = new Set(dir?.addresses || []);
      const mine = [current, ...held.filter((k) => known.has(k.address))];
      const timestamp = Math.floor(Date.now() / 1000);
      const keys = [];
      for (const k of mine) keys.push({ address: k.address, timestamp, signature: toBase64(await k.owner.sign(await accessMessage(scopeStr, k.address, timestamp))) });
      const out = await call("POST", "inbox", mine.length === 1 ? keys[0] : { keys });
      const byAddress = new Map(mine.map((k) => [k.address, k]));
      const list = [];
      for (const e of out.entries || []) {
        try {
          const k = byAddress.get(e.grant?.grantee) || current;
          const o = itemOf(e.sealed);
          if (!o || o.item_id !== e.grant?.item_id || o.signer !== e.grant?.signer) continue;
          if (list.some((x) => x.item_id === o.item_id)) continue; // granted to more than one of the desk's keys
          const itemKeyHex = await openGrant(k, e.grant);
          itemKeys.set(o.item_id, itemKeyHex);
          itemOpener.set(o.item_id, k);
          const entry = await openItem(itemKeyHex, scopeStr, e.sealed);
          const replies = await answersOf({ fetchImpl, root, items, scope: scopeStr, itemId: o.item_id, itemKeyHex });
          list.push({ content_commitment: e.content_commitment, item_id: o.item_id, tag: o.item_id, grant_id: e.grant.grant_id, purpose: e.grant.purpose, entry, replies, sealed: e.sealed });
        } catch { /* a grant this key can't open */ }
      }
      return list;
    },
    /** Answers an item granted to this recipient, sealed under the item's own key. */
    async reply(item, text) {
      const current = await keysOf();
      const itemId = item?.item_id || item?.tag;
      const k = itemOpener.get(itemId) || current;
      const itemKeyHex = itemKeys.get(itemId);
      if (!itemKeyHex) throw Object.assign(new Error("Open the inbox first."), { code: "not_granted" });
      const msg = { text: String(text || ""), at: new Date().toISOString() };
      if (!msg.text.trim()) throw new Error("Write an answer first.");
      const sealed = await sealAnswer(itemKeyHex, scopeStr, itemId, msg);
      const timestamp = Math.floor(Date.now() / 1000);
      const signature = toBase64(await k.owner.sign(await answerMessage(scopeStr, itemId, sealed, timestamp)));
      return call("POST", "reply", { item_id: itemId, address: k.address, sealed, timestamp, signature });
    },
    /** An org recipient's key state from its last open: {versions, holds, waiting, can_manage, ...} (orgKeys GET /keys). */
    orgState() { return orgState; },
    forget() { keys = null; held = []; orgState = null; itemKeys.clear(); itemOpener.clear(); },
  };
}
