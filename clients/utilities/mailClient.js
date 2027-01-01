// mailClient.js -- the device side of mail and the key directory on the
// shychat core (adapters/server/tenantMail.cjs is the server's side).
//
// A public key per recipient: every Keybox address (hosted mailbox, "mail")
// and every outside address that published a key ("key") has an ML-KEM-768
// key and an ML-DSA-65 owner key. Two tiers (tenantMail.cjs):
//   lite     the directory and sealed mail are on the tenant's server; keys
//            come from the owner's passkey (keySource: passkeyKeySource()).
//   shyware  Keybox x Shyware: the directory is the ledger (by address hash);
//            each mailbox's keys come from the account's mail owner key: a
//            key split between the enclave and the tenant's RA (scope
//            "<tenant>/mail/seal", released on sign-in, over Oblivious HTTP)
//            plus the account's passkey part (required), so no operator
//            component re-derives them. Versions published before that
//            (2026-12-31) came from the enclave alone (POST /mail/key); they
//            still open old mail, and a mailbox moves onto owner-key keys
//            (a rekey) the next time its owner reads it.
// Either way the owner remembers nothing and the server holds no private key.
//
// Sealing: a fresh encapsulation to the recipient's key, an AES-256-GCM key
// from the shared secret (HKDF, bound to the entry's scope), the sealed
// message. Mail to a hosted mailbox goes on the ledger, one List 1 record per
// message under a one-time identity hash. Mail to an outside address that has
// a key is sealed the same way and returned armored, to send through any
// ordinary mail server (armor()/openArmored()). Outside addresses without a
// key, and mail from the internet, are ordinary mail.

import { buildEnvelope, createDeviceKey, createTwoListClient, deviceKeyFromSeed, entryNonce } from "./twoListClient.js";
import { enrollWithAccount } from "./enrollment.js";
import { keyFromSeed } from "./mldsa.js";
import { preferredConfig, sealedFetch } from "./ohttp.js";
import { toHex, fromHex, toBase64, fromBase64, concat } from "./encoding.js";
import { ownerKeysFor } from "./splitKey.js";
import { defaultAdmit } from "./browserDevice.js";

export const MAIL_CONTRACT = "shymail-v1";
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const MAILBOX = /^m-[0-9a-f]{32}$/;
const MAX_TEXT = 40 * 1024;

const webCrypto = () => globalThis.crypto;
let kem;
const mlKem768 = async () => (kem ||= (await import("@noble/post-quantum/ml-kem.js")).ml_kem768);

/** The split key's scope for a mail account's owner key. */
export const mailSealScope = (tenant) => `${tenant}/mail/seal`;
/** The mail owner key's label: sha256(this || enclave half || RA half), then the passkey part on top. */
export const MAIL_OWNER_LABEL = "shyware-mail-owner-key-v1\0";
const sha512 = async (label, keyHex) => new Uint8Array(await webCrypto().subtle.digest("SHA-512", concat(encoder.encode(label), fromHex(keyHex))));
/** A shyware-tier mailbox's seeds for one version, from the account's mail owner key: {kem_seed, owner_seed} (hex). */
export async function mailboxSeedsFromOwnerKey(ownerKeyHex, mailboxId, version) {
  if (!/^[0-9a-f]{64}$/.test(ownerKeyHex || "") || !MAILBOX.test(mailboxId || "") || !Number.isSafeInteger(version) || version < 1) throw new Error("mailboxSeedsFromOwnerKey: owner key, mailbox id and version");
  const kem = await sha512(`shyware-mail-kem-v2\0${mailboxId}\0${version}\0`, ownerKeyHex);
  const owner = await sha512(`shyware-mail-owner-v2\0${mailboxId}\0${version}\0`, ownerKeyHex);
  return { kem_seed: toHex(kem), owner_seed: toHex(owner.subarray(0, 32)) };
}

/** The scope string a mailbox's messages are sealed, signed and enrolled under. */
export const mailboxScope = (tenant, mailboxId) => `${tenant}/chat/${mailboxId}`;

/** A mailbox's keys from its 64-byte ML-KEM-768 seed (d || z). */
export async function mailKeysFromSeed(kemSeedHex) {
  const seed = fromHex(kemSeedHex || "");
  if (seed.length !== 64) throw new Error("an ML-KEM-768 seed is 64 bytes");
  const { publicKey, secretKey } = (await mlKem768()).keygen(seed);
  return { kemSeedHex, kemPubHex: toHex(publicKey), decapsulate: async (ct) => (await mlKem768()).decapsulate(ct, secretKey) };
}

/** Fresh mailbox keys; store kemSeedHex on the device. */
export async function createMailKeys() {
  return mailKeysFromSeed(toHex(webCrypto().getRandomValues(new Uint8Array(64))));
}

async function aesKey(sharedSecret, scope, usage) {
  const ikm = await webCrypto().subtle.importKey("raw", sharedSecret, "HKDF", false, ["deriveKey"]);
  return webCrypto().subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: encoder.encode(`shymail-key-v1\0${scope}`) },
    ikm, { name: "AES-GCM", length: 256 }, false, [usage]);
}

/** Seals a message {from, to, subject, text, at, ...} to a mailbox's public key. */
export async function sealMail(kemPubHex, scope, message) {
  const { cipherText, sharedSecret } = (await mlKem768()).encapsulate(fromHex(kemPubHex));
  const iv = webCrypto().getRandomValues(new Uint8Array(12));
  const ct = await webCrypto().subtle.encrypt({ name: "AES-GCM", iv, additionalData: encoder.encode(scope) },
    await aesKey(sharedSecret, scope, "encrypt"), encoder.encode(JSON.stringify(message)));
  return { v: MAIL_CONTRACT, kem_ct: toBase64(cipherText), iv: toBase64(iv), ct: toBase64(new Uint8Array(ct)) };
}

/** Opens a sealed message with the mailbox's keys, or null when it isn't for them. */
export async function openMail(keys, scope, payload) {
  if (payload?.v !== MAIL_CONTRACT || typeof payload.kem_ct !== "string" || typeof payload.iv !== "string" || typeof payload.ct !== "string") return null;
  try {
    const secret = await keys.decapsulate(fromBase64(payload.kem_ct));
    const plain = await webCrypto().subtle.decrypt({ name: "AES-GCM", iv: fromBase64(payload.iv), additionalData: encoder.encode(scope) },
      await aesKey(secret, scope, "decrypt"), fromBase64(payload.ct));
    const m = JSON.parse(decoder.decode(plain));
    return typeof m?.text === "string" ? m : null;
  } catch {
    return null;
  }
}

const ARMOR_BEGIN = "-----BEGIN KEYBOX MESSAGE-----", ARMOR_END = "-----END KEYBOX MESSAGE-----";

/** A sealed message as text for an ordinary email body: {mailbox_id, sealed payload} in base64. */
export function armor(mailboxId, payload) {
  const b64 = toBase64(encoder.encode(JSON.stringify({ mailbox_id: mailboxId, ...payload })));
  return [ARMOR_BEGIN, ...(b64.match(/.{1,76}/g) || []), ARMOR_END].join("\n");
}

/** The {mailbox_id, payload} inside an armored message, or null. */
export function unarmor(text) {
  const m = String(text || "").match(/-----BEGIN KEYBOX MESSAGE-----([\s\S]*?)-----END KEYBOX MESSAGE-----/);
  if (!m) return null;
  try {
    const { mailbox_id, ...payload } = JSON.parse(decoder.decode(fromBase64(m[1].replace(/\s+/g, ""))));
    return MAILBOX.test(mailbox_id || "") ? { mailboxId: mailbox_id, payload } : null;
  } catch { return null; }
}

/** What an entry's current owner key signs to replace its keys (core tx.RekeyMessage). */
export async function rekeyMessage(dataJSON) {
  const d = JSON.parse(dataJSON);
  const sum = new Uint8Array(await webCrypto().subtle.digest("SHA-256", encoder.encode(dataJSON)));
  return encoder.encode(`shychat-rekey-v1:${d.mailbox_id}:${d.version}:${toHex(sum)}`);
}

/**
 * createMail({tenant, keySource?, ledger?, gateBase?, ohttpConfigs?, getIdToken?, getHeaders, base?, fetchImpl?})
 *   tenant        the mail tenant (e.g. "keybox-mail")
 *   keySource     async ({mailboxId, version}) => {kem_seed, owner_seed}: lite keys (passkeyKeySource())
 *   getHeaders    async () => the consumer server's auth headers
 *   base          the server's mail prefix (default "/api/mail"); ledger routes at `${base}/ledger`
 *   Keybox x Shyware (tier "shyware") also needs:
 *   ledger        the ledger's name at the enclave ("community")
 *   gateBase      the enclave's URL
 *   ohttpConfigs  the enclave's pinned Oblivious HTTP key configurations (hex), for /mail/key
 *   getIdToken    async () => the signed-in account's OIDC ID token (auth.oidc)
 *   factor        the account's passkey part (ownerFactor.sitePasskeyFactor): required for shyware keys
 *   raHalfUrl     the RA's half route (default `${base}/ledger/wire-half`)
 */
export function createMail({ tenant, keySource = null, ledger, gateBase, ohttpConfigs, getIdToken, getHeaders, base = "/api/mail", fetchImpl = globalThis.fetch,
  factor = null, raHalfUrl, browserDevice } = {}) {
  if (!tenant) throw new Error("createMail: tenant is required");
  const needLedger = () => { if (!ledger || !gateBase || typeof getIdToken !== "function") throw new Error("Keybox x Shyware needs ledger, gateBase and getIdToken"); };
  const root = base.replace(/\/$/, "");
  const chain = createTwoListClient({ base: `${root}/ledger`, core: "chat", fetchImpl,
    admit: defaultAdmit({ browserDevice, tenant, ledger, gateBase, getIdToken, getHeaders, fetchImpl, ohttpConfigs }) });
  const pinned = new Map(); // address -> {mailbox_id, version, kem_pub} last seen on the ledger
  const keyCache = new Map(); // `${mailbox_id}:${version}` -> keys

  async function api(path, init = {}) {
    const headers = { ...(init.body ? { "Content-Type": "application/json" } : {}), ...(getHeaders ? await getHeaders() : {}) };
    const res = await fetchImpl(root + path, { ...init, headers });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw Object.assign(new Error(body.error || `HTTP ${res.status}`), { status: res.status, code: body.code });
    return body;
  }
  const checkId = (id) => { if (!MAILBOX.test(id || "")) throw new Error("Invalid mailbox id"); return id; };
  const newId = () => "m-" + toHex(webCrypto().getRandomValues(new Uint8Array(16)));

  let ownerKey = null;
  /** The account's mail owner key (split key + passkey part); the passkey part is required. */
  async function mailOwnerKey() {
    needLedger();
    if (!factor) throw Object.assign(new Error("Add a passkey first: Keybox x Shyware keys open only with your sign-in plus a passkey."), { code: "passkey_required" });
    return (ownerKey ||= ownerKeysFor({ gateBase, ohttpConfigs, raHalfUrl: raHalfUrl || `${root}/ledger/wire-half`, ledger, tenant, scope: mailSealScope(tenant),
      proof: { id_token: await getIdToken() }, label: MAIL_OWNER_LABEL, factor, fetchImpl }).then((k) => k.key).catch((e) => { ownerKey = null; throw e; }));
  }
  const keysOfSeeds = async (seeds) => ({ ...(await mailKeysFromSeed(seeds.kem_seed)), owner: await keyFromSeed(seeds.owner_seed) });
  /** The kem_pub an entry published for a version (current or history), or null. */
  const publishedKem = (entry, version) => !entry ? null
    : entry.version === version ? entry.kem_pub : ((entry.history || []).find((h) => h.version === version)?.kem_pub || null);

  /**
   * An entry's keys for one version: from the passkey (lite), or (shyware) from the account's mail
   * owner key; a version published before the owner key (its kem_pub isn't the owner key's) is
   * re-derived by the enclave (/mail/key), which still opens old mail.
   */
  async function keysFor(mailboxId, version, tier = "lite", entry = null) {
    const cacheKey = `${tier}:${checkId(mailboxId)}:${version}`;
    if (keyCache.has(cacheKey)) return keyCache.get(cacheKey);
    if (tier === "lite") {
      if (typeof keySource !== "function") throw new Error("createMail: keySource (e.g. passkeyKeySource()) is required for lite keys");
      const keys = await keysOfSeeds(await keySource({ mailboxId, version }));
      keyCache.set(cacheKey, keys);
      return keys;
    }
    const owned = await keysOfSeeds(await mailboxSeedsFromOwnerKey(await mailOwnerKey(), mailboxId, version));
    const expected = publishedKem(entry, version);
    if (!expected || expected === owned.kemPubHex) { keyCache.set(cacheKey, owned); return owned; }
    const legacy = await legacyKeys(mailboxId, version);
    keyCache.set(cacheKey, legacy);
    return legacy;
  }
  /** A version published before the owner key: the enclave alone re-derives it (read-only use). */
  async function legacyKeys(mailboxId, version) {
    needLedger();
    const config = preferredConfig(ohttpConfigs || []);
    if (!config) throw new Error("createMail: ohttpConfigs (the enclave's pinned key configurations) are required for mailbox keys");
    const res = await sealedFetch("/mail/key", { method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ ledger, tenant, mailbox_id: mailboxId, version, id_token: await getIdToken() }) },
      { gateway: gateBase.replace(/\/$/, ""), fetchImpl, config, authority: new URL(gateBase).host });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw Object.assign(new Error(body.error || `HTTP ${res.status}`), { status: res.status, code: body.code });
    return keysOfSeeds(body);
  }
  /** Whether an entry's current key is the owner key's (shyware tier). */
  async function onOwnerKey(entry) {
    const k = await keysOfSeeds(await mailboxSeedsFromOwnerKey(await mailOwnerKey(), entry.mailbox_id, entry.version));
    return k.kemPubHex === entry.kem_pub;
  }
  /** Replaces an entry's current keys with the next version's (owner-key keys), signed by the current owner key. */
  async function rekeyEntry(entry) {
    const [now, next] = [await keysFor(entry.mailbox_id, entry.version, entry.tier, entry), await keysFor(entry.mailbox_id, entry.version + 1, entry.tier)];
    const dataJSON = JSON.stringify({ mailbox_id: entry.mailbox_id, version: entry.version + 1, kem_pub: next.kemPubHex, owner_pub: next.owner.publicKeyHex });
    const signature = toBase64(await now.owner.sign(await rekeyMessage(dataJSON)));
    return api("/rekey", { method: "POST", body: JSON.stringify({ data: JSON.parse(dataJSON), signature }) });
  }

  async function lookup(address) {
    const { entry } = await api(`/lookup?address=${encodeURIComponent(address)}`);
    const a = String(address).trim().toLowerCase();
    const seen = pinned.get(a);
    if (seen && (entry.mailbox_id !== seen.mailbox_id || entry.version < seen.version || (entry.version === seen.version && entry.kem_pub !== seen.kem_pub))) {
      throw Object.assign(new Error(`The ledger's key for ${a} doesn't match the one seen before; not sending`), { code: "key_changed" });
    }
    pinned.set(a, { mailbox_id: entry.mailbox_id, version: entry.version, kem_pub: entry.kem_pub });
    return { ...entry, rekeyed: Boolean(seen && entry.version > seen.version) };
  }

  async function deliver(mailboxId, kemPubHex, message, keep, tier = "shyware") {
    const scopeText = mailboxScope(tenant, checkId(mailboxId));
    if (tier === "lite") {
      const { id } = await api("/sealed", { method: "POST", body: JSON.stringify({ mailbox_id: mailboxId, payload: await sealMail(kemPubHex, scopeText, message) }) });
      return { sealedId: id };
    }
    needLedger();
    const device = await createDeviceKey();
    const beacon = await chain.beacon();
    const entry = await entryNonce(beacon);
    const enrollment = await enrollWithAccount({ gateBase, ledger, scope: scopeText, devicePubHex: device.devicePubHex, idToken: await getIdToken(), messageNonce: entry.id, fetchImpl });
    const payload = await sealMail(kemPubHex, scopeText, message);
    const { envelope, submissionId } = await buildEnvelope({ op: "submit", scope: { tenant, core: "chat", scopingId: mailboxId },
      keypair: device.keypair, devicePubHex: device.devicePubHex, enrollment, beacon, payload, nonce: entry.nonce });
    await chain.submit(envelope);
    return { submissionId, ...(keep ? { seedHex: device.seedHex, enrollment } : {}) };
  }

  async function open(kind, path, extra, tier) {
    const mailbox_id = newId();
    const keys = await keysFor(mailbox_id, 1, tier);
    return (await api(path, { method: "POST", body: JSON.stringify({ ...extra, tier, mailbox_id, kem_pub: keys.kemPubHex, owner_pub: keys.owner.publicKeyHex }) }))[kind];
  }
  const versionsOf = (entry) => [entry.version, ...(entry.history || []).map((h) => h.version)];

  return {
    keysFor,
    lookup,
    /** {mailboxes: [{id, address, kind: "mail"|"key"}], domain, outbound} */
    listMailboxes: async () => api("/mailboxes"),

    /** Opens stem@domain, hosted by the tenant (tier "lite" or "shyware"); nothing to keep. */
    createMailbox: (stem, { tier = "lite" } = {}) => open("mailbox", "/mailboxes", { stem }, tier),

    /** Publishes a key for the signed-in account's verified (outside) email address. */
    publishKey: ({ tier = "lite" } = {}) => open("entry", "/keys", {}, tier),

    /**
     * Sends {from, to, subject, text}. Hosted recipients get a sealed copy on
     * the ledger; outside recipients with a published key get armored
     * ciphertext in `armored` (send it as an ordinary email); other outside
     * recipients go through the relay as plaintext. copyTo: your own hosted
     * mailbox {id, address} for a sealed sent copy.
     */
    async send({ from, to, subject = "", text, copyTo = null, keep = false }) {
      const recipients = (Array.isArray(to) ? to : [to]).map((x) => String(x || "").trim().toLowerCase()).filter(Boolean);
      if (!recipients.length || recipients.length > 10) throw new Error("Send to 1 to 10 addresses");
      if (typeof text !== "string" || encoder.encode(text).length > MAX_TEXT || String(subject).length > 998) throw new Error("A message is up to 40 KiB of text");
      const message = { from, to: recipients, subject: String(subject), text, at: new Date().toISOString() };
      const delivered = [], armored = [], plain = [];
      for (const address of recipients) {
        let entry = null;
        try { entry = await lookup(address); } catch (e) { if (e.status !== 404) throw e; }
        if (entry?.surface_model === "mail") delivered.push({ to: address, ...(await deliver(entry.mailbox_id, entry.kem_pub, message, keep, entry.tier)) });
        else if (entry?.surface_model === "key") {
          armored.push({ to: address, text: armor(entry.mailbox_id, await sealMail(entry.kem_pub, mailboxScope(tenant, entry.mailbox_id), message)) });
        } else plain.push(address);
      }
      const outbound = plain.length
        ? (await api("/outbound", { method: "POST", body: JSON.stringify({ from, to: plain, subject: message.subject, text }) })).sent
        : null;
      if (copyTo) {
        const own = await lookup(copyTo.address);
        delivered.push({ to: from, copy: true, ...(await deliver(own.mailbox_id, own.kem_pub, { ...message, sent: true }, keep, own.tier)) });
      }
      return { delivered, armored, outbound };
    },

    /** Withdraws a ledger message this device kept the key for (send({keep: true}), tier shyware). */
    async unsend({ mailboxId, submissionId, seedHex, enrollment }) {
      const device = await deviceKeyFromSeed(seedHex);
      const { envelope } = await buildEnvelope({ op: "withdraw", scope: { tenant, core: "chat", scopingId: checkId(mailboxId) },
        keypair: device.keypair, devicePubHex: device.devicePubHex, enrollment, beacon: await chain.beacon(), oldSubmissionId: submissionId });
      return chain.submit(envelope);
    },

    /**
     * A hosted mailbox {id, address}: its sealed ledger mail (opened with every
     * key version it has had) and its ordinary inbound mail, newest first.
     */
    async read({ id, address }) {
      let entry = await lookup(address);
      if (entry.mailbox_id !== checkId(id)) throw new Error("That address belongs to another mailbox");
      // A shyware mailbox still on enclave-only keys moves onto the owner key's (passkey) keys first.
      let upgraded = false;
      if (entry.tier === "shyware" && !(await onOwnerKey(entry))) {
        await rekeyEntry(entry);
        for (let i = 0; i < 20 && !upgraded; i++) {
          const e = await api(`/lookup?address=${encodeURIComponent(address)}`).then((r) => r.entry);
          if (e.version > entry.version) { pinned.set(String(address).trim().toLowerCase(), { mailbox_id: e.mailbox_id, version: e.version, kem_pub: e.kem_pub }); entry = e; upgraded = true; }
          else await new Promise((r) => setTimeout(r, 1500));
        }
        if (!upgraded) throw Object.assign(new Error("The ledger has not published the new key yet"), { code: "ledger_unavailable" });
      }
      const keys = await Promise.all(versionsOf(entry).map((v) => keysFor(id, v, entry.tier, entry)));
      const scopeText = mailboxScope(tenant, id);
      const items = entry.tier === "lite"
        ? (await api(`/sealed/${id}`)).messages.map((x) => ({ sealedId: x.id, payload: x.payload }))
        : ((await chain.records(id)).records?.submissions || []).map((x) => ({ submissionId: x.submission_id, payload: x.payload }));
      const out = [];
      for (const { payload, ...ref } of items) {
        for (const k of keys) {
          const m = await openMail(k, scopeText, payload);
          if (m) { out.push({ ...ref, sealed: true, ...m }); break; }
        }
      }
      const { messages } = await api(`/inbox/${id}`);
      out.push(...messages);
      const sorted = out.sort((a, b) => (a.at > b.at ? -1 : a.at < b.at ? 1 : 0));
      if (upgraded) sorted.upgraded = true; // the mailbox moved onto passkey-bound keys on this read
      return sorted;
    },

    /** Deletes one sealed message (lite) for good. */
    removeSealed: (mailboxId, sealedId) => api(`/sealed/${checkId(mailboxId)}/${encodeURIComponent(sealedId)}`, { method: "DELETE" }),

    /** Deletes one ordinary inbound message for good. */
    removeInbound: (mailboxId, messageId) => api(`/inbox/${checkId(mailboxId)}/${encodeURIComponent(messageId)}`, { method: "DELETE" }),

    /** Opens armored mail sent to one of your published keys (from an ordinary inbox). */
    async openArmored(text) {
      const found = unarmor(text);
      if (!found) return null;
      const { mailboxes } = await api("/mailboxes");
      const mine = (mailboxes || []).find((m) => m.id === found.mailboxId);
      if (!mine) return null;
      const entry = await lookup(mine.address);
      for (const v of versionsOf(entry)) {
        const m = await openMail(await keysFor(found.mailboxId, v, entry.tier, entry), mailboxScope(tenant, found.mailboxId), found.payload);
        if (m) return m;
      }
      return null;
    },

    /** Replaces an entry's keys with the next version's, signed by the current owner key. */
    async rekey({ address }) {
      return rekeyEntry(await lookup(address));
    },
  };
}
