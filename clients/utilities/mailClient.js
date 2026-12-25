// mailClient.js -- the device side of mail on the shychat core
// (adapters/server/tenantMail.cjs is the server's side).
//
// A mailbox is a two-list scope on the ledger with an address and an
// ML-KEM-768 public key made on its owner's device. Sending encrypts each
// message to the recipient mailbox's key: a fresh encapsulation, an AES-256-GCM
// key from the shared secret (HKDF, bound to the mailbox's scope), and the
// sealed message. Only the recipient's device can open it; the server and the
// ledger hold ciphertext. Each message is its own List 1 record under a
// one-time identity hash (/enroll/oidc over a fresh message nonce), so the
// ledger can't tell which messages one account sent.
//
// Keep the mailbox seed (kemSeedHex): it is the only key that opens the
// mailbox. Lose it and the mail is unreadable; no server can recover it.
//
// Internet mail: send() to an outside address goes through the server's relay
// as plaintext (the residual); a sealed copy can go to your own mailbox.

import { buildEnvelope, createDeviceKey, createTwoListClient, deviceKeyFromSeed } from "./twoListClient.js";
import { enrollWithAccount } from "./enrollment.js";

export const MAIL_CONTRACT = "shymail-v1";
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const MAILBOX = /^m-[0-9a-f]{32}$/;
const MAX_TEXT = 40 * 1024;

const webCrypto = () => globalThis.crypto;
const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const fromHex = (hex) => Uint8Array.from((String(hex).match(/.{2}/g) || []).map((b) => parseInt(b, 16)));
const toBase64 = (bytes) => { let s = ""; for (const b of bytes) s += String.fromCharCode(b); return btoa(s); };
const fromBase64 = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
let kem;
const mlKem768 = async () => (kem ||= (await import("@noble/post-quantum/ml-kem.js")).ml_kem768);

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

/**
 * createMail({tenant, ledger, gateBase, getIdToken, getHeaders, base?, fetchImpl?})
 *   tenant      the mail tenant on the shared ledger (e.g. "keybox-mail")
 *   ledger      the ledger's name at the enclave ("community")
 *   gateBase    the enclave's URL
 *   getIdToken  async () => the signed-in account's OIDC ID token (auth.oidc)
 *   getHeaders  async () => the consumer server's auth headers
 *   base        the server's mail prefix (default "/api/mail"); ledger routes at `${base}/ledger`, no auth
 */
export function createMail({ tenant, ledger, gateBase, getIdToken, getHeaders, base = "/api/mail", fetchImpl = globalThis.fetch } = {}) {
  if (!tenant || !ledger || !gateBase || typeof getIdToken !== "function") throw new Error("createMail: tenant, ledger, gateBase and getIdToken are required");
  const root = base.replace(/\/$/, "");
  const chain = createTwoListClient({ base: `${root}/ledger`, fetchImpl });
  const pinned = new Map(); // address -> kem_pub first seen (the directory is the server's word)

  async function api(path, init = {}) {
    const headers = { ...(init.body ? { "Content-Type": "application/json" } : {}), ...(getHeaders ? await getHeaders() : {}) };
    const res = await fetchImpl(root + path, { ...init, headers });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw Object.assign(new Error(body.error || `HTTP ${res.status}`), { status: res.status, code: body.code });
    return body;
  }
  const checkId = (id) => { if (!MAILBOX.test(id || "")) throw new Error("Invalid mailbox id"); return id; };

  async function deliver(mailboxId, kemPubHex, message, keep) {
    const scopeText = mailboxScope(tenant, checkId(mailboxId));
    const device = await createDeviceKey();
    const messageNonce = toHex(webCrypto().getRandomValues(new Uint8Array(32)));
    const enrollment = await enrollWithAccount({ gateBase, ledger, scope: scopeText, devicePubHex: device.devicePubHex, idToken: await getIdToken(), messageNonce, fetchImpl });
    const payload = await sealMail(kemPubHex, scopeText, message);
    const { envelope, submissionId } = await buildEnvelope({ op: "submit", scope: { tenant, core: "chat", scopingId: mailboxId },
      keypair: device.keypair, devicePubHex: device.devicePubHex, enrollment, beacon: await chain.beacon(), payload });
    await chain.submit(envelope);
    return { submissionId, ...(keep ? { seedHex: device.seedHex, enrollment } : {}) };
  }

  return {
    /** {mailboxes: [{id, address, kem_pub}], domain, outbound} */
    listMailboxes: async () => api("/mailboxes"),

    /** Opens stem@domain with keys from createMailKeys() (keep keys.kemSeedHex). */
    async createMailbox(stem, keys) {
      return (await api("/mailboxes", { method: "POST", body: JSON.stringify({ stem, kem_pub: keys.kemPubHex }) })).mailbox;
    },

    /** The recipient mailbox for a local address, with its key pinned on first sight. */
    async lookup(address) {
      const { mailbox } = await api(`/lookup?address=${encodeURIComponent(address)}`);
      const seen = pinned.get(mailbox.address);
      if (seen && seen !== mailbox.kem_pub) throw Object.assign(new Error(`The key for ${mailbox.address} changed; not sending`), { code: "key_changed" });
      pinned.set(mailbox.address, mailbox.kem_pub);
      return mailbox;
    },
    /** Pins a key the app stored earlier (address -> kem_pub). */
    pin: (address, kemPubHex) => pinned.set(String(address).toLowerCase(), kemPubHex),

    /**
     * Sends {from (your address), to (addresses), subject, text}. Local
     * recipients get a sealed copy each; outside recipients go through the
     * relay (plaintext). copyTo: your own mailbox {id, kem_pub} for a sealed
     * sent copy. Returns {delivered: [{to, submissionId}], outbound}.
     */
    async send({ from, to, subject = "", text, copyTo = null, keep = false }) {
      const recipients = (Array.isArray(to) ? to : [to]).map((x) => String(x || "").trim().toLowerCase()).filter(Boolean);
      if (!recipients.length || recipients.length > 10) throw new Error("Send to 1 to 10 addresses");
      if (typeof text !== "string" || encoder.encode(text).length > MAX_TEXT || String(subject).length > 998) throw new Error("A message is up to 40 KiB of text");
      const { domain } = await api("/mailboxes");
      const local = recipients.filter((x) => x.endsWith("@" + domain));
      const outside = recipients.filter((x) => !x.endsWith("@" + domain));
      const message = { from, to: recipients, subject: String(subject), text, at: new Date().toISOString() };
      const delivered = [];
      for (const address of local) {
        const box = await this.lookup(address);
        delivered.push({ to: address, ...(await deliver(box.id, box.kem_pub, message, keep)) });
      }
      const outbound = outside.length
        ? (await api("/outbound", { method: "POST", body: JSON.stringify({ from, to: outside, subject: message.subject, text }) })).sent
        : null;
      if (copyTo) delivered.push({ to: from, copy: true, ...(await deliver(copyTo.id, copyTo.kem_pub, { ...message, sent: true }, keep)) });
      return { delivered, outbound };
    },

    /** Withdraws a delivered message this device kept the key for (send({keep: true})). */
    async unsend({ mailboxId, submissionId, seedHex, enrollment }) {
      const device = await deviceKeyFromSeed(seedHex);
      const { envelope } = await buildEnvelope({ op: "withdraw", scope: { tenant, core: "chat", scopingId: checkId(mailboxId) },
        keypair: device.keypair, devicePubHex: device.devicePubHex, enrollment, beacon: await chain.beacon(), oldSubmissionId: submissionId });
      return chain.submit(envelope);
    },

    /** The mailbox's published mail, opened with its keys, newest first. */
    async read(mailboxId, keys) {
      const scopeText = mailboxScope(tenant, checkId(mailboxId));
      const { records } = await chain.records(mailboxId);
      const out = [];
      for (const s of records?.submissions || []) {
        const m = await openMail(keys, scopeText, s.payload);
        if (m) out.push({ submissionId: s.submission_id, ...m });
      }
      return out.sort((a, b) => (a.at > b.at ? -1 : a.at < b.at ? 1 : a.submissionId < b.submissionId ? -1 : 1));
    },
  };
}
