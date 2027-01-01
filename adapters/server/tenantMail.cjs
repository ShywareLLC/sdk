"use strict";

// tenantMail.cjs -- a tenant's mail and key directory on the shychat core,
// server side (clients/utilities/mailClient.js is the device's side).
//
// The idea: a public key per recipient, made for any address, and a mail
// server that talks with ordinary email. Two tiers, one address space:
//
//   lite     (the default) light on this server: the key directory and sealed
//            mail live in this server's database, and the keys come from the
//            owner's passkey on their devices (clients/utilities/passkeyKeys.js),
//            so this server never holds a private key. The directory is this
//            server's word.
//   shyware  (Keybox x Shyware) the directory is the ledger: a recipient's key
//            is immutable public state, named only by a hash of the address,
//            and the enclave re-derives the keys from the sign-in (POST
//            /mail/key, sealed). Mail between hosted mailboxes is one List 1
//            record per message under a one-time identity hash.
//
// Two kinds of entry in either tier:
//
//   mail  a mailbox hosted here (stem@domain). Mail between Keybox addresses
//         is sealed to the recipient's key (kept here for lite, on the ledger
//         for shyware). Mail from the
//         outside internet is ordinary mail: kept here as received, readable
//         by this server, deletable by the owner, never written to the ledger.
//   key   an address hosted elsewhere (e.g. Gmail): only its key is published,
//         after the account's verified email proves the address is theirs.
//         Senders encrypt to it and send through ordinary mail servers.
//
//   createTenantMail({tenant, chainId, domain, authorityKey, refSecret, query, relay?})
//     create(uid, {stem, mailbox_id, kem_pub, owner_pub})        hosted mailbox
//     publishKey(uid, email, {mailbox_id, kem_pub, owner_pub})    key for an outside address
//     list(uid), lookup(address), rekey({data, signature})
//     receive({to, from, subject, text, message_id})              inbound internet mail (gateway)
//     inbox(uid, mailbox_id), remove(uid, mailbox_id, id)         that mail, for the owner
//     outbound(uid, message)                                      internet mail out (`relay`, plaintext)
//   mountMailRoutes(app, {mail, uidOf, emailOf?, middleware, gatewayToken?, ...})
//
// What this server holds: which account owns which entry (an HMAC of the
// account, not its id) and the address, the per-message identity hashes the
// enclave issued (the reconciling authority's linkage), and inbound internet
// mail as received. It holds no private key and cannot open sealed mail.

const crypto = require("node:crypto");
const { createReconcilingAuthority, mountLinkageRoutes, mountWireHalfRoute } = require("./reconcilingAuthority.cjs");
const mldsa = require("./mldsaKey.cjs");
const { createTenantAuthority, TenantAuthorityError } = require("./tenantAuthority.cjs");
const { mountTwoListRoutes, mountMembers } = require("./twoListRoutes.cjs");

const TENANT = /^[a-z0-9][a-z0-9_-]{0,62}$/;
const MAILBOX = /^m-[0-9a-f]{32}$/;
const STEM = /^[a-z0-9](?:[a-z0-9._-]{0,30}[a-z0-9])?$/;
const DOMAIN = /^(?=.{3,253}$)[a-z0-9-]+(\.[a-z0-9-]+)+$/;
const KEM_PUB = /^[0-9a-f]{2368}$/; // ML-KEM-768 encapsulation key, 1184 bytes
const OWNER_PUB = /^[0-9a-f]{3904}$/; // ML-DSA-65 public key, 1952 bytes
const EMAIL = /^[^\s@<>()",;:]{1,64}@[a-z0-9-]+(\.[a-z0-9-]+)+$/i;
const RESERVED = new Set(["abuse", "admin", "administrator", "hostmaster", "info", "mailer-daemon", "no-reply", "noreply", "postmaster",
  "root", "security", "support", "webmaster", "www"]);
const MAX_ENTRIES = 5;
const MAX_TEXT = 48 * 1024;

class TenantMailError extends TenantAuthorityError {}

/** How the ledger names an address (core tx.AddressHash). */
function addressHash(address) {
  return crypto.createHash("sha256").update("shychat-address-v1\0" + String(address).trim().toLowerCase()).digest("hex");
}

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS shymail_entries (
     tenant TEXT NOT NULL, mailbox_id TEXT NOT NULL, address TEXT NOT NULL, kind TEXT NOT NULL, owner_ref TEXT NOT NULL,
     created_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY (tenant, mailbox_id), UNIQUE (tenant, address))`,
  `CREATE INDEX IF NOT EXISTS shymail_entries_owner ON shymail_entries (tenant, owner_ref)`,
  // Lite entries keep their public keys here; shyware entries' keys are on the ledger.
  `ALTER TABLE shymail_entries ADD COLUMN IF NOT EXISTS tier TEXT NOT NULL DEFAULT 'shyware'`,
  `ALTER TABLE shymail_entries ADD COLUMN IF NOT EXISTS kem_pub TEXT`,
  `ALTER TABLE shymail_entries ADD COLUMN IF NOT EXISTS owner_pub TEXT`,
  `ALTER TABLE shymail_entries ADD COLUMN IF NOT EXISTS version INT NOT NULL DEFAULT 1`,
  `ALTER TABLE shymail_entries ADD COLUMN IF NOT EXISTS history TEXT NOT NULL DEFAULT '[]'`,
  `CREATE TABLE IF NOT EXISTS shymail_sealed (
     tenant TEXT NOT NULL, mailbox_id TEXT NOT NULL, id TEXT NOT NULL, payload TEXT NOT NULL,
     received_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY (tenant, mailbox_id, id))`,
  `CREATE TABLE IF NOT EXISTS shymail_inbound (
     tenant TEXT NOT NULL, mailbox_id TEXT NOT NULL, id TEXT NOT NULL, sender TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL,
     message_id TEXT, received_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY (tenant, mailbox_id, id))`,
];

/** What an entry's current owner key signs to replace its keys (core tx.RekeyMessage; lite uses the same). */
function rekeyMessage(dataJSON) {
  const d = JSON.parse(dataJSON);
  const sum = crypto.createHash("sha256").update(dataJSON).digest("hex");
  return Buffer.from(`shychat-rekey-v1:${d.mailbox_id}:${d.version}:${sum}`);
}

const TIERS = new Set(["lite", "shyware"]);
const MAX_SEALED = 64 * 1024;

/**
 * createTenantMail({tenant, domain, refSecret, query, chainId?, authorityKey?, relay?, apiBase?, fetchImpl?})
 *   domain:       the hosted mail domain (addresses are stem@domain)
 *   chainId, authorityKey: the ledger tier (Keybox x Shyware); omit both for lite only.
 *                 authorityKey: the tenant authority's ML-DSA-65 key (manifest governance.authority_keys)
 *   refSecret:    32+ bytes (hex) only this server holds; owner refs are HMACs under it
 *   relay:        async ({from, to, subject, text}) => {id} sends internet mail (omit: outbound off)
 */
function createTenantMail({ tenant, chainId, domain, authorityKey, refSecret, query, relay = null, raSeed, enclavePubKeyHex, apiBase = "http://127.0.0.1:8095", fetchImpl = globalThis.fetch } = {}) {
  if (!TENANT.test(tenant || "")) throw new Error("createTenantMail: tenant is required");
  const premium = Boolean(chainId || authorityKey);
  if (premium && !/^[A-Za-z0-9._-]{1,64}$/.test(chainId || "")) throw new Error("createTenantMail: chainId (shyconfig app.chain_id) is required for the ledger tier");
  if (!DOMAIN.test(domain || "")) throw new Error("createTenantMail: domain is required");
  if (!/^[0-9a-f]{64,}$/i.test(refSecret || "")) throw new Error("createTenantMail: refSecret (32+ bytes, hex) is required");
  if (typeof query !== "function") throw new Error("createTenantMail: query(sql, params) is required");
  if (premium && !authorityKey) throw new Error("createTenantMail: authorityKey is required for the ledger tier");
  const chain = createTenantAuthority({ tenant, chainId: premium ? chainId : undefined, authorityKey: premium ? authorityKey : undefined, apiBase, fetchImpl, Err: TenantMailError, label: "createTenantMail" });
  const secret = Buffer.from(refSecret, "hex");
  let ready;
  const migrate = () => (ready ||= (async () => { for (const sql of SCHEMA) await query(sql, []); })().catch((e) => { ready = null; throw e; }));
  // raSeed (32-byte hex): signs the linkage checkpoints and archives the journal; no recovery.
  // enclavePubKeyHex (the manifest's identity.issuer_pubkey_hex): the RA also holds its half of each
  // account's mail owner key (scope "<tenant>/mail/seal"), released only on the enclave's ticket.
  const reconciler = createReconcilingAuthority({ db: { query }, tenant, core: "mail", ledgerCore: "chat", apiBase, fetchImpl,
    ...(raSeed ? { archiveSeedHex: raSeed } : {}), ...(enclavePubKeyHex ? { enclavePubKeyHex } : {}) });
  const ownerRef = (uid) => crypto.createHmac("sha256", secret).update(`shymail-owner-v1\0${tenant}\0${uid}`).digest("hex");
  const isLocal = (address) => String(address).toLowerCase().endsWith("@" + domain);

  const ledger = (path, init) => chain.fetchJSON(`/${tenant}/chat/${path}`, init);
  // A tx signed elsewhere (a rekey carries the mailbox owner's signature).
  const submit = (type, dataJSON, signature, refused) => chain.call(`/${tenant}/chat/tx`, { method: "POST", headers: { "Content-Type": "application/json" },
    body: `{"type":${type},"signature":${JSON.stringify(signature)},"data":${dataJSON}}` }, refused);
  // Opens a mail or key entry under the tenant authority (tx 1).
  function open(kind, address, { mailbox_id, kem_pub, owner_pub }) {
    const dataJSON = JSON.stringify({ mailbox_id, surface_model: kind, address_hash: addressHash(address), kem_pub, owner_pub });
    return chain.send("chat", 1, dataJSON, "The ledger refused the entry");
  }
  function checkKeys({ mailbox_id, kem_pub, owner_pub } = {}) {
    if (!MAILBOX.test(mailbox_id || "")) throw new TenantMailError(400, "mailbox_id must be m- and 32 hex digits", "invalid_id");
    if (!KEM_PUB.test(kem_pub || "") || !OWNER_PUB.test(owner_pub || "")) throw new TenantMailError(400, "kem_pub (ML-KEM-768) and owner_pub (ML-DSA-65) are required, lowercase hex", "invalid_key");
    return { mailbox_id, kem_pub, owner_pub };
  }
  async function claim(uid, kind, address, keys, tier = "lite") {
    if (!TIERS.has(tier)) throw new TenantMailError(400, "tier is lite or shyware", "invalid_tier");
    if (tier === "shyware" && !premium) throw new TenantMailError(404, "Keybox x Shyware is not offered here", "tier_off");
    await migrate();
    const owner = ownerRef(uid);
    const { rows: mine } = await query(`SELECT count(*) AS n FROM shymail_entries WHERE tenant = $1 AND owner_ref = $2`, [tenant, owner]);
    if (Number(mine[0]?.n || 0) >= MAX_ENTRIES) throw new TenantMailError(409, `An account holds at most ${MAX_ENTRIES} addresses`, "too_many");
    try {
      await query(`INSERT INTO shymail_entries (tenant, mailbox_id, address, kind, owner_ref, tier, kem_pub, owner_pub) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
        [tenant, keys.mailbox_id, address, kind, owner, tier, tier === "lite" ? keys.kem_pub : null, tier === "lite" ? keys.owner_pub : null]);
    } catch { throw new TenantMailError(409, "That address already has a key", "address_taken"); }
    if (tier === "shyware") {
      try {
        await open(kind, address, keys);
      } catch (e) {
        await query(`DELETE FROM shymail_entries WHERE tenant = $1 AND mailbox_id = $2`, [tenant, keys.mailbox_id]).catch(() => {});
        throw e;
      }
    }
    return { id: keys.mailbox_id, address, kind, tier };
  }
  const entryOf = (r) => ({ mailbox_id: r.mailbox_id, surface_model: r.kind, tier: r.tier, kem_pub: r.kem_pub, owner_pub: r.owner_pub,
    version: Number(r.version), history: JSON.parse(r.history || "[]") });
  async function row(where, params) {
    await migrate();
    const { rows } = await query(`SELECT mailbox_id, address, kind, tier, kem_pub, owner_pub, version, history FROM shymail_entries WHERE tenant = $1 AND ${where}`, [tenant, ...params]);
    return rows[0] || null;
  }
  async function owned(uid, mailboxId) {
    await migrate();
    const { rows } = await query(`SELECT address, kind FROM shymail_entries WHERE tenant = $1 AND mailbox_id = $2 AND owner_ref = $3`,
      [tenant, String(mailboxId || ""), ownerRef(uid)]);
    if (!rows.length) throw new TenantMailError(404, "No such mailbox of yours", "not_owner");
    return rows[0];
  }

  return {
    tenant,
    domain,
    linkage: reconciler,
    /** Whether the RA serves its half of the mail owner key (the shyware tier's keys). */
    ownerKeys: Boolean(enclavePubKeyHex),
    isMailboxId: (id) => MAILBOX.test(id || ""),
    isLocal,
    outboundEnabled: Boolean(relay),

    premium,

    /** Opens stem@domain, hosted here, with keys the owner's device derived (tier lite) or the enclave did (shyware). */
    async create(uid, { stem, tier = "lite", ...keys } = {}) {
      stem = String(stem || "").toLowerCase();
      if (!STEM.test(stem) || RESERVED.has(stem)) throw new TenantMailError(400, "Pick another address: 1 to 32 letters, digits, dots, dashes or underscores", "invalid_address");
      return claim(uid, "mail", `${stem}@${domain}`, checkKeys(keys), tier);
    },

    /** Publishes a key for an address hosted elsewhere; `email` is the account's verified email. */
    async publishKey(uid, email, { tier = "lite", ...keys } = {}) {
      const address = String(email || "").trim().toLowerCase();
      if (!EMAIL.test(address)) throw new TenantMailError(403, "Sign in with a verified email to publish a key for it", "email_unverified");
      if (isLocal(address)) throw new TenantMailError(400, `Open a mailbox for @${domain} addresses instead`, "local_address");
      return claim(uid, "key", address, checkKeys(keys), tier);
    },

    async list(uid) {
      await migrate();
      const { rows } = await query(`SELECT mailbox_id, address, kind, tier, created_at FROM shymail_entries WHERE tenant = $1 AND owner_ref = $2 ORDER BY created_at`,
        [tenant, ownerRef(uid)]);
      return rows.map((r) => ({ id: r.mailbox_id, address: r.address, kind: r.kind, tier: r.tier, created_at: r.created_at }));
    },

    /**
     * The key directory: {mailbox_id, surface_model, tier, kem_pub, owner_pub, version, history}, or null.
     * Lite entries answer from this server; shyware entries from the ledger, which is authoritative.
     */
    async lookup(address) {
      const a = String(address || "").trim().toLowerCase();
      if (!EMAIL.test(a)) return null;
      const r = await row("address = $2", [a]);
      if (!r) return null;
      if (r.tier === "lite") return entryOf(r);
      const { status, body } = await ledger(`query/address/${addressHash(a)}`);
      if (status === 404 || (status >= 400 && /no entry/i.test(body.error || ""))) return null;
      if (status >= 300) throw new TenantMailError(503, "Ledger unavailable", "ledger_unavailable");
      return { ...body, tier: "shyware" };
    },

    /**
     * Replaces an entry's keys, signed by its current owner key: checked here
     * for lite, relayed as tx 8 for shyware (the ledger checks it).
     */
    async rekey({ data, signature } = {}) {
      if (!data || typeof data !== "object" || typeof signature !== "string") throw new TenantMailError(400, "A rekey is {data, signature}", "invalid_rekey");
      const r = await row("mailbox_id = $2", [String(data.mailbox_id || "")]);
      if (!r) throw new TenantMailError(404, "No such entry", "no_entry");
      const dataJSON = JSON.stringify(data);
      if (r.tier !== "lite") return submit(8, dataJSON, signature, "The ledger refused the rekey");
      const { mailbox_id, version, kem_pub, owner_pub } = data;
      checkKeys({ mailbox_id, kem_pub, owner_pub });
      let signed = false;
      try { signed = version === Number(r.version) + 1 && mldsa.verify(mldsa.publicKeyFromHex(r.owner_pub), rekeyMessage(dataJSON), Buffer.from(signature, "base64")); } catch { signed = false; }
      if (!signed) throw new TenantMailError(422, "A rekey must be signed by the entry's current owner key, for the next version", "rekey_refused");
      const history = [...JSON.parse(r.history || "[]"), { version: Number(r.version), kem_pub: r.kem_pub, owner_pub: r.owner_pub, until: new Date().toISOString() }];
      await query(`UPDATE shymail_entries SET kem_pub = $3, owner_pub = $4, version = $5, history = $6 WHERE tenant = $1 AND mailbox_id = $2 AND version = $7`,
        [tenant, mailbox_id, kem_pub, owner_pub, version, JSON.stringify(history), Number(r.version)]);
      return { version };
    },

    /** Sealed mail to a lite hosted mailbox (ciphertext only; the sender sealed it to the published key). */
    async deliverSealed({ mailbox_id, payload } = {}) {
      const r = await row("mailbox_id = $2", [String(mailbox_id || "")]);
      if (!r || r.kind !== "mail" || r.tier !== "lite") throw new TenantMailError(404, "No such lite mailbox", "no_mailbox");
      const text = JSON.stringify(payload ?? null);
      if (payload?.v !== "shymail-v1" || typeof payload.kem_ct !== "string" || typeof payload.ct !== "string" || text.length > MAX_SEALED)
        throw new TenantMailError(400, "A sealed message is a shymail-v1 payload of at most 64 KiB", "invalid_payload");
      const id = crypto.randomBytes(16).toString("hex");
      await query(`INSERT INTO shymail_sealed (tenant, mailbox_id, id, payload) VALUES ($1, $2, $3, $4)`, [tenant, mailbox_id, id, text]);
      return { id };
    },

    /** The owner's sealed mail (lite), newest first. */
    async sealed(uid, mailboxId) {
      await owned(uid, mailboxId);
      const { rows } = await query(`SELECT id, payload, received_at FROM shymail_sealed WHERE tenant = $1 AND mailbox_id = $2 ORDER BY received_at DESC LIMIT 500`, [tenant, mailboxId]);
      return rows.map((x) => ({ id: x.id, payload: JSON.parse(x.payload), received_at: new Date(x.received_at).toISOString() }));
    },

    async removeSealed(uid, mailboxId, id) {
      await owned(uid, mailboxId);
      await query(`DELETE FROM shymail_sealed WHERE tenant = $1 AND mailbox_id = $2 AND id = $3`, [tenant, mailboxId, String(id || "")]);
      return { removed: true };
    },

    /** Inbound internet mail to a hosted mailbox, from the gateway: kept as received. */
    async receive({ to, from, subject = "", text = "", message_id = null } = {}) {
      await migrate();
      const address = String(to || "").trim().toLowerCase();
      if (!isLocal(address) || !EMAIL.test(String(from || "").trim())) throw new TenantMailError(400, "Inbound mail names a local recipient and a sender", "invalid_message");
      if (typeof text !== "string" || Buffer.byteLength(text) > MAX_TEXT || String(subject).length > 998) throw new TenantMailError(413, "Too large", "too_large");
      const { rows } = await query(`SELECT mailbox_id FROM shymail_entries WHERE tenant = $1 AND address = $2 AND kind = 'mail'`, [tenant, address]);
      if (!rows.length) throw new TenantMailError(404, "No such mailbox", "no_mailbox");
      const id = crypto.randomBytes(16).toString("hex");
      await query(`INSERT INTO shymail_inbound (tenant, mailbox_id, id, sender, subject, body, message_id) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
        [tenant, rows[0].mailbox_id, id, String(from).trim(), String(subject), text, message_id ? String(message_id).slice(0, 998) : null]);
      return { id };
    },

    /** The owner's inbound internet mail, newest first. */
    async inbox(uid, mailboxId) {
      await owned(uid, mailboxId);
      const { rows } = await query(`SELECT id, sender, subject, body, received_at FROM shymail_inbound WHERE tenant = $1 AND mailbox_id = $2 ORDER BY received_at DESC LIMIT 200`,
        [tenant, mailboxId]);
      return rows.map((r) => ({ id: r.id, from: r.sender, subject: r.subject, text: r.body, at: new Date(r.received_at).toISOString(), inbound: true }));
    },

    /** Deletes one inbound message for good. */
    async remove(uid, mailboxId, id) {
      await owned(uid, mailboxId);
      await query(`DELETE FROM shymail_inbound WHERE tenant = $1 AND mailbox_id = $2 AND id = $3`, [tenant, mailboxId, String(id || "")]);
      return { removed: true };
    },

    /** Internet mail from one of `uid`'s hosted mailboxes, through the relay (plaintext beyond this point). */
    async outbound(uid, { from, to, subject, text } = {}) {
      if (!relay) throw new TenantMailError(503, "Internet mail is not switched on yet", "outbound_off");
      await migrate();
      const recipients = (Array.isArray(to) ? to : [to]).map((x) => String(x || "").trim().toLowerCase());
      if (!recipients.length || recipients.length > 10 || !recipients.every((x) => EMAIL.test(x) && !isLocal(x)))
        throw new TenantMailError(400, "Outbound mail goes to 1 to 10 outside addresses", "invalid_recipient");
      if (typeof text !== "string" || Buffer.byteLength(text) > MAX_TEXT || String(subject || "").length > 998)
        throw new TenantMailError(400, "A message is up to 48 KiB of text", "invalid_message");
      const { rows } = await query(`SELECT address FROM shymail_entries WHERE tenant = $1 AND owner_ref = $2 AND address = $3 AND kind = 'mail'`,
        [tenant, ownerRef(uid), String(from || "").toLowerCase()]);
      if (!rows.length) throw new TenantMailError(403, "Send from one of your own mailboxes", "not_owner");
      return relay({ from: rows[0].address, to: recipients, subject: String(subject || ""), text });
    },

    /**
     * twoListRoutes' onQueued: the RA's per-message linkage, kept by the
     * shared reconciling authority (reconcilingAuthority.cjs, linkage only:
     * a message's identity hash is over its own nonce, so a lost key's
     * message can't be recovered, only found by the RA).
     */
    onQueued: (q) => reconciler.onQueued(q),
  };
}

/**
 * mountMailRoutes(app, {mail, uidOf, emailOf?, middleware, authorityPubKeyHex, gatewayToken?, prefix?, apiBase?, fetchImpl?})
 *   emailOf:      async (req) => the signed-in account's verified email, or null (enables POST /keys)
 *   gatewayToken: the secret the inbound mail gateway sends as X-Mail-Gateway (enables POST /inbound)
 */
function mountMailRoutes(app, { mail, uidOf, emailOf = null, middleware = [], authorityPubKeyHex, gatewayToken = null, prefix = "/api/mail", apiBase, fetchImpl } = {}) {
  if (!mail || typeof uidOf !== "function") throw new Error("mountMailRoutes: mail and uidOf are required");
  if (!middleware.length) throw new Error("mountMailRoutes: middleware (the account's sign-in check) is required");
  const fail = (res, e) => {
    const status = e instanceof TenantMailError ? e.status : 500;
    if (status === 500) console.error(`mail ${mail.tenant}: ${e.message}`);
    res.status(status).json({ error: status === 500 ? "Mail unavailable" : e.message, code: e.code });
  };
  const handle = (fn) => async (req, res) => {
    res.set("Cache-Control", "no-store");
    try {
      const uid = uidOf(req);
      if (!uid) return res.status(401).json({ error: "Sign in first" });
      res.json({ ok: true, ...(await fn(req, uid)) });
    } catch (e) { fail(res, e); }
  };
  const isGateway = (req) => {
    const got = Buffer.from(String(req.get("x-mail-gateway") || ""));
    const want = Buffer.from(String(gatewayToken || ""));
    return Boolean(gatewayToken) && got.length === want.length && crypto.timingSafeEqual(got, want);
  };
  app.get(`${prefix}/mailboxes`, ...middleware, handle(async (_req, uid) => ({ mailboxes: await mail.list(uid), domain: mail.domain, outbound: mail.outboundEnabled,
    tiers: mail.premium ? ["lite", "shyware"] : ["lite"] })));
  app.post(`${prefix}/mailboxes`, ...middleware, handle(async (req, uid) => ({ mailbox: await mail.create(uid, req.body || {}) })));
  app.post(`${prefix}/keys`, ...middleware, handle(async (req, uid) => {
    if (typeof emailOf !== "function") throw new TenantMailError(404, "Publishing keys for outside addresses is off", "keys_off");
    return { entry: await mail.publishKey(uid, await emailOf(req), req.body || {}) };
  }));
  app.post(`${prefix}/rekey`, ...middleware, handle(async (req) => ({ result: await mail.rekey(req.body || {}) })));
  app.post(`${prefix}/sealed`, ...middleware, handle(async (req) => mail.deliverSealed(req.body || {})));
  app.get(`${prefix}/sealed/:mailboxId`, ...middleware, handle(async (req, uid) => ({ messages: await mail.sealed(uid, req.params.mailboxId) })));
  app.delete(`${prefix}/sealed/:mailboxId/:id`, ...middleware, handle(async (req, uid) => mail.removeSealed(uid, req.params.mailboxId, req.params.id)));
  app.get(`${prefix}/inbox/:mailboxId`, ...middleware, handle(async (req, uid) => ({ messages: await mail.inbox(uid, req.params.mailboxId) })));
  app.delete(`${prefix}/inbox/:mailboxId/:id`, ...middleware, handle(async (req, uid) => mail.remove(uid, req.params.mailboxId, req.params.id)));
  app.post(`${prefix}/outbound`, ...middleware, handle(async (req, uid) => ({ sent: await mail.outbound(uid, req.body || {}) })));
  // The key directory is public ledger state: no sign-in.
  app.get(`${prefix}/lookup`, async (req, res) => {
    res.set("Cache-Control", "no-store");
    try {
      const entry = await mail.lookup(req.query.address);
      if (!entry) return res.status(404).json({ error: "No key for that address", code: "no_entry" });
      res.json({ ok: true, entry });
    } catch (e) { fail(res, e); }
  });
  app.post(`${prefix}/inbound`, async (req, res) => {
    res.set("Cache-Control", "no-store");
    if (!isGateway(req)) return res.status(401).json({ error: "Gateway only" });
    try { res.json({ ok: true, ...(await mail.receive(req.body || {})) }); } catch (e) { fail(res, e); }
  });
  // The ledger tier's routes carry no sign-in: an envelope proves itself by its enrollment.
  if (mail.premium) mountTwoListRoutes(app, { tenant: mail.tenant, core: "chat", prefix: `${prefix}/ledger`, authorityPubKeyHex,
    scopes: (id) => mail.isMailboxId(id), onQueued: (q) => mail.onQueued(q), ...(apiBase ? { apiBase } : {}), ...(fetchImpl ? { fetchImpl } : {}),
    signIn: middleware, uidOf });
  if (mail.premium) mountMembers(app, { tenant: mail.tenant, authorityPubKeyHex, ...(apiBase ? { apiBase } : {}), ...(fetchImpl ? { fetchImpl } : {}), signIn: middleware, uidOf });
  if (mail.premium && mail.linkage) mountLinkageRoutes(app, { ra: mail.linkage, prefix: `${prefix}/ledger` });
  // The RA's half of each account's mail owner key (no sign-in: the enclave's ticket is the proof).
  if (mail.premium && mail.ownerKeys) mountWireHalfRoute(app, { ra: mail.linkage, prefix: `${prefix}/ledger` });
}

module.exports = { createTenantMail, mountMailRoutes, TenantMailError, addressHash, rekeyMessage };
