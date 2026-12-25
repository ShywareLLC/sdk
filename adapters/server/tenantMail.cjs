"use strict";

// tenantMail.cjs -- a tenant's mail and key directory on the shychat core,
// server side (clients/utilities/mailClient.js is the device's side).
//
// The idea: a public key per recipient. The ledger is the key directory, so a
// recipient's key is immutable public state, not this server's word, and the
// owner remembers no key: the enclave re-derives both private halves from the
// owner's sign-in (POST /mail/key, sealed). Two kinds of entry, both named on
// the ledger only by a hash of the address:
//
//   mail  a mailbox hosted here (stem@domain). Mail between Keybox addresses
//         is sealed to the recipient's key and written to the ledger, one List
//         1 record per message under a one-time identity hash. Mail from the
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
const mldsa = require("./mldsaKey.cjs");
const { openScopeMessage } = require("./tenantPolls.cjs");
const { mountTwoListRoutes } = require("./twoListRoutes.cjs");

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

class TenantMailError extends Error {
  constructor(status, message, code) { super(message); this.status = status; this.code = code; }
}

/** How the ledger names an address (core tx.AddressHash). */
function addressHash(address) {
  return crypto.createHash("sha256").update("shychat-address-v1\0" + String(address).trim().toLowerCase()).digest("hex");
}

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS shymail_entries (
     tenant TEXT NOT NULL, mailbox_id TEXT NOT NULL, address TEXT NOT NULL, kind TEXT NOT NULL, owner_ref TEXT NOT NULL,
     created_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY (tenant, mailbox_id), UNIQUE (tenant, address))`,
  `CREATE INDEX IF NOT EXISTS shymail_entries_owner ON shymail_entries (tenant, owner_ref)`,
  `CREATE TABLE IF NOT EXISTS shymail_inbound (
     tenant TEXT NOT NULL, mailbox_id TEXT NOT NULL, id TEXT NOT NULL, sender TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL,
     message_id TEXT, received_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY (tenant, mailbox_id, id))`,
  `CREATE TABLE IF NOT EXISTS shymail_linkage (
     tenant TEXT NOT NULL, submission_id TEXT NOT NULL, identity_hash TEXT NOT NULL, mailbox_id TEXT NOT NULL,
     queued_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY (tenant, submission_id))`,
];

/**
 * createTenantMail({tenant, chainId, domain, authorityKey, refSecret, query, relay?, apiBase?, fetchImpl?})
 *   domain:       the hosted mail domain (addresses are stem@domain)
 *   authorityKey: the tenant authority's ML-DSA-65 key (manifest governance.authority_keys)
 *   refSecret:    32+ bytes (hex) only this server holds; owner refs are HMACs under it
 *   relay:        async ({from, to, subject, text}) => {id} sends internet mail (omit: outbound off)
 */
function createTenantMail({ tenant, chainId, domain, authorityKey, refSecret, query, relay = null, apiBase = "http://127.0.0.1:8095", fetchImpl = globalThis.fetch } = {}) {
  if (!TENANT.test(tenant || "")) throw new Error("createTenantMail: tenant is required");
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(chainId || "")) throw new Error("createTenantMail: chainId (shyconfig app.chain_id) is required");
  if (!DOMAIN.test(domain || "")) throw new Error("createTenantMail: domain is required");
  if (!/^[0-9a-f]{64,}$/i.test(refSecret || "")) throw new Error("createTenantMail: refSecret (32+ bytes, hex) is required");
  if (typeof query !== "function") throw new Error("createTenantMail: query(sql, params) is required");
  const authority = mldsa.privateKey(authorityKey, "createTenantMail: authorityKey");
  const secret = Buffer.from(refSecret, "hex");
  const root = apiBase.replace(/\/$/, "") + "/v1";
  let ready;
  const migrate = () => (ready ||= (async () => { for (const sql of SCHEMA) await query(sql, []); })().catch((e) => { ready = null; throw e; }));
  const ownerRef = (uid) => crypto.createHmac("sha256", secret).update(`shymail-owner-v1\0${tenant}\0${uid}`).digest("hex");
  const isLocal = (address) => String(address).toLowerCase().endsWith("@" + domain);

  async function ledger(path, init) {
    let r;
    try { r = await fetchImpl(`${root}/${tenant}/chat/${path}`, { ...init, signal: AbortSignal.timeout(15000) }); } catch {
      throw new TenantMailError(503, "Ledger unavailable", "ledger_unavailable");
    }
    return { status: r.status, body: await r.json().catch(() => ({})) };
  }
  async function submit(type, dataJSON, signature, refused) {
    const { status, body } = await ledger("tx", { method: "POST", headers: { "Content-Type": "application/json" },
      body: `{"type":${type},"signature":${JSON.stringify(signature)},"data":${dataJSON}}` });
    if (status >= 300 || body.ok === false) throw new TenantMailError(status === 422 ? 422 : 503, body.error || refused, "ledger_refused");
    return body;
  }
  // Opens a mail or key entry under the tenant authority (tx 1).
  function open(kind, address, { mailbox_id, kem_pub, owner_pub }) {
    const dataJSON = JSON.stringify({ mailbox_id, surface_model: kind, address_hash: addressHash(address), kem_pub, owner_pub });
    const signature = crypto.sign(null, openScopeMessage(chainId, tenant, "shychat", dataJSON), authority).toString("base64");
    return submit(1, dataJSON, signature, "The ledger refused the entry");
  }
  function checkKeys({ mailbox_id, kem_pub, owner_pub } = {}) {
    if (!MAILBOX.test(mailbox_id || "")) throw new TenantMailError(400, "mailbox_id must be m- and 32 hex digits", "invalid_id");
    if (!KEM_PUB.test(kem_pub || "") || !OWNER_PUB.test(owner_pub || "")) throw new TenantMailError(400, "kem_pub (ML-KEM-768) and owner_pub (ML-DSA-65) are required, lowercase hex", "invalid_key");
    return { mailbox_id, kem_pub, owner_pub };
  }
  async function claim(uid, kind, address, keys) {
    await migrate();
    const owner = ownerRef(uid);
    const { rows: mine } = await query(`SELECT count(*) AS n FROM shymail_entries WHERE tenant = $1 AND owner_ref = $2`, [tenant, owner]);
    if (Number(mine[0]?.n || 0) >= MAX_ENTRIES) throw new TenantMailError(409, `An account holds at most ${MAX_ENTRIES} addresses`, "too_many");
    try {
      await query(`INSERT INTO shymail_entries (tenant, mailbox_id, address, kind, owner_ref) VALUES ($1, $2, $3, $4, $5)`,
        [tenant, keys.mailbox_id, address, kind, owner]);
    } catch { throw new TenantMailError(409, "That address already has a key", "address_taken"); }
    try {
      await open(kind, address, keys);
    } catch (e) {
      await query(`DELETE FROM shymail_entries WHERE tenant = $1 AND mailbox_id = $2`, [tenant, keys.mailbox_id]).catch(() => {});
      throw e;
    }
    return { id: keys.mailbox_id, address, kind };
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
    isMailboxId: (id) => MAILBOX.test(id || ""),
    isLocal,
    outboundEnabled: Boolean(relay),

    /** Opens stem@domain, hosted here, with keys the enclave derived for this account. */
    async create(uid, { stem, ...keys } = {}) {
      stem = String(stem || "").toLowerCase();
      if (!STEM.test(stem) || RESERVED.has(stem)) throw new TenantMailError(400, "Pick another address: 1 to 32 letters, digits, dots, dashes or underscores", "invalid_address");
      return claim(uid, "mail", `${stem}@${domain}`, checkKeys(keys));
    },

    /** Publishes a key for an address hosted elsewhere; `email` is the account's verified email. */
    async publishKey(uid, email, keys) {
      const address = String(email || "").trim().toLowerCase();
      if (!EMAIL.test(address)) throw new TenantMailError(403, "Sign in with a verified email to publish a key for it", "email_unverified");
      if (isLocal(address)) throw new TenantMailError(400, `Open a mailbox for @${domain} addresses instead`, "local_address");
      return claim(uid, "key", address, checkKeys(keys));
    },

    async list(uid) {
      await migrate();
      const { rows } = await query(`SELECT mailbox_id, address, kind, created_at FROM shymail_entries WHERE tenant = $1 AND owner_ref = $2 ORDER BY created_at`,
        [tenant, ownerRef(uid)]);
      return rows.map((r) => ({ id: r.mailbox_id, address: r.address, kind: r.kind, created_at: r.created_at }));
    },

    /** The key directory, from the ledger: {mailbox_id, surface_model, kem_pub, owner_pub, version, history}, or null. */
    async lookup(address) {
      const a = String(address || "").trim().toLowerCase();
      if (!EMAIL.test(a)) return null;
      const { status, body } = await ledger(`query/address/${addressHash(a)}`);
      if (status === 404 || (status >= 400 && /no entry/i.test(body.error || ""))) return null;
      if (status >= 300) throw new TenantMailError(503, "Ledger unavailable", "ledger_unavailable");
      return body;
    },

    /** Relays an owner-signed rekey (tx 8); the ledger checks the owner's signature. */
    async rekey({ data, signature } = {}) {
      if (!data || typeof data !== "object" || typeof signature !== "string") throw new TenantMailError(400, "A rekey is {data, signature}", "invalid_rekey");
      return submit(8, JSON.stringify(data), signature, "The ledger refused the rekey");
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

    /** twoListRoutes' onQueued: the RA's per-message linkage. */
    async onQueued({ op, scoping_id, submission_id, identity_hash }) {
      if (op === "withdraw") return;
      await migrate();
      await query(`INSERT INTO shymail_linkage (tenant, submission_id, identity_hash, mailbox_id) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`,
        [tenant, submission_id, identity_hash, scoping_id]);
    },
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
  app.get(`${prefix}/mailboxes`, ...middleware, handle(async (_req, uid) => ({ mailboxes: await mail.list(uid), domain: mail.domain, outbound: mail.outboundEnabled })));
  app.post(`${prefix}/mailboxes`, ...middleware, handle(async (req, uid) => ({ mailbox: await mail.create(uid, req.body || {}) })));
  app.post(`${prefix}/keys`, ...middleware, handle(async (req, uid) => {
    if (typeof emailOf !== "function") throw new TenantMailError(404, "Publishing keys for outside addresses is off", "keys_off");
    return { entry: await mail.publishKey(uid, await emailOf(req), req.body || {}) };
  }));
  app.post(`${prefix}/rekey`, ...middleware, handle(async (req) => ({ result: await mail.rekey(req.body || {}) })));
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
  // The ledger routes carry no sign-in: an envelope proves itself by its enrollment.
  mountTwoListRoutes(app, { tenant: mail.tenant, core: "chat", prefix: `${prefix}/ledger`, authorityPubKeyHex,
    scopes: (id) => mail.isMailboxId(id), onQueued: (q) => mail.onQueued(q), ...(apiBase ? { apiBase } : {}), ...(fetchImpl ? { fetchImpl } : {}) });
}

module.exports = { createTenantMail, mountMailRoutes, TenantMailError, addressHash };
