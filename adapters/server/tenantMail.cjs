"use strict";

// tenantMail.cjs -- a tenant's mail on the shychat core, server side
// (clients/utilities/mailClient.js is the device's side).
//
// A mailbox is a two-list scope on the ledger (a shychat mailbox the tenant
// authority opens) with an address (stem@domain) and an ML-KEM-768 public key
// its owner's device made. A sender encrypts each message to that key, so
// only the recipient's device can read it; this server never holds a key that
// opens mail. Each delivered message is its own List 1 record under a
// one-time identity hash (the enclave's /enroll/oidc over a message nonce).
//
//   createTenantMail({tenant, chainId, domain, authorityKey, refSecret, query, relay?})
//     create(uid, stem, kemPubHex)  opens a mailbox; the account owns it
//     list(uid), lookup(address)    the account's mailboxes; the public key directory
//     outbound(uid, message)        internet mail: hands it to `relay` (plaintext; see below)
//     onQueued                      the reconciling authority's per-message linkage
//   mountMailRoutes(app, {mail, uidOf, middleware, gatewayToken?, ...})
//
// What this server holds: each mailbox's address, public key and owner (an
// HMAC of the account, not its id), and per message the identity hash the
// enclave issued. It cannot read mail delivered on the ledger, and it does not
// know who sent a message (that takes the enclave). The key directory is this
// server's word: a client should pin a mailbox's key the first time it sees it.
//
// Internet mail is the residual: outbound mail leaves through `relay` (e.g.
// SES) as plaintext, and inbound mail is read by the gateway that seals it on
// arrival. Neither crosses the ledger in the clear.

const crypto = require("node:crypto");
const mldsa = require("./mldsaKey.cjs");
const { openScopeMessage } = require("./tenantPolls.cjs");
const { mountTwoListRoutes } = require("./twoListRoutes.cjs");

const TENANT = /^[a-z0-9][a-z0-9_-]{0,62}$/;
const MAILBOX = /^m-[0-9a-f]{32}$/;
const STEM = /^[a-z0-9](?:[a-z0-9._-]{0,30}[a-z0-9])?$/;
const DOMAIN = /^(?=.{3,253}$)[a-z0-9-]+(\.[a-z0-9-]+)+$/;
const KEM_PUB = /^[0-9a-f]{2368}$/; // ML-KEM-768 public key, 1184 bytes
const EMAIL = /^[^\s@<>()",;:]{1,64}@[a-z0-9-]+(\.[a-z0-9-]+)+$/i;
const RESERVED = new Set(["abuse", "admin", "administrator", "hostmaster", "info", "mailer-daemon", "no-reply", "noreply", "postmaster",
  "root", "security", "support", "webmaster", "www"]);
const MAX_MAILBOXES = 5;
const MAX_OUTBOUND_TEXT = 48 * 1024;

class TenantMailError extends Error {
  constructor(status, message, code) { super(message); this.status = status; this.code = code; }
}

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS shymail_mailboxes (
     tenant TEXT NOT NULL, mailbox_id TEXT NOT NULL, address TEXT NOT NULL, kem_pub TEXT NOT NULL, owner_ref TEXT NOT NULL,
     created_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY (tenant, mailbox_id), UNIQUE (tenant, address))`,
  `CREATE INDEX IF NOT EXISTS shymail_mailboxes_owner ON shymail_mailboxes (tenant, owner_ref)`,
  `CREATE TABLE IF NOT EXISTS shymail_linkage (
     tenant TEXT NOT NULL, submission_id TEXT NOT NULL, identity_hash TEXT NOT NULL, mailbox_id TEXT NOT NULL,
     queued_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY (tenant, submission_id))`,
];

/**
 * createTenantMail({tenant, chainId, domain, authorityKey, refSecret, query, relay?, apiBase?, fetchImpl?})
 *   domain:       the mail domain (addresses are stem@domain)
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

  async function ledgerTx(type, data, refused) {
    const dataJSON = JSON.stringify(data);
    const signature = crypto.sign(null, openScopeMessage(chainId, tenant, "shychat", dataJSON), authority).toString("base64");
    let r;
    try {
      r = await fetchImpl(`${root}/${tenant}/chat/tx`, { method: "POST", headers: { "Content-Type": "application/json" },
        body: `{"type":${type},"signature":${JSON.stringify(signature)},"data":${dataJSON}}`, signal: AbortSignal.timeout(15000) });
    } catch { throw new TenantMailError(503, "Ledger unavailable", "ledger_unavailable"); }
    const body = await r.json().catch(() => ({}));
    if (r.status >= 300 || body.ok === false) throw new TenantMailError(r.status === 422 ? 422 : 503, body.error || refused, "ledger_refused");
    return body;
  }

  const row = (r) => ({ id: r.mailbox_id, address: r.address, kem_pub: r.kem_pub, created_at: r.created_at });

  return {
    tenant,
    domain,
    isMailboxId: (id) => MAILBOX.test(id || ""),
    isLocal,
    outboundEnabled: Boolean(relay),

    /** Opens a mailbox stem@domain for `uid` with the device's ML-KEM-768 public key. */
    async create(uid, stem, kemPubHex) {
      await migrate();
      stem = String(stem || "").toLowerCase();
      if (!STEM.test(stem) || RESERVED.has(stem)) throw new TenantMailError(400, "Pick another address: 1 to 32 letters, digits, dots, dashes or underscores", "invalid_address");
      if (!KEM_PUB.test(String(kemPubHex || "").toLowerCase())) throw new TenantMailError(400, "kem_pub must be an ML-KEM-768 public key in hex", "invalid_key");
      const owner = ownerRef(uid);
      const { rows: mine } = await query(`SELECT count(*) AS n FROM shymail_mailboxes WHERE tenant = $1 AND owner_ref = $2`, [tenant, owner]);
      if (Number(mine[0]?.n || 0) >= MAX_MAILBOXES) throw new TenantMailError(409, `An account holds at most ${MAX_MAILBOXES} mailboxes`, "too_many");
      const address = `${stem}@${domain}`;
      const { rows: taken } = await query(`SELECT 1 FROM shymail_mailboxes WHERE tenant = $1 AND address = $2`, [tenant, address]);
      if (taken.length) throw new TenantMailError(409, "That address is taken", "address_taken");
      const id = "m-" + crypto.randomBytes(16).toString("hex");
      await ledgerTx(1, { mailbox_id: id, surface_model: "chat" }, "The ledger refused the mailbox");
      try {
        await query(`INSERT INTO shymail_mailboxes (tenant, mailbox_id, address, kem_pub, owner_ref) VALUES ($1, $2, $3, $4, $5)`,
          [tenant, id, address, String(kemPubHex).toLowerCase(), owner]);
      } catch { throw new TenantMailError(409, "That address is taken", "address_taken"); }
      return { id, address, kem_pub: String(kemPubHex).toLowerCase() };
    },

    async list(uid) {
      await migrate();
      const { rows } = await query(`SELECT mailbox_id, address, kem_pub, created_at FROM shymail_mailboxes WHERE tenant = $1 AND owner_ref = $2 ORDER BY created_at`,
        [tenant, ownerRef(uid)]);
      return rows.map(row);
    },

    /** The key directory: an address's mailbox and public key, or null. */
    async lookup(address) {
      await migrate();
      const a = String(address || "").trim().toLowerCase();
      if (!EMAIL.test(a) || !isLocal(a)) return null;
      const { rows } = await query(`SELECT mailbox_id, address, kem_pub, created_at FROM shymail_mailboxes WHERE tenant = $1 AND address = $2`, [tenant, a]);
      return rows.length ? row(rows[0]) : null;
    },

    /** Internet mail from one of `uid`'s mailboxes, through the relay (plaintext beyond this point). */
    async outbound(uid, { from, to, subject, text } = {}) {
      if (!relay) throw new TenantMailError(503, "Internet mail is not switched on yet", "outbound_off");
      await migrate();
      const recipients = (Array.isArray(to) ? to : [to]).map((x) => String(x || "").trim().toLowerCase());
      if (!recipients.length || recipients.length > 10 || !recipients.every((x) => EMAIL.test(x) && !isLocal(x)))
        throw new TenantMailError(400, "Outbound mail goes to 1 to 10 outside addresses", "invalid_recipient");
      if (typeof text !== "string" || Buffer.byteLength(text) > MAX_OUTBOUND_TEXT || String(subject || "").length > 998)
        throw new TenantMailError(400, "A message is up to 48 KiB of text", "invalid_message");
      const { rows } = await query(`SELECT address FROM shymail_mailboxes WHERE tenant = $1 AND owner_ref = $2 AND address = $3`,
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
 * mountMailRoutes(app, {mail, uidOf, middleware, authorityPubKeyHex, gatewayToken?, prefix?, apiBase?, fetchImpl?})
 *   gatewayToken: a secret the inbound mail gateway sends as X-Mail-Gateway to look up addresses
 */
function mountMailRoutes(app, { mail, uidOf, middleware = [], authorityPubKeyHex, gatewayToken = null, prefix = "/api/mail", apiBase, fetchImpl } = {}) {
  if (!mail || typeof uidOf !== "function") throw new Error("mountMailRoutes: mail and uidOf are required");
  if (!middleware.length) throw new Error("mountMailRoutes: middleware (the account's sign-in check) is required");
  const fail = (res, e) => {
    const status = e instanceof TenantMailError ? e.status : 500;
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
  app.post(`${prefix}/mailboxes`, ...middleware, handle(async (req, uid) => ({ mailbox: await mail.create(uid, req.body?.stem, req.body?.kem_pub) })));
  app.post(`${prefix}/outbound`, ...middleware, handle(async (req, uid) => ({ sent: await mail.outbound(uid, req.body || {}) })));
  // The key directory: signed-in accounts, or the inbound gateway.
  const lookup = async (req, res) => {
    res.set("Cache-Control", "no-store");
    try {
      const found = await mail.lookup(req.query.address);
      if (!found) return res.status(404).json({ error: "No such mailbox", code: "no_mailbox" });
      res.json({ ok: true, mailbox: { id: found.id, address: found.address, kem_pub: found.kem_pub } });
    } catch (e) { fail(res, e); }
  };
  app.get(`${prefix}/lookup`, (req, res, next) => (isGateway(req) ? lookup(req, res) : next()), ...middleware, (req, res) =>
    (uidOf(req) ? lookup(req, res) : res.status(401).json({ error: "Sign in first" })));
  // The ledger routes carry no sign-in: an envelope proves itself by its enrollment.
  mountTwoListRoutes(app, { tenant: mail.tenant, core: "chat", prefix: `${prefix}/ledger`, authorityPubKeyHex,
    scopes: (id) => mail.isMailboxId(id), onQueued: (q) => mail.onQueued(q), ...(apiBase ? { apiBase } : {}), ...(fetchImpl ? { fetchImpl } : {}) });
}

module.exports = { createTenantMail, mountMailRoutes, TenantMailError };
