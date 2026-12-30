"use strict";

// sealedVault.cjs -- a sign-in store config's sealed vault: one entry per
// account in a store bucket, sealed on the device under the store's default
// sealer: a key split between the enclave and this server's RA (splitKey.js),
// so neither alone reads a vault. The RA holds the linkage and its half; the
// enclave holds its half; this server keeps only ciphertext.
//
// It wires existing modules only: twoListRoutes (the store core's routes),
// reconcilingAuthority (linkage, sign-in recovery and its key half),
// mldsaKey. The device flow is clients/utilities/sealedVaultClient.js.
//
//   seal    POST /api/<items>/seal {sealed, device_pub_key, identity_hash,
//           idv_attestation_sig, timestamp, signature[, replaces]}
//           The key is enrolled for the bucket (the gate's attestation over
//           it, the account's identity hash and the scope). The server keeps
//           the device-sealed vault (base64 iv || ciphertext+tag) under its
//           commitment, sha256 of those bytes, which is all the entry on the
//           ledger names. Nothing here records the identity hash or the key
//           with it. `replaces` (the commitment this key's live entry names)
//           drops the older vault.
//   open    POST /api/<items>/open {device_pub_key, timestamp, signature}
//           Only the key that owns the bucket's live entry (its owner_hash
//           on List 1) gets the sealed vault that entry names. A new page's
//           key takes the entry over first (recovery), then opens it.
//   half    POST /api/ledger/wire-half {ticket}: the RA's half of the
//           account's seal key, sealed to the device's one-time key.
//   erase   POST /api/<items>/erase {device_pub_key, timestamp, signature[, tag]}
//           drops the live entry's vault; the device then withdraws the entry.
//
// The recipient class (o.recipient): a config whose entries are for someone
// else (Informant's desk) declares a recipient: an address in its key
// directory on the ledger (tenantMail, shyware tier). The device then seals
// each entry to that recipient's public key, plus a copy under its own split
// key so the account can re-read what it sent; only the recipient opens the
// entry, and the RA (linkage and a key half) reads nothing. The recipient
// answers sealed to a reply key the account re-derives from its split key,
// filed here under a tag (sha256 of that public key) and nothing else.
//   GET  /api/<items>/recipient          the recipient's directory entry (ledger)
//   POST /api/<items>/recipient          the recipient publishes its keys (recipient only)
//   POST /api/<items>/inbox              every live entry's sealed text (recipient only)
//   POST /api/<items>/reply {tag, sealed} a sealed answer (recipient only)
//   GET  /api/<items>/replies/:tag       the sealed answers under a tag
//   An erase that names its tag drops those answers too.
//
// A config declares only what is its own: domain (message prefix), items
// (route noun), the bucket, its table, a size cap, and its recipient if any.

const crypto = require("node:crypto");
const mldsa = require("./mldsaKey.cjs");
const { mountTwoListRoutes } = require("./twoListRoutes.cjs");
const { createReconcilingAuthority, mountRecoveryRoutes, mountWireHalfRoute } = require("./reconcilingAuthority.cjs");

const HEX32 = /^[0-9a-f]{64}$/;
const MAX_REPLIES = 200;
const FRESH_S = 300;
const IDENT = /^[a-z_][a-z0-9_]{0,62}$/;
const sha256 = (v) => crypto.createHash("sha256").update(v).digest("hex");

/** What the key signs to have a sealed vault kept (fresh for 5 minutes): its commitment. */
const sealMessage = (domain, tenant, bucket, timestamp, commitment, replaces) =>
  crypto.createHash("sha256").update(`${domain}-vault-seal-v2\0${tenant}\0${bucket}\0${timestamp}\0${replaces || ""}\0${commitment}`).digest();
/** The commitment the ledger entry names: sha256 of the sealed text (base64). */
const commitmentOfSealed = (sealed) => sha256(sealed);
const B64 = /^[A-Za-z0-9+/]+={0,2}$/;
/** What the key signs to open (or erase) the vault its live entry names. */
const keyMessage = (domain, op, tenant, bucket, timestamp) => `${domain}-vault-${op}-v1:${tenant}:${bucket}:${timestamp}`;
/** The store core's owner_hash for a device key (clients/utilities/twoListClient ownerHash). */
const ownerHash = (devicePubHex, scope) => sha256(`two-list-owner:${devicePubHex}:${scope}`);

class VaultError extends Error {
  constructor(status, message, code) { super(message); this.status = status; this.code = code; }
}
const refuse = (status, message, code) => { throw new VaultError(status, message, code); };
const reply = (fn, ok = 200) => async (req, res) => {
  try { res.status(ok).json(await fn(req)); }
  catch (e) { res.status(e.status || 500).json({ error: e.status ? e.message : "server error", code: e.code }); if (!e.status) console.error(e); }
};

/**
 * @param {import("express").Express} app
 * @param {object} o
 * @param {object} o.db             a pg-style store ({query})
 * @param {object} o.shyconfig      the tenant's manifest (app.id, identity.issuer_pubkey_hex)
 * @param {string} o.domain         message prefix ("browser")
 * @param {string} [o.items]        route noun (default "vault")
 * @param {string} o.bucket         the store bucket (opened by the ledger operator)
 * @param {string} o.table          the sealed vaults' table
 * @param {string|null} o.raSeed    deployment.reconcile_authority seed (recovery co-signs); null = off
 * @param {number} [o.maxBytes]     largest vault (its JSON before sealing), default 256 KiB
 * @param {string} [o.apiBase]      the ledger API (default http://127.0.0.1:8095)
 * @param {Function} [o.fetchImpl]
 * @param {object} [o.recipient]    the recipient class: {mail, address, uidOf}
 *        mail:    createTenantMail(...) on the ledger tier (the key directory)
 *        address: the recipient's address in it ("desk@informant.stream")
 *        uidOf:   async (req) => the recipient account's uid, or null for anyone else
 */
function mountSealedVault(app, o) {
  const { db, shyconfig, domain, bucket, table } = o;
  const items = o.items || "vault";
  if (!IDENT.test(table || "")) throw new Error("sealedVault: table must be a plain identifier");
  if (!/^[a-z][a-z0-9-]{0,31}$/.test(domain || "") || !/^[a-z][a-z-]{0,31}$/.test(items)) throw new Error("sealedVault: domain and items are required");
  if (!/^[A-Za-z0-9._:-]{1,128}$/.test(bucket || "")) throw new Error("sealedVault: bucket is required");
  const TENANT = shyconfig.app.id;
  const ENCLAVE_KEY = shyconfig.identity.issuer_pubkey_hex;
  const SCOPE = `${TENANT}/store/${bucket}`;
  const apiBase = (o.apiBase || process.env.SHYWARE_LEDGER_API || "http://127.0.0.1:8095").replace(/\/$/, "");
  const fetchImpl = o.fetchImpl || globalThis.fetch;
  const maxBytes = o.maxBytes || 256 * 1024;
  const recipient = o.recipient || null;
  if (recipient && (!recipient.mail?.premium || !/^[a-z0-9](?:[a-z0-9._-]{0,30}[a-z0-9])?@/.test(recipient.address || "") || typeof recipient.uidOf !== "function")) {
    throw new Error("sealedVault: recipient needs {mail (ledger tier), address, uidOf}");
  }
  // A recipient-class entry carries two sealed copies (the recipient's and the account's own).
  const maxSealed = recipient ? 2 * Math.ceil((maxBytes + 4096) * 4 / 3) + 512 : maxBytes + 28;

  const need = () => { if (!o.raSeed) refuse(503, "the vault is not configured", "not_configured"); };

  // The store core's routes and the RA (linkage + sign-in recovery), as Keybox's vault.
  const ra = createReconcilingAuthority({ db, tenant: TENANT, core: "store", apiBase, enclavePubKeyHex: ENCLAVE_KEY,
    reconcileKey: o.raSeed || undefined, scopeOk: (id) => id === bucket });
  mountTwoListRoutes(app, { tenant: TENANT, core: "store", scopes: [bucket], authorityPubKeyHex: ENCLAVE_KEY, apiBase, onQueued: ra.onQueued, fetchImpl });
  if (ra.reconcilePubKeyHex) mountRecoveryRoutes(app, { ra, prefix: "/api/ledger", tenant: TENANT, apiBase });
  // The RA's half of each account's seal key (scope "<tenant>/store/<bucket>/seal").
  mountWireHalfRoute(app, { ra, prefix: "/api/ledger" });

  const fresh = (t) => Number.isSafeInteger(t) && Math.abs(Math.floor(Date.now() / 1000) - t) <= FRESH_S;

  /** The bucket's live entry this key owns (List 1's owner_hash), or null. */
  async function liveEntryOf(devicePubHex) {
    const res = await fetchImpl(`${apiBase}/v1/${TENANT}/store/query/records/${encodeURIComponent(bucket)}`);
    if (res.status === 404) return null;
    if (!res.ok) refuse(502, "the ledger is not answering", "ledger_unavailable");
    const out = await res.json();
    const records = typeof out.records === "string" ? JSON.parse(out.records) : out.records;
    const owner = ownerHash(devicePubHex, SCOPE);
    return (records?.submissions || []).find((s) => s.owner_hash === owner && !s.superseded) || null;
  }
  const commitmentOf = (entry) => {
    let p = entry?.payload;
    if (typeof p === "string") { try { p = JSON.parse(p); } catch { p = null; } }
    return HEX32.test(p?.content_commitment || "") ? p.content_commitment : null;
  };

  /** A request signed by a key that owns the live entry: {entry, commitment}. */
  async function owned(b, op) {
    if (!mldsa.PUB_HEX.test(b.device_pub_key || "")) refuse(400, "device_pub_key is required", "invalid_request");
    if (!fresh(b.timestamp)) refuse(400, "timestamp must be within 5 minutes", "stale");
    if (!mldsa.verify(b.device_pub_key, keyMessage(domain, op, TENANT, bucket, b.timestamp), b.signature)) refuse(403, "not signed by this key", "bad_signature");
    const entry = await liveEntryOf(b.device_pub_key);
    if (!entry) refuse(404, "this key holds no entry yet", "no_entry");
    return { entry, commitment: commitmentOf(entry) };
  }

  const base = `/api/${items}`;

  app.post(`${base}/seal`, reply(async (req) => {
    need();
    const b = req.body || {};
    if (!mldsa.PUB_HEX.test(b.device_pub_key || "") || !HEX32.test(b.identity_hash || "") || typeof b.idv_attestation_sig !== "string") {
      refuse(400, "device_pub_key, identity_hash and idv_attestation_sig are required", "invalid_request");
    }
    if (!fresh(b.timestamp)) refuse(400, "timestamp must be within 5 minutes", "stale");
    if (typeof b.sealed !== "string" || !B64.test(b.sealed) || Buffer.from(b.sealed, "base64").toString("base64") !== b.sealed
      || Buffer.from(b.sealed, "base64").length < 28) refuse(400, "sealed must be the device-sealed vault (base64)", "invalid_vault");
    if (b.replaces !== undefined && !HEX32.test(b.replaces)) refuse(400, "replaces must be a commitment", "invalid_request");
    if (Buffer.from(b.sealed, "base64").length > maxSealed) refuse(413, `a vault is at most ${maxBytes} bytes`, "too_large");
    const enrolled = mldsa.verify(ENCLAVE_KEY, crypto.createHash("sha256").update(b.device_pub_key + SCOPE + b.identity_hash).digest(), b.idv_attestation_sig);
    if (!enrolled) refuse(403, "the key is not enrolled for this vault", "not_enrolled");
    const sealed = b.sealed;
    const commitment = commitmentOfSealed(sealed);
    if (!mldsa.verify(b.device_pub_key, sealMessage(domain, TENANT, bucket, b.timestamp, commitment, b.replaces), b.signature)) refuse(403, "not signed by this key", "bad_signature");
    await db.query(`UPSERT INTO ${table} (commitment, sealed, created_at) VALUES ($1, $2, now())`, [commitment, sealed]);
    if (b.replaces) {
      // Only the key that owns the entry naming the old vault drops it.
      const entry = await liveEntryOf(b.device_pub_key).catch(() => null);
      if (entry && commitmentOf(entry) === b.replaces && b.replaces !== commitment) await db.query(`DELETE FROM ${table} WHERE commitment = $1`, [b.replaces]);
    }
    return { ok: true, content_commitment: commitment };
  }, 201));

  app.post(`${base}/open`, reply(async (req) => {
    need();
    const { commitment } = await owned(req.body || {}, "open");
    if (!commitment) return { ok: true, sealed: null };
    const { rows } = await db.query(`SELECT sealed FROM ${table} WHERE commitment = $1`, [commitment]);
    if (!rows[0]) refuse(404, "the vault this entry names is not kept here", "not_found");
    return { ok: true, content_commitment: commitment, sealed: rows[0].sealed };
  }));

  app.post(`${base}/erase`, reply(async (req) => {
    need();
    const b = req.body || {};
    if (b.tag !== undefined && (!recipient || !HEX32.test(b.tag))) refuse(400, "tag must be a reply tag", "invalid_request");
    const { commitment } = await owned(b, b.tag ? `erase:${b.tag}` : "erase");
    if (commitment) await db.query(`DELETE FROM ${table} WHERE commitment = $1`, [commitment]);
    if (b.tag) await db.query(`DELETE FROM ${table}_replies WHERE tag = $1`, [b.tag]);
    return { ok: true, erased: Boolean(commitment) };
  }));

  if (recipient) {
    const { mail, address } = recipient;
    const recipientUid = async (req) => {
      const uid = await recipient.uidOf(req);
      if (!uid) refuse(403, "only the recipient can do this", "not_recipient");
      return uid;
    };
    const directory = async () => {
      const e = await mail.lookup(address);
      return e && e.kem_pub ? { address, mailbox_id: e.mailbox_id, kem_pub: e.kem_pub, owner_pub: e.owner_pub, version: e.version } : null;
    };

    app.get(`${base}/recipient`, reply(async () => {
      const e = await directory();
      if (!e) refuse(404, "the recipient has not published a key yet", "no_recipient");
      return e;
    }));

    // The recipient publishes the keys its device derived from its own split key.
    app.post(`${base}/recipient`, reply(async (req) => {
      const uid = await recipientUid(req);
      const b = req.body || {};
      const have = await directory();
      if (have) {
        if (have.kem_pub === b.kem_pub && have.owner_pub === b.owner_pub) return have;
        refuse(409, "the recipient's key is already published; replace it with a rekey signed by its owner key", "already_published");
      }
      await mail.create(uid, { stem: address.split("@")[0], tier: "shyware", mailbox_id: b.mailbox_id, kem_pub: b.kem_pub, owner_pub: b.owner_pub });
      return (await directory()) || refuse(502, "the ledger has not published the key yet", "ledger_unavailable");
    }, 201));

    // Every live entry's sealed text, for the recipient to open on its device.
    app.post(`${base}/inbox`, reply(async (req) => {
      await recipientUid(req);
      const res = await fetchImpl(`${apiBase}/v1/${TENANT}/store/query/records/${encodeURIComponent(bucket)}`);
      if (res.status === 404) return { entries: [] };
      if (!res.ok) refuse(502, "the ledger is not answering", "ledger_unavailable");
      const out = await res.json();
      const records = typeof out.records === "string" ? JSON.parse(out.records) : out.records;
      const commitments = [...new Set((records?.submissions || []).filter((s) => !s.superseded).map(commitmentOf).filter(Boolean))];
      if (!commitments.length) return { entries: [] };
      const { rows } = await db.query(`SELECT commitment, sealed, created_at FROM ${table} WHERE commitment = ANY($1)`, [commitments]);
      return { entries: rows.map((r) => ({ content_commitment: r.commitment, sealed: r.sealed, kept_at: r.created_at })) };
    }));

    app.post(`${base}/reply`, reply(async (req) => {
      await recipientUid(req);
      const b = req.body || {};
      if (!HEX32.test(b.tag || "")) refuse(400, "tag is required", "invalid_request");
      if (typeof b.sealed !== "string" || b.sealed.length < 16 || b.sealed.length > Math.ceil((64 * 1024) * 4 / 3) * 2 + 512) refuse(400, "sealed is the sealed answer", "invalid_reply");
      const { rows } = await db.query(`SELECT count(*) AS n FROM ${table}_replies WHERE tag = $1`, [b.tag]);
      if (Number(rows[0]?.n || 0) >= MAX_REPLIES) refuse(409, `at most ${MAX_REPLIES} answers per report`, "too_many");
      const id = crypto.randomUUID();
      await db.query(`INSERT INTO ${table}_replies (id, tag, sealed, created_at) VALUES ($1, $2, $3, now())`, [id, b.tag, b.sealed]);
      return { ok: true, id };
    }, 201));

    app.get(`${base}/replies/:tag`, reply(async (req) => {
      if (!HEX32.test(req.params.tag || "")) refuse(400, "tag is required", "invalid_request");
      const { rows } = await db.query(`SELECT id, sealed, created_at FROM ${table}_replies WHERE tag = $1 ORDER BY created_at`, [req.params.tag]);
      return { replies: rows.map((r) => ({ id: r.id, sealed: r.sealed, at: r.created_at })) };
    }));
  }

  /** Creates the vaults' table (idempotent). */
  async function init() {
    await db.query(`CREATE TABLE IF NOT EXISTS ${table} (
      commitment TEXT PRIMARY KEY,
      sealed     TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    )`);
    if (recipient) {
      await db.query(`CREATE TABLE IF NOT EXISTS ${table}_replies (
        id         TEXT PRIMARY KEY,
        tag        TEXT NOT NULL,
        sealed     TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
      )`);
      await db.query(`CREATE INDEX IF NOT EXISTS ${table}_replies_tag ON ${table}_replies (tag)`);
    }
  }

  return { init, ra, scope: SCOPE, sealMessage: (ts, commitment, replaces) => sealMessage(domain, TENANT, bucket, ts, commitment, replaces),
    keyMessage: (op, ts) => keyMessage(domain, op, TENANT, bucket, ts) };
}

module.exports = { mountSealedVault, sealMessage, keyMessage, ownerHash, commitmentOfSealed };
