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
//   erase   POST /api/<items>/erase {device_pub_key, timestamp, signature}
//           drops the live entry's vault; the device then withdraws the entry.
//
// A config declares only what is its own: domain (message prefix), items
// (route noun), the bucket, its table, and a size cap.

const crypto = require("node:crypto");
const mldsa = require("./mldsaKey.cjs");
const { mountTwoListRoutes } = require("./twoListRoutes.cjs");
const { createReconcilingAuthority, mountRecoveryRoutes, mountWireHalfRoute } = require("./reconcilingAuthority.cjs");

const HEX32 = /^[0-9a-f]{64}$/;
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
    if (Buffer.from(b.sealed, "base64").length > maxBytes + 28) refuse(413, `a vault is at most ${maxBytes} bytes`, "too_large");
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
    const { commitment } = await owned(req.body || {}, "erase");
    if (commitment) await db.query(`DELETE FROM ${table} WHERE commitment = $1`, [commitment]);
    return { ok: true, erased: Boolean(commitment) };
  }));

  /** Creates the vaults' table (idempotent). */
  async function init() {
    await db.query(`CREATE TABLE IF NOT EXISTS ${table} (
      commitment TEXT PRIMARY KEY,
      sealed     TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    )`);
  }

  return { init, ra, scope: SCOPE, sealMessage: (ts, commitment, replaces) => sealMessage(domain, TENANT, bucket, ts, commitment, replaces),
    keyMessage: (op, ts) => keyMessage(domain, op, TENANT, bucket, ts) };
}

module.exports = { mountSealedVault, sealMessage, keyMessage, ownerHash, commitmentOfSealed };
