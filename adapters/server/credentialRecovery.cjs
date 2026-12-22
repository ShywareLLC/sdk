"use strict";

// credentialRecovery.cjs -- verifiable credentials that survive a lost device,
// without a seed phrase. The device's half is clients/utilities/credentialRecovery.js.
//
// A holder proves they are the same person by verifying with Didit again: the
// enclave's identity_hash for the tenant's recovery scope depends on the
// person's document, not on the device, so a new phone yields the same hash.
// This route keeps one live credential per identity_hash. Asking again revokes
// the previous credential (status list) and issues a fresh one to the new
// holder wallet.
//
//   POST <prefix>/issue   { device_pub_key, identity_hash, idv_attestation_sig,
//                           timestamp, nonce, device_sig }
//                         -> { recordId, invitationUrl, replaced }
//   POST <prefix>/revoke  same body, signed over revokeMessage()
//                         -> { revoked }   (a panic wipe's `before` step)
//
// Every credential carries a holder_ref claim: the person's identity_hash for
// this tenant's recovery scope, which the enrollment authority verified for
// this request. It is the same on every device and re-issue, and the
// authority can recompute it from the person's Didit-enrolled device, so when
// the credential is presented it checks the credential belongs to the person
// at that device: a lent or stolen wallet admits no one. It is scoped to
// "<tenant>/recovery/holder", which is never written to a ledger, so it links
// nothing outside this tenant and matches no on-chain identity_hash.
//
// The issuer is pluggable; identusIssuer() drives a self-hosted Hyperledger
// Identus Cloud Agent (the operator hosts the issuer's keys). The records
// store maps identity_hash -> { recordId, holderRef }. It is the issuer's
// off-chain linkage: never write it to a ledger, and never put a ledger
// scope's identity_hash into a credential's claims (that would be a join key).

const crypto = require("node:crypto");

const HEX32 = /^[0-9a-f]{64}$/;
const FRESH_MS = 5 * 60 * 1000;

const edKey = (hex) => crypto.createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(hex, "hex")]), format: "der", type: "spki" });

/** The scope a tenant's holders enroll under for recovery. */
const recoveryScope = (tenant) => `${tenant}/recovery/holder`;

/** What the device signs to ask for a credential (the client builds the same string). */
const issueMessage = (scope, timestamp, nonce) => `credential-issue:${scope}:${timestamp}:${nonce}`;

/** What the device signs to revoke its person's credential. */
const revokeMessage = (scope, timestamp, nonce) => `credential-revoke:${scope}:${timestamp}:${nonce}`;

function enrolledAndSigned(body, scope, authorityKey, now, message = issueMessage) {
  try {
    const { device_pub_key: pub, identity_hash: ih, idv_attestation_sig: att, timestamp, nonce, device_sig: sig } = body || {};
    if (!HEX32.test(pub || "") || !HEX32.test(ih || "") || !/^[0-9a-f]{32,64}$/.test(nonce || "")) return false;
    if (!Number.isFinite(timestamp) || Math.abs(now - timestamp) > FRESH_MS) return false;
    if (!crypto.verify(null, Buffer.from(message(scope, timestamp, nonce)), edKey(pub), Buffer.from(sig || "", "base64"))) return false;
    const enrollment = crypto.createHash("sha256").update(pub + scope + ih).digest();
    return crypto.verify(null, enrollment, authorityKey, Buffer.from(att || "", "base64"));
  } catch {
    return false;
  }
}

/** An in-memory records store (tests, demos). Production passes a durable one. */
function memoryRecords() {
  const m = new Map();
  return { get: async (ih) => m.get(ih) || null, put: async (ih, rec) => { m.set(ih, rec); }, del: async (ih) => { m.delete(ih); } };
}

/**
 * A durable records store on any Postgres-compatible database (CockroachDB,
 * Postgres): pass anything with query(text, params) -> { rows }, such as a
 * pg Pool or the SDK's cockroach store. Creates its table on first use.
 * @param {{query:function}} db
 * @param {string} [table] default "credential_recovery_records"
 */
function sqlRecords(db, table = "credential_recovery_records") {
  if (typeof db?.query !== "function") throw new Error("sqlRecords: db with query(text, params) is required");
  if (!/^[a-z_][a-z0-9_]{0,62}$/.test(table)) throw new Error("sqlRecords: invalid table name");
  let ready = null;
  const ensure = () => (ready ||= db.query(
    `CREATE TABLE IF NOT EXISTS ${table} (identity_hash TEXT PRIMARY KEY, record_id TEXT NOT NULL, holder_ref TEXT NOT NULL, issued_at TIMESTAMPTZ NOT NULL)`,
  ).catch((e) => { ready = null; throw e; }));
  return {
    async get(ih) {
      await ensure();
      const { rows } = await db.query(`SELECT record_id, holder_ref, issued_at FROM ${table} WHERE identity_hash = $1`, [ih]);
      const r = rows?.[0];
      return r ? { recordId: r.record_id, holderRef: r.holder_ref, issuedAt: new Date(r.issued_at).toISOString() } : null;
    },
    async put(ih, rec) {
      await ensure();
      await db.query(
        `INSERT INTO ${table} (identity_hash, record_id, holder_ref, issued_at) VALUES ($1, $2, $3, $4)
         ON CONFLICT (identity_hash) DO UPDATE SET record_id = EXCLUDED.record_id, holder_ref = EXCLUDED.holder_ref, issued_at = EXCLUDED.issued_at`,
        [ih, rec.recordId, rec.holderRef, rec.issuedAt],
      );
    },
    async del(ih) {
      await ensure();
      await db.query(`DELETE FROM ${table} WHERE identity_hash = $1`, [ih]);
    },
  };
}

/**
 * Issuer backed by a Hyperledger Identus Cloud Agent (connectionless JWT offers).
 * @param {object} o
 * @param {string} o.agentUrl      e.g. http://127.0.0.1:8085/cloud-agent
 * @param {string} o.apiKey        sent as the `apikey` header
 * @param {string} o.issuingDID    the issuer's published PRISM DID
 * @param {string}[o.schemaId]     JSON schema URL for the claims
 * @param {number}[o.validityPeriod] seconds
 * @param {string}[o.goal]         shown by the holder's wallet
 */
// The agent's 404 for a record that never issued a credential, in both of its wordings.
const NEVER_ISSUED = /status list not found|no credential status record/i;

function identusIssuer({ agentUrl, apiKey, issuingDID, schemaId, validityPeriod, goal, fetchImpl = globalThis.fetch } = {}) {
  if (!agentUrl || !apiKey || !issuingDID) throw new Error("identusIssuer: agentUrl, apiKey and issuingDID are required");
  const base = agentUrl.replace(/\/$/, "");
  async function call(method, path, body) {
    const r = await fetchImpl(base + path, {
      method, headers: { apikey: apiKey, "Content-Type": "application/json" },
      body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(15000),
    });
    const json = await r.json().catch(() => ({}));
    if (!r.ok) {
      const err = new Error(`Identus ${method} ${path}: HTTP ${r.status} ${json.detail || json.title || ""}`.trim());
      err.status = r.status;
      err.detail = String(json.detail || json.title || "");
      throw err;
    }
    return json;
  }
  return {
    async offer({ claims }) {
      const rec = await call("POST", "/issue-credentials/credential-offers/invitation", {
        credentialFormat: "JWT", issuingDID, claims, automaticIssuance: true,
        ...(schemaId ? { schemaId } : {}), ...(validityPeriod ? { validityPeriod } : {}), ...(goal ? { goal } : {}),
      });
      return { recordId: rec.recordId, invitationUrl: rec.invitation?.invitationUrl || null };
    },
    // A record whose issuance never finished (the holder refused it, or the
    // request failed) has no status-list entry, so the agent answers 404
    // "Status List Not Found". There is no credential to revoke; treat it as
    // done so the person can be issued a fresh one instead of being stuck.
    async revoke(recordId) {
      try {
        await call("PATCH", `/credential-status/revoke-credential/${encodeURIComponent(recordId)}`);
        return true;
      } catch (e) {
        if (e.status === 404 && NEVER_ISSUED.test(e.detail)) return false;
        throw e;
      }
    },
  };
}

/**
 * @param {import("express").Router} app
 * @param {object}   o
 * @param {string}   o.tenant
 * @param {string}   o.authorityPubKeyHex  the enclave's Ed25519 key (hex)
 * @param {{offer:function, revoke:function}} o.issuer
 * @param {{get:function, put:function, del?:function}} o.records  identity_hash -> { recordId, holderRef }
 * @param {function}[o.claimsFor]   async () => claims (default { member: tenant }); holder_ref is added
 * @param {string}  [o.prefix]      default "/api/credentials"
 * @param {function[]}[o.middleware]
 */
function mountCredentialRecovery(app, o) {
  const { tenant, authorityPubKeyHex, issuer, records, claimsFor, prefix = "/api/credentials", middleware = [], now = Date.now } = o || {};
  if (!/^[a-z0-9][a-z0-9_-]{0,62}$/.test(tenant || "")) throw new Error("mountCredentialRecovery: tenant is required");
  if (!HEX32.test(authorityPubKeyHex || "")) throw new Error("mountCredentialRecovery: authorityPubKeyHex is required");
  if (!issuer?.offer || !issuer?.revoke) throw new Error("mountCredentialRecovery: issuer with offer() and revoke() is required");
  if (!records?.get || !records?.put) throw new Error("mountCredentialRecovery: records store is required");
  const authorityKey = edKey(authorityPubKeyHex);
  const scope = recoveryScope(tenant);
  const seen = new Map(); // nonce -> expiry, so a captured request can't be replayed
  const locks = new Map(); // identity_hash -> pending promise, one issuance at a time per person

  app.post(`${prefix}/issue`, ...middleware, async (req, res) => {
    const t = now();
    for (const [n, exp] of seen) if (exp < t) seen.delete(n);
    const body = req.body || {};
    if (!enrolledAndSigned(body, scope, authorityKey, t)) return res.status(403).json({ error: "not enrolled for this tenant's recovery scope, or bad device signature" });
    if (seen.has(body.nonce)) return res.status(409).json({ error: "request already used" });
    seen.set(body.nonce, t + FRESH_MS * 2);

    const ih = body.identity_hash;
    const prev = locks.get(ih) || Promise.resolve();
    const run = prev.catch(() => {}).then(async () => {
      const prior = await records.get(ih);
      if (prior?.recordId) await issuer.revoke(prior.recordId);
      const holderRef = ih; // the recovery-scope identity_hash the enclave signed for
      const claims = { ...(claimsFor ? await claimsFor() : { member: tenant }), holder_ref: holderRef };
      const offer = await issuer.offer({ claims });
      await records.put(ih, { recordId: offer.recordId, holderRef, issuedAt: new Date(t).toISOString() });
      return { recordId: offer.recordId, invitationUrl: offer.invitationUrl, replaced: !!prior?.recordId };
    });
    locks.set(ih, run);
    try {
      res.json(await run);
    } catch (e) {
      // The cause goes to the operator's log, never to the client. It names
      // agent paths and record ids, not the person.
      console.error(`credentialRecovery ${req.path}: ${e?.message || e}`);
      res.status(502).json({ error: "issuer unavailable" });
    } finally {
      if (locks.get(ih) === run) locks.delete(ih);
    }
  });
  // Revoke: the same person (same enrollment proof) ends their credential,
  // e.g. from a panic wipe before the device's keys are erased. The record is
  // deleted; a later /issue starts afresh with the same holder_ref.
  app.post(`${prefix}/revoke`, ...middleware, async (req, res) => {
    const t = now();
    for (const [n, exp] of seen) if (exp < t) seen.delete(n);
    const body = req.body || {};
    if (!enrolledAndSigned(body, scope, authorityKey, t, revokeMessage)) return res.status(403).json({ error: "not enrolled for this tenant's recovery scope, or bad device signature" });
    if (seen.has(body.nonce)) return res.status(409).json({ error: "request already used" });
    seen.set(body.nonce, t + FRESH_MS * 2);
    const ih = body.identity_hash;
    const prev = locks.get(ih) || Promise.resolve();
    const run = prev.catch(() => {}).then(async () => {
      const prior = await records.get(ih);
      if (!prior?.recordId) return { revoked: false };
      await issuer.revoke(prior.recordId);
      if (records.del) await records.del(ih);
      else await records.put(ih, { ...prior, recordId: "" });
      return { revoked: true };
    });
    locks.set(ih, run);
    try {
      res.json(await run);
    } catch (e) {
      // The cause goes to the operator's log, never to the client. It names
      // agent paths and record ids, not the person.
      console.error(`credentialRecovery ${req.path}: ${e?.message || e}`);
      res.status(502).json({ error: "issuer unavailable" });
    } finally {
      if (locks.get(ih) === run) locks.delete(ih);
    }
  });
  return { scope };
}

module.exports = { mountCredentialRecovery, identusIssuer, memoryRecords, sqlRecords, recoveryScope, issueMessage, revokeMessage };
