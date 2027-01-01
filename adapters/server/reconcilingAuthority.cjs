"use strict";

// reconcilingAuthority.cjs -- a tenant's reconciling authority (RA), one
// program for every core (voting, store, chat, mail, cam).
//
// The RA keeps the off-chain linkage identity_hash -> submission ids (List 2
// -> List 1), which the chain never holds, and does two things with it:
//
//   recoveryTarget  after an erase, which live entry is this person's. The
//                   device proves the enclave enrolled its new key for this
//                   identity in this scope and signs recoveryTargetMessage.
//                   The answer is the entry id only, never its payload or
//                   direction (claim 56).
//   cosign          the RA's co-signature on the enclave's recovery approval,
//                   only for an entry in this identity's linkage. With it a
//                   new key replaces or withdraws the lost key's entry.
//
// A core declares only what is its own: voting approvals are Thumbprint's
// contract (shyvoting-reconcile-v1, byte-identical), every two-list core's are
// shyware-two-list-reconcile-v1 and name the core. The RA reads live ids from
// the ledger itself. It can't open scopes or write to the chain.
//
//   journal         every linkage write is journaled (linkageJournal.cjs:
//                   scope + submission id, never an identity hash) and
//                   checkpoint() audits the table against it, signed by the
//                   RA key, so a purge or a forged row shows.
//
//   wireHalf        a wire tenant's half of a person's wire key (notes): the
//                   enclave's signed ticket names the person by a pseudonym
//                   only the enclave can derive and a one-time ML-KEM-768 key
//                   of the device; the RA keeps one random half per pseudonym
//                   (its store, not a key file) and seals it to that key.
//                   The enclave holds the other half; neither alone has W.
//
// Pseudonymisation, not anonymisation: the linkage plus the public ledger give
// identity_hash -> entry. Naming a person also needs the IDV enclave, which
// the RA has no control over.

const crypto = require("node:crypto");
const mldsa = require("./mldsaKey.cjs");
const { createTenantAuthority } = require("./tenantAuthority.cjs");
const { createLinkageJournal, auditCheckpoint, archiveKeyFromSeed, restore, s3Archive } = require("./linkageJournal.cjs");

const HEX32 = /^[0-9a-f]{64}$/;
const DEVICE_REINSTATE = "shyware-device-reinstate-v1";
/** What the enclave and the RA sign to reinstate a tenant app's suspended App Attest key. */
const deviceReinstateMessage = (a) => crypto.createHash("sha256").update([DEVICE_REINSTATE, a.ledger, a.tenant, a.key_id, a.person, String(a.expires_at)].join("\0")).digest();
const TABLE = /^[a-z_][a-z0-9_]{0,62}$/;
const FRESH_S = 300;

const recoveryTargetMessage = (scope, identityHash, timestamp) => `shyware-recovery-target:v1:${scope}:${identityHash}:${timestamp}`;
const domainDigest = (domain, payload) => crypto.createHash("sha256").update(domain + "\0" + payload).digest();
/** What the enrollment authority signs for a device key; a weighted poll's also binds the weight. */
const enrollmentDigest = (pub, scope, identityHash, weight) =>
  crypto.createHash("sha256").update(pub + scope + identityHash + (weight === undefined ? "" : ":weight:" + weight)).digest();

/** Each core's contract: its approval domains and where its live ids are. */
const CONTRACTS = {
  voting: { contract: "shyvoting-reconcile-v1", identity: "shyvoting-reconcile-identity-v1", records: "inspection", live: (r) => (r.votes || []).map((v) => v.ballot_id) },
};
const TWO_LIST = { contract: "shyware-two-list-reconcile-v1", identity: "shyware-two-list-reconcile-identity-v1", records: "records", live: (r) => (r.submissions || []).map((s) => s.submission_id) };
const contractOf = (core) => CONTRACTS[core] || TWO_LIST;
const CHAIN_CONTRACT = "shyware-two-list-chain-reconcile-v1";
// The enclave's wire ticket (idv-enclave notesPublication.cjs ticketMessage).
const WIRE_TICKET = "shynotes-wire-ticket-v1";
const WIRE_SEAL = "shynotes-wire-ra-seal-v1\0";
const wireTicketMessage = (t) => crypto.createHash("sha256").update(WIRE_TICKET + "\0" + JSON.stringify([t.tenant, t.person, t.kem_pub, t.expires_at])).digest();
const VOTE_CHAIN_CONTRACT = "shyvoting-chain-reconcile-v1";

class ReconcileError extends Error {
  constructor(status, message, code) { super(message); this.status = status; this.code = code; }
}
const refuse = (status, message, code) => { throw new ReconcileError(status, message, code); };

/**
 * @param {object} o
 * @param {{query:function}} o.db        pg-compatible (CockroachDB)
 * @param {string} o.tenant
 * @param {string} o.core                "voting" | "store" | "chat" | "mail" | "cam"
 * @param {*} [o.reconcileKey]           the RA's ML-DSA-65 key (seed hex, PEM or KeyObject); none: no recovery
 * @param {string} [o.enclavePubKeyHex]  the enrollment authority's ML-DSA-65 key; none: linkage only
 *                                       (a core whose entries can't be recovered, e.g. per-message chat)
 * @param {function} [o.scopeOk]         (scopingId) => boolean|Promise: a scope this tenant serves
 * @param {string} [o.ledgerCore]        the chain's core name, when it differs (mail rides on chat)
 * @param {string} [o.table]             default "shyware_ra_linkage"
 * @param {object} [o.archive]           a write-once archive (linkageJournal s3Archive: Object Lock COMPLIANCE)
 * @param {string} [o.archiveSeedHex]    the RA's ML-DSA-65 seed (hex) the archive key derives from;
 *                                       defaults to reconcileKey when that is a seed
 */
function createReconcilingAuthority({ db, tenant, core, reconcileKey, enclavePubKeyHex, scopeOk = () => true, ledgerCore, apiBase = "http://127.0.0.1:8095",
  fetchImpl = globalThis.fetch, table = "shyware_ra_linkage", now = () => Math.floor(Date.now() / 1000), archive, archiveSeedHex } = {}) {
  if (typeof db?.query !== "function") throw new Error("createReconcilingAuthority: db is required");
  if (!/^[a-z0-9][a-z0-9_-]{0,62}$/.test(tenant || "")) throw new Error("createReconcilingAuthority: tenant is required");
  if (!/^[a-z]{2,16}$/.test(core || "")) throw new Error("createReconcilingAuthority: core is required");
  if (enclavePubKeyHex !== undefined && !mldsa.PUB_HEX.test(enclavePubKeyHex || "")) throw new Error("createReconcilingAuthority: enclavePubKeyHex must be an ML-DSA-65 key (hex)");
  if (!TABLE.test(table)) throw new Error("createReconcilingAuthority: invalid table name");
  const enclaveKey = enclavePubKeyHex ? mldsa.publicKeyFromHex(enclavePubKeyHex, "enclavePubKeyHex") : null;
  const ra = reconcileKey && enclaveKey ? mldsa.privateKey(reconcileKey, "createReconcilingAuthority: reconcileKey") : null;
  if (reconcileKey && !enclaveKey) throw new Error("createReconcilingAuthority: a reconcileKey needs enclavePubKeyHex");
  const spec = contractOf(core);
  const chainCore = ledgerCore || core;
  const ledger = createTenantAuthority({ tenant, apiBase, fetchImpl, label: "createReconcilingAuthority" });

  let ready;
  const ensure = () => (ready ||= db.query(`CREATE TABLE IF NOT EXISTS ${table} (
      tenant TEXT NOT NULL, core TEXT NOT NULL, scoping_id TEXT NOT NULL, identity_hash TEXT NOT NULL, submission_id TEXT NOT NULL,
      queued_at INT8 NOT NULL, PRIMARY KEY (tenant, core, scoping_id, identity_hash, submission_id))`).then(adopt).catch((e) => { ready = undefined; throw e; }));
  const seedHex = archiveSeedHex ?? (typeof reconcileKey === "string" && /^[0-9a-f]{64}$/i.test(reconcileKey.trim()) ? reconcileKey.trim() : null);
  // The deployment's archive, when the host names one (RA_LINKAGE_ARCHIVE_BUCKET):
  // every RA with a seed on that host archives to it and starts the uploader.
  // An RA without a seed (linkage only) can't seal rows, so it keeps its journal
  // and checkpoint but has no archive.
  // The journal key signs checkpoints and snapshots. It is the recovery key
  // when there is one; a linkage-only RA (the messenger, mail) given a seed
  // (archiveSeedHex) gets one without gaining recovery.
  const journalKey = ra || (seedHex ? mldsa.privateKey(seedHex, "createReconcilingAuthority: archiveSeedHex") : null);
  const envBucket = archive === undefined && journalKey ? process.env.RA_LINKAGE_ARCHIVE_BUCKET : undefined;
  if (envBucket) archive = s3Archive({ bucket: envBucket, region: process.env.RA_LINKAGE_ARCHIVE_REGION || "us-east-1" });
  if (archive && !seedHex) throw new Error("createReconcilingAuthority: an archive needs the RA's seed (reconcileKey as seed hex, or archiveSeedHex)");
  const archiveKey = archive ? archiveKeyFromSeed(seedHex) : undefined;
  archiveKey?.catch(() => {});
  const journal = createLinkageJournal({ db, tenant, core, table: `${table}_journal`, now, archive, archiveKey,
    sign: journalKey ? (m) => crypto.sign(null, m, journalKey) : undefined });

  /** A table that predates the journal is adopted once, when the journal is empty. */
  async function adopt() {
    const s = await journal.live();
    if (s.seq > 0) return;
    const { rows } = await db.query(`SELECT scoping_id, submission_id, identity_hash FROM ${table} WHERE tenant = $1 AND core = $2 ORDER BY scoping_id, submission_id`, [tenant, core]);
    for (const r of rows) await journal.add(r.scoping_id, r.submission_id, "adopted", r.identity_hash);
  }

  /**
   * twoListRoutes' onQueued: keeps the linkage. Every queued id is kept (a
   * queued update the gate later refuses must not erase the live one); the
   * ledger says which is live before a co-sign.
   */
  async function onQueued({ op, scoping_id, identity_hash, submission_id }) {
    if (op === "withdraw" || !HEX32.test(identity_hash || "") || !HEX32.test(submission_id || "")) return;
    await ensure();
    const { rows } = await db.query(`INSERT INTO ${table} (tenant, core, scoping_id, identity_hash, submission_id, queued_at) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING RETURNING submission_id`,
      [tenant, core, scoping_id, identity_hash, submission_id, now()]);
    if (rows.length) await journal.add(scoping_id, submission_id, "", identity_hash);
  }

  async function linked(scopingId, identityHash) {
    await ensure();
    const { rows } = await db.query(`SELECT submission_id FROM ${table} WHERE tenant = $1 AND core = $2 AND scoping_id = $3 AND identity_hash = $4`,
      [tenant, core, scopingId, identityHash]);
    return new Set(rows.map((r) => r.submission_id));
  }

  /** Drops a scope's linkage (its deletion: all or nothing with the chain's). */
  async function forgetScope(scopingId) {
    await ensure();
    await db.query(`DELETE FROM ${table} WHERE tenant = $1 AND core = $2 AND scoping_id = $3`, [tenant, core, scopingId]);
    await journal.eraseScope(scopingId, "scope_deleted");
  }

  /** Drops one identity's linkage in a scope (an erasure request), journaled with its reason. */
  async function forget(scopingId, identityHash, reason = "erasure_request") {
    await ensure();
    const { rows } = await db.query(`DELETE FROM ${table} WHERE tenant = $1 AND core = $2 AND scoping_id = $3 AND identity_hash = $4 RETURNING submission_id`,
      [tenant, core, scopingId, identityHash]);
    for (const r of rows) await journal.erase(scopingId, r.submission_id, reason);
    return rows.length;
  }

  /** The linkage table audited against the journal, signed by the RA key when it has one. */
  async function checkpoint() {
    await ensure();
    const { rows } = await db.query(`SELECT scoping_id, submission_id FROM ${table} WHERE tenant = $1 AND core = $2`, [tenant, core]);
    const stored = {};
    for (const r of rows) (stored[r.scoping_id] ||= []).push(r.submission_id);
    return auditCheckpoint(journal, stored, { label: `${tenant}/${core}`, now,
      ...(journalKey ? { sign: (m) => crypto.sign(null, m, journalKey), publicKeyHex: mldsa.rawPublicHex(journalKey) } : {}) });
  }

  const journalSince = async (after, limit) => { await ensure(); return journal.since(after, limit); };

  /** A row's identity hash from the table, for a snapshot to seal a row adopted without a copy. */
  const identityOf = async (scope, id) => (await db.query(`SELECT identity_hash FROM ${table} WHERE tenant = $1 AND core = $2 AND scoping_id = $3 AND submission_id = $4 LIMIT 1`,
    [tenant, core, scope, id])).rows[0]?.identity_hash;

  /** Uploads to the archive every interval and snapshots every snapshotEvery; returns stop(). */
  function startArchive({ interval = 5000, snapshotEvery = 86_400_000 } = {}) {
    if (!archive) throw new Error("startArchive: no archive");
    let last = 0, stopped = false;
    const tick = async () => {
      try { await ensure(); await journal.catchUp(); if (Date.now() - last >= snapshotEvery) { await journal.snapshot({ identityOf }); last = Date.now(); } }
      catch (e) { console.error(`reconciling authority archive: ${e.message}`); }
      if (!stopped) timer = setTimeout(tick, interval).unref?.() ?? timer;
    };
    let timer = setTimeout(tick, 0); timer.unref?.();
    return () => { stopped = true; clearTimeout(timer); };
  }

  /**
   * After the linkage tables are lost: rebuilds the journal from the archive's
   * public events (it continues the archived head, so the witness sees no
   * rollback and the checkpoint no unjournaled rows), then the table from the
   * sealed copies. The journal table must be empty. Erasures stay erased.
   */
  async function restoreFromArchive() {
    if (!archive) throw new Error("restoreFromArchive: no archive");
    const out = await restore({ archive, label: `${tenant}/${core}`, key: await archiveKey, raPublicKey: crypto.createPublicKey(journalKey), rebase: true });
    await journal.rebase(out.events);
    ready = undefined;
    await ensure(); // the journal is no longer empty, so nothing is adopted
    for (const r of out.rows) await db.query(`INSERT INTO ${table} (tenant, core, scoping_id, identity_hash, submission_id, queued_at) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING`,
      [tenant, core, r.scope, r.identity_hash, r.submission_id, now()]);
    return { head: out.head, seq: out.seq, rows: out.rows.length };
  }

  async function liveIds(scopingId) {
    let records;
    try { records = await ledger.records(chainCore, scopingId); }
    catch (e) { if (e.status === 400) refuse(404, "No such scope", "no_scope"); refuse(503, e.message, e.code); }
    if (!records) refuse(404, "Records unavailable", "records_unavailable");
    return new Set(spec.live(records));
  }

  const needRA = () => { if (!ra) refuse(409, "This tenant has no reconciling authority, so it has no recovery", "no_reconciling_authority"); };
  const needScope = async (id) => { if (typeof id !== "string" || !id || !(await scopeOk(id))) refuse(404, "No such scope", "no_scope"); };

  /**
   * {scoping_id (or poll_id), identity_hash, device_pub_key (or voter_pub_key),
   *  idv_attestation_sig, weight?, timestamp, device_sig} -> {old_submission_id}
   */
  async function recoveryTarget(body = {}) {
    needRA();
    const scopingId = body.scoping_id ?? body.poll_id;
    const pub = body.device_pub_key ?? body.voter_pub_key;
    const { identity_hash: ih, idv_attestation_sig: att, weight, timestamp, device_sig: sig } = body;
    await needScope(scopingId);
    if (!HEX32.test(ih || "") || !mldsa.PUB_HEX.test(pub || "") || !Number.isSafeInteger(timestamp) || Math.abs(now() - timestamp) > FRESH_S) refuse(400, "Invalid or stale recovery request", "invalid_request");
    const scope = `${tenant}/${chainCore}/${scopingId}`;
    let ok = false;
    try {
      ok = mldsa.verify(pub, recoveryTargetMessage(scope, ih, timestamp), Buffer.from(sig || "", "base64")) &&
        mldsa.verify(enclaveKey, enrollmentDigest(pub, scope, ih, weight === undefined || weight === null ? undefined : weight), att);
    } catch { ok = false; }
    if (!ok) refuse(403, "Verify again first: this key isn't enrolled for this scope", "not_enrolled");
    const [live, ids] = await Promise.all([liveIds(scopingId), linked(scopingId, ih)]);
    const mine = [...ids].filter((id) => live.has(id));
    if (mine.length !== 1) refuse(404, "No entry of yours to recover here", "no_ballot");
    return { old_submission_id: mine[0] };
  }

  /** {payload, identity_signature} -> {reconciliation_signature}: only for an old id in this identity's linkage. */
  async function cosign({ payload, identity_signature, chain_payload, chain_identity_signature } = {}) {
    needRA();
    if (typeof payload !== "string" || payload.length > 16384) refuse(400, "Invalid recovery approval", "invalid_request");
    let ok = false;
    try { ok = mldsa.verify(enclaveKey, domainDigest(spec.identity, payload), Buffer.from(identity_signature || "", "base64")); } catch { ok = false; }
    if (!ok) refuse(403, "The identity approval isn't the enrollment authority's", "invalid_identity_signature");
    let m;
    try { m = JSON.parse(Buffer.from(payload, "base64").toString("utf8")); } catch { refuse(400, "Invalid recovery approval", "invalid_request"); }
    if (m?.contract !== spec.contract || (spec === TWO_LIST && m.core !== chainCore)) refuse(403, "Not this core's recovery approval", "wrong_contract");
    if (!Number.isSafeInteger(m.expires_at) || m.expires_at < now()) refuse(403, "The recovery approval has expired", "expired");
    await needScope(m.scoping_id);
    if (!(await linked(m.scoping_id, m.identity_hash)).has(m.old_submission_id)) refuse(403, "That entry isn't this person's", "not_linked");
    const out = { reconciliation_signature: crypto.sign(null, domainDigest(spec.contract, payload), ra).toString("base64") };
    // The chain checks a second approval of the same change that names no
    // identity (core protocol/submission/proofs.go, domain/state/vote_proofs.go):
    // the enclave signed it; the RA co-signs it only when it is this approval
    // minus the identity (and, for a sealed ballot, plus its commitment).
    const chainContract = spec === TWO_LIST ? CHAIN_CONTRACT : VOTE_CHAIN_CONTRACT;
    if (typeof chain_payload !== "string" || chain_payload.length > 16384) refuse(400, "Missing the chain approval", "invalid_request");
    let c;
    try { c = JSON.parse(Buffer.from(chain_payload, "base64").toString("utf8")); } catch { refuse(400, "Invalid chain approval", "invalid_request"); }
    const want = spec === TWO_LIST
      ? { contract: CHAIN_CONTRACT, core: m.core, scoping_id: m.scoping_id, old_submission_id: m.old_submission_id, device_pub_key: m.device_pub_key,
          op: m.op, submission_nonce: m.submission_nonce, payload_hash: m.payload_hash }
      : { contract: VOTE_CHAIN_CONTRACT, scoping_id: m.scoping_id, old_submission_id: m.old_submission_id, voter_pub_key: m.voter_pub_key,
          new_submission_nonce: m.new_submission_nonce, new_choices: m.new_choices || [], commitment: typeof c?.commitment === "string" ? c.commitment : null };
    const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
    if (!c || Object.keys(c).length !== Object.keys(want).length || Object.keys(want).some((k) => !same(c[k], want[k]))) refuse(403, "The chain approval isn't this change's", "wrong_contract");
    let okChain = false;
    try { okChain = mldsa.verify(enclaveKey, domainDigest(chainContract + "-identity", chain_payload), Buffer.from(chain_identity_signature || "", "base64")); } catch { okChain = false; }
    if (!okChain) refuse(403, "The chain approval isn't the enrollment authority's", "invalid_identity_signature");
    out.chain_reconciliation_signature = crypto.sign(null, domainDigest(chainContract, chain_payload), ra).toString("base64");
    return out;
  }

  // A tenant app's suspended App Attest key is reinstated on the enclave's approval (its identity
  // check: the sign-in, or a fresh Didit scan) and this RA's co-signature over the same message
  // (core embodiments/shyware/api device_memory.go); each co-signed once, and kept.
  let reinstateReady;
  // Renamed in place from <table>_device_clears, so earlier co-signs stay once-only.
  const ensureReinstatements = () => (reinstateReady ||= db.query(`ALTER TABLE IF EXISTS ${table}_device_clears RENAME TO ${table}_device_reinstatements`)
    .then(() => db.query(`CREATE TABLE IF NOT EXISTS ${table}_device_reinstatements (
      tenant TEXT NOT NULL, key_id TEXT NOT NULL, expires_at INT8 NOT NULL, person TEXT NOT NULL, cosigned_at INT8 NOT NULL,
      PRIMARY KEY (tenant, key_id, expires_at))`)).catch((e) => { reinstateReady = undefined; throw e; }));
  async function cosignDeviceReinstate({ approval } = {}) {
    needRA();
    const a = approval || {};
    if (a.contract !== DEVICE_REINSTATE || a.tenant !== tenant || typeof a.ledger !== "string" || !/^[a-z0-9-]{1,64}$/.test(a.ledger)
      || typeof a.key_id !== "string" || !/^[A-Za-z0-9+/=_-]{16,128}$/.test(a.key_id) || !HEX32.test(a.person || "") || !Number.isSafeInteger(a.expires_at)) {
      refuse(400, "Invalid device reinstatement approval", "invalid_request");
    }
    if (a.expires_at < now() || a.expires_at > now() + 300) refuse(403, "The approval has expired", "expired");
    let ok = false;
    try { ok = mldsa.verify(enclaveKey, deviceReinstateMessage(a), Buffer.from(String(a.sig || ""), "base64")); } catch { ok = false; }
    if (!ok) refuse(403, "The approval isn't the enclave's", "invalid_identity_signature");
    await ensureReinstatements();
    const { rows } = await db.query(`INSERT INTO ${table}_device_reinstatements (tenant, key_id, expires_at, person, cosigned_at) VALUES ($1, $2, $3, $4, $5)
      ON CONFLICT DO NOTHING RETURNING key_id`, [tenant, a.key_id, a.expires_at, a.person, now()]);
    if (!rows.length) refuse(409, "This approval was already co-signed", "already_cosigned");
    return { ra_sig: crypto.sign(null, deviceReinstateMessage(a), ra).toString("base64") };
  }

  let wireReady;
  const ensureWire = () => (wireReady ||= db.query(`CREATE TABLE IF NOT EXISTS ${table}_wire (
      tenant TEXT NOT NULL, person TEXT NOT NULL, half TEXT NOT NULL, created_at INT8 NOT NULL, PRIMARY KEY (tenant, person))`).catch((e) => { wireReady = undefined; throw e; }));

  /** The enclave's signed wire ticket, checked: who it names, for how long, for which one-time key. */
  function checkTicket(ticket) {
    if (!enclaveKey) refuse(409, "This tenant has no wire keys", "no_wire_keys");
    const t = ticket || {};
    if (t.contract !== WIRE_TICKET || t.tenant !== tenant || !HEX32.test(t.person || "") || typeof t.kem_pub !== "string" || !/^[0-9a-f]{2368}$/.test(t.kem_pub)
      || !Number.isSafeInteger(t.expires_at)) refuse(400, "Invalid wire ticket", "invalid_request");
    if (t.expires_at < now() || t.expires_at > now() + 2 * FRESH_S) refuse(403, "The wire ticket has expired", "expired");
    let ok = false;
    try { ok = mldsa.verify(enclaveKey, wireTicketMessage(t), Buffer.from(String(t.sig || ""), "base64")); } catch { ok = false; }
    if (!ok) refuse(403, "The wire ticket isn't the enclave's", "invalid_ticket");
    return t;
  }

  // The person's owner factor (clients/utilities/ownerFactor.js), kept only as wraps: each one seals the
  // factor under one of the person's passkeys (its PRF output), so no operator component can open one.
  let factorReady;
  const ensureFactor = () => (factorReady ||= db.query(`CREATE TABLE IF NOT EXISTS ${table}_factor (
      tenant TEXT NOT NULL, person TEXT NOT NULL, cred TEXT NOT NULL, wrap TEXT NOT NULL, created_at INT8 NOT NULL, PRIMARY KEY (tenant, person, cred))`).catch((e) => { factorReady = undefined; throw e; }));
  async function factorWraps(person) {
    await ensureFactor();
    const { rows } = await db.query(`SELECT cred, wrap FROM ${table}_factor WHERE tenant = $1 AND person = $2 ORDER BY created_at`, [tenant, person]);
    return rows.map((r) => ({ cred: r.cred, wrap: r.wrap }));
  }
  /**
   * {ticket, cred, wrap} -> {ok, factor_wraps}: keeps one more wrap of the ticket's person's owner factor.
   * A wrap is added, never replaced: a device trusts only a wrap its own passkey opens, so a wrap someone
   * else adds opens nothing for the person.
   */
  async function addFactorWrap({ ticket, cred, wrap } = {}) {
    const t = checkTicket(ticket);
    if (!/^[A-Za-z0-9_-]{16,1366}$/.test(cred || "") || !/^[A-Za-z0-9+/]{40,200}={0,2}$/.test(wrap || "")) refuse(400, "cred (base64url) and wrap (base64) are required", "invalid_request");
    await ensureFactor();
    await db.query(`INSERT INTO ${table}_factor (tenant, person, cred, wrap, created_at) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING`, [tenant, t.person, cred, wrap, now()]);
    return { ok: true, factor_wraps: await factorWraps(t.person) };
  }

  /**
   * {ticket} -> {kem_ct, iv, ct, factor_wraps}: this RA's half of the ticket's person's wire
   * key, sealed to the ticket's one-time key (AES-256-GCM under
   * sha256("shynotes-wire-ra-seal-v1\0" || ML-KEM-768 shared secret), aad
   * "shynotes-wire-ra-half-v1\0<tenant>\0<person>"). Only the device that
   * asked the enclave can open it. Needs the enclave key, not the RA's key.
   */
  async function wireHalf({ ticket } = {}) {
    const t = checkTicket(ticket);
    await ensureWire();
    await db.query(`INSERT INTO ${table}_wire (tenant, person, half, created_at) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`,
      [tenant, t.person, crypto.randomBytes(32).toString("hex"), now()]);
    const { rows } = await db.query(`SELECT half FROM ${table}_wire WHERE tenant = $1 AND person = $2`, [tenant, t.person]);
    if (!HEX32.test(rows[0]?.half || "")) refuse(503, "Wire keys are unavailable", "store_unavailable");
    const { ml_kem768 } = await import("@noble/post-quantum/ml-kem.js");
    const { cipherText, sharedSecret } = ml_kem768.encapsulate(Buffer.from(t.kem_pub, "hex"));
    const key = crypto.createHash("sha256").update(Buffer.concat([Buffer.from(WIRE_SEAL), Buffer.from(sharedSecret)])).digest();
    const iv = crypto.randomBytes(12);
    const c = crypto.createCipheriv("aes-256-gcm", key, iv);
    c.setAAD(Buffer.from(`shynotes-wire-ra-half-v1\0${tenant}\0${t.person}`));
    const ct = Buffer.concat([c.update(Buffer.from(rows[0].half, "hex")), c.final(), c.getAuthTag()]);
    return { kem_ct: Buffer.from(cipherText).toString("base64"), iv: iv.toString("base64"), ct: ct.toString("base64"), factor_wraps: await factorWraps(t.person) };
  }

  if (envBucket) startArchive();

  return { onQueued, linked, forgetScope, forget, checkpoint, journalSince, startArchive, restoreFromArchive, journal, archived: !!archive, recoveryTarget, cosign, cosignDeviceReinstate, wireHalf, addFactorWrap, reconcilePubKeyHex: ra ? mldsa.rawPublicHex(ra) : null, journalPubKeyHex: journalKey ? mldsa.rawPublicHex(journalKey) : null };
}

/**
 * POST <prefix>/wire-half {ticket}. No sign-in: the ticket is the enclave's
 * and only its device can open the answer, and asking for an account here
 * would hand the RA account -> pseudonym.
 */
function mountWireHalfRoute(app, { ra, prefix } = {}) {
  if (!ra || typeof prefix !== "string") throw new Error("mountWireHalfRoute: ra and prefix are required");
  app.post(`${prefix}/wire-half`, async (req, res) => {
    res.set("Cache-Control", "no-store");
    try { res.json(await ra.wireHalf(req.body || {})); } catch (e) {
      if (e instanceof ReconcileError) return res.status(e.status).json({ error: e.message, code: e.code });
      console.error(`reconciling authority: ${e.message}`);
      res.status(503).json({ error: "Wire keys are unavailable" });
    }
  });
  // A passkey's wrap of the person's owner factor, under the same ticket (no sign-in, for the same reason).
  app.post(`${prefix}/wire-half/factor`, async (req, res) => {
    res.set("Cache-Control", "no-store");
    try { res.json(await ra.addFactorWrap(req.body || {})); } catch (e) {
      if (e instanceof ReconcileError) return res.status(e.status).json({ error: e.message, code: e.code });
      console.error(`reconciling authority: ${e.message}`);
      res.status(503).json({ error: "Owner factors are unavailable" });
    }
  });
}

/**
 * GET <prefix>/ra/journal?after=&limit= and GET <prefix>/ra/checkpoint:
 * public (no identity hash in either), so a witness outside the operator can
 * replay the journal and timestamp the checkpoint. The audit runs at most
 * once a minute.
 */
function mountLinkageRoutes(app, { ra, prefix } = {}) {
  if (!ra || typeof prefix !== "string") throw new Error("mountLinkageRoutes: ra and prefix are required");
  let cached, cachedAt = 0;
  const fail = (res, e) => { console.error(`reconciling authority journal: ${e.message}`); res.status(503).json({ error: "The linkage journal is unavailable" }); };
  app.get(`${prefix}/ra/journal`, async (req, res) => {
    res.set("Cache-Control", "no-store");
    try { res.json({ events: await ra.journalSince(Number(req.query?.after) || 0, Number(req.query?.limit) || 1000) }); } catch (e) { fail(res, e); }
  });
  app.get(`${prefix}/ra/checkpoint`, async (req, res) => {
    res.set("Cache-Control", "no-store");
    try {
      if (!cached || Date.now() - cachedAt > 60_000) { cached = await ra.checkpoint(); cachedAt = Date.now(); }
      res.json(cached);
    } catch (e) { fail(res, e); }
  });
}

/**
 * POST <prefix>/device-reinstate {approval}: the RA's co-signature of the enclave's approval to reinstate a
 * suspended App Attest key of this tenant's app. No sign-in and no location gate: the approval is the
 * proof (as the wire half), and the community API needs both signatures.
 */
function mountDeviceReinstateRoute(app, { ra, prefix } = {}) {
  if (!ra || typeof prefix !== "string") throw new Error("mountDeviceReinstateRoute: ra and prefix are required");
  app.post(`${prefix}/device-reinstate`, async (req, res) => {
    res.set("Cache-Control", "no-store");
    try { res.json(await ra.cosignDeviceReinstate(req.body || {})); } catch (e) {
      if (e instanceof ReconcileError) return res.status(e.status).json({ error: e.message, code: e.code });
      console.error(`reconciling authority: ${e.message}`);
      res.status(503).json({ error: "Device reinstatements are unavailable" });
    }
  });
}

/**
 * POST <prefix>/recovery/target and <prefix>/recovery/cosign, only from a
 * safe country (twoListRoutes recoveryLocationGate for o.tenant on o.apiBase):
 * a write-only submission keeps its linkage and is recoverable from there.
 */
function mountRecoveryRoutes(app, { ra, prefix, tenant, apiBase, locationProof, fetchImpl, middleware = [] } = {}) {
  if (!ra || typeof prefix !== "string") throw new Error("mountRecoveryRoutes: ra and prefix are required");
  const { recoveryLocationGate } = require("./twoListRoutes.cjs");
  middleware = [recoveryLocationGate({ tenant, apiBase, locationProof, fetchImpl }), ...middleware];
  const handle = (fn) => async (req, res) => {
    res.set("Cache-Control", "no-store");
    try { res.json(await fn(req.body || {})); } catch (e) {
      if (e instanceof ReconcileError) return res.status(e.status).json({ error: e.message, code: e.code });
      console.error(`reconciling authority: ${e.message}`);
      res.status(503).json({ error: "Recovery is unavailable" });
    }
  };
  app.post(`${prefix}/recovery/target`, ...middleware, handle((b) => ra.recoveryTarget(b)));
  app.post(`${prefix}/recovery/cosign`, ...middleware, handle((b) => ra.cosign(b)));
  mountDeviceReinstateRoute(app, { ra, prefix });
  mountLinkageRoutes(app, { ra, prefix });
}

module.exports = { deviceReinstateMessage, mountDeviceReinstateRoute, createReconcilingAuthority, mountRecoveryRoutes, mountLinkageRoutes, mountWireHalfRoute, wireTicketMessage, recoveryTargetMessage, ReconcileError };
