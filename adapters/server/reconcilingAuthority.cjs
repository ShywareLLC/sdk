"use strict";

// reconcilingAuthority.cjs -- a tenant's reconciling authority (RA), one
// program for every core (voting, store, chat, mail, cam, notes).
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
// Wire notes (core "notes"): a notes envelope names no identity, so the
// linkage comes from receive addresses. A holder's device registers its
// address with the enclave's enrollment signature for "<tenant>/notes/receive"
// (registerAddress); every queued payment or mint then links each output that
// pays a registered address to that identity (onQueued). After a lost phone,
// recoveryTarget answers the identity's live note ids, and cosign signs a
// recovery (shynotes-reconcile-v1) only if every input is in that linkage.
// The RA so holds identity_hash -> notes (and their public amounts): the same
// pseudonymous linkage the voting RA holds for ballots.
//
// Pseudonymisation, not anonymisation: the linkage plus the public ledger give
// identity_hash -> entry. Naming a person also needs the IDV enclave, which
// the RA has no control over.

const crypto = require("node:crypto");
const mldsa = require("./mldsaKey.cjs");

const HEX32 = /^[0-9a-f]{64}$/;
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
const NOTES = { contract: "shynotes-reconcile-v1", identity: "shynotes-reconcile-v1-identity", chain: "shynotes-chain-recover-v1" };
const ADDRESS_CORE = "notes-address";
/** A receive address's id (the gate's notesPublication.cjs addressID). */
const addressId = (a) => crypto.createHash("sha256").update(`shynotes-address-v2\0${a.tenant}\0${a.kem_pub}\0${a.spend_pub}\0${a.spend_point}\0${a.holder}`).digest("hex");
/** A transfer's i-th output id (core shynotes.NoteID). */
function noteId(beaconHex, nonceHex, i) {
  const n = Buffer.alloc(4); n.writeUInt32BE(i);
  return crypto.createHash("sha256").update(Buffer.concat([Buffer.from(beaconHex, "hex"), Buffer.from(nonceHex, "hex"), n])).digest("hex");
}
const VOTE_CHAIN_CONTRACT = "shyvoting-chain-reconcile-v1";

class ReconcileError extends Error {
  constructor(status, message, code) { super(message); this.status = status; this.code = code; }
}
const refuse = (status, message, code) => { throw new ReconcileError(status, message, code); };

/**
 * @param {object} o
 * @param {{query:function}} o.db        pg-compatible (CockroachDB)
 * @param {string} o.tenant
 * @param {string} o.core                "voting" | "store" | "chat" | "mail" | "cam" | "notes"
 * @param {*} [o.reconcileKey]           the RA's ML-DSA-65 key (seed hex, PEM or KeyObject); none: no recovery
 * @param {string} [o.enclavePubKeyHex]  the enrollment authority's ML-DSA-65 key; none: linkage only
 *                                       (a core whose entries can't be recovered, e.g. per-message chat)
 * @param {function} [o.scopeOk]         (scopingId) => boolean|Promise: a scope this tenant serves
 * @param {string} [o.ledgerCore]        the chain's core name, when it differs (mail rides on chat)
 * @param {string} [o.table]             default "shyware_ra_linkage"
 */
function createReconcilingAuthority({ db, tenant, core, reconcileKey, enclavePubKeyHex, scopeOk = () => true, ledgerCore, apiBase = "http://127.0.0.1:8095",
  fetchImpl = globalThis.fetch, table = "shyware_ra_linkage", now = () => Math.floor(Date.now() / 1000) } = {}) {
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
  const root = apiBase.replace(/\/$/, "") + "/v1";

  let ready;
  const ensure = () => (ready ||= db.query(`CREATE TABLE IF NOT EXISTS ${table} (
      tenant TEXT NOT NULL, core TEXT NOT NULL, scoping_id TEXT NOT NULL, identity_hash TEXT NOT NULL, submission_id TEXT NOT NULL,
      queued_at INT8 NOT NULL, PRIMARY KEY (tenant, core, scoping_id, identity_hash, submission_id))`).catch((e) => { ready = undefined; throw e; }));

  /**
   * twoListRoutes' onQueued: keeps the linkage. Every queued id is kept (a
   * queued update the gate later refuses must not erase the live one); the
   * ledger says which is live before a co-sign.
   */
  async function onQueued({ op, scoping_id, identity_hash, submission_id, data }) {
    if (core === "notes") return linkNotes(data);
    if (op === "withdraw" || !HEX32.test(identity_hash || "") || !HEX32.test(submission_id || "")) return;
    await ensure();
    await db.query(`INSERT INTO ${table} (tenant, core, scoping_id, identity_hash, submission_id, queued_at) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING`,
      [tenant, core, scoping_id, identity_hash, submission_id, now()]);
  }

  /** Notes: each output that pays a registered address joins that identity's linkage. */
  async function linkNotes(data) {
    if (!data || !HEX32.test(data.beacon_block_hash || "") || !HEX32.test(data.submission_nonce || "") || !Array.isArray(data.outputs)) return;
    await ensure();
    for (const [i, o] of data.outputs.entries()) {
      if (!o?.address) continue;
      const { rows } = await db.query(`SELECT identity_hash FROM ${table} WHERE tenant = $1 AND core = $2 AND scoping_id = 'receive' AND submission_id = $3`,
        [tenant, ADDRESS_CORE, addressId(o.address)]);
      for (const r of rows) {
        await db.query(`INSERT INTO ${table} (tenant, core, scoping_id, identity_hash, submission_id, queued_at) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING`,
          [tenant, core, data.scoping_id, r.identity_hash, noteId(data.beacon_block_hash, data.submission_nonce, i), now()]);
      }
    }
  }

  /**
   * Notes: {address, identity_hash, idv_attestation_sig} -> {address_id}. The
   * enclave's enrollment of the address's spend key for "<tenant>/notes/receive"
   * under identity_hash proves whose address it is.
   */
  async function registerAddress({ address, identity_hash: ih, idv_attestation_sig: att } = {}) {
    if (core !== "notes" || !enclaveKey) refuse(404, "This core registers no addresses", "no_scope");
    if (!address || address.tenant !== tenant || !mldsa.PUB_HEX.test(address.spend_pub || "") || !HEX32.test(ih || "")) refuse(400, "Invalid address registration", "invalid_request");
    let ok = false;
    try { ok = mldsa.verify(enclaveKey, enrollmentDigest(address.spend_pub, `${tenant}/notes/receive`, ih), att); } catch { ok = false; }
    if (!ok) refuse(403, "This address isn't enrolled for this identity", "not_enrolled");
    await ensure();
    const id = addressId(address);
    await db.query(`INSERT INTO ${table} (tenant, core, scoping_id, identity_hash, submission_id, queued_at) VALUES ($1, $2, 'receive', $3, $4, $5) ON CONFLICT DO NOTHING`,
      [tenant, ADDRESS_CORE, ih, id, now()]);
    return { address_id: id };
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
  }

  async function liveIds(scopingId) {
    let r;
    try { r = await fetchImpl(`${root}/${tenant}/${chainCore}/query/${spec.records}/${encodeURIComponent(scopingId)}`, { signal: AbortSignal.timeout(15000) }); }
    catch { refuse(503, "Ledger unavailable", "ledger_unavailable"); }
    const body = await r.json().catch(() => ({}));
    if (r.status !== 200 || typeof body.records !== "string") refuse(r.status === 404 ? 404 : 503, "Records unavailable", "records_unavailable");
    return new Set(spec.live(JSON.parse(body.records)));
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
    // A notes holder's new key is enrolled for the receive scope, not the asset.
    const enrolledScope = core === "notes" ? `${tenant}/notes/receive` : scope;
    let ok = false;
    try {
      ok = mldsa.verify(pub, recoveryTargetMessage(scope, ih, timestamp), Buffer.from(sig || "", "base64")) &&
        mldsa.verify(enclaveKey, enrollmentDigest(pub, enrolledScope, ih, weight === undefined || weight === null ? undefined : weight), att);
    } catch { ok = false; }
    if (!ok) refuse(403, "Verify again first: this key isn't enrolled for this scope", "not_enrolled");
    const [live, ids] = await Promise.all([liveIds(scopingId), linked(scopingId, ih)]);
    if (core === "notes") {
      const notes = [...ids].filter((id) => live.has(id)).sort();
      if (!notes.length) refuse(404, "No notes of yours to recover here", "no_ballot");
      return { note_ids: notes };
    }
    const mine = [...ids].filter((id) => live.has(id));
    if (mine.length !== 1) refuse(404, "No entry of yours to recover here", "no_ballot");
    return { old_submission_id: mine[0] };
  }

  /** {payload, identity_signature} -> {reconciliation_signature}: only for an old id in this identity's linkage. */
  async function cosign({ payload, identity_signature, chain_payload, chain_identity_signature } = {}) {
    needRA();
    if (core === "notes") return cosignNotes({ payload, identity_signature, chain_payload, chain_identity_signature });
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

  /** Notes: co-signs a recovery only if every input is in the approved identity's linkage. */
  async function cosignNotes({ payload, identity_signature, chain_payload, chain_identity_signature }) {
    if (typeof payload !== "string" || payload.length > 16384 || typeof chain_payload !== "string" || chain_payload.length > 16384) refuse(400, "Invalid recovery approval", "invalid_request");
    let ok = false;
    try {
      ok = mldsa.verify(enclaveKey, domainDigest(NOTES.identity, payload), Buffer.from(identity_signature || "", "base64")) &&
        mldsa.verify(enclaveKey, domainDigest(NOTES.chain + "-identity", chain_payload), Buffer.from(chain_identity_signature || "", "base64"));
    } catch { ok = false; }
    if (!ok) refuse(403, "The identity approval isn't the enrollment authority's", "invalid_identity_signature");
    let m, c;
    try { m = JSON.parse(Buffer.from(payload, "base64").toString("utf8")); c = JSON.parse(Buffer.from(chain_payload, "base64").toString("utf8")); }
    catch { refuse(400, "Invalid recovery approval", "invalid_request"); }
    if (m?.contract !== NOTES.contract || m.tenant !== tenant) refuse(403, "Not this core's recovery approval", "wrong_contract");
    if (!Number.isSafeInteger(m.expires_at) || m.expires_at < now()) refuse(403, "The recovery approval has expired", "expired");
    await needScope(m.scoping_id);
    const want = { contract: NOTES.chain, scoping_id: m.scoping_id, submission_nonce: m.submission_nonce, beacon_block_hash: m.beacon_block_hash, inputs: m.inputs, outputs_hash: m.outputs_hash };
    if (JSON.stringify(c) !== JSON.stringify(want)) refuse(403, "The chain approval isn't this change's", "wrong_contract");
    if (!Array.isArray(m.inputs) || !m.inputs.length || m.inputs.length > 32 || !m.inputs.every((id) => HEX32.test(id))) refuse(400, "Invalid recovery approval", "invalid_request");
    const mine = await linked(m.scoping_id, m.identity_hash);
    if (m.inputs.some((id) => !mine.has(id))) refuse(403, "Those notes aren't this person's", "not_linked");
    return { reconciliation_signature: crypto.sign(null, domainDigest(NOTES.contract, payload), ra).toString("base64"),
      chain_reconciliation_signature: crypto.sign(null, domainDigest(NOTES.chain, chain_payload), ra).toString("base64") };
  }

  return { onQueued, linked, forgetScope, recoveryTarget, cosign, registerAddress, reconcilePubKeyHex: ra ? mldsa.rawPublicHex(ra) : null };
}

/** POST <prefix>/recovery/target and <prefix>/recovery/cosign. */
function mountRecoveryRoutes(app, { ra, prefix, middleware = [] } = {}) {
  if (!ra || typeof prefix !== "string") throw new Error("mountRecoveryRoutes: ra and prefix are required");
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
  // Notes: a holder's device registers its receive address (no sign-in: the
  // enrollment signature proves it, and a session would tie an account to it).
  if (ra.registerAddress) app.post(`${prefix}/recovery/address`, handle((b) => ra.registerAddress(b)));
}

module.exports = { createReconcilingAuthority, mountRecoveryRoutes, recoveryTargetMessage, ReconcileError, addressId, noteId };
