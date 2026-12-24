"use strict";

// tenantGovernance.cjs -- an organization's proposals on the tenant's ledger.
// Pairs with orgRoles.cjs (who may do what) and twoListRoutes.cjs core
// "voting" (the device's ballots, queued for the admission gate).
//
// Three keys, three parties, never interchangeable:
//   - the tenant authority key (manifest governance.authority_keys) opens the
//     tenant's polls and signs grants: "this person may vote on this poll,
//     with this weight". It holds no linkage.
//   - the reconciling authority (RA) key (manifest
//     deployment.reconcile_authority.public_key_hex) co-signs a recovery
//     update after an erase, from the RA's off-chain linkage
//     identity_hash -> submission ids. It can't open polls or write to the
//     chain (Claim 56); the constructor refuses the same key for both.
//   - the enrollment authority (the enclave) attests identities. This server
//     never sees a document and never chooses an identity_hash.
//
// A grant is bound to the member's holder_ref (their credential's recovery
// identity, not any ledger identity_hash); the enclave checks the holder_ref
// is the person at the device. The server never stores uid <-> identity_hash.
//
// Weight caution: a weighted ballot's weight is public on List 1. A rare
// weight (the only member with weight 37) identifies that member's ballot to
// anyone who knows the weights. Prefer coarse steps shared by several members.

const crypto = require("node:crypto");
const { enrollmentDigest } = require("./twoListRoutes.cjs");
const { createTenantPolls, openScopeMessage, TenantPollError } = require("./tenantPolls.cjs");

const GRANT_CONTRACT = "shyware-grant-v1";
const GRANT_TTL_S = 10 * 60;
const HEX32 = /^[0-9a-f]{64}$/;
const FRESH_S = 120;

// Must match the enclave's tenantGrants.cjs byte for byte.
function canonical(value) {
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (value && typeof value === "object") return "{" + Object.keys(value).sort().map((k) => JSON.stringify(k) + ":" + canonical(value[k])).join(",") + "}";
  return JSON.stringify(value);
}
const grantDigest = (payload) => crypto.createHash("sha256").update(GRANT_CONTRACT + "\0" + canonical(payload)).digest();
const domainDigest = (domain, payload) => crypto.createHash("sha256").update(domain + "\0" + payload).digest();
const pubHex = (key) => crypto.createPublicKey(key).export({ format: "der", type: "spki" }).subarray(12).toString("hex");
const edKey = (hex) => crypto.createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(hex, "hex")]), format: "der", type: "spki" });
const sigBytes = (v) => Buffer.from(String(v || ""), /^[0-9a-f]{128}$/.test(String(v || "")) ? "hex" : "base64");

/** What the device signs to ask which of its person's ballots to recover. */
const recoveryTargetMessage = (scope, identityHash, timestamp) => `shyware-recovery-target:v1:${scope}:${identityHash}:${timestamp}`;

/** The owner hash on a ballot (finds a device's own ballot in the records). */
const ballotOwnerHash = (voterPubHex, pollId) => crypto.createHash("sha256").update("partition-migration-auth:" + voterPubHex + ":" + pollId).digest("hex");

/** Sums a poll's public List 1: weights on weighted polls, one per ballot otherwise. */
function tallyOf(records) {
  const poll = records.poll || {};
  const counts = Object.fromEntries((poll.options || []).map((o) => [o, 0]));
  let total = 0;
  for (const v of records.votes || []) {
    const w = poll.weighted ? Math.max(1, Number(v.weight) || 1) : 1;
    total += w;
    for (const c of v.choices || []) if (c in counts) counts[c] += w;
  }
  // Ranked: first-choice counts, as the core's tally does.
  if (poll.voting_method === "ranked") {
    for (const k of Object.keys(counts)) counts[k] = 0;
    for (const v of records.votes || []) if (v.choices?.[0] in counts) counts[v.choices[0]] += 1;
  }
  const ballots = (records.votes || []).length, participants = (records.voters || []).length;
  return { counts, total_weight: total, ballots, participants, count_match: ballots === participants };
}

class GovernanceError extends Error {
  constructor(status, message, code) { super(message); this.status = status; this.code = code; }
}
const refuse = (status, message, code) => { throw new GovernanceError(status, message, code); };

/**
 * @param {object} o
 * @param {{query: function}} o.db
 * @param {string} o.tenant
 * @param {object} o.orgs               createOrgRoles(...)
 * @param {crypto.KeyObject|string} o.authorityKey   Ed25519 private key (PEM or KeyObject)
 * @param {crypto.KeyObject|string} [o.reconcileKey] the RA's Ed25519 private key; omit for no recovery
 * @param {crypto.KeyObject|string} [o.authorityKeyPq] the authority key's ML-DSA-65 partner (manifest
 *   governance.authority_keys_pq): poll acts and grants carry signature_pq
 * @param {crypto.KeyObject|string} [o.reconcileKeyPq] the RA key's ML-DSA-65 partner (manifest
 *   deployment.reconcile_authority.public_key_pq_hex): co-signatures carry reconciliation_signature_pq
 * @param {string} o.enclavePubKeyHex   the enrollment authority's Ed25519 key (hex)
 * @param {string} [o.apiBase]          ledger API, default http://127.0.0.1:8095
 */
function createTenantGovernance({ db, tenant, orgs, authorityKey, reconcileKey, authorityKeyPq, reconcileKeyPq, enclavePubKeyHex, apiBase = "http://127.0.0.1:8095", fetchImpl = globalThis.fetch, table = "shy_org", now = () => Math.floor(Date.now() / 1000) } = {}) {
  if (typeof db?.query !== "function" || !orgs) throw new Error("createTenantGovernance: db and orgs are required");
  if (!/^[a-z0-9][a-z0-9_-]{0,62}$/.test(tenant || "")) throw new Error("createTenantGovernance: tenant is required");
  if (!HEX32.test(enclavePubKeyHex || "")) throw new Error("createTenantGovernance: enclavePubKeyHex is required");
  const priv = (k) => (k instanceof crypto.KeyObject ? k : crypto.createPrivateKey(k));
  const authority = priv(authorityKey);
  const ra = reconcileKey ? priv(reconcileKey) : null;
  const authorityPq = authorityKeyPq ? priv(authorityKeyPq) : null;
  const raPq = reconcileKeyPq ? priv(reconcileKeyPq) : null;
  for (const [name, k] of [["authorityKeyPq", authorityPq], ["reconcileKeyPq", raPq]]) {
    if (k && k.asymmetricKeyType !== "ml-dsa-65") throw new Error(`createTenantGovernance: ${name} must be an ML-DSA-65 key`);
  }
  if (ra && pubHex(ra) === pubHex(authority)) throw new Error("createTenantGovernance: the RA key must differ from the tenant authority key (Claim 56)");
  const enclaveKey = edKey(enclavePubKeyHex);
  const root = apiBase.replace(/\/$/, "") + "/v1";
  const polls = createTenantPolls({ tenant, authorityKey: authority, authorityKeyPq: authorityPq, apiBase, fetchImpl, now });
  const T = { proposals: `${table}_proposals`, linkage: `${table}_ra_linkage` };

  let ready;
  const ensure = () => (ready ||= (async () => {
    await db.query(`CREATE TABLE IF NOT EXISTS ${T.proposals} (
      tenant TEXT NOT NULL, poll_id TEXT NOT NULL, org_id TEXT NOT NULL, created_at INT8 NOT NULL,
      PRIMARY KEY (tenant, poll_id))`);
    // The RA's off-chain linkage. Every queued id is kept (a queued update the
    // gate later refuses must not erase the live one); the enclave confirms
    // which is live before a co-sign.
    await db.query(`CREATE TABLE IF NOT EXISTS ${T.linkage} (
      tenant TEXT NOT NULL, scoping_id TEXT NOT NULL, identity_hash TEXT NOT NULL, submission_id TEXT NOT NULL,
      queued_at INT8 NOT NULL, PRIMARY KEY (tenant, scoping_id, identity_hash, submission_id))`);
  })().catch((e) => { ready = undefined; throw e; }));

  async function ledger(path, init) {
    let r;
    try { r = await fetchImpl(root + path, { ...init, signal: AbortSignal.timeout(15000) }); } catch { refuse(503, "Ledger unavailable", "ledger_unavailable"); }
    const body = await r.json().catch(() => ({}));
    return { status: r.status, body };
  }
  async function inspection(pollId) {
    const { status, body } = await ledger(`/${tenant}/voting/query/inspection/${encodeURIComponent(pollId)}`);
    if (status !== 200 || typeof body.records !== "string") refuse(status === 404 ? 404 : 503, "Proposal records unavailable", "records_unavailable");
    return { ...body, parsed: JSON.parse(body.records) };
  }
  async function proposalOrg(pollId) {
    await ensure();
    const { rows } = await db.query(`SELECT org_id FROM ${T.proposals} WHERE tenant = $1 AND poll_id = $2`, [tenant, pollId]);
    return rows[0]?.org_id || null;
  }

  async function openProposal(uid, orgId, { question, options, votingMethod = "plurality", durationSeconds, displayName } = {}) {
    const { preset } = await orgs.authorize(uid, orgId, "propose");
    const q = String(question ?? "").trim().slice(0, 500);
    const opts = (Array.isArray(options) ? options : []).map((o) => String(o).trim().slice(0, 120)).filter(Boolean);
    if (!q || opts.length < 2 || opts.length > 10 || new Set(opts).size !== opts.length) refuse(400, "A proposal needs a question and 2 to 10 different options", "invalid_proposal");
    if (!["plurality", "approval", "ranked"].includes(votingMethod)) refuse(400, "Unknown voting method", "invalid_proposal");
    if (preset.weighted && votingMethod === "ranked") refuse(400, "Ranked proposals can't be weighted", "invalid_proposal");
    await ensure();
    let opened;
    try {
      opened = await polls.open({ pollId: `${orgId}-${crypto.randomBytes(5).toString("hex")}`, question: q, options: opts, votingMethod,
        durationSeconds, displayName, weighted: !!preset.weighted });
    } catch (e) {
      if (e instanceof TenantPollError) refuse(e.status, e.code === "ledger_refused" && e.message === "The ledger refused the poll" ? "The ledger refused the proposal" : e.message, e.code);
      throw e;
    }
    await db.query(`INSERT INTO ${T.proposals} (tenant, poll_id, org_id, created_at) VALUES ($1, $2, $3, $4)`, [tenant, opened.poll_id, orgId, now()]);
    return opened;
  }

  // Closes a proposal: an open-ended one, or a deadline one early. The
  // same members who may propose may close; the tenant authority signs.
  async function reopenProposal(uid, orgId, pollId, { durationSeconds } = {}) {
    await orgs.authorize(uid, orgId, "propose");
    if ((await proposalOrg(pollId)) !== orgId) refuse(404, "No such proposal", "not_found");
    try {
      return await polls.reopen(pollId, { durationSeconds });
    } catch (e) {
      if (e instanceof TenantPollError) refuse(e.status, e.message, e.code);
      throw e;
    }
  }

  // Deletes a paused proposal and everything it has, on the chain and here
  // (the RA's linkage), all or nothing. A running one is refused (409
  // not_paused): pause it first; it may stay paused indefinitely. If the chain already shows it deleted (an
  // earlier attempt that failed here), the off-chain part runs again.
  async function deleteProposal(uid, orgId, pollId) {
    await orgs.authorize(uid, orgId, "propose");
    if ((await proposalOrg(pollId)) !== orgId) refuse(404, "No such proposal", "not_found");
    let out;
    try {
      out = await polls.delete(pollId);
    } catch (e) {
      const { status, body } = await ledger(`/${tenant}/voting/query/poll/${encodeURIComponent(pollId)}`).catch(() => ({}));
      if (!(status === 200 && body?.status === "deleted")) {
        if (e instanceof TenantPollError) refuse(e.status, e.message, e.code);
        throw e;
      }
      out = { poll_id: pollId, deleted: true };
    }
    await db.query(`DELETE FROM ${T.linkage} WHERE tenant = $1 AND scoping_id = $2`, [tenant, `${tenant}/voting/${pollId}`]);
    await db.query(`DELETE FROM ${T.linkage} WHERE tenant = $1 AND scoping_id = $2`, [tenant, pollId]);
    await db.query(`DELETE FROM ${T.proposals} WHERE tenant = $1 AND poll_id = $2`, [tenant, pollId]);
    return out;
  }

  async function closeProposal(uid, orgId, pollId) {
    await orgs.authorize(uid, orgId, "propose");
    if ((await proposalOrg(pollId)) !== orgId) refuse(404, "No such proposal", "not_found");
    try {
      return await polls.close(pollId);
    } catch (e) {
      if (e instanceof TenantPollError) refuse(e.status, e.message, e.code);
      throw e;
    }
  }

  async function listProposals(uid, orgId) {
    const m = await orgs.membership(uid, orgId);
    if (!m) refuse(403, "You aren't a member of this organization", "not_member");
    await ensure();
    const { rows } = await db.query(`SELECT poll_id, created_at FROM ${T.proposals} WHERE tenant = $1 AND org_id = $2 ORDER BY created_at DESC LIMIT 100`, [tenant, orgId]);
    const t = now();
    return Promise.all(rows.map(async (r) => {
      try {
        const { parsed, records_root } = await inspection(r.poll_id);
        const p = parsed.poll;
        return { poll_id: r.poll_id, scope: `${tenant}/voting/${r.poll_id}`, question: p.question, display_name: p.display_name || null, options: p.options,
          voting_method: p.voting_method, weighted: !!p.weighted, start_time: p.start_time, end_time: p.end_time,
          open: p.status !== "closed" && t >= p.start_time && (!p.end_time || t < p.end_time),
          // Paused (by its authority or its end time): it can be resumed, or deleted for good.
          paused: p.status === "closed" || (p.end_time > 0 && t >= p.end_time), tally: tallyOf(parsed), records_root };
      } catch {
        return { poll_id: r.poll_id, scope: `${tenant}/voting/${r.poll_id}`, unavailable: true };
      }
    }));
  }

  /** The poll's public records (List 1 and List 2) for a member: the device finds its own ballot by owner hash. */
  async function records(uid, orgId, pollId) {
    if ((await proposalOrg(pollId)) !== orgId) refuse(404, "No such proposal", "no_proposal");
    if (!(await orgs.membership(uid, orgId))) refuse(403, "You aren't a member of this organization", "not_member");
    const { parsed, records_root } = await inspection(pollId);
    return { records: parsed, records_root, tally: tallyOf(parsed) };
  }

  async function grant(uid, orgId, pollId, { holderRef } = {}) {
    const { member, preset } = await orgs.authorize(uid, orgId, "vote");
    if ((await proposalOrg(pollId)) !== orgId) refuse(404, "No such proposal", "no_proposal");
    if (!HEX32.test(holderRef || "")) refuse(400, "holder_ref is required (from your credential)", "invalid_holder");
    const payload = { contract: GRANT_CONTRACT, tenant, org: orgId, holder_ref: holderRef, role: member.role,
      scope: `${tenant}/voting/${pollId}`, exp: now() + GRANT_TTL_S, ...(preset.weighted ? { weight: member.weight } : {}) };
    return { payload, authority_key: pubHex(authority), signature: crypto.sign(null, grantDigest(payload), authority).toString("hex"),
      ...(authorityPq ? { signature_pq: crypto.sign(null, grantDigest(payload), authorityPq).toString("base64") } : {}) };
  }

  /** onQueued for mountTwoListRoutes({core: "voting"}): the RA's linkage. */
  async function onQueued({ scoping_id, identity_hash, submission_id }) {
    await ensure();
    await db.query(`INSERT INTO ${T.linkage} (tenant, scoping_id, identity_hash, submission_id, queued_at) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING`,
      [tenant, scoping_id, identity_hash, submission_id, now()]);
  }

  async function linked(pollId, identityHash) {
    await ensure();
    const { rows } = await db.query(`SELECT submission_id FROM ${T.linkage} WHERE tenant = $1 AND scoping_id = $2 AND identity_hash = $3`, [tenant, pollId, identityHash]);
    return new Set(rows.map((r) => r.submission_id));
  }

  /**
   * After an erase: which live ballot is this person's. The device proves the
   * enclave enrolled its new key for this identity (a fresh /identus/attest)
   * and signs recoveryTargetMessage with that key.
   */
  async function recoveryTarget({ poll_id: pollId, identity_hash: ih, voter_pub_key: pub, idv_attestation_sig: att, weight, timestamp, device_sig: sig } = {}) {
    if (!ra) refuse(409, "This tenant has no reconciling authority, so it has no recovery", "no_reconciling_authority");
    if (!(await proposalOrg(pollId || ""))) refuse(404, "No such proposal", "no_proposal");
    if (!HEX32.test(ih || "") || !HEX32.test(pub || "") || !Number.isSafeInteger(timestamp) || Math.abs(now() - timestamp) > FRESH_S) refuse(400, "Invalid or stale recovery request", "invalid_request");
    const scope = `${tenant}/voting/${pollId}`;
    let ok = false;
    try {
      ok = crypto.verify(null, Buffer.from(recoveryTargetMessage(scope, ih, timestamp)), edKey(pub), Buffer.from(sig || "", "base64")) &&
        crypto.verify(null, enrollmentDigest(pub, scope, ih, weight === undefined || weight === null ? undefined : weight), enclaveKey, sigBytes(att));
    } catch { ok = false; }
    if (!ok) refuse(403, "Verify again first: this key isn't enrolled for this proposal", "not_enrolled");
    const { parsed } = await inspection(pollId);
    const ids = await linked(pollId, ih);
    const live = (parsed.votes || []).filter((v) => ids.has(v.ballot_id));
    if (live.length !== 1) refuse(404, "No ballot of yours to change on this proposal", "no_ballot");
    // The ballot id only: the reconciling authority never returns direction
    // (claim 56), and the device already knows its enrolled weight.
    return { old_submission_id: live[0].ballot_id };
  }

  /** The RA's co-signature on a recovery update: only for an old id in this identity's linkage. */
  async function cosign({ payload, identity_signature } = {}) {
    if (!ra) refuse(409, "This tenant has no reconciling authority, so it has no recovery", "no_reconciling_authority");
    if (typeof payload !== "string" || payload.length > 8192) refuse(400, "Invalid recovery approval", "invalid_request");
    let ok = false;
    try { ok = crypto.verify(null, domainDigest("shyvoting-reconcile-identity-v1", payload), enclaveKey, Buffer.from(identity_signature || "", "base64")); } catch { ok = false; }
    if (!ok) refuse(403, "The identity approval isn't the enrollment authority's", "invalid_identity_signature");
    let m;
    try { m = JSON.parse(Buffer.from(payload, "base64").toString("utf8")); } catch { refuse(400, "Invalid recovery approval", "invalid_request"); }
    if (m.contract !== "shyvoting-reconcile-v1" || !Number.isSafeInteger(m.expires_at) || m.expires_at < now()) refuse(403, "The recovery approval has expired", "expired");
    if (!(await proposalOrg(m.scoping_id || ""))) refuse(404, "No such proposal", "no_proposal");
    if (!(await linked(m.scoping_id, m.identity_hash)).has(m.old_submission_id)) refuse(403, "That ballot isn't this person's", "not_linked");
    const digest = domainDigest("shyvoting-reconcile-v1", payload);
    return { reconciliation_signature: crypto.sign(null, digest, ra).toString("base64"),
      ...(raPq ? { reconciliation_signature_pq: crypto.sign(null, digest, raPq).toString("base64") } : {}) };
  }

  return { openProposal, closeProposal, reopenProposal, deleteProposal, listProposals, records, grant, onQueued, recoveryTarget, cosign, isProposal: async (id) => !!(await proposalOrg(id)),
    authorityPubKeyHex: pubHex(authority), reconcilePubKeyHex: ra ? pubHex(ra) : null };
}

/**
 * Mounts the proposal routes next to mountOrgRoutes, and the recovery routes
 * next to the voting ledger routes.
 *
 *   GET  <prefix>/:orgId/proposals
 *   POST <prefix>/:orgId/proposals                    {question, options, voting_method?, duration_seconds?, display_name?}
 *   GET  <prefix>/:orgId/proposals/:pollId/records
 *   POST <prefix>/:orgId/proposals/:pollId/grant      {holder_ref}
 *   POST <ledgerPrefix>/recovery/target               see recoveryTarget
 *   POST <ledgerPrefix>/recovery/cosign               {payload, identity_signature}
 */
function mountGovernanceRoutes(app, { gov, uidOf, prefix = "/api/orgs", ledgerPrefix = "/api/ledger/voting", middleware = [] } = {}) {
  if (!gov || typeof uidOf !== "function") throw new Error("mountGovernanceRoutes: gov and uidOf are required");
  const handle = (fn) => async (req, res) => {
    res.set("Cache-Control", "no-store");
    try {
      res.json(await fn(req, await uidOf(req)));
    } catch (e) {
      if (e && Number.isInteger(e.status) && e.code) return res.status(e.status).json({ error: e.message, code: e.code });
      console.error(`governance: ${e.message}`);
      res.status(503).json({ error: "Proposals are unavailable" });
    }
  };
  const b = (req) => req.body || {};
  app.get(`${prefix}/:orgId/proposals`, ...middleware, handle((req, uid) => gov.listProposals(uid, req.params.orgId)));
  app.post(`${prefix}/:orgId/proposals`, ...middleware, handle((req, uid) => gov.openProposal(uid, req.params.orgId, {
    question: b(req).question, options: b(req).options, votingMethod: b(req).voting_method, durationSeconds: b(req).duration_seconds, displayName: b(req).display_name })));
  app.post(`${prefix}/:orgId/proposals/:pollId/close`, ...middleware, handle((req, uid) => gov.closeProposal(uid, req.params.orgId, req.params.pollId)));
  app.post(`${prefix}/:orgId/proposals/:pollId/reopen`, ...middleware, handle((req, uid) => gov.reopenProposal(uid, req.params.orgId, req.params.pollId, { durationSeconds: b(req).duration_seconds })));
  app.delete(`${prefix}/:orgId/proposals/:pollId`, ...middleware, handle((req, uid) => gov.deleteProposal(uid, req.params.orgId, req.params.pollId)));
  app.get(`${prefix}/:orgId/proposals/:pollId/records`, ...middleware, handle((req, uid) => gov.records(uid, req.params.orgId, req.params.pollId)));
  app.post(`${prefix}/:orgId/proposals/:pollId/grant`, ...middleware, handle((req, uid) => gov.grant(uid, req.params.orgId, req.params.pollId, { holderRef: b(req).holder_ref })));
  app.post(`${ledgerPrefix}/recovery/target`, ...middleware, handle((req) => gov.recoveryTarget(b(req))));
  app.post(`${ledgerPrefix}/recovery/cosign`, ...middleware, handle((req) => gov.cosign(b(req))));
}

module.exports = { GRANT_CONTRACT, canonical, grantDigest, openScopeMessage, recoveryTargetMessage, ballotOwnerHash, tallyOf, GovernanceError, createTenantGovernance, mountGovernanceRoutes };
