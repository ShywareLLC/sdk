"use strict";

// tenantAuthority.cjs -- one adapter for a tenant authority's acts on a
// shyware chain, whatever the core: it signs the core's open-scope message
// (bound to the chain, the tenant and the core) and posts the tx to the
// ledger API. Every two-list scope (a store bucket, a chat mailbox, a cam
// channel) has the same lifecycle (core protocol/submission/lifecycle.go):
//
//   pause    a signed closure over both lists; nothing is erased; the
//            eligibility authority may still remove a rescinded participant
//   resume   reopens it; the scope's round advances, so no earlier act's
//            signature applies again
//   delete   only from a pause, all or nothing; a tombstone keeps the roots,
//            and the id is never reused
//
// No timers: a scope stays open until paused and paused until resumed or
// deleted. Polls keep tenantPolls.cjs (close is their pause).

const crypto = require("node:crypto");
const mldsa = require("./mldsaKey.cjs");

const TENANT = /^[a-z0-9][a-z0-9_-]{0,62}$/;
const CHAIN = /^[A-Za-z0-9._-]{1,64}$/;
const SCOPE = /^[A-Za-z0-9._:-]{1,128}$/;
const PROTOCOLS = { store: "shystore", chat: "shychat", cam: "shycam", voting: "shyvoting", notes: "shynotes" };
const LIFECYCLE = { pause: 18, resume: 13, delete: 14 };

/**
 * The core's open-scope message, bound to the chain (its genesis chain_id, the
 * shyconfig's app.chain_id), the tenant and the core. protocol is the
 * envelope's ("shyvoting"), not the URL's core name.
 */
function openScopeMessage(chainId, tenant, protocol, dataJSON) {
  return Buffer.from(`shyware-open-scope:v2:${chainId}:${tenant}:${protocol}:` + crypto.createHash("sha256").update(dataJSON).digest("hex"));
}

class TenantAuthorityError extends Error {
  constructor(status, message, code) { super(message); this.status = status; this.code = code; }
}

/**
 * createTenantAuthority({tenant, chainId, authorityKey, apiBase?, fetchImpl?, Err?, label?})
 *   -> {tenant, root, fetchJSON, call, send, pause, resume, delete, scope}
 *   authorityKey: the ML-DSA-65 private key (seed hex, PEM or KeyObject) whose
 *     public key the manifest names in governance.authority_keys. Optional
 *     for an adapter that only reads (then send refuses, and chainId may be
 *     absent).
 *   Err: the calling adapter's error class (a TenantAuthorityError), so each
 *     core's adapter keeps its own errors over this one ledger client.
 */
function createTenantAuthority({ tenant, chainId, authorityKey, apiBase = "http://127.0.0.1:8095", fetchImpl = globalThis.fetch, Err = TenantAuthorityError, label = "createTenantAuthority" } = {}) {
  if (!TENANT.test(tenant || "")) throw new Error(`${label}: tenant is required`);
  if ((authorityKey || chainId) && !CHAIN.test(chainId || "")) throw new Error(`${label}: chainId (shyconfig app.chain_id) is required`);
  const authority = authorityKey ? mldsa.privateKey(authorityKey, `${label}: authorityKey`) : null;
  const root = apiBase.replace(/\/$/, "") + "/v1";

  /** {status, body} of a ledger API call (path under /v1); throws only when the ledger can't be reached. */
  async function fetchJSON(path, init) {
    let r;
    try { r = await fetchImpl(root + path, { ...init, signal: AbortSignal.timeout(15000) }); }
    catch { throw new Err(503, "Ledger unavailable", "ledger_unavailable"); }
    return { status: r.status, body: await r.json().catch(() => ({})) };
  }

  /** The body of a ledger API call; a 404 is not_found, any other failure ledger_refused. */
  async function call(path, init, refused = "The ledger refused it") {
    const { status, body } = await fetchJSON(path, init);
    if (status === 404) throw new Err(404, body.error || "Not found", "not_found");
    if (status >= 300 || body?.ok === false) throw new Err(status === 422 || (status < 300 && body?.ok === false) ? 422 : 503, body.error || refused, "ledger_refused");
    return body;
  }

  /** Signs dataJSON (a string, or an object to encode) for core and posts it as tx type. Returns the ledger's answer ({ok, height, ...}). */
  async function send(core, type, data, refused) {
    const protocol = PROTOCOLS[core];
    if (!protocol) throw new Err(400, "Unknown core", "invalid_core");
    if (!authority) throw new Err(500, `${label}: authorityKey is needed for this act`, "no_authority");
    const dataJSON = typeof data === "string" ? data : JSON.stringify(data);
    const signature = crypto.sign(null, openScopeMessage(chainId, tenant, protocol, dataJSON), authority).toString("base64");
    return call(`/${tenant}/${core}/tx`, { method: "POST", headers: { "Content-Type": "application/json" },
      body: `{"type":${type},"signature":${JSON.stringify(signature)},"data":${dataJSON}}` }, refused);
  }

  /**
   * A scope's public records from the ledger, parsed: a poll's inspection
   * ({poll, votes, voters}) for core "voting", the two lists for the others.
   * null when the ledger has no such scope.
   */
  async function records(core, scopingId) {
    if (!PROTOCOLS[core] || !SCOPE.test(scopingId || "")) throw new Err(400, "Invalid scope", "invalid_scope");
    const { status, body } = await fetchJSON(`/${tenant}/${core}/query/${core === "voting" ? "inspection" : "records"}/${encodeURIComponent(scopingId)}`);
    if (status === 404) return null;
    if (status !== 200 || typeof body.records !== "string") throw new Err(503, "Records unavailable", "records_unavailable");
    return JSON.parse(body.records);
  }

  /** A two-list scope's period record ({period_id, status, round, ...}) from the ledger. */
  async function scope(core, scopingId) {
    if (!["store", "chat", "cam"].includes(core) || !SCOPE.test(scopingId || "")) throw new Err(400, "Invalid scope", "invalid_scope");
    const snapshot = await call(`/${tenant}/${core}/query/records/${encodeURIComponent(scopingId)}`);
    const period = JSON.parse(snapshot.records || "{}").period;
    if (!period) throw new Err(404, "No such scope", "not_found");
    return { ...period, round: Number.isSafeInteger(period.round) ? period.round : 0 };
  }

  const act = (op) => async (core, scopingId) => {
    const { round } = await scope(core, scopingId);
    const body = await send(core, LIFECYCLE[op], JSON.stringify({ scoping_id: scopingId, op, round }));
    return { core, scoping_id: scopingId, op, round, height: body.height };
  };

  return { tenant, root, fetchJSON, call, send, records, scope, pause: act("pause"), resume: act("resume"), delete: act("delete") };
}

// -- The eligibility authority (core protocol/eligibility) ------------------
// Its own key (manifest governance.eligibility_authority), never the tenant
// authority's: it can only take away (disable, freeze, rescind) and undo its
// own action (restore). It names a participant only through a hiding
// commitment to how it names them ("account:<sub>" on sign-in tenants,
// "document:<key>" on Didit tenants) under a secret salt; the enclave opens it,
// derives the identity hash and co-signs. The record names the participant,
// never an entry.

const sha = (...parts) => { const h = crypto.createHash("sha256"); for (const p of parts) h.update(p); return h.digest(); };

/** The hiding commitment to a naming (the enclave's eligibility.cjs). */
function targetCommitment(naming, salt) {
  return sha(Buffer.from("shyware-eligibility-target:v1\0"), Buffer.from(naming, "utf8"), Buffer.from([0]), salt).toString("hex");
}

/** What the authority signs for an action on scope "<tenant>/<core>/<scope>". */
function requestMessage(scope, nonceHex, actionType, reason, commitment, referenced = "") {
  const reasonHash = sha(Buffer.from(reason, "utf8")).toString("hex");
  const h = crypto.createHash("sha256");
  for (const part of ["shyware-authority-request:v1", scope, nonceHex, actionType, reasonHash, commitment, referenced]) h.update(part, "utf8").update(Buffer.from([0]));
  return h.digest();
}

/**
 * createEligibilityAuthority({tenant, ledger, eligibilityKey, enclave, apiBase?, fetchImpl?})
 *   -> {act, flush}
 *   enclave(path, body) -> Response: how the authority reaches the enclave.
 */
function createEligibilityAuthority({ tenant, ledger, eligibilityKey, enclave, apiBase = "http://127.0.0.1:8095", fetchImpl = globalThis.fetch } = {}) {
  if (!TENANT.test(tenant || "") || !ledger || typeof enclave !== "function") throw new Error("createEligibilityAuthority: tenant, ledger and enclave are required");
  const key = mldsa.privateKey(eligibilityKey, "createEligibilityAuthority: eligibilityKey");
  const root = apiBase.replace(/\/$/, "") + "/v1";
  const ask = async (path, body) => {
    const r = await enclave(path, body);
    const text = await r.text();
    if (!r.ok) throw new TenantAuthorityError(r.status, JSON.parse(text || "{}").error || "The enclave refused it", "enclave_refused");
    return text;
  };

  /**
   * One action on a store scope: actionType disable | freeze | rescind (naming
   * the participant) or restore (referencedActionId, with the same
   * commitment). Returns {action_id, target_commitment, salt, height}: keep the
   * salt and commitment to restore later.
   */
  async function act({ core = "store", scopingId, actionType, reason, naming, salt = crypto.randomBytes(32).toString("hex"), targetCommitment: commitment, referencedActionId = "" }) {
    if (!SCOPE.test(scopingId || "")) throw new TenantAuthorityError(400, "Invalid scope", "invalid_scope");
    const nonce = crypto.randomBytes(32).toString("hex");
    commitment ||= targetCommitment(String(naming || ""), Buffer.from(salt, "hex"));
    const request = requestMessage(`${tenant}/${core}/${scopingId}`, nonce, actionType, reason, commitment, referencedActionId);
    const text = await ask("/eligibility/tenant/action", { ledger, tenant, core, scoping_id: scopingId, action_type: actionType, action_nonce: nonce, reason,
      target_commitment: commitment, ...(referencedActionId ? { referenced_action_id: referencedActionId } : { naming, salt }),
      authority_sig: crypto.sign(null, request, key).toString("base64") });
    const posted = await post(core, text);
    const actionId = sha(Buffer.from("shyware-authority-action-id:v1\0"), Buffer.from(nonce, "hex")).toString("hex");
    return { action_id: actionId, target_commitment: commitment, salt, height: posted.height };
  }

  /** Publishes the scope's pending rescissions now (the one release a paused scope takes). */
  async function flush({ core = "store", scopingId }) {
    const issuedAt = Math.floor(Date.now() / 1000);
    const scope = `${tenant}/${core}/${scopingId}`;
    const text = await ask("/eligibility/tenant/flush", { ledger, tenant, core, scoping_id: scopingId, issued_at: issuedAt,
      authority_sig: crypto.sign(null, Buffer.from(`shyware-eligibility-flush:v1:${scope}:${issuedAt}`), key).toString("base64") });
    return post(core, text);
  }

  async function post(core, text) {
    let r;
    try { r = await fetchImpl(`${root}/${tenant}/${core}/tx`, { method: "POST", headers: { "Content-Type": "application/json" }, body: text, signal: AbortSignal.timeout(15000) }); }
    catch { throw new TenantAuthorityError(503, "Ledger unavailable", "ledger_unavailable"); }
    const body = await r.json().catch(() => ({}));
    if (r.status >= 300 || body.ok === false) throw new TenantAuthorityError(r.status === 422 ? 422 : 503, body.error || "The ledger refused it", "ledger_refused");
    return body;
  }

  return { act, flush };
}

module.exports = { createTenantAuthority, createEligibilityAuthority, openScopeMessage, PROTOCOLS, targetCommitment, requestMessage, TenantAuthorityError, LIFECYCLE };
