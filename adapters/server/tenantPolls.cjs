"use strict";

// tenantPolls.cjs -- opens a tenant's polls on a shyware chain with the
// tenant's own authority key (manifest governance.authority_keys), as the
// chain allows from --tenant-authority-from-height. Every voting tenant opens
// polls this way: an election authority's elections (seda-haqq), an
// organization's proposals (tenantGovernance.cjs). The key opens polls and
// nothing else; it holds no linkage and can't co-sign a recovery (that is the
// RA's, a different key).
//
// The signature covers the core's open-scope message over the poll's exact
// JSON (embodiments/shyware/app OpenScopeMessage), bound to this tenant, so
// it opens nothing in another tenant.

const crypto = require("node:crypto");

const TENANT = /^[a-z0-9][a-z0-9_-]{0,62}$/;
const POLL_ID = /^[A-Za-z0-9._:-]{1,128}$/;

/** The core's open-scope message. protocol is the envelope's ("shyvoting"), not the URL's core name. */
function openScopeMessage(tenant, protocol, dataJSON) {
  return Buffer.from(`shyware-open-scope:v1:${tenant}:${protocol}:` + crypto.createHash("sha256").update(dataJSON).digest("hex"));
}

class TenantPollError extends Error {
  constructor(status, message, code) { super(message); this.status = status; this.code = code; }
}

/**
 * createTenantPolls({tenant, authorityKey, apiBase?, fetchImpl?, now?}) -> {open}
 *   authorityKey: the tenant authority's Ed25519 private key (PEM, or a KeyObject).
 *   authorityKeyPq: its ML-DSA-65 partner (PEM or KeyObject; Node 24+), whose
 *     public key the manifest names in governance.authority_keys_pq: every act
 *     then carries signature_pq over the same message (the chain requires it
 *     from --pq-authority-from-height for a partnered key).
 *   apiBase: the chain's ledger API (shyware-api), default the local one.
 */
function createTenantPolls({ tenant, authorityKey, authorityKeyPq, apiBase = "http://127.0.0.1:8095", fetchImpl = globalThis.fetch, now = () => Math.floor(Date.now() / 1000) } = {}) {
  if (!TENANT.test(tenant || "")) throw new Error("createTenantPolls: tenant is required");
  const authority = authorityKey instanceof crypto.KeyObject ? authorityKey : crypto.createPrivateKey(authorityKey);
  const authorityPq = authorityKeyPq ? (authorityKeyPq instanceof crypto.KeyObject ? authorityKeyPq : crypto.createPrivateKey(authorityKeyPq)) : null;
  if (authorityPq && authorityPq.asymmetricKeyType !== "ml-dsa-65") throw new Error("createTenantPolls: authorityKeyPq must be an ML-DSA-65 key");
  const root = apiBase.replace(/\/$/, "") + "/v1";

  /**
   * Opens a poll. Returns {poll_id, scope, start_time, end_time, weighted, height}.
   * options: 2 to 10 different strings; votingMethod plurality | approval | ranked;
   * the poll opens `delaySeconds` from now. With `durationSeconds` it ends
   * that long after it opens; without, it is open-ended (end_time 0) and runs
   * until close() (the chain allows this from --open-ended-polls-from-height).
   */
  async function open({ pollId = crypto.randomUUID(), question, options, votingMethod = "plurality", durationSeconds,
    delaySeconds = 15, displayName, weighted = false } = {}) {
    const q = String(question ?? "").trim().slice(0, 500);
    const opts = (Array.isArray(options) ? options : []).map((o) => String(o).trim().slice(0, 120)).filter(Boolean);
    if (!POLL_ID.test(pollId)) throw new TenantPollError(400, "Invalid poll id", "invalid_poll");
    if (!q || opts.length < 2 || opts.length > 10 || new Set(opts).size !== opts.length) throw new TenantPollError(400, "A poll needs a question and 2 to 10 different options", "invalid_poll");
    if (!["plurality", "approval", "ranked"].includes(votingMethod)) throw new TenantPollError(400, "Unknown voting method", "invalid_poll");
    if (weighted && votingMethod === "ranked") throw new TenantPollError(400, "Ranked polls can't be weighted", "invalid_poll");
    const duration = durationSeconds == null ? 0 : Number(durationSeconds);
    if (!Number.isSafeInteger(duration) || duration < 0) throw new TenantPollError(400, "durationSeconds must be a whole number of seconds", "invalid_poll");
    const start = now() + Math.max(0, Number(delaySeconds) || 0);
    const data = { scoping_id: pollId, ...(displayName ? { display_name: String(displayName).slice(0, 240) } : {}), question: q, options: opts,
      voting_method: votingMethod, start_time: start, end_time: duration ? start + duration : 0, ...(weighted ? { weighted: true } : {}) };
    const dataJSON = JSON.stringify(data);
    const body = await send(1, dataJSON, "The ledger refused the poll");
    return { poll_id: pollId, scope: `${tenant}/voting/${pollId}`, start_time: start, end_time: duration ? start + duration : 0, weighted: !!weighted, height: body.height };
  }

  async function send(type, dataJSON, refused) {
    const message = openScopeMessage(tenant, "shyvoting", dataJSON);
    const signature = crypto.sign(null, message, authority).toString("base64");
    const pq = authorityPq ? `,"signature_pq":${JSON.stringify(crypto.sign(null, message, authorityPq).toString("base64"))}` : "";
    let r;
    try {
      r = await fetchImpl(`${root}/${tenant}/voting/tx`, { method: "POST", headers: { "Content-Type": "application/json" },
        body: `{"type":${type},"signature":${JSON.stringify(signature)}${pq},"data":${dataJSON}}`, signal: AbortSignal.timeout(15000) });
    } catch { throw new TenantPollError(503, "Ledger unavailable", "ledger_unavailable"); }
    const body = await r.json().catch(() => ({}));
    if (r.status !== 200 || !body.ok) throw new TenantPollError(r.status === 422 ? 422 : 503, body.error || refused, "ledger_refused");
    return body;
  }

  /**
   * The poll's lifecycle round (0 before the chain counts rounds). A pause or
   * resume names it, so the chain accepts each signature once: no one can
   * replay a pause or resume they have seen.
   */
  async function round(pollId) {
    let r;
    try { r = await fetchImpl(`${root}/${tenant}/voting/query/poll/${encodeURIComponent(pollId)}`, { signal: AbortSignal.timeout(15000) }); }
    catch { throw new TenantPollError(503, "Ledger unavailable", "ledger_unavailable"); }
    const body = await r.json().catch(() => ({}));
    if (r.status === 404) throw new TenantPollError(404, "No such poll", "not_found");
    if (r.status !== 200) throw new TenantPollError(503, "Ledger unavailable", "ledger_unavailable");
    return Number.isSafeInteger(body.lifecycle_round) ? body.lifecycle_round : 0;
  }

  /**
   * Closes a poll with the tenant's authority: an open-ended poll, or a
   * deadline poll before its end. Returns {poll_id, height}. After the end
   * time anyone may close a deadline poll; this works then too.
   */
  async function close(pollId) {
    if (!POLL_ID.test(pollId || "")) throw new TenantPollError(400, "Invalid poll id", "invalid_poll");
    const body = await send(3, JSON.stringify({ scoping_id: pollId, closing_height: 0, round: await round(pollId) }), "The ledger refused the close");
    return { poll_id: pollId, height: body.height };
  }

  /**
   * Reopens a closed (or ended) poll: voting resumes. With `durationSeconds`
   * it ends that long from now; without, it runs until close(). The last
   * close's tally stays on the chain in the poll's tally history. Closing only
   * pauses a poll; nothing is erased by a close.
   */
  async function reopen(pollId, { durationSeconds } = {}) {
    if (!POLL_ID.test(pollId || "")) throw new TenantPollError(400, "Invalid poll id", "invalid_poll");
    const duration = durationSeconds == null ? 0 : Number(durationSeconds);
    if (!Number.isSafeInteger(duration) || duration < 0) throw new TenantPollError(400, "durationSeconds must be a whole number of seconds", "invalid_poll");
    const end = duration ? now() + duration : 0;
    const body = await send(13, JSON.stringify({ scoping_id: pollId, end_time: end, round: await round(pollId) }), "The ledger refused the reopen");
    return { poll_id: pollId, end_time: end, height: body.height };
  }

  /**
   * Pause comes before delete: only a paused poll can be deleted (from the
   * ledger's delete-requires-pause height). A paused poll may stay paused
   * indefinitely; nothing counts down. Pause with close(), then resume with
   * reopen() or delete for good with this. A running poll is refused with
   * status 409, code "not_paused".
   *
   * Deletes a poll with every record it has on the chain: ballots,
   * participants, tallies and their history, all at once (never some of
   * them). A tombstone remains, with no ballot or identity, and the id can't
   * be reused. Off-chain records (the RA's linkage, the enclave's) must be
   * erased with it: tenantGovernance.deleteProposal does its part, and the
   * enclave erases its own when it sees the tombstone.
   */
  async function remove(pollId) {
    if (!POLL_ID.test(pollId || "")) throw new TenantPollError(400, "Invalid poll id", "invalid_poll");
    let body;
    try {
      body = await send(14, JSON.stringify({ scoping_id: pollId }), "The ledger refused the delete");
    } catch (e) {
      if (e instanceof TenantPollError && /pause the poll before deleting it/.test(e.message)) throw new TenantPollError(409, "Pause the poll before deleting it", "not_paused");
      throw e;
    }
    return { poll_id: pollId, deleted: true, height: body.height };
  }

  return { open, close, reopen, delete: remove };
}

module.exports = { createTenantPolls, openScopeMessage, TenantPollError };
