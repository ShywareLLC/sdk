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
 *   apiBase: the chain's ledger API (shyware-api), default the local one.
 */
function createTenantPolls({ tenant, authorityKey, apiBase = "http://127.0.0.1:8095", fetchImpl = globalThis.fetch, now = () => Math.floor(Date.now() / 1000) } = {}) {
  if (!TENANT.test(tenant || "")) throw new Error("createTenantPolls: tenant is required");
  const authority = authorityKey instanceof crypto.KeyObject ? authorityKey : crypto.createPrivateKey(authorityKey);
  const root = apiBase.replace(/\/$/, "") + "/v1";

  /**
   * Opens a poll. Returns {poll_id, scope, start_time, end_time, weighted, height}.
   * options: 2 to 10 different strings; votingMethod plurality | approval | ranked;
   * the poll opens `delaySeconds` from now and runs `durationSeconds`.
   */
  async function open({ pollId = crypto.randomUUID(), question, options, votingMethod = "plurality", durationSeconds = 7 * 24 * 3600,
    delaySeconds = 15, displayName, weighted = false } = {}) {
    const q = String(question ?? "").trim().slice(0, 500);
    const opts = (Array.isArray(options) ? options : []).map((o) => String(o).trim().slice(0, 120)).filter(Boolean);
    if (!POLL_ID.test(pollId)) throw new TenantPollError(400, "Invalid poll id", "invalid_poll");
    if (!q || opts.length < 2 || opts.length > 10 || new Set(opts).size !== opts.length) throw new TenantPollError(400, "A poll needs a question and 2 to 10 different options", "invalid_poll");
    if (!["plurality", "approval", "ranked"].includes(votingMethod)) throw new TenantPollError(400, "Unknown voting method", "invalid_poll");
    if (weighted && votingMethod === "ranked") throw new TenantPollError(400, "Ranked polls can't be weighted", "invalid_poll");
    const duration = Math.min(Math.max(Number(durationSeconds) || 0, 300), 365 * 24 * 3600);
    const start = now() + Math.max(0, Number(delaySeconds) || 0);
    const data = { scoping_id: pollId, ...(displayName ? { display_name: String(displayName).slice(0, 240) } : {}), question: q, options: opts,
      voting_method: votingMethod, start_time: start, end_time: start + duration, ...(weighted ? { weighted: true } : {}) };
    const dataJSON = JSON.stringify(data);
    const signature = crypto.sign(null, openScopeMessage(tenant, "shyvoting", dataJSON), authority).toString("base64");
    let r;
    try {
      r = await fetchImpl(`${root}/${tenant}/voting/tx`, { method: "POST", headers: { "Content-Type": "application/json" },
        body: `{"type":1,"signature":${JSON.stringify(signature)},"data":${dataJSON}}`, signal: AbortSignal.timeout(15000) });
    } catch { throw new TenantPollError(503, "Ledger unavailable", "ledger_unavailable"); }
    const body = await r.json().catch(() => ({}));
    if (r.status !== 200 || !body.ok) throw new TenantPollError(r.status === 422 ? 422 : 503, body.error || "The ledger refused the poll", "ledger_refused");
    return { poll_id: pollId, scope: `${tenant}/voting/${pollId}`, start_time: start, end_time: start + duration, weighted: !!weighted, height: body.height };
  }

  return { open };
}

module.exports = { createTenantPolls, openScopeMessage, TenantPollError };
