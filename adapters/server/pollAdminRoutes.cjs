"use strict";

// pollAdminRoutes.cjs -- a deployment's poll administration over HTTP:
// open, pause, resume and delete, for the signed-in accounts it names as
// administrators. One route layer for any signer:
//   - a tenant on a shared ledger: createTenantPolls (tenantPolls.cjs), its
//     governance authority signing (Seda Haqq);
//   - a dedicated chain whose operator signs in the IDV enclave (Thumbprint's
//     node/pollLifecycle.cjs).
//
// Nothing closes a poll for good: a pause signs the tally and erases nothing,
// resume works any time, and only a paused poll can be deleted (no countdown).
//
//   POST   <prefix>                  {question, options, voting_method?, duration_seconds?}  201
//   POST   <prefix>/:pollId/pause                                                           (also /close)
//   POST   <prefix>/:pollId/resume   {duration_seconds?}  (also /reopen; open until paused by default)
//   DELETE <prefix>/:pollId          only from pause; erases the poll and every record
//
// polls: {open?, pause|close, resume|reopen, delete}. A route whose action is
// missing isn't mounted. Errors carrying a numeric `status` (TenantPollError,
// PollLifecycleError) answer with it and their `code`; any other answers 503.
// With no administrators every route answers 503 not_configured: a missing
// setting closes administration, never opens it.

const DEFAULT_MESSAGES = {
  notConfigured: "Poll administration isn't configured",
  notAdmin: "Only a poll administrator can do that",
  unavailable: "Poll administration is unavailable",
};

function mountPollAdminRoutes(app, { polls, prefix = "/api/vote/polls", admins = [], middleware = [], uidOf = (req) => req.uid,
  messages = {}, logger = console } = {}) {
  if (!polls) throw new Error("mountPollAdminRoutes: polls is required");
  const text = { ...DEFAULT_MESSAGES, ...messages };
  const adminSet = new Set([...admins].map((u) => String(u).trim()).filter(Boolean));
  const gate = (req, res, next) => {
    if (adminSet.size === 0) return res.status(503).json({ error: text.notConfigured, code: "not_configured" });
    if (!adminSet.has(uidOf(req))) return res.status(403).json({ error: text.notAdmin, code: "not_admin" });
    next();
  };
  const handle = (fn, okStatus = 200) => async (req, res) => {
    res.set("Cache-Control", "no-store");
    try {
      res.status(okStatus).json(await fn(req));
    } catch (e) {
      const status = Number(e?.status);
      if (Number.isInteger(status) && status >= 400 && status < 600) return res.status(status).json({ error: e.message, ...(e.code ? { code: e.code } : {}) });
      logger.error?.(`[poll-admin] ${e?.message}`);
      res.status(503).json({ error: text.unavailable });
    }
  };
  const body = (req) => req.body || {};
  const seconds = (b) => b.duration_seconds ?? b.durationSeconds;
  const mw = [...middleware, gate];
  const pause = polls.pause || polls.close;
  const resume = polls.resume || polls.reopen;

  if (polls.open) {
    app.post(prefix, ...mw, handle((req) => {
      const b = body(req);
      return polls.open({ question: b.question, options: b.options, votingMethod: b.voting_method ?? b.votingMethod, durationSeconds: seconds(b) });
    }, 201));
  }
  if (pause) {
    const h = handle((req) => pause(req.params.pollId));
    app.post(`${prefix}/:pollId/pause`, ...mw, h);
    app.post(`${prefix}/:pollId/close`, ...mw, h);
  }
  if (resume) {
    const h = handle((req) => resume(req.params.pollId, { durationSeconds: seconds(body(req)) }));
    app.post(`${prefix}/:pollId/resume`, ...mw, h);
    app.post(`${prefix}/:pollId/reopen`, ...mw, h);
  }
  if (polls.delete) app.delete(`${prefix}/:pollId`, ...mw, handle((req) => polls.delete(req.params.pollId)));
}

module.exports = { mountPollAdminRoutes };
