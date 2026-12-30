"use strict";

// sealedProgram.cjs — a sealed commitment program: the one server flow behind
// Vau's contracts and Yard's lots (and any config whose people commit, sealed,
// to something an operator opens and later acts on by a fixed rule).
//
// It wires existing modules only: tenantPolls (sealed polls), twoListRoutes
// (the voting core's routes), reconcilingAuthority (linkage + recovery),
// sealer (the operator's sealed records), ballotRules (commitments, owner
// hashes), mldsaKey (signatures) and diditSession. A config declares only
// what is its own:
//
//   domain        message prefix ("vau", "yard"): `${domain}-commitment-terms-v1`, `${domain}-mine-v1`
//   items         route noun ("contracts", "lots") -> /api/<items>...
//   table, idColumn, termsTable   its tables (one item row; one sealed terms row per ballot key)
//   itemFrom(body)                -> { title, parameters, question?, initialState? } (refuse() on bad input)
//   optionsOf(parameters)         -> the poll's options
//   termsFrom(body, parameters)   -> terms; choiceOf(terms) -> the option the commitment opens to
//   publicView(row, count?)       -> what anyone sees of an item
//   mineView(row, terms, ballotId)-> extra fields for the committer's own read
//
// The flow it gives every such config:
//   item        a sealed poll the tenant authority opens; the parameters are
//               for signed-in accounts, the question names only their hash.
//   commitment  one sealed ballot per person per item (List 1: a commitment;
//               List 2: the enclave's identity hash; nothing pairs them). The
//               ballot key then hands the operator its terms, checked against
//               the ballot's commitment on the chain and kept sealed, with
//               the key's signature over them (so a disputed award or plan can
//               be checked against what the committer signed).
//   own read    by the ballot key, or (no key on this phone) through the RA
//               from a safe country; only a live ballot's terms are read.
//   pause       pause/resume the item's poll (no timers).
// The config adds its own acts (Vau: activation, remittances; Yard: award).
//
// sealed: false (a public program, Book's order book): the item is an open
// poll, so each ballot's choice is in the clear on the chain, and the terms
// behind it are public too (GET /api/<items>/:id/commitments), checked against
// the ballot's on-chain choice instead of a commitment. The ballot key's
// signature is kept with them but never published (nor the key: only its hash
// is on the chain).

const crypto = require("node:crypto");
const mldsa = require("./mldsaKey.cjs");
const rules = require("./ballotRules.cjs");
const { createTenantPolls } = require("./tenantPolls.cjs");
const { createSealer } = require("./sealer.cjs");
const { mountTwoListRoutes, recoveryLocationGate } = require("./twoListRoutes.cjs");
const { createReconcilingAuthority, mountRecoveryRoutes } = require("./reconcilingAuthority.cjs");

const HEX32 = /^[0-9a-f]{64}$/;
const FRESH_S = 300;
const IDENT = /^[a-z_][a-z0-9_]{0,62}$/;

class ProgramError extends Error {
  constructor(status, message, code) { super(message); this.status = status; this.code = code; }
}
const refuse = (status, message, code) => { throw new ProgramError(status, message, code); };
/** Terms without the kept proof (the ballot key and its signature over them). */
const bare = (t) => { if (!t || !("_proof" in t)) return t; const { _proof, ...rest } = t; return rest; };

/** An Express handler that answers JSON, and a ProgramError's status and code. */
const reply = (fn, ok = 200) => async (req, res) => {
  try { res.status(ok).json(await fn(req)); }
  catch (e) { res.status(e.status || 500).json({ error: e.status ? e.message : "server error", code: e.code }); if (!e.status) console.error(e); }
};

/** What the ballot key signs to hand the operator its commitment's terms. */
const termsMessage = (domain, tenant, pollId, ballotId, terms) =>
  crypto.createHash("sha256").update(`${domain}-commitment-terms-v1\0` + tenant + "\0" + pollId + "\0" + ballotId + "\0" + rules.canonical(terms)).digest();
/** What the ballot key signs to read its own commitment back (fresh for 5 minutes). */
const mineMessage = (domain, tenant, pollId, timestamp) => `${domain}-mine-v1:${tenant}:${pollId}:${timestamp}`;

/**
 * @param {import("express").Express} app
 * @param {object} o
 * @param {object} o.db            a pg-style store ({query})
 * @param {object} o.shyconfig     the tenant's manifest (app.id, app.chain_id, identity.issuer_pubkey_hex)
 * @param {string} o.domain
 * @param {string} o.items
 * @param {string} o.table
 * @param {string} o.idColumn
 * @param {string} o.termsTable
 * @param {string|null} o.authoritySeed   ML-DSA-65 seed hex (governance.authority_keys); null = program off
 * @param {string} [o.sealInfo]           sealer HKDF info (default `${domain}-operator-seal-v1`)
 * @param {string|null} [o.raSeed]        deployment.reconcile_authority seed (recovery co-signs)
 * @param {function[]} o.requireAuth      middleware for signed-in reads
 * @param {function[]} o.operator         middleware for the operator's acts
 * @param {object} [o.didit]              {apiKey, workflowId, callbackUrl} -> POST /api/identity/didit-session
 * @param {string} [o.apiBase]            the ledger API (default http://127.0.0.1:8095)
 * @param {boolean} [o.sealed]           default true; false = a public program (see above)
 * @param {function} [o.publicTerms]     public program: the part of the terms the book shows (default all)
 */
function mountSealedProgram(app, o) {
  const { db, shyconfig, domain, items, table, idColumn, termsTable } = o;
  for (const [k, v] of Object.entries({ table, idColumn, termsTable })) if (!IDENT.test(v || "")) throw new Error(`sealedProgram: ${k} must be a plain identifier`);
  if (!/^[a-z][a-z0-9-]{0,31}$/.test(domain || "") || !/^[a-z][a-z-]{0,31}$/.test(items || "")) throw new Error("sealedProgram: domain and items are required");
  const TENANT = shyconfig.app.id;
  const apiBase = o.apiBase || process.env.SHYWARE_LEDGER_API || "http://127.0.0.1:8095";
  const ENCLAVE_KEY = shyconfig.identity.issuer_pubkey_hex;
  const ID = idColumn;
  const SEALED = o.sealed !== false;

  const authorityKey = o.authoritySeed ? mldsa.privateKey(o.authoritySeed, `${domain}.authority.seed`) : null;
  const sealer = o.authoritySeed ? createSealer({ seed: o.authoritySeed, salt: TENANT, info: o.sealInfo || `${domain}-operator-seal-v1` }) : null;
  const seal = (obj, aad) => sealer.sealJSON(obj, aad);
  const unseal = (b64, aad) => sealer.openJSON(b64, aad);
  const signHex = (digest) => mldsa.sign(authorityKey, digest).toString("base64");
  const polls = authorityKey ? createTenantPolls({ tenant: TENANT, chainId: shyconfig.app.chain_id, authorityKey, apiBase }) : null;
  const need = () => { if (!polls) refuse(503, `${items} are not configured`, "not_configured"); };
  const termsAad = (id, owner) => `terms:${id}:${owner}`;

  // The items this server serves (the ballot routes' scope check is synchronous).
  const served = new Set();
  async function init() {
    const { rows } = await db.query(`SELECT ${ID} FROM ${table}`);
    for (const r of rows) served.add(r[ID]);
  }

  async function itemRow(id) {
    const { rows } = await db.query(`SELECT * FROM ${table} WHERE ${ID} = $1`, [String(id)]);
    if (!rows[0]) refuse(404, `no such ${items.replace(/s$/, "")}`, "not_found");
    return rows[0];
  }
  /** The chain's live ballots for an item (sealed: commitments, never choices). */
  async function liveBallots(pollId) {
    const records = await polls.records(pollId);
    return ((records && records.votes) || []).filter((v) => !v.superseded);
  }
  /** Every live ballot's terms (operator side only): [{ballot_id, ...terms}]. */
  async function liveTerms(row) {
    const id = row[ID];
    const ballots = new Set((await liveBallots(id)).map((v) => v.ballot_id));
    const { rows } = await db.query(`SELECT * FROM ${termsTable} WHERE ${ID} = $1`, [id]);
    return rows.filter((r) => ballots.has(r.ballot_id)).map((r) => ({ ballot_id: r.ballot_id, ...bare(unseal(r.terms_ct, termsAad(id, r.owner_hash))) }));
  }
  /** Every terms row opened, by ballot id (operator side only; live or not). */
  async function allTerms(row) {
    const id = row[ID];
    const { rows } = await db.query(`SELECT * FROM ${termsTable} WHERE ${ID} = $1`, [id]);
    return new Map(rows.map((r) => [r.ballot_id, bare(unseal(r.terms_ct, termsAad(id, r.owner_hash)))]));
  }
  /** Each live ballot's signed terms as the ballot key signed them: what an award or plan can be checked against. */
  async function signedTerms(row) {
    const id = row[ID];
    const ballots = new Set((await liveBallots(id)).map((v) => v.ballot_id));
    const { rows } = await db.query(`SELECT * FROM ${termsTable} WHERE ${ID} = $1`, [id]);
    return rows.filter((r) => ballots.has(r.ballot_id)).map((r) => {
      const t = unseal(r.terms_ct, termsAad(id, r.owner_hash));
      return { ballot_id: r.ballot_id, terms: bare(t), proof: t._proof || null };
    });
  }

  // ── Commitments: sealed ballots (twoListRoutes, core "voting") + the RA ──
  const ra = createReconcilingAuthority({ db, tenant: TENANT, core: "voting", apiBase, enclavePubKeyHex: ENCLAVE_KEY,
    reconcileKey: o.raSeed || undefined, scopeOk: (id) => served.has(id) });
  mountTwoListRoutes(app, { tenant: TENANT, core: "voting", prefix: "/api/ledger/voting", authorityPubKeyHex: ENCLAVE_KEY,
    scopes: (id) => served.has(id), onQueued: ra.onQueued, apiBase });
  mountRecoveryRoutes(app, { ra, prefix: "/api/ledger/voting", tenant: TENANT, apiBase });

  if (o.didit?.apiKey && o.didit?.workflowId) {
    const { mountDiditSessionRoute } = require("./diditSession.cjs");
    mountDiditSessionRoute(app, { tenant: TENANT, middleware: o.requireAuth, getUid: (req) => req.uid,
      apiKey: o.didit.apiKey, workflowId: o.didit.workflowId, callbackUrl: o.didit.callbackUrl });
  } else {
    console.warn(`Didit sessions off: ${domain} identity env not configured`);
  }

  const base = `/api/${items}`;

  // POST /api/<items>/:id/terms {voter_pub_key, ballot_id, salt, signature, ...the config's terms}
  app.post(`${base}/:id/terms`, reply(async (req) => {
    need();
    const c = await itemRow(req.params.id);
    if (c.status !== "open") refuse(409, `this ${items.replace(/s$/, "")} is not taking commitments`, "not_open");
    const b = req.body || {};
    if (!mldsa.PUB_HEX.test(b.voter_pub_key || "") || !HEX32.test(b.ballot_id || "") || (SEALED && !HEX32.test(b.salt || ""))) refuse(400, SEALED ? "voter_pub_key, ballot_id and salt are required" : "voter_pub_key and ballot_id are required", "invalid_terms");
    const terms = o.termsFrom(b, c.parameters);
    if (!mldsa.verify(b.voter_pub_key, termsMessage(domain, TENANT, c[ID], b.ballot_id, terms), b.signature)) refuse(403, "the terms are not signed by the ballot's key", "bad_signature");
    const owner = rules.ballotOwnerHash(b.voter_pub_key, c[ID]);
    const ballot = (await liveBallots(c[ID])).find((v) => v.ballot_id === b.ballot_id);
    if (!ballot) refuse(409, "the ballot is not on the ledger yet; try again shortly", "not_published");
    if (ballot.voter_pub_key_hash !== owner) refuse(403, "that ballot is not this key's", "not_owner");
    if (SEALED ? ballot.commitment !== rules.sealedCommitment(c[ID], [o.choiceOf(terms)], b.salt)
      : !(Array.isArray(ballot.choices) && ballot.choices.length === 1 && ballot.choices[0] === o.choiceOf(terms))) {
      refuse(422, SEALED ? "the terms do not open the ballot's commitment" : "the terms do not match the ballot's choice", "commitment_mismatch");
    }
    await db.query(`UPSERT INTO ${termsTable} (${ID}, owner_hash, ballot_id, terms_ct, updated_at) VALUES ($1,$2,$3,$4, now())`,
      [c[ID], owner, b.ballot_id, seal({ ...terms, _proof: { voter_pub_key: b.voter_pub_key, signature: b.signature } }, termsAad(c[ID], owner))]);
    return { ok: true, [ID]: c[ID], ballot_id: b.ballot_id, choice: o.choiceOf(terms), ...(o.termsReply ? o.termsReply(terms) : {}) };
  }, 201));

  async function mine(c, row) {
    // Only a live ballot's terms: after a change or a recovery the old key reads nothing.
    if (!row || !(await liveBallots(c[ID])).some((v) => v.ballot_id === row.ballot_id)) refuse(404, "no terms for this commitment", "not_found");
    const terms = bare(unseal(row.terms_ct, termsAad(c[ID], row.owner_hash)));
    return { [ID]: c[ID], ballot_id: row.ballot_id, ...(await o.mineView(c, terms, row.ballot_id)) };
  }

  // POST /api/<items>/:id/mine {voter_pub_key, timestamp, signature}
  app.post(`${base}/:id/mine`, reply(async (req) => {
    need();
    const c = await itemRow(req.params.id);
    const b = req.body || {};
    const now = Math.floor(Date.now() / 1000);
    if (!Number.isSafeInteger(b.timestamp) || Math.abs(now - b.timestamp) > FRESH_S) refuse(400, "timestamp must be within 5 minutes", "stale");
    if (!mldsa.verify(b.voter_pub_key || "", mineMessage(domain, TENANT, c[ID], b.timestamp), b.signature)) refuse(403, "not signed by a ballot key", "bad_signature");
    const owner = rules.ballotOwnerHash(b.voter_pub_key, c[ID]);
    const { rows } = await db.query(`SELECT * FROM ${termsTable} WHERE ${ID} = $1 AND owner_hash = $2`, [c[ID], owner]);
    return mine(c, rows[0]);
  }));

  // POST /api/<items>/:id/mine/recovered {the SDK's recovery-target request} — no key on this phone.
  app.post(`${base}/:id/mine/recovered`, recoveryLocationGate({ tenant: TENANT, apiBase }), reply(async (req) => {
    need();
    const c = await itemRow(req.params.id);
    const b = req.body || {};
    if ((b.poll_id ?? b.scoping_id) !== c[ID]) refuse(400, `the request names another ${items.replace(/s$/, "")}`, "invalid_request");
    const { old_submission_id: ballotId } = await ra.recoveryTarget(b);
    const { rows } = await db.query(`SELECT * FROM ${termsTable} WHERE ${ID} = $1 AND ballot_id = $2`, [c[ID], ballotId]);
    return mine(c, rows[0]);
  }));

  // Public reads. The count is the chain's: live ballots (withdrawals are sealed too).
  app.get(base, reply(async () => {
    const { rows } = await db.query(`SELECT * FROM ${table} ORDER BY created_at DESC LIMIT 200`);
    return rows.map((c) => o.publicView(c));
  }));
  app.get(`${base}/:id`, reply(async (req) => {
    const c = await itemRow(req.params.id);
    return o.publicView(c, (await liveBallots(c[ID])).length);
  }));
  app.get(`${base}/:id/parameters`, ...o.requireAuth, reply(async (req) => {
    const c = await itemRow(req.params.id);
    return { ...o.publicView(c), parameters: c.parameters, options: o.optionsOf(c.parameters) };
  }));
  if (SEALED) {
    app.get(`${base}/:id/commitments`, (_req, res) => res.status(403).json({ error: "Commitments are sealed; only their count is public" }));
  } else {
    // A public program's book: every live ballot's choice (the chain's) and its terms, without the key or its signature.
    app.get(`${base}/:id/commitments`, reply(async (req) => {
      const c = await itemRow(req.params.id);
      const pub = o.publicTerms || ((t) => t);
      return { [ID]: c[ID], commitments: (await liveTerms(c)).map(({ ballot_id, ...terms }) => ({ ballot_id, choice: o.choiceOf(terms), terms: pub(terms) })) };
    }));
  }

  // Operator: open, pause, resume.
  app.post(base, ...o.operator, reply(async (req) => {
    need();
    const item = o.itemFrom(req.body);
    const id = crypto.randomUUID();
    const parametersHash = o.parametersHash(item.parameters);
    const opened = await polls.open({ pollId: id, sealed: SEALED, options: o.optionsOf(item.parameters), delaySeconds: 0,
      question: item.question ? item.question(parametersHash) : `${item.title} — ${domain} ${items.replace(/s$/, "")} ${parametersHash}`, displayName: item.title });
    await db.query(`INSERT INTO ${table} (${ID}, title, parameters, parameters_hash, state_ct) VALUES ($1,$2,$3,$4,$5)`,
      [id, item.title, JSON.stringify(item.parameters), parametersHash, seal(item.initialState || {}, `state:${id}`)]);
    served.add(id);
    return { ok: true, [ID]: id, parameters_hash: parametersHash, height: opened.height, options: o.optionsOf(item.parameters) };
  }, 201));
  app.post(`${base}/:id/pause`, ...o.operator, reply(async (req) => {
    need();
    const c = await itemRow(req.params.id);
    if (c.status !== "open") refuse(409, `only an open ${items.replace(/s$/, "")} can be paused`, "not_open");
    const r = await polls.close(c[ID]);
    await db.query(`UPDATE ${table} SET status = 'paused' WHERE ${ID} = $1 AND status = 'open'`, [c[ID]]);
    return { ok: true, status: "paused", height: r?.height };
  }));
  app.post(`${base}/:id/resume`, ...o.operator, reply(async (req) => {
    need();
    const c = await itemRow(req.params.id);
    if (c.status !== "paused") refuse(409, o.resumeRefusal || `only a paused ${items.replace(/s$/, "")} resumes`, "not_paused");
    const r = await polls.reopen(c[ID]);
    await db.query(`UPDATE ${table} SET status = 'open' WHERE ${ID} = $1 AND status = 'paused'`, [c[ID]]);
    return { ok: true, status: "open", height: r?.height };
  }));

  /** The item's sealed running state and a compare-and-set update of it (with any other columns). */
  const state = (c) => unseal(c.state_ct, `state:${c[ID]}`);
  async function setState(c, next, extra = {}) {
    const cols = Object.keys(extra);
    for (const k of cols) if (!IDENT.test(k)) throw new Error("sealedProgram: bad column");
    const sets = cols.map((k, i) => `${k} = $${i + 4}`).join(", ");
    const { rows } = await db.query(`UPDATE ${table} SET state_ct = $2, state_version = state_version + 1${sets ? ", " + sets : ""}
      WHERE ${ID} = $1 AND state_version = $3 RETURNING ${ID}`, [c[ID], seal(next, `state:${c[ID]}`), c.state_version, ...cols.map((k) => extra[k])]);
    if (!rows[0]) refuse(409, `the ${items.replace(/s$/, "")} changed; try again`, "conflict");
  }

  return { tenant: TENANT, sealed: SEALED, polls, ra, served, init, need, itemRow, liveBallots, liveTerms, allTerms, signedTerms, seal, unseal, signHex, state, setState,
    enabled: Boolean(polls), raOn: Boolean(o.raSeed) };
}

/** The item table and terms table every sealed program keeps (no uid, account or identity hash in either). */
function sealedProgramSchema({ table, idColumn, termsTable, extraColumns = "" }) {
  for (const v of [table, idColumn, termsTable]) if (!IDENT.test(v || "")) throw new Error("sealedProgramSchema: plain identifiers only");
  return `
    CREATE TABLE IF NOT EXISTS ${table} (
      ${idColumn}     TEXT PRIMARY KEY,
      title           TEXT NOT NULL,
      parameters      JSONB NOT NULL,
      parameters_hash TEXT NOT NULL,
      status          TEXT NOT NULL DEFAULT 'open',
      activation      JSONB,
      state_ct        TEXT,
      state_version   INT8 NOT NULL DEFAULT 0,
      created_at      TIMESTAMPTZ NOT NULL DEFAULT now()${extraColumns ? ",\n      " + extraColumns : ""}
    );
    CREATE TABLE IF NOT EXISTS ${termsTable} (
      ${idColumn}     TEXT NOT NULL,
      owner_hash      TEXT NOT NULL,
      ballot_id       TEXT NOT NULL,
      terms_ct        TEXT NOT NULL,
      updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
      PRIMARY KEY (${idColumn}, owner_hash)
    );`;
}

module.exports = { mountSealedProgram, sealedProgramSchema, ProgramError, refuse, reply, termsMessage, mineMessage };
