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
// recipient: "org" (Vau's lenders, Yard's sellers): each item belongs to an org
// (orgRoles) and the terms are sealed on the committer's device once, under the
// committer's own key, and granted to the org's address (orgKeys): the platform
// keeps ciphertext and checks only that the ballot key signed it. The org's
// members open the terms with the org key (GET /api/<items>/:id/sealed),
// check them against the chain themselves (clients/utilities/sealedProgramClient
// openSealedTerms), run the config's fixed rule on their own device and post
// the act; the server checks whatever the act reveals (an award's winner opens
// its commitment) and answers each committer sealed under its item key
// (POST /api/<items>/:id/answers). Who can open is disclosed on every item
// (recipient {org_id, name, address}); a manifest whose operator is itself the
// org says so (governance.recipients[].operator_is_recipient), and the item
// carries that flag too.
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
const { mountTwoListRoutes, mountMembers, recoveryLocationGate } = require("./twoListRoutes.cjs");
const { createReconcilingAuthority, mountRecoveryRoutes } = require("./reconcilingAuthority.cjs");
const grants = require("./grants.cjs");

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
/** Org mode: what the ballot key signs to hand over its terms sealed (the item's hash and the grant it carries). */
const sealedTermsMessage = (domain, tenant, pollId, ballotId, sealed, grantId) =>
  crypto.createHash("sha256").update(`${domain}-sealed-terms-v1\0` + tenant + "\0" + pollId + "\0" + ballotId + "\0"
    + crypto.createHash("sha256").update(sealed).digest("hex") + "\0" + grantId).digest();
/** Org mode: the terms item's scope (grants and item seal). */
const termsScope = (tenant, domain, pollId) => `${tenant}/${domain}/${pollId}/terms`;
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
  const ORG = o.recipient === "org";
  if (ORG && !(o.orgs && o.orgKeys && SEALED)) throw new Error("sealedProgram: recipient org needs orgs, orgKeys and a sealed program");
  const uidOf = o.uidOf || ((req) => req.uid);
  const operatorIsRecipient = Boolean((shyconfig.governance?.recipients || []).find((r) => r.items === items)?.operator_is_recipient);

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
  /** Who can open an item's terms: shown to every committer before it seals. */
  async function recipientOf(row) {
    if (!ORG) return { kind: "operator", operator_is_recipient: true };
    const org = await o.orgs.publicOrg(row.org_id).catch(() => null);
    const addr = await o.orgKeys.address(row.org_id).catch(() => null);
    return { kind: "org", org_id: row.org_id, name: org?.name ?? null, address: addr?.address ?? null, version: addr?.version ?? null,
      kem_pub: addr?.kem_pub ?? null, operator_is_recipient: operatorIsRecipient };
  }
  /** Org mode: the caller may take `action` on this item's org (else 403). */
  async function orgMay(req, row, action) {
    if (!ORG) return null;
    return o.orgs.authorize(uidOf(req), row.org_id, action);
  }
  /** Org mode: checks an opening the org (or a committer) reveals: {ballot_id, terms, salt, proof: {voter_pub_key, signature}}. */
  async function checkOpened(row, opened) {
    const id = row[ID];
    const b = opened || {};
    const ballot = (await liveBallots(id)).find((v) => v.ballot_id === b.ballot_id);
    if (!ballot) refuse(422, "that ballot is not live on the ledger", "not_live");
    const pub = b.proof?.voter_pub_key || "";
    if (ballot.voter_pub_key_hash !== rules.ballotOwnerHash(pub, id)) refuse(422, "the opening is not this ballot's key", "not_owner");
    const terms = o.termsFrom(b.terms || {}, row.parameters);
    if (!mldsa.verify(pub, termsMessage(domain, TENANT, id, b.ballot_id, terms), b.proof?.signature)) refuse(422, "the terms are not signed by the ballot's key", "bad_signature");
    if (!HEX32.test(b.salt || "") || ballot.commitment !== rules.sealedCommitment(id, [o.choiceOf(terms)], b.salt)) refuse(422, "the terms do not open the ballot's commitment", "commitment_mismatch");
    return { ballot_id: b.ballot_id, terms, proof: { voter_pub_key: pub, signature: b.proof.signature } };
  }
  /** The chain's live ballots for an item (sealed: commitments, never choices). */
  async function liveBallots(pollId) {
    const records = await polls.records(pollId);
    return ((records && records.votes) || []).filter((v) => !v.superseded);
  }
  /** Every live ballot's terms (operator side only): [{ballot_id, ...terms}]. */
  async function liveTerms(row) {
    if (ORG) throw new Error("sealedProgram: an org's terms are sealed to the org; the server can't open them");
    const id = row[ID];
    const ballots = new Set((await liveBallots(id)).map((v) => v.ballot_id));
    const { rows } = await db.query(`SELECT * FROM ${termsTable} WHERE ${ID} = $1`, [id]);
    return rows.filter((r) => ballots.has(r.ballot_id)).map((r) => ({ ballot_id: r.ballot_id, ...bare(unseal(r.terms_ct, termsAad(id, r.owner_hash))) }));
  }
  /** Every terms row opened, by ballot id (operator side only; live or not). */
  async function allTerms(row) {
    if (ORG) throw new Error("sealedProgram: an org's terms are sealed to the org; the server can't open them");
    const id = row[ID];
    const { rows } = await db.query(`SELECT * FROM ${termsTable} WHERE ${ID} = $1`, [id]);
    return new Map(rows.map((r) => [r.ballot_id, bare(unseal(r.terms_ct, termsAad(id, r.owner_hash)))]));
  }
  /** Each live ballot's signed terms as the ballot key signed them: what an award or plan can be checked against. */
  async function signedTerms(row) {
    if (ORG) throw new Error("sealedProgram: an org's terms are sealed to the org; the server can't open them");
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
    scopes: (id) => served.has(id), onQueued: ra.onQueued, apiBase, signIn: o.requireAuth });
  mountMembers(app, { tenant: TENANT, authorityPubKeyHex: ENCLAVE_KEY, apiBase, signIn: o.requireAuth });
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
    if (ORG) return orgTerms(c, b);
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

  // Org mode: the committer's sealed item and the grant to the org, tied to the ballot by its key.
  async function orgTerms(c, b) {
    if (!mldsa.PUB_HEX.test(b.voter_pub_key || "") || !HEX32.test(b.ballot_id || "") || typeof b.sealed !== "string" || b.sealed.length > 65536) refuse(400, "voter_pub_key, ballot_id, sealed and grant are required", "invalid_terms");
    const scope = termsScope(TENANT, domain, c[ID]);
    const item = grants.itemOf(b.sealed);
    if (!item) refuse(400, "sealed is not a sealed item", "invalid_terms");
    const g = grants.checkGrant(b.grant, scope);
    if (g.item_id !== item.item_id || g.signer !== item.signer) refuse(400, "the grant is not for this item", "invalid_grant");
    const rcpt = await recipientOf(c);
    if (!rcpt.address || g.grantee !== rcpt.address) refuse(409, "the grant is not to this org's current key; reload the item", "stale_recipient");
    if (!mldsa.verify(b.voter_pub_key, sealedTermsMessage(domain, TENANT, c[ID], b.ballot_id, b.sealed, g.grant_id), b.signature)) refuse(403, "the sealed terms are not signed by the ballot's key", "bad_signature");
    const owner = rules.ballotOwnerHash(b.voter_pub_key, c[ID]);
    const ballot = (await liveBallots(c[ID])).find((v) => v.ballot_id === b.ballot_id);
    if (!ballot) refuse(409, "the ballot is not on the ledger yet; try again shortly", "not_published");
    if (ballot.voter_pub_key_hash !== owner) refuse(403, "that ballot is not this key's", "not_owner");
    await db.query(`INSERT INTO ${termsTable} (${ID}, owner_hash, ballot_id, terms_ct, grant_json, updated_at) VALUES ($1,$2,$3,$4,$5, now())
      ON CONFLICT (${ID}, owner_hash) DO UPDATE SET ballot_id = excluded.ballot_id, terms_ct = excluded.terms_ct, grant_json = excluded.grant_json, updated_at = excluded.updated_at`,
    [c[ID], owner, b.ballot_id, b.sealed, JSON.stringify(g)]);
    return { ok: true, [ID]: c[ID], ballot_id: b.ballot_id, recipient: rcpt };
  }
  async function answersOf(id, ballotId) {
    const { rows } = await db.query(`SELECT answer_id, sealed, created_at FROM ${termsTable}_answers WHERE ${ID} = $1 AND ballot_id = $2 ORDER BY created_at`, [id, ballotId]);
    return rows;
  }

  async function mine(c, row) {
    // Only a live ballot's terms: after a change or a recovery the old key reads nothing.
    if (!row || !(await liveBallots(c[ID])).some((v) => v.ballot_id === row.ballot_id)) refuse(404, "no terms for this commitment", "not_found");
    if (ORG) {
      return { [ID]: c[ID], ballot_id: row.ballot_id, sealed: row.terms_ct, answers: await answersOf(c[ID], row.ballot_id),
        recipient: await recipientOf(c), ...(o.mineViewOrg ? await o.mineViewOrg(c, row.ballot_id) : {}) };
    }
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
    return { ...o.publicView(c, (await liveBallots(c[ID])).length), recipient: await recipientOf(c) };
  }));
  if (ORG) {
    // The org's members: every live ballot's sealed terms and grant, to open and check on their own device.
    app.get(`${base}/:id/sealed`, ...o.requireAuth, reply(async (req) => {
      const c = await itemRow(req.params.id);
      await orgMay(req, c, "read_sealed");
      const live = new Map((await liveBallots(c[ID])).map((v) => [v.ballot_id, v]));
      const { rows } = await db.query(`SELECT ballot_id, terms_ct, grant_json FROM ${termsTable} WHERE ${ID} = $1`, [c[ID]]);
      return { [ID]: c[ID], scope: termsScope(TENANT, domain, c[ID]), terms: rows.filter((r) => live.has(r.ballot_id)).map((r) => ({
        ballot_id: r.ballot_id, commitment: live.get(r.ballot_id).commitment, voter_pub_key_hash: live.get(r.ballot_id).voter_pub_key_hash,
        sealed: r.terms_ct, grant: typeof r.grant_json === "string" ? JSON.parse(r.grant_json) : r.grant_json })) };
    }));
    // The org answers committers, each sealed under that committer's item key (payout lines, an award notice).
    app.post(`${base}/:id/answers`, ...o.requireAuth, reply(async (req) => {
      const c = await itemRow(req.params.id);
      await orgMay(req, c, "act");
      const list = Array.isArray(req.body?.answers) ? req.body.answers : [];
      if (!list.length || list.length > 1000) refuse(400, "answers: 1 to 1000 of {ballot_id, sealed}", "invalid_answers");
      const live = new Set((await liveBallots(c[ID])).map((v) => v.ballot_id));
      for (const a of list) if (!HEX32.test(a?.ballot_id || "") || !live.has(a.ballot_id) || typeof a.sealed !== "string" || a.sealed.length > 16384) refuse(400, "each answer names a live ballot and carries its sealed text", "invalid_answers");
      for (const a of list) await db.query(`INSERT INTO ${termsTable}_answers (answer_id, ${ID}, ballot_id, sealed) VALUES ($1,$2,$3,$4)`, [crypto.randomUUID(), c[ID], a.ballot_id, a.sealed]);
      return { ok: true, answered: list.length };
    }, 201));
  }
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
  app.post(base, ...(ORG ? o.requireAuth : o.operator), reply(async (req) => {
    need();
    let orgId = null;
    if (ORG) {
      orgId = String(req.body?.org_id || "");
      await o.orgs.authorize(uidOf(req), orgId, "open_item");
      await o.orgKeys.address(orgId); // the org must have a recipient key before anyone seals to it
    }
    const item = o.itemFrom(req.body);
    const id = crypto.randomUUID();
    const parametersHash = o.parametersHash(item.parameters);
    const opened = await polls.open({ pollId: id, sealed: SEALED, options: o.optionsOf(item.parameters), delaySeconds: 0,
      question: item.question ? item.question(parametersHash) : `${item.title} — ${domain} ${items.replace(/s$/, "")} ${parametersHash}`, displayName: item.title });
    if (ORG) {
      await db.query(`INSERT INTO ${table} (${ID}, title, parameters, parameters_hash, state_ct, org_id) VALUES ($1,$2,$3,$4,$5,$6)`,
        [id, item.title, JSON.stringify(item.parameters), parametersHash, seal(item.initialState || {}, `state:${id}`), orgId]);
    } else {
      await db.query(`INSERT INTO ${table} (${ID}, title, parameters, parameters_hash, state_ct) VALUES ($1,$2,$3,$4,$5)`,
        [id, item.title, JSON.stringify(item.parameters), parametersHash, seal(item.initialState || {}, `state:${id}`)]);
    }
    served.add(id);
    return { ok: true, [ID]: id, parameters_hash: parametersHash, height: opened.height, options: o.optionsOf(item.parameters) };
  }, 201));
  app.post(`${base}/:id/pause`, ...(ORG ? o.requireAuth : o.operator), reply(async (req) => {
    need();
    const c = await itemRow(req.params.id);
    await orgMay(req, c, "open_item");
    if (c.status !== "open") refuse(409, `only an open ${items.replace(/s$/, "")} can be paused`, "not_open");
    const r = await polls.close(c[ID]);
    await db.query(`UPDATE ${table} SET status = 'paused' WHERE ${ID} = $1 AND status = 'open'`, [c[ID]]);
    return { ok: true, status: "paused", height: r?.height };
  }));
  app.post(`${base}/:id/resume`, ...(ORG ? o.requireAuth : o.operator), reply(async (req) => {
    need();
    const c = await itemRow(req.params.id);
    await orgMay(req, c, "open_item");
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

  return { tenant: TENANT, sealed: SEALED, org: ORG, orgMay, checkOpened, recipientOf, termsScope: (id) => termsScope(TENANT, domain, id), polls, ra, served, init, need, itemRow, liveBallots, liveTerms, allTerms, signedTerms, seal, unseal, signHex, state, setState,
    enabled: Boolean(polls), raOn: Boolean(o.raSeed) };
}

/** The item table and terms table every sealed program keeps (no uid, account or identity hash in either). */
function sealedProgramSchema({ table, idColumn, termsTable, extraColumns = "", orgs = false }) {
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
      created_at      TIMESTAMPTZ NOT NULL DEFAULT now()${orgs ? ",\n      org_id          TEXT NOT NULL" : ""}${extraColumns ? ",\n      " + extraColumns : ""}
    );
    CREATE TABLE IF NOT EXISTS ${termsTable} (
      ${idColumn}     TEXT NOT NULL,
      owner_hash      TEXT NOT NULL,
      ballot_id       TEXT NOT NULL,
      terms_ct        TEXT NOT NULL,${orgs ? "\n      grant_json      TEXT NOT NULL," : ""}
      updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
      PRIMARY KEY (${idColumn}, owner_hash)
    );${orgs ? `
    CREATE TABLE IF NOT EXISTS ${termsTable}_answers (
      answer_id       TEXT PRIMARY KEY,
      ${idColumn}     TEXT NOT NULL,
      ballot_id       TEXT NOT NULL,
      sealed          TEXT NOT NULL,
      created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
    );` : ""}`;
}

module.exports = { mountSealedProgram, sealedProgramSchema, ProgramError, refuse, reply, termsMessage, mineMessage, sealedTermsMessage, termsScope };
