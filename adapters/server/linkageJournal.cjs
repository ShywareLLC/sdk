"use strict";

// linkageJournal.cjs -- the RA's linkage journal for community tenants, the
// same format as Thumbprint's (core services/reconcile/journal.go): an
// append-only, hash-chained list of which submission ids the RA holds
// linkage for. No event names an identity hash, so the journal is no
// linkage and can be served publicly; a signed checkpoint audits the
// linkage table against it, so a purge (rows deleted behind the RA's back)
// or a forged row shows, and a journal cut back or rewritten to hide either
// no longer reaches the head a witness timestamped.
//
//   head = sha256("shyware-ra-journal-v1\0" prev \0 seq \0 kind \0 scope \0
//                 submission_id \0 reason \0 at), from 64 zeros
//
// Storage is any pg-compatible db.query (CockroachDB in production); the
// audit reads the linkage table through the same interface.

const crypto = require("node:crypto");

const GENESIS = "0".repeat(64);
const TABLE = /^[a-z_][a-z0-9_]{0,62}$/;
const KINDS = new Set(["add", "erase"]);

const joined = (parts) => {
  const h = crypto.createHash("sha256");
  parts.forEach((p, i) => { if (i) h.update(Buffer.from([0])); h.update(String(p)); });
  return h;
};

/** The head an event chains onto prev. */
const journalHead = (prev, e) => joined(["shyware-ra-journal-v1", prev, e.seq, e.kind, e.scope, e.submission_id, e.reason || "", e.at]).digest("hex");

/** What the RA signs for a checkpoint (32 bytes). */
function checkpointMessage(c) {
  const lines = Object.keys(c.scopes || {}).sort().map((s) => `${s}:${c.scopes[s].journal}:${c.scopes[s].store}\n`).join("");
  return joined(["shyware-ra-checkpoint-v1", c.tenant, c.seq, c.head, c.at, lines, (c.mismatches || []).length]).digest();
}

/**
 * Checks events against (prevHead, prevSeq) and applies them to live
 * (Map scope -> Set ids). Throws on a gap, a wrong head, an add of a live id
 * or an erase of one that isn't.
 */
function replay(events, prevHead = GENESIS, prevSeq = 0, live = new Map()) {
  let head = prevHead, seq = prevSeq;
  for (const e of events) {
    if (e.seq !== seq + 1) throw new Error(`journal seq ${e.seq} follows ${seq}`);
    if (e.head !== journalHead(head, e)) throw new Error(`journal head at seq ${e.seq} doesn't chain`);
    if (!e.scope || !e.submission_id || !KINDS.has(e.kind)) throw new Error(`journal seq ${e.seq} is malformed`);
    const set = live.get(e.scope) || new Set();
    if (e.kind === "add") {
      if (set.has(e.submission_id)) throw new Error(`journal seq ${e.seq} adds a live id again`);
      set.add(e.submission_id);
      live.set(e.scope, set);
    } else {
      if (!set.has(e.submission_id) || !e.reason) throw new Error(`journal seq ${e.seq} erases an id that isn't live`);
      set.delete(e.submission_id);
      if (set.size) live.set(e.scope, set); else live.delete(e.scope);
    }
    head = e.head; seq = e.seq;
  }
  return { head, seq, live };
}

/**
 * @param {object} o
 * @param {{query:function}} o.db
 * @param {string} o.tenant
 * @param {string} o.core
 * @param {string} o.table          the journal table (default shyware_ra_linkage_journal)
 * @param {function} [o.now]
 */
function createLinkageJournal({ db, tenant, core, table = "shyware_ra_linkage_journal", now = () => Math.floor(Date.now() / 1000) } = {}) {
  if (typeof db?.query !== "function") throw new Error("createLinkageJournal: db is required");
  if (!TABLE.test(table)) throw new Error("createLinkageJournal: invalid table name");
  let ready;
  const ensure = () => (ready ||= db.query(`CREATE TABLE IF NOT EXISTS ${table} (
      tenant TEXT NOT NULL, core TEXT NOT NULL, seq INT8 NOT NULL, kind TEXT NOT NULL, scope TEXT NOT NULL, submission_id TEXT NOT NULL,
      reason TEXT NOT NULL DEFAULT '', at INT8 NOT NULL, head TEXT NOT NULL, PRIMARY KEY (tenant, core, seq))`).catch((e) => { ready = undefined; throw e; }));
  const row = (r) => ({ seq: Number(r.seq), kind: r.kind, scope: r.scope, submission_id: r.submission_id, ...(r.reason ? { reason: r.reason } : {}), at: Number(r.at), head: r.head });

  let state; // {head, seq, live}
  let chain = Promise.resolve();
  const serial = (fn) => { const p = chain.then(fn, fn); chain = p.catch(() => {}); return p; };

  async function since(after = 0, limit = 1000) {
    await ensure();
    const { rows } = await db.query(`SELECT seq, kind, scope, submission_id, reason, at, head FROM ${table} WHERE tenant = $1 AND core = $2 AND seq > $3 ORDER BY seq LIMIT $4`,
      [tenant, core, Math.max(0, Number(after) || 0), Math.min(1000, Math.max(1, Number(limit) || 1000))]);
    return rows.map(row);
  }

  async function load() {
    if (state) return state;
    let s = { head: GENESIS, seq: 0, live: new Map() };
    for (;;) {
      const batch = await since(s.seq, 1000);
      if (!batch.length) break;
      s = replay(batch, s.head, s.seq, s.live);
    }
    return (state = s);
  }

  async function appendLocked(kind, scope, id, reason = "") {
    const s = await load();
    const e = { seq: s.seq + 1, kind, scope, submission_id: id, ...(reason ? { reason } : {}), at: now() };
    e.head = journalHead(s.head, e);
    replay([e], s.head, s.seq, s.live);
    await db.query(`INSERT INTO ${table} (tenant, core, seq, kind, scope, submission_id, reason, at, head) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
      [tenant, core, e.seq, kind, scope, id, reason, e.at, e.head]);
    s.head = e.head; s.seq = e.seq;
    return e;
  }

  /** add (once per live id) */
  const add = (scope, id, reason = "") => serial(async () => { const s = await load(); if (!s.live.get(scope)?.has(id)) return appendLocked("add", scope, id, reason); });
  /** erase (only a live id; a reason is required) */
  const erase = (scope, id, reason) => serial(async () => { const s = await load(); if (s.live.get(scope)?.has(id)) return appendLocked("erase", scope, id, reason); });
  /** erase every live id of a scope */
  const eraseScope = (scope, reason) => serial(async () => {
    const s = await load();
    for (const id of [...(s.live.get(scope) || [])].sort()) await appendLocked("erase", scope, id, reason);
  });
  const live = () => serial(async () => { state = undefined; const s = await load(); return s; });

  return { since, add, erase, eraseScope, live, tenant, core };
}

/**
 * Audits a linkage listing ({scope: [submission ids]}, read from the store)
 * against the journal and returns the checkpoint; signs it when a key is given.
 */
async function auditCheckpoint(journal, stored, { label, sign, publicKeyHex, now = () => Math.floor(Date.now() / 1000) } = {}) {
  const s = await journal.live();
  const scopes = new Set([...s.live.keys(), ...Object.keys(stored)]);
  const c = { v: "shyware-ra-checkpoint-v1", tenant: label, seq: s.seq, head: s.head, at: now(), scopes: {}, mismatches: [] };
  for (const scope of [...scopes].sort()) {
    const j = s.live.get(scope) || new Set();
    const st = new Set(stored[scope] || []);
    const missing = [...j].filter((id) => !st.has(id)).sort();
    const unjournaled = [...st].filter((id) => !j.has(id)).sort();
    c.scopes[scope] = { journal: j.size, store: st.size };
    if (missing.length || unjournaled.length) c.mismatches.push({ scope, ...(missing.length ? { missing } : {}), ...(unjournaled.length ? { unjournaled } : {}) });
  }
  if (sign) { c.ra_pub_key = publicKeyHex; c.sig = Buffer.from(await sign(checkpointMessage(c))).toString("hex"); }
  return c;
}

module.exports = { GENESIS, journalHead, checkpointMessage, replay, createLinkageJournal, auditCheckpoint };
