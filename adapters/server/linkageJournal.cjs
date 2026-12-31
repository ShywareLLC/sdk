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
//
// Locked archive (same objects as core services/reconcile/archive.go): with
// an archive (s3Archive: a bucket with Object Lock in COMPLIANCE mode) every
// event goes there as it is journaled, each add carrying its identity hash
// sealed to an ML-KEM-768 key derived from the RA's own seed, plus a signed
// daily snapshot, so deleting the RA's database destroys nothing: restore()
// rebuilds it, erasures kept. No enclave half: the archive adds no reader.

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

const CHECKPOINT_V = "shyware-ra-checkpoint-v2";

/** What the RA signs for a checkpoint (32 bytes); v2 also names the archived seq. */
function checkpointMessage(c) {
  const lines = Object.keys(c.scopes || {}).sort().map((s) => `${s}:${c.scopes[s].journal}:${c.scopes[s].store}\n`).join("");
  const v = c.v || CHECKPOINT_V;
  return joined([v, c.tenant, c.seq, c.head, c.at, lines, (c.mismatches || []).length, ...(v === CHECKPOINT_V ? [c.archived_seq || 0] : [])]).digest();
}

// ── locked archive ──────────────────────────────────────────────────────────

const KEM_DOMAIN = "shyware-ra-archive-kem-v1\0";
const SEAL_DOMAIN = "shyware-ra-archive-seal-v1\0";
const rowAAD = (label, scope, id) => Buffer.from(["shyware-ra-archive-row-v1", label, scope, id].join("\0"));
const pad = (n) => String(n).padStart(16, "0");
// Archive layout (as core services/reconcile/archive.go). An event's public
// part (no identity) is kept under events/; its sealed identity hash goes to
// sealed/ and, like snapshots, expires after 31 days, so an erased row's
// identity really goes while the journal's history stays restorable (the
// bucket expires objects over 1 KiB only). journal/ is the layout before
// 2026-12-31, with the sealed copy inline; restore reads it.
const eventName = (label, seq) => `${label}/events/${pad(seq)}.json`;
const sealedName = (label, seq) => `${label}/sealed/${pad(seq)}.json`;
/** Puts an event: its sealed copy (if any) first, then the public part. */
async function putEvent(archive, label, e) {
  if (e.sealed) {
    try { await archive.put(sealedName(label, e.seq), JSON.stringify({ seq: e.seq, scope: e.scope, submission_id: e.submission_id, sealed: e.sealed })); }
    catch (err) { if (err.code !== "exists") throw err; }
  }
  const { sealed, ...pub } = e;
  await archive.put(eventName(label, e.seq), JSON.stringify(pub));
}
// A snapshot's name carries its time, so a later snapshot at the same seq (one
// that seals rows adopted without a copy, or the next day's) is a new object
// in a write-once bucket. ".r" sorts after the older "<seq>.json" names, and
// the seq still sorts first: the last name is the latest snapshot.
const snapshotName = (label, seq, at) => `${label}/snapshot/${pad(seq)}.r${pad(at)}.json`;
const seqOf = (name) => Number(name.slice(name.lastIndexOf("/") + 1, -5));

/** The archive key, from the RA's 32-byte ML-DSA-65 seed (hex): seal, open. */
async function archiveKeyFromSeed(seedHex) {
  if (!/^[0-9a-f]{64}$/i.test(seedHex || "")) throw new Error("archiveKeyFromSeed: the RA seed is 32 bytes (hex)");
  const { ml_kem768 } = await import("@noble/post-quantum/ml-kem.js");
  const s64 = crypto.createHash("sha512").update(Buffer.concat([Buffer.from(KEM_DOMAIN), Buffer.from(seedHex, "hex")])).digest();
  const { publicKey, secretKey } = ml_kem768.keygen(new Uint8Array(s64));
  const aesKey = (ss) => crypto.createHash("sha256").update(Buffer.concat([Buffer.from(SEAL_DOMAIN), Buffer.from(ss)])).digest();
  return {
    publicKeyHex: Buffer.from(publicKey).toString("hex"),
    seal(label, scope, id, identityHash) {
      const { cipherText, sharedSecret } = ml_kem768.encapsulate(publicKey);
      const iv = crypto.randomBytes(12);
      const c = crypto.createCipheriv("aes-256-gcm", aesKey(sharedSecret), iv);
      c.setAAD(rowAAD(label, scope, id));
      return Buffer.concat([Buffer.from(cipherText), iv, c.update(identityHash, "utf8"), c.final(), c.getAuthTag()]).toString("base64");
    },
    open(label, scope, id, sealed) {
      const raw = Buffer.from(sealed, "base64");
      const ss = ml_kem768.decapsulate(raw.subarray(0, 1088), secretKey);
      const iv = raw.subarray(1088, 1100), body = raw.subarray(1100, raw.length - 16), tag = raw.subarray(raw.length - 16);
      const d = crypto.createDecipheriv("aes-256-gcm", aesKey(ss), iv);
      d.setAAD(rowAAD(label, scope, id)); d.setAuthTag(tag);
      return Buffer.concat([d.update(body), d.final()]).toString("utf8");
    },
  };
}

function snapshotMessage(s) {
  const h = joined(["shyware-ra-snapshot-v1", s.tenant, s.seq, s.head, s.at]);
  for (const r of s.rows) { h.update(Buffer.from([0])); h.update(`${r.scope}\x01${r.submission_id}\x01${r.sealed || ""}`); }
  return h.digest();
}

/** A write-once in-memory archive (tests, drills). */
function memoryArchive() {
  const objs = new Map();
  return {
    objs,
    async put(name, body) { if (objs.has(name)) { const e = new Error("archive: object exists"); e.code = "exists"; throw e; } objs.set(name, Buffer.from(body)); },
    async get(name) { if (!objs.has(name)) throw new Error(`archive: no ${name}`); return objs.get(name); },
    async list(prefix) { return [...objs.keys()].filter((k) => k.startsWith(prefix)).sort(); },
  };
}

/**
 * An S3 bucket created with Object Lock (COMPLIANCE default retention):
 * nobody, the account root included, deletes or overwrites an object before
 * its retention ends. Needs @aws-sdk/client-s3 (an optional dependency);
 * credentials from the default chain (the host's instance role).
 */
function s3Archive({ bucket, region = "us-east-1", client } = {}) {
  if (!bucket) throw new Error("s3Archive: bucket is required");
  let s3;
  const lib = () => (s3 ||= import("@aws-sdk/client-s3").then((m) => ({ m, c: client || new m.S3Client({ region }) })));
  return {
    async put(name, body) {
      const { m, c } = await lib();
      try { await c.send(new m.PutObjectCommand({ Bucket: bucket, Key: name, Body: body, IfNoneMatch: "*", ContentType: "application/json" })); }
      catch (e) { if (e?.name === "PreconditionFailed" || e?.$metadata?.httpStatusCode === 412) { const x = new Error("archive: object exists"); x.code = "exists"; throw x; } throw e; }
    },
    async get(name) { const { m, c } = await lib(); const o = await c.send(new m.GetObjectCommand({ Bucket: bucket, Key: name })); return Buffer.from(await o.Body.transformToByteArray()); },
    async list(prefix) {
      const { m, c } = await lib(); const out = []; let token;
      do { const r = await c.send(new m.ListObjectsV2Command({ Bucket: bucket, Prefix: prefix, ContinuationToken: token })); for (const o of r.Contents || []) out.push(o.Key); token = r.NextContinuationToken; } while (token);
      return out.sort();
    },
  };
}

/**
 * Rebuilds the live linkage from the archive: the latest snapshot (its
 * signature checked against the RA's public key), then every event after it,
 * replayed and checked. Returns {head, seq, rows:[{scope, submission_id,
 * identity_hash}]}; erased rows aren't in it.
 */
async function restore({ archive, label, key, raPublicKey, rebase = false }) {
  let snap = null;
  const snaps = await archive.list(`${label}/snapshot/`);
  if (snaps.length) {
    snap = JSON.parse(String(await archive.get(snaps[snaps.length - 1])));
    if (snap.tenant !== label || !crypto.verify(null, snapshotMessage(snap), raPublicKey, Buffer.from(snap.sig, "hex"))) throw new Error("restore: the snapshot isn't the RA's");
  }
  // Public events (events/, then the older journal/ for a seq not there), sealed copies (sealed/, inline, snapshot).
  const events = new Map(), sealedBySeq = new Map();
  for (const prefix of ["events", "journal"]) for (const name of await archive.list(`${label}/${prefix}/`)) {
    const n = seqOf(name);
    if (events.has(n)) continue;
    const { sealed, ...e } = JSON.parse(String(await archive.get(name)));
    if (sealed) sealedBySeq.set(e.seq, sealed);
    events.set(n, e);
  }
  for (const name of await archive.list(`${label}/sealed/`)) { const c = JSON.parse(String(await archive.get(name))); sealedBySeq.set(c.seq, c.sealed); }
  const snapSealed = new Map((snap?.rows || []).map((r) => [`${r.scope}\0${r.submission_id}`, r.sealed || ""]));

  let head = GENESIS, seq = 0;
  const live = new Map(), sealed = new Map(), replayed = [];
  // An archive with no events and no snapshot past seq 0 is an empty history: it re-bases to genesis.
  const gap = !events.has(1) && (events.size > 0 || (snap?.seq || 0) > 0);
  if (gap || !rebase) {
    if (rebase) throw new Error("restore: the archive's public history doesn't start at seq 1, so the journal can't continue its head");
    if (snap) {
      for (const r of snap.rows) { (live.get(r.scope) || live.set(r.scope, new Set()).get(r.scope)).add(r.submission_id); sealed.set(`${r.scope}\0${r.submission_id}`, r.sealed || ""); }
      head = snap.head; seq = snap.seq;
    }
  }
  for (let e = events.get(seq + 1); e; e = events.get(seq + 1)) {
    ({ head, seq } = replay([e], head, seq, live));
    const k = `${e.scope}\0${e.submission_id}`;
    if (e.kind === "add") sealed.set(k, sealedBySeq.get(e.seq) || ""); else sealed.delete(k);
    if (rebase) replayed.push({ ...e, sealed: sealedBySeq.get(e.seq) || (e.kind === "add" ? snapSealed.get(k) : "") || "" });
    if (snap && seq === snap.seq && head !== snap.head) throw new Error("restore: the events don't reach the signed snapshot's head");
  }
  if (snap && seq < snap.seq) throw new Error(`restore: the archive's events end at ${seq}, before the snapshot at ${snap.seq}`);
  const rows = [];
  for (const [scope, ids] of [...live].sort()) for (const id of [...ids].sort()) {
    const sl = sealed.get(`${scope}\0${id}`) || snapSealed.get(`${scope}\0${id}`);
    if (!sl) throw new Error(`restore: ${scope}/${id} was adopted without a sealed copy`);
    rows.push({ scope, submission_id: id, identity_hash: key.open(label, scope, id, sl) });
  }
  return { head, seq, rows, ...(rebase ? { events: replayed } : {}) };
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
function createLinkageJournal({ db, tenant, core, table = "shyware_ra_linkage_journal", now = () => Math.floor(Date.now() / 1000), archive, archiveKey, sign } = {}) {
  const label = `${tenant}/${core}`;
  if (typeof db?.query !== "function") throw new Error("createLinkageJournal: db is required");
  if (!TABLE.test(table)) throw new Error("createLinkageJournal: invalid table name");
  let ready;
  const ensure = () => (ready ||= db.query(`CREATE TABLE IF NOT EXISTS ${table} (
      tenant TEXT NOT NULL, core TEXT NOT NULL, seq INT8 NOT NULL, kind TEXT NOT NULL, scope TEXT NOT NULL, submission_id TEXT NOT NULL,
      reason TEXT NOT NULL DEFAULT '', at INT8 NOT NULL, head TEXT NOT NULL, sealed TEXT NOT NULL DEFAULT '', PRIMARY KEY (tenant, core, seq))`).catch((e) => { ready = undefined; throw e; }));
  const row = (r, withSealed) => ({ seq: Number(r.seq), kind: r.kind, scope: r.scope, submission_id: r.submission_id, ...(r.reason ? { reason: r.reason } : {}), at: Number(r.at), head: r.head,
    ...(withSealed && r.sealed ? { sealed: r.sealed } : {}) });

  let state; // {head, seq, live}
  let chain = Promise.resolve();
  const serial = (fn) => { const p = chain.then(fn, fn); chain = p.catch(() => {}); return p; };

  /** Events after a seq; the sealed copies only on request (never on the public route). */
  async function since(after = 0, limit = 1000, { withSealed = false } = {}) {
    await ensure();
    const { rows } = await db.query(`SELECT seq, kind, scope, submission_id, reason, at, head, sealed FROM ${table} WHERE tenant = $1 AND core = $2 AND seq > $3 ORDER BY seq LIMIT $4`,
      [tenant, core, Math.max(0, Number(after) || 0), Math.min(1000, Math.max(1, Number(limit) || 1000))]);
    return rows.map((r) => row(r, withSealed));
  }

  async function load() {
    if (state) return state;
    let s = { head: GENESIS, seq: 0, live: new Map() };
    const sealed = new Map();
    for (;;) {
      const batch = await since(s.seq, 1000, { withSealed: true });
      if (!batch.length) break;
      s = replay(batch, s.head, s.seq, s.live);
      for (const e of batch) { if (e.kind === "add") sealed.set(`${e.scope}\0${e.submission_id}`, e.sealed || ""); else sealed.delete(`${e.scope}\0${e.submission_id}`); }
    }
    s.sealed = sealed;
    s.archived = state?.archived ?? 0;
    if (archive && !state) {
      // An archive outage mustn't take the journal or its checkpoint down: the
      // checkpoint then shows archived_seq behind seq, which the witness flags.
      try {
        const names = await archive.list(`${label}/events/`);
        if (names.length) s.archived = Math.max(s.archived, seqOf(names[names.length - 1]));
      } catch (e) { console.error(`linkage journal archive: ${e.message}`); }
    }
    return (state = s);
  }

  async function appendLocked(kind, scope, id, reason = "", identityHash = "") {
    const s = await load();
    const e = { seq: s.seq + 1, kind, scope, submission_id: id, ...(reason ? { reason } : {}), at: now() };
    e.head = journalHead(s.head, e);
    const ak = archiveKey && await archiveKey;
    if (kind === "add" && identityHash && ak) e.sealed = ak.seal(label, scope, id, identityHash);
    replay([e], s.head, s.seq, s.live);
    await db.query(`INSERT INTO ${table} (tenant, core, seq, kind, scope, submission_id, reason, at, head, sealed) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
      [tenant, core, e.seq, kind, scope, id, reason, e.at, e.head, e.sealed || ""]);
    s.head = e.head; s.seq = e.seq;
    if (kind === "add") s.sealed.set(`${scope}\0${id}`, e.sealed || ""); else s.sealed.delete(`${scope}\0${id}`);
    if (archive && s.archived === e.seq - 1) {
      try { await Promise.race([putEvent(archive, label, e), new Promise((_, r) => setTimeout(() => r(new Error("archive timeout")), 3000).unref?.())]); s.archived = e.seq; }
      catch { /* catchUp() uploads it */ }
    }
    return e;
  }

  /** Uploads events the archive is missing, in order. */
  const catchUp = () => serial(async () => {
    if (!archive) return 0;
    const s = await load();
    for (;;) {
      const batch = await since(s.archived, 500, { withSealed: true });
      if (!batch.length) return s.archived;
      for (const e of batch) {
        try { await putEvent(archive, label, e); } catch (err) { if (err.code !== "exists") throw err; }
        s.archived = e.seq;
      }
    }
  });

  /**
   * A signed snapshot of the live linkage at the current seq. identityOf(scope,
   * id) gives a row's identity hash from the RA's own table, for rows whose
   * event carries no sealed copy (adopted before 0.13.96): they are sealed here.
   */
  const snapshot = ({ identityOf } = {}) => serial(async () => {
    if (!archive || !sign) throw new Error("linkage journal: no archive or no RA key to sign with");
    const s = await load();
    const ak = await archiveKey;
    if (identityOf && ak) for (const [scope, ids] of s.live) for (const id of ids) {
      const k = `${scope}\0${id}`;
      if (s.sealed.get(k)) continue;
      const ih = await identityOf(scope, id);
      if (ih) s.sealed.set(k, ak.seal(label, scope, id, ih));
    }
    const rows = [];
    for (const [scope, ids] of [...s.live].sort()) for (const id of [...ids].sort()) rows.push({ scope, submission_id: id, ...(s.sealed.get(`${scope}\0${id}`) ? { sealed: s.sealed.get(`${scope}\0${id}`) } : {}) });
    const snap = { v: "shyware-ra-snapshot-v1", tenant: label, seq: s.seq, head: s.head, at: now(), rows };
    snap.sig = Buffer.from(await sign(snapshotMessage(snap))).toString("hex");
    try { await archive.put(snapshotName(label, s.seq, snap.at), JSON.stringify(snap)); } catch (err) { if (err.code !== "exists") throw err; }
    return snap;
  });

  /** add (once per live id); the identity hash is only sealed for the archive */
  const add = (scope, id, reason = "", identityHash = "") => serial(async () => { const s = await load(); if (!s.live.get(scope)?.has(id)) return appendLocked("add", scope, id, reason, identityHash); });
  /** erase (only a live id; a reason is required) */
  const erase = (scope, id, reason) => serial(async () => { const s = await load(); if (s.live.get(scope)?.has(id)) return appendLocked("erase", scope, id, reason); });
  /** erase every live id of a scope */
  const eraseScope = (scope, reason) => serial(async () => {
    const s = await load();
    for (const id of [...(s.live.get(scope) || [])].sort()) await appendLocked("erase", scope, id, reason);
  });
  const live = () => serial(async () => { const archived = state?.archived; state = undefined; const s = await load(); if (archived > s.archived) s.archived = archived; return s; });

  /**
   * After a restore: writes the archive's events into an empty journal table,
   * checking each head, so the journal continues at the archived head.
   */
  const rebase = (events) => serial(async () => {
    await ensure();
    if ((await since(0, 1)).length) throw new Error("linkage journal: rebase needs an empty journal");
    let head = GENESIS, seq = 0;
    for (const e of events) {
      if (e.seq !== seq + 1 || journalHead(head, e) !== e.head) throw new Error(`linkage journal: rebase event ${e.seq} doesn't chain`);
      await db.query(`INSERT INTO ${table} (tenant, core, seq, kind, scope, submission_id, reason, at, head, sealed) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
        [tenant, core, e.seq, e.kind, e.scope, e.submission_id, e.reason || "", e.at, e.head, e.sealed || ""]);
      head = e.head; seq = e.seq;
    }
    state = undefined;
    return { head, seq };
  });

  return { since, add, erase, eraseScope, live, catchUp, snapshot, rebase, tenant, core, label };
}

/**
 * Audits a linkage listing ({scope: [submission ids]}, read from the store)
 * against the journal and returns the checkpoint; signs it when a key is given.
 */
async function auditCheckpoint(journal, stored, { label, sign, publicKeyHex, now = () => Math.floor(Date.now() / 1000) } = {}) {
  const s = await journal.live();
  const scopes = new Set([...s.live.keys(), ...Object.keys(stored)]);
  const c = { v: CHECKPOINT_V, tenant: label, seq: s.seq, head: s.head, at: now(), scopes: {}, mismatches: [], archived_seq: s.archived || 0 };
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

module.exports = { GENESIS, journalHead, checkpointMessage, snapshotMessage, replay, createLinkageJournal, auditCheckpoint,
  archiveKeyFromSeed, memoryArchive, s3Archive, restore, eventName, snapshotName };
