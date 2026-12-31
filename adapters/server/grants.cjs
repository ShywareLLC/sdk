// grants.cjs -- one sealed copy, delegated access: the server's side.
//
// The checks every grant-keeping server shares (clients/utilities/grants.js is
// the device's side, byte for byte), and a grant store any consumer mounts
// when its items are not ledger entries (Thumbprint's contact cards): an
// owner's item is kept as ciphertext, a grant is kept only when the item's own
// signer signed it to an address in this store's key directory, and a grantee
// reads only grants that are live -- and that the consumer says are released
// (a paid purchase, a consent, anything the config declares).
//
//   POST   <base>/keys {kem_pub, owner_pub, timestamp, signature}  the caller's directory entry
//   GET    <base>/keys                         addresses the caller may grant to (the config's list)
//   GET    <base>/item                         the caller's own item (ciphertext) or null
//   PUT    <base>/item {sealed}                the caller's item; a new item_id ends the old item's grants
//   DELETE <base>/item                         the item, its grants and their reads
//   POST   <base>/grants {grant}               the owner grants its item
//   GET    <base>/grants                       the owner's live grants, with read counts
//   POST   <base>/grants/revoke {grant_id, timestamp, signature}  by the grant's signer
//   POST   <base>/access {address, timestamp, signature}  live, released grants to the caller's address
//
// The server never holds an item key: the owner's wrap is under the owner's own
// key (a split key) and each grant's wrap is sealed to the grantee's ML-KEM key.
// Every grant served is a logged read. Revoking stops the next read; what a
// grantee already opened it has seen.

const crypto = require("node:crypto");
const mldsa = require("./mldsaKey.cjs");

const GRANT_CONTRACT = "shyware-grant-v1";
const ITEM_CONTRACT = "shystore-item-v1";
const HEX16 = /^[0-9a-f]{32}$/;
const HEX32 = /^[0-9a-f]{64}$/;
const KEM_PUB = /^[0-9a-f]{2368}$/;
const IDENT = /^[a-z_][a-z0-9_]{0,62}$/;
const FRESH_S = 300;
const sha256 = (v) => crypto.createHash("sha256").update(v).digest();
const sha256Hex = (v) => crypto.createHash("sha256").update(v).digest("hex");

/** The bytes a grant's signature covers (clients/utilities/grants.js grantMessage). */
const grantMessage = (g) => sha256([GRANT_CONTRACT, g.grant_id, g.scope, g.item_id, g.grantee, g.purpose, String(g.issued_at), sha256Hex(g.wrap)].join("\0"));
const revokeMessage = (scope, grantId, ts) => sha256(`shyware-grant-revoke-v1\0${scope}\0${grantId}\0${ts}`);
const accessMessage = (scope, address, ts) => sha256(`shyware-grant-access-v1\0${scope}\0${address}\0${ts}`);
const answerMessage = (scope, itemId, sealed, ts) => sha256(`shyware-grant-answer-v1\0${scope}\0${itemId}\0${sha256Hex(sealed)}\0${ts}`);
/** What a directory key's owner key signs to publish it here. */
const directoryMessage = (scope, kemPub, ownerPub, ts) => sha256(`shyware-grant-directory-v1\0${scope}\0${kemPub}\0${ownerPub}\0${ts}`);
/** A key-directory address: sha256 of the ML-KEM-768 public key (raw bytes), hex. */
const addressOf = (kemPubHex) => sha256Hex(Buffer.from(kemPubHex, "hex"));

/** A sealed item's outer fields, or null. */
function itemOf(sealed) {
  try {
    const o = JSON.parse(Buffer.from(sealed, "base64").toString("utf8"));
    return o?.v === ITEM_CONTRACT && HEX32.test(o.item_id || "") && mldsa.PUB_HEX.test(o.signer || "") && typeof o.ct === "string" && typeof o.key === "string" ? o : null;
  } catch { return null; }
}

const fresh = (ts, now = Math.floor(Date.now() / 1000)) => Number.isSafeInteger(ts) && Math.abs(now - ts) <= FRESH_S;

class GrantError extends Error {
  constructor(status, message, code) { super(message); this.status = status; this.code = code; }
}
const refuse = (status, message, code) => { throw new GrantError(status, message, code); };

/** A grant's shape for `scope`, freshness and signature; throws GrantError. Returns the grant's own fields. */
function checkGrant(g, scope, now) {
  if (!g || g.v !== GRANT_CONTRACT || !HEX16.test(g.grant_id || "") || g.scope !== scope || !HEX32.test(g.item_id || "") || !HEX32.test(g.grantee || "")
    || typeof g.purpose !== "string" || g.purpose.length > 80 || !Number.isSafeInteger(g.issued_at) || typeof g.wrap !== "string" || g.wrap.length > 8192
    || !mldsa.PUB_HEX.test(g.signer || "") || typeof g.sig !== "string") refuse(400, "a grant is required", "invalid_grant");
  if (!fresh(g.issued_at, now)) refuse(400, "issued_at must be within 5 minutes", "stale");
  if (!mldsa.verify(g.signer, grantMessage(g), g.sig)) refuse(403, "the grant is not signed by its signer", "bad_signature");
  return { v: g.v, grant_id: g.grant_id, scope: g.scope, item_id: g.item_id, grantee: g.grantee, purpose: g.purpose, issued_at: g.issued_at,
    wrap: g.wrap, signer: g.signer, sig: g.sig };
}

/**
 * The store's tables (idempotent statements). kinds: a store whose accounts hold one item per
 * kind (Keybox's health records, one per FHIR resource type) keys items by (owner, kind).
 */
function grantStoreSchema(table, { kinds = false } = {}) {
  if (!IDENT.test(table || "")) throw new Error("grantStoreSchema: invalid table");
  return [
    `CREATE TABLE IF NOT EXISTS ${table}_keys (
      uid TEXT PRIMARY KEY, address TEXT NOT NULL UNIQUE, kem_pub TEXT NOT NULL, owner_pub TEXT NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
    kinds
      ? `CREATE TABLE IF NOT EXISTS ${table}_items (
      owner_uid TEXT NOT NULL, kind TEXT NOT NULL, item_id TEXT NOT NULL UNIQUE, signer TEXT NOT NULL, sealed TEXT NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      PRIMARY KEY (owner_uid, kind))`
      : `CREATE TABLE IF NOT EXISTS ${table}_items (
      owner_uid TEXT PRIMARY KEY, item_id TEXT NOT NULL UNIQUE, signer TEXT NOT NULL, sealed TEXT NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
    `CREATE TABLE IF NOT EXISTS ${table}_grants (
      grant_id TEXT PRIMARY KEY, item_id TEXT NOT NULL, owner_uid TEXT NOT NULL, grantee TEXT NOT NULL, grantee_uid TEXT NOT NULL, purpose TEXT NOT NULL,
      grant_json TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), revoked_at TIMESTAMPTZ)`,
    `CREATE INDEX IF NOT EXISTS ${table}_grants_item ON ${table}_grants (item_id)`,
    `CREATE INDEX IF NOT EXISTS ${table}_grants_grantee ON ${table}_grants (grantee)`,
    `CREATE INDEX IF NOT EXISTS ${table}_grants_owner ON ${table}_grants (owner_uid)`,
    `CREATE TABLE IF NOT EXISTS ${table}_reads (id TEXT PRIMARY KEY, grant_id TEXT NOT NULL, read_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
    // A config that vouches for item signers (vouchSigner) keeps the vouch beside the item, re-checked on every read.
    `ALTER TABLE ${table}_items ADD COLUMN IF NOT EXISTS vouch TEXT`,
  ];
}

/** An account's erasure as [sql, args] pairs (run them in the consumer's own transaction if it has one). */
function forgetQueries(table, uid) {
  if (!IDENT.test(table || "")) throw new Error("forgetQueries: invalid table");
  const u = String(uid);
  return [
    [`DELETE FROM ${table}_reads WHERE grant_id IN (SELECT grant_id FROM ${table}_grants WHERE owner_uid = $1)`, [u]],
    [`DELETE FROM ${table}_grants WHERE owner_uid = $1`, [u]],
    [`DELETE FROM ${table}_items WHERE owner_uid = $1`, [u]],
    [`UPDATE ${table}_grants SET revoked_at = now() WHERE grantee_uid = $1 AND revoked_at IS NULL`, [u]],
    [`DELETE FROM ${table}_keys WHERE uid = $1`, [u]],
  ];
}

const reply = (fn) => async (req, res) => {
  try { res.set?.("Cache-Control", "no-store"); res.json(await fn(req)); }
  catch (e) { res.status(e.status || 500).json({ error: e.status ? e.message : "server error", code: e.code }); if (!e.status) console.error(e); }
};
const parse = (v) => (typeof v === "string" ? JSON.parse(v) : v);

/**
 * @param {import("express").Express} app
 * @param {object} o
 * @param {object} o.db              a pg-style store ({query})
 * @param {string} o.table           table prefix (keys, items, grants, reads)
 * @param {string} o.scope           the grants' scope ("thumbprint/solicitations")
 * @param {string} o.base            route prefix ("/api/solicitations")
 * @param {(req) => Promise<string>} o.uidOf   the signed-in account (throw or return null to refuse)
 * @param {(uid) => Promise<boolean>} [o.mayPublishKey]  who may hold a directory address (default anyone signed in)
 * @param {(uid, req) => Promise<Array<{uid, label}>>} [o.granteesFor] the accounts an owner may grant to (default none);
 *                                  req is the GET <base>/keys request, so a config can name one account (?for=)
 * @param {(ownerUid, granteeUid) => Promise<boolean>} [o.mayGrantTo] whether a grant to that account is allowed
 *                                  (default: it is in granteesFor(ownerUid))
 * @param {(o: {uid, signer, vouch}) => Promise<boolean>} [o.vouchSigner] a config's own proof that an item's
 *                                  signer is the account's (e.g. the IDV enclave's statement); required on
 *                                  PUT <base>/item {sealed, vouch} and re-checked by liveGrant
 * @param {(o: {grant, ownerUid, granteeUid}) => Promise<boolean>} [o.released] whether a live grant is readable now (default yes)
 * @param {string[]} [o.kinds]     one item per account per kind (?kind= / body.kind on the item routes); default one item
 * @param {number} [o.maxSealed]     an item's size cap (default 64 KiB)
 * @param {() => number} [o.now]     seconds
 */
function mountGrantStore(app, { db, table, scope, base, uidOf, mayPublishKey = async () => true, granteesFor = async () => [],
  mayGrantTo = null, vouchSigner = null, released = async () => true, kinds = null, maxSealed = 65536, now = () => Math.floor(Date.now() / 1000) } = {}) {
  if (typeof db?.query !== "function" || !IDENT.test(table || "") || typeof scope !== "string" || !scope || typeof base !== "string" || typeof uidOf !== "function") {
    throw new Error("mountGrantStore: db, table, scope, base and uidOf are required");
  }
  const caller = async (req) => {
    const uid = await uidOf(req);
    if (!uid) refuse(401, "sign in first", "unauthenticated");
    return String(uid);
  };
  const keyRow = async (where, v) => (await db.query(`SELECT uid, address, kem_pub, owner_pub FROM ${table}_keys WHERE ${where} = $1`, [v])).rows[0] || null;
  if (kinds !== null && (!Array.isArray(kinds) || !kinds.length || kinds.some((k) => !/^[A-Za-z0-9_.-]{1,64}$/.test(k)))) throw new Error("mountGrantStore: kinds must be names");
  // The item a request is about: the account's only one, or (kinds) the one of ?kind= / body.kind.
  const kindOf = (req) => {
    if (!kinds) return null;
    const k = String(req.query?.kind ?? req.body?.kind ?? "");
    if (!kinds.includes(k)) refuse(400, `kind is one of ${kinds.join(", ")}`, "invalid_kind");
    return k;
  };
  const ITEM_COLS = `owner_uid, ${kinds ? "kind, " : ""}item_id, signer, sealed, vouch, updated_at`;
  const itemRow = async (uid, kind = null) => (await db.query(`SELECT ${ITEM_COLS} FROM ${table}_items WHERE owner_uid = $1${kinds ? " AND kind = $2" : ""}`,
    kinds ? [uid, kind] : [uid])).rows[0] || null;
  const itemById = async (uid, itemId) => (await db.query(`SELECT ${ITEM_COLS} FROM ${table}_items WHERE item_id = $1 AND owner_uid = $2`, [itemId, uid])).rows[0] || null;
  const allowed = async (ownerUid, granteeUid) => (mayGrantTo ? Boolean(await mayGrantTo(ownerUid, granteeUid))
    : (await granteesFor(ownerUid)).some((x) => String(x?.uid) === granteeUid));
  const vouched = async (uid, signer, vouch) => !vouchSigner || (typeof vouch === "string" && vouch.length <= 16384 && Boolean(await vouchSigner({ uid, signer, vouch })));
  const dropGrants = async (itemId) => {
    await db.query(`DELETE FROM ${table}_reads WHERE grant_id IN (SELECT grant_id FROM ${table}_grants WHERE item_id = $1)`, [itemId]);
    await db.query(`DELETE FROM ${table}_grants WHERE item_id = $1`, [itemId]);
  };

  app.post(`${base}/keys`, reply(async (req) => {
    const uid = await caller(req);
    if (!(await mayPublishKey(uid))) refuse(403, "this account can't hold a key here", "not_allowed");
    const b = req.body || {};
    if (!KEM_PUB.test(b.kem_pub || "") || !mldsa.PUB_HEX.test(b.owner_pub || "") || typeof b.signature !== "string") refuse(400, "kem_pub, owner_pub and a signature are required", "invalid_request");
    if (!fresh(b.timestamp, now())) refuse(400, "timestamp must be within 5 minutes", "stale");
    if (!mldsa.verify(b.owner_pub, directoryMessage(scope, b.kem_pub, b.owner_pub, b.timestamp), b.signature)) refuse(403, "not signed by that owner key", "bad_signature");
    const address = addressOf(b.kem_pub);
    const taken = await keyRow("address", address);
    if (taken && taken.uid !== uid) refuse(409, "that key belongs to another account", "address_taken");
    await db.query(`INSERT INTO ${table}_keys (uid, address, kem_pub, owner_pub, updated_at) VALUES ($1, $2, $3, $4, now())
      ON CONFLICT (uid) DO UPDATE SET address = excluded.address, kem_pub = excluded.kem_pub, owner_pub = excluded.owner_pub, updated_at = now()`, [uid, address, b.kem_pub, b.owner_pub]);
    return { ok: true, address };
  }));

  app.get(`${base}/keys`, reply(async (req) => {
    const uid = await caller(req);
    const out = [];
    for (const g of await granteesFor(uid, req)) {
      const k = g?.uid && g.uid !== uid ? await keyRow("uid", String(g.uid)) : null;
      if (k) out.push({ address: k.address, kem_pub: k.kem_pub, label: String(g.label || "").slice(0, 120) });
    }
    const mine = await keyRow("uid", uid);
    return { grantees: out, mine: mine ? { address: mine.address } : null };
  }));

  app.get(`${base}/item`, reply(async (req) => {
    const uid = await caller(req);
    const r = await itemRow(uid, kindOf(req));
    return { item: r ? { item_id: r.item_id, ...(kinds ? { kind: r.kind } : {}), sealed: r.sealed, updated_at: r.updated_at } : null };
  }));

  /** kinds: which kinds the caller holds an item of (no content). */
  if (kinds) app.get(`${base}/items`, reply(async (req) => {
    const uid = await caller(req);
    const { rows } = await db.query(`SELECT kind, item_id, updated_at FROM ${table}_items WHERE owner_uid = $1 ORDER BY kind`, [uid]);
    return { items: rows.map((r) => ({ kind: r.kind, item_id: r.item_id, updated_at: r.updated_at })) };
  }));

  app.put(`${base}/item`, reply(async (req) => {
    const uid = await caller(req);
    const sealed = req.body?.sealed;
    if (typeof sealed !== "string" || sealed.length > maxSealed) refuse(400, `a sealed item up to ${maxSealed} bytes is required`, "invalid_item");
    const it = itemOf(sealed);
    if (!it) refuse(400, "not a sealed item", "invalid_item");
    const kind = kindOf(req);
    const was = await itemRow(uid, kind);
    if (was && was.item_id === it.item_id && was.signer !== it.signer) refuse(403, "only the item's signer replaces it", "not_owner");
    const taken = (await db.query(`SELECT owner_uid FROM ${table}_items WHERE item_id = $1`, [it.item_id])).rows[0];
    if (taken && taken.owner_uid !== uid) refuse(409, "that item id is taken", "item_taken");
    const vouch = vouchSigner ? req.body?.vouch : null;
    if (!(await vouched(uid, it.signer, vouch))) refuse(403, "the item's signer isn't vouched for this account", "vouch_required");
    if (was && was.item_id !== it.item_id) await dropGrants(was.item_id);
    if (kinds) {
      await db.query(`INSERT INTO ${table}_items (owner_uid, kind, item_id, signer, sealed, vouch, updated_at) VALUES ($1, $2, $3, $4, $5, $6, now())
        ON CONFLICT (owner_uid, kind) DO UPDATE SET item_id = excluded.item_id, signer = excluded.signer, sealed = excluded.sealed, vouch = excluded.vouch, updated_at = now()`,
        [uid, kind, it.item_id, it.signer, sealed, vouch]);
    } else {
      await db.query(`INSERT INTO ${table}_items (owner_uid, item_id, signer, sealed, vouch, updated_at) VALUES ($1, $2, $3, $4, $5, now())
        ON CONFLICT (owner_uid) DO UPDATE SET item_id = excluded.item_id, signer = excluded.signer, sealed = excluded.sealed, vouch = excluded.vouch, updated_at = now()`,
        [uid, it.item_id, it.signer, sealed, vouch]);
    }
    return { ok: true, item_id: it.item_id, ...(kinds ? { kind } : {}), grants_ended: Boolean(was && was.item_id !== it.item_id) };
  }));

  app.delete(`${base}/item`, reply(async (req) => {
    const uid = await caller(req);
    const kind = kindOf(req);
    const was = await itemRow(uid, kind);
    if (was) await dropGrants(was.item_id);
    await db.query(`DELETE FROM ${table}_items WHERE owner_uid = $1${kinds ? " AND kind = $2" : ""}`, kinds ? [uid, kind] : [uid]);
    return { ok: true, erased: Boolean(was) };
  }));

  app.post(`${base}/grants`, reply(async (req) => {
    const uid = await caller(req);
    const g = checkGrant(req.body?.grant, scope, now());
    const it = kinds ? await itemById(uid, g.item_id) : await itemRow(uid);
    if (!it || it.item_id !== g.item_id || it.signer !== g.signer) refuse(403, "only the item's owner grants it", "not_owner");
    const grantee = await keyRow("address", g.grantee);
    if (!grantee) refuse(404, "no key here has that address", "no_grantee");
    if (grantee.uid === uid || !(await allowed(uid, grantee.uid))) refuse(403, "this item can't be granted to that account", "grantee_refused");
    const have = await db.query(`SELECT grant_id FROM ${table}_grants WHERE item_id = $1 AND grantee = $2 AND revoked_at IS NULL`, [g.item_id, g.grantee]);
    if (have.rows[0]) return { ok: true, grant_id: have.rows[0].grant_id, already: true };
    await db.query(`INSERT INTO ${table}_grants (grant_id, item_id, owner_uid, grantee, grantee_uid, purpose, grant_json, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, now())`,
      [g.grant_id, g.item_id, uid, g.grantee, grantee.uid, g.purpose, JSON.stringify(g)]);
    return { ok: true, grant_id: g.grant_id };
  }));

  app.get(`${base}/grants`, reply(async (req) => {
    const uid = await caller(req);
    const { rows } = await db.query(`SELECT g.grant_id, g.grantee, g.grantee_uid, g.purpose, g.created_at, (SELECT count(*) FROM ${table}_reads r WHERE r.grant_id = g.grant_id) AS reads${
      kinds ? `, (SELECT i.kind FROM ${table}_items i WHERE i.item_id = g.item_id) AS kind` : ""}
      FROM ${table}_grants g WHERE g.owner_uid = $1 AND g.revoked_at IS NULL ORDER BY g.created_at`, [uid]);
    const labels = new Map((await granteesFor(uid)).map((x) => [String(x?.uid), String(x?.label || "")]));
    return { grants: rows.map((r) => ({ grant_id: r.grant_id, grantee: r.grantee, label: labels.get(r.grantee_uid) || "", purpose: r.purpose,
      ...(kinds ? { kind: r.kind } : {}), created_at: r.created_at, reads: Number(r.reads) || 0 })) };
  }));

  app.post(`${base}/grants/revoke`, reply(async (req) => {
    const uid = await caller(req);
    const b = req.body || {};
    if (!HEX16.test(b.grant_id || "") || !fresh(b.timestamp, now())) refuse(400, "grant_id and a fresh timestamp are required", "invalid_request");
    const { rows } = await db.query(`SELECT grant_json, owner_uid FROM ${table}_grants WHERE grant_id = $1 AND revoked_at IS NULL`, [b.grant_id]);
    if (!rows[0] || rows[0].owner_uid !== uid) refuse(404, "no live grant of yours by that id", "no_grant");
    const g = parse(rows[0].grant_json);
    if (!mldsa.verify(g.signer, revokeMessage(scope, b.grant_id, b.timestamp), b.signature)) refuse(403, "only the grant's signer revokes it", "bad_signature");
    await db.query(`UPDATE ${table}_grants SET revoked_at = now() WHERE grant_id = $1`, [b.grant_id]);
    return { ok: true, revoked: b.grant_id };
  }));

  app.post(`${base}/access`, reply(async (req) => {
    const uid = await caller(req);
    const b = req.body || {};
    if (!HEX32.test(b.address || "") || !fresh(b.timestamp, now())) refuse(400, "address and a fresh timestamp are required", "invalid_request");
    const mine = await keyRow("uid", uid);
    if (!mine || mine.address !== b.address) refuse(403, "that is not this account's address", "not_yours");
    if (!mldsa.verify(mine.owner_pub, accessMessage(scope, b.address, b.timestamp), b.signature)) refuse(403, "not signed by this address's key", "bad_signature");
    const { rows } = await db.query(`SELECT g.grant_id, g.owner_uid, g.grant_json, i.sealed, i.item_id${kinds ? ", i.kind" : ""} FROM ${table}_grants g JOIN ${table}_items i ON i.item_id = g.item_id
      WHERE g.grantee = $1 AND g.revoked_at IS NULL ORDER BY g.created_at`, [b.address]);
    const items = [];
    let held = 0;
    for (const r of rows) {
      const grant = parse(r.grant_json);
      if (!(await released({ grant, ownerUid: r.owner_uid, granteeUid: uid }))) { held += 1; continue; }
      await db.query(`INSERT INTO ${table}_reads (id, grant_id, read_at) VALUES ($1, $2, now())`, [crypto.randomUUID(), r.grant_id]);
      items.push({ grant, sealed: r.sealed, ...(kinds ? { kind: r.kind } : {}) });
    }
    return { items, held };
  }));

  /**
   * The owner's live grant to an account (any address it held), checked again here -- the grant's
   * signature by the current item's signer, and that signer's vouch -- and logged as a read
   * (log: false to only look); null when there is none. A gate for data the consumer serves itself.
   */
  async function liveGrant(ownerUid, granteeUid, { log = true } = {}) {
    if (!ownerUid || !granteeUid || String(ownerUid) === String(granteeUid)) return null;
    const { rows } = await db.query(`SELECT g.grant_id, g.grant_json, i.signer, i.vouch FROM ${table}_grants g JOIN ${table}_items i ON i.item_id = g.item_id
      WHERE g.owner_uid = $1 AND g.grantee_uid = $2 AND i.owner_uid = $1 AND g.revoked_at IS NULL ORDER BY g.created_at DESC`, [String(ownerUid), String(granteeUid)]);
    for (const r of rows) {
      const g = parse(r.grant_json);
      if (g?.signer !== r.signer || g.scope !== scope || !mldsa.verify(g.signer, grantMessage(g), g.sig)) continue;
      if (!(await vouched(String(ownerUid), r.signer, r.vouch))) continue;
      if (log) await db.query(`INSERT INTO ${table}_reads (id, grant_id, read_at) VALUES ($1, $2, now())`, [crypto.randomUUID(), r.grant_id]);
      return g;
    }
    return null;
  }

  /** Creates the store's tables (idempotent). */
  async function init() { for (const q of grantStoreSchema(table, { kinds: Boolean(kinds) })) await db.query(q); }

  /** An account's erasure: its item (with grants and reads), grants made to it, and its directory key. */
  async function forget(uid) { for (const [q, args] of forgetQueries(table, uid)) await db.query(q, args); }

  return { init, forget, liveGrant, scope };
}

module.exports = { GRANT_CONTRACT, ITEM_CONTRACT, grantMessage, revokeMessage, accessMessage, answerMessage, directoryMessage, addressOf, itemOf, checkGrant,
  mountGrantStore, grantStoreSchema, forgetQueries, GrantError };
