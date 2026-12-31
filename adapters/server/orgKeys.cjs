"use strict";

// orgKeys.cjs -- an org's own recipient key, held by its members, never by the platform.
//
// An org (orgRoles) that receives sealed items -- an Informant desk, a Vau
// lender, a Yard seller -- has one recipient key per version: a 32-byte seed D
// made on a member's device. Its directory keys are recipientKeys(D) (ML-KEM-768
// + ML-DSA-65, clients/utilities/sealedVaultClient.js), so its address is
// sha256(kem_pub) like every other grantee. D reaches each member only as a
// wrap sealed to that member's own ML-KEM key (the member's personal key comes
// from their own owner key: split key, plus their passkey where the app has
// one), signed by the org key it wraps. The server keeps public keys and wraps,
// both useless without a member's own key.
//
//   POST <prefix>/:orgId/member-key {kem_pub, owner_pub, timestamp, signature}  a member's personal key
//   GET  <prefix>/:orgId/keys             member: versions, my wraps, members still waiting for a wrap, rekey_due
//   POST <prefix>/:orgId/keys {version, kem_pub, owner_pub, timestamp, signature, wraps[]}  a new version (manage_org_key)
//   POST <prefix>/:orgId/keys/wraps {version, wraps[]}  any member holding D wraps it for a waiting member
//   GET  <prefix>/:orgId/address          public: the current version's {version, address, kem_pub}
//
// A wrap is {member_id, wrap, sig}: wrap = base64(JSON(sealMail(member KEM key,
// "<scope>/org-key/<version>", {text: D}))), sig = ML-DSA-65 by the version's
// owner key over wrapMessage (so only a holder of D can add one). Removing a
// member drops their wraps; the next member who opens the keys with
// manage_org_key rekeys (a new version wrapped to the remaining members). Old
// versions stay readable to the members who held them, so old items still open.
//
// The platform can't read what is sealed to an org: it holds no member's key.
// When the consumer operator is itself the org (its own staff are the
// members), it reads its own items, by design: that is a disclosure the
// manifest makes (recipients[].operator_is_recipient), not a defect.

const crypto = require("node:crypto");
const mldsa = require("./mldsaKey.cjs");
const { memberRef } = require("./orgRoles.cjs");

const KEM_PUB = /^[0-9a-f]{2368}$/;
const IDENT = /^[a-z_][a-z0-9_]{0,62}$/;
const FRESH_S = 300;
const sha256 = (v) => crypto.createHash("sha256").update(v).digest();
const sha256Hex = (v) => crypto.createHash("sha256").update(v).digest("hex");
const addressOf = (kemPubHex) => sha256Hex(Buffer.from(kemPubHex, "hex"));

/** The org key's scope (wrap and directory messages): "<tenant>/orgs/<orgId>". */
const orgScope = (tenant, orgId) => `${tenant}/orgs/${orgId}`;
/** What a version's owner key signs to publish the version. */
const versionMessage = (scope, version, kemPub, ownerPub, ts) => sha256(`shyware-org-key-version-v1\0${scope}\0${version}\0${kemPub}\0${ownerPub}\0${ts}`);
/** What a version's owner key signs over one member's wrap. */
const wrapMessage = (scope, version, memberAddress, wrap) => sha256(`shyware-org-key-wrap-v1\0${scope}\0${version}\0${memberAddress}\0${sha256Hex(wrap)}`);
/** What a member's personal owner key signs to publish its personal key. */
const memberKeyMessage = (scope, memberId, kemPub, ownerPub, ts) => sha256(`shyware-org-member-key-v1\0${scope}\0${memberId}\0${kemPub}\0${ownerPub}\0${ts}`);

class OrgKeyError extends Error {
  constructor(status, message, code) { super(message); this.status = status; this.code = code; }
}
const refuse = (status, message, code) => { throw new OrgKeyError(status, message, code); };
const fresh = (ts) => Number.isSafeInteger(ts) && Math.abs(Math.floor(Date.now() / 1000) - ts) <= FRESH_S;

function orgKeysSchema(table = "shy_org_key") {
  if (!IDENT.test(table)) throw new Error("orgKeysSchema: plain identifier only");
  return `
    CREATE TABLE IF NOT EXISTS ${table}_versions (
      tenant TEXT NOT NULL, org_id TEXT NOT NULL, version INT8 NOT NULL,
      kem_pub TEXT NOT NULL, owner_pub TEXT NOT NULL, address TEXT NOT NULL,
      created_at INT8 NOT NULL, PRIMARY KEY (tenant, org_id, version));
    CREATE TABLE IF NOT EXISTS ${table}_members (
      tenant TEXT NOT NULL, org_id TEXT NOT NULL, member_id TEXT NOT NULL,
      kem_pub TEXT NOT NULL, owner_pub TEXT NOT NULL, address TEXT NOT NULL,
      PRIMARY KEY (tenant, org_id, member_id));
    CREATE TABLE IF NOT EXISTS ${table}_wraps (
      tenant TEXT NOT NULL, org_id TEXT NOT NULL, version INT8 NOT NULL, member_id TEXT NOT NULL,
      member_address TEXT NOT NULL, wrap TEXT NOT NULL, sig TEXT NOT NULL,
      PRIMARY KEY (tenant, org_id, version, member_id));`;
}

/**
 * @param {object} o
 * @param {object} o.db       pg-style store
 * @param {string} o.tenant
 * @param {object} o.orgs     createOrgRoles(...)
 * @param {string} [o.table]  default "shy_org_key"
 * @param {string} [o.manage] the preset action that may make a version (default "manage_org_key")
 * @param {string} [o.hold]   the preset action whose roles receive the key (default "read_sealed")
 */
function createOrgKeys({ db, tenant, orgs, table = "shy_org_key", manage = "manage_org_key", hold = "read_sealed" }) {
  if (!IDENT.test(table)) throw new Error("createOrgKeys: plain identifier only");
  const T = { v: `${table}_versions`, m: `${table}_members`, w: `${table}_wraps` };
  let ready = null;
  const ensure = () => (ready ||= (async () => { for (const s of orgKeysSchema(table).split(";").map((x) => x.trim()).filter(Boolean)) await db.query(s); })());

  async function current(orgId) {
    await ensure();
    const { rows } = await db.query(`SELECT version, kem_pub, owner_pub, address FROM ${T.v} WHERE tenant = $1 AND org_id = $2 ORDER BY version DESC LIMIT 1`, [tenant, orgId]);
    return rows[0] ? { ...rows[0], version: Number(rows[0].version) } : null;
  }
  /** The org's members whose role holds the key: [{member_id, uid}] */
  async function holders(orgId, preset) {
    const roles = new Set(preset.actions[hold] || []);
    const view = await orgs.getOrgAsSystem(orgId);
    return view.members.filter((m) => roles.has(m.role));
  }
  async function checkWraps(orgId, scope, version, ownerPub, wraps, allowed) {
    const memberKeys = new Map((await db.query(`SELECT member_id, address FROM ${T.m} WHERE tenant = $1 AND org_id = $2`, [tenant, orgId])).rows.map((r) => [r.member_id, r.address]));
    const out = [];
    for (const w of Array.isArray(wraps) ? wraps : []) {
      const addr = memberKeys.get(w?.member_id);
      if (!addr || !allowed.has(w.member_id)) refuse(400, "a wrap names someone who doesn't hold this org's key", "bad_wrap");
      if (typeof w.wrap !== "string" || w.wrap.length > 8192 || !mldsa.verify(ownerPub, wrapMessage(scope, version, addr, w.wrap), w.sig)) refuse(403, "a wrap isn't signed by this version's key", "bad_wrap");
      out.push({ ...w, address: addr });
    }
    return out;
  }
  async function putWraps(orgId, version, wraps) {
    for (const w of wraps) {
      await db.query(`INSERT INTO ${T.w} (tenant, org_id, version, member_id, member_address, wrap, sig) VALUES ($1,$2,$3,$4,$5,$6,$7)
        ON CONFLICT (tenant, org_id, version, member_id) DO UPDATE SET member_address = excluded.member_address, wrap = excluded.wrap, sig = excluded.sig`,
      [tenant, orgId, version, w.member_id, w.address, w.wrap, w.sig]);
    }
  }

  return {
    scope: (orgId) => orgScope(tenant, orgId),
    /** A member publishes the personal key its wraps are sealed to. */
    async registerMemberKey(uid, orgId, { kem_pub, owner_pub, timestamp, signature } = {}) {
      await orgs.org(orgId);
      if (!(await orgs.membership(uid, orgId))) refuse(403, "You aren't a member of this organization", "not_member");
      const id = memberRef(tenant, orgId, uid);
      if (!KEM_PUB.test(kem_pub || "") || !mldsa.PUB_HEX.test(owner_pub || "") || !fresh(timestamp)) refuse(400, "kem_pub, owner_pub and a fresh timestamp are required", "invalid_key");
      if (!mldsa.verify(owner_pub, memberKeyMessage(orgScope(tenant, orgId), id, kem_pub, owner_pub, timestamp), signature)) refuse(403, "not signed by that key", "bad_signature");
      await ensure();
      const address = addressOf(kem_pub);
      const was = (await db.query(`SELECT address FROM ${T.m} WHERE tenant = $1 AND org_id = $2 AND member_id = $3`, [tenant, orgId, id])).rows[0];
      await db.query(`INSERT INTO ${T.m} (tenant, org_id, member_id, kem_pub, owner_pub, address) VALUES ($1,$2,$3,$4,$5,$6)
        ON CONFLICT (tenant, org_id, member_id) DO UPDATE SET kem_pub = excluded.kem_pub, owner_pub = excluded.owner_pub, address = excluded.address`,
      [tenant, orgId, id, kem_pub, owner_pub, address]);
      // A new personal key makes the old wraps unopenable for this member: drop them so another member re-wraps.
      if (was && was.address !== address) await db.query(`DELETE FROM ${T.w} WHERE tenant = $1 AND org_id = $2 AND member_id = $3`, [tenant, orgId, id]);
      return { member_id: id, address };
    },
    /** What a member sees: every version, its own wraps, who waits for a wrap, and whether a rekey is due. */
    async keysFor(uid, orgId) {
      const m = await orgs.membership(uid, orgId);
      if (!m) refuse(403, "You aren't a member of this organization", "not_member");
      const o = await orgs.org(orgId);
      const preset = orgs.presetOf(o.preset);
      const id = memberRef(tenant, orgId, uid);
      await ensure();
      const versions = (await db.query(`SELECT version, kem_pub, owner_pub, address, created_at FROM ${T.v} WHERE tenant = $1 AND org_id = $2 ORDER BY version`, [tenant, orgId])).rows
        .map((r) => ({ ...r, version: Number(r.version), created_at: Number(r.created_at) }));
      const mine = (await db.query(`SELECT version, wrap, sig FROM ${T.w} WHERE tenant = $1 AND org_id = $2 AND member_id = $3 ORDER BY version`, [tenant, orgId, id])).rows
        .map((r) => ({ ...r, version: Number(r.version) }));
      const cur = versions[versions.length - 1] || null;
      const keyHolders = await holders(orgId, preset);
      const holderIds = new Set(keyHolders.map((h) => h.member_id));
      const memberKeys = (await db.query(`SELECT member_id, kem_pub, address FROM ${T.m} WHERE tenant = $1 AND org_id = $2`, [tenant, orgId])).rows;
      const wrapped = cur ? new Set((await db.query(`SELECT member_id FROM ${T.w} WHERE tenant = $1 AND org_id = $2 AND version = $3`, [tenant, orgId, cur.version])).rows.map((r) => r.member_id)) : new Set();
      // A wrap held by someone who no longer holds the key: they could still open items sealed to this version.
      const rekeyDue = Boolean(cur) && [...wrapped].some((w) => !holderIds.has(w));
      const holdersWithKeys = memberKeys.filter((k) => holderIds.has(k.member_id)).map((k) => ({ member_id: k.member_id, kem_pub: k.kem_pub, address: k.address }));
      const waiting = memberKeys.filter((k) => holderIds.has(k.member_id) && !wrapped.has(k.member_id)).map((k) => ({ member_id: k.member_id, kem_pub: k.kem_pub, address: k.address }));
      return { org_id: orgId, scope: orgScope(tenant, orgId), you: id, your_address: memberKeys.find((k) => k.member_id === id)?.address || null, holds: holderIds.has(id), can_manage: (preset.actions[manage] || []).includes(m.role),
        versions, wraps: mine, waiting, holders_with_keys: holdersWithKeys, rekey_due: rekeyDue };
    },
    /** A new version: the first one, or a rekey after someone lost the key. */
    async publishVersion(uid, orgId, { version, kem_pub, owner_pub, timestamp, signature, wraps } = {}) {
      const { preset } = await orgs.authorize(uid, orgId, manage);
      const scope = orgScope(tenant, orgId);
      const cur = await current(orgId);
      if (version !== (cur ? cur.version + 1 : 1)) refuse(409, "another member published a version first; reload the keys", "version_conflict");
      if (!KEM_PUB.test(kem_pub || "") || !mldsa.PUB_HEX.test(owner_pub || "") || !fresh(timestamp)) refuse(400, "kem_pub, owner_pub and a fresh timestamp are required", "invalid_key");
      if (!mldsa.verify(owner_pub, versionMessage(scope, version, kem_pub, owner_pub, timestamp), signature)) refuse(403, "the version isn't signed by its own key", "bad_signature");
      const allowed = new Set((await holders(orgId, preset)).map((h) => h.member_id));
      const checked = await checkWraps(orgId, scope, version, owner_pub, wraps, allowed);
      if (!checked.some((w) => w.member_id === memberRef(tenant, orgId, uid))) refuse(400, "wrap the key for yourself too", "bad_wrap");
      await db.query(`INSERT INTO ${T.v} (tenant, org_id, version, kem_pub, owner_pub, address, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
        [tenant, orgId, version, kem_pub, owner_pub, addressOf(kem_pub), Math.floor(Date.now() / 1000)]);
      await putWraps(orgId, version, checked);
      // Whoever doesn't hold the key any more loses every wrap (old versions included).
      const { rows } = await db.query(`SELECT DISTINCT member_id FROM ${T.w} WHERE tenant = $1 AND org_id = $2`, [tenant, orgId]);
      for (const r of rows) if (!allowed.has(r.member_id)) await db.query(`DELETE FROM ${T.w} WHERE tenant = $1 AND org_id = $2 AND member_id = $3`, [tenant, orgId, r.member_id]);
      return { version, address: addressOf(kem_pub), wrapped: checked.length };
    },
    /** A member holding a version wraps it for members who wait. */
    async addWraps(uid, orgId, { version, wraps } = {}) {
      const m = await orgs.membership(uid, orgId);
      if (!m) refuse(403, "You aren't a member of this organization", "not_member");
      const o = await orgs.org(orgId);
      await ensure();
      const v = (await db.query(`SELECT owner_pub FROM ${T.v} WHERE tenant = $1 AND org_id = $2 AND version = $3`, [tenant, orgId, version])).rows[0];
      if (!v) refuse(404, "no such key version", "no_version");
      const allowed = new Set((await holders(orgId, orgs.presetOf(o.preset))).map((h) => h.member_id));
      const checked = await checkWraps(orgId, orgScope(tenant, orgId), version, v.owner_pub, wraps, allowed);
      await putWraps(orgId, version, checked);
      return { version, wrapped: checked.length };
    },
    /** Public: where to seal for this org now. */
    async address(orgId) {
      await orgs.org(orgId);
      const cur = await current(orgId);
      if (!cur) refuse(404, "this organization has no recipient key yet", "no_org_key");
      return { org_id: orgId, version: cur.version, address: cur.address, kem_pub: cur.kem_pub };
    },
    /** Drops an account's wraps and personal keys in every org (erasure). */
    async forget(uid, orgIds) {
      await ensure();
      for (const orgId of orgIds) {
        const id = memberRef(tenant, orgId, uid);
        await db.query(`DELETE FROM ${T.w} WHERE tenant = $1 AND org_id = $2 AND member_id = $3`, [tenant, orgId, id]);
        await db.query(`DELETE FROM ${T.m} WHERE tenant = $1 AND org_id = $2 AND member_id = $3`, [tenant, orgId, id]);
      }
    },
  };
}

function mountOrgKeyRoutes(app, { orgKeys, uidOf, prefix = "/api/orgs", middleware = [] } = {}) {
  const handle = (fn) => async (req, res) => {
    try { res.json(await fn(req, uidOf(req))); }
    catch (e) { res.status(e.status || 500).json({ error: e.status ? e.message : "server error", code: e.code }); if (!e.status) console.error(e); }
  };
  const b = (req) => req.body || {};
  app.get(`${prefix}/:orgId/address`, handle((req) => orgKeys.address(req.params.orgId)));
  app.post(`${prefix}/:orgId/member-key`, ...middleware, handle((req, uid) => orgKeys.registerMemberKey(uid, req.params.orgId, b(req))));
  app.get(`${prefix}/:orgId/keys`, ...middleware, handle((req, uid) => orgKeys.keysFor(uid, req.params.orgId)));
  app.post(`${prefix}/:orgId/keys`, ...middleware, handle((req, uid) => orgKeys.publishVersion(uid, req.params.orgId, b(req))));
  app.post(`${prefix}/:orgId/keys/wraps`, ...middleware, handle((req, uid) => orgKeys.addWraps(uid, req.params.orgId, b(req))));
}

module.exports = { orgScope, versionMessage, wrapMessage, memberKeyMessage, addressOf, orgKeysSchema, createOrgKeys, mountOrgKeyRoutes, OrgKeyError };
