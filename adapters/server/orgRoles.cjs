"use strict";

// orgRoles.cjs -- organizations inside a tenant, made by its own users.
//
// Any signed-in member of the consumer creates an organization and is its
// author. The author and admins invite people (a one-time link token), set
// each member's role and, on presets that weigh votes, their weight. There is
// always exactly one author: the author can hand authorship to an admin, and
// can't leave or be removed until they have.
//
// Every organization names a contract preset (PRESETS below, or the
// consumer's own) that fixes its roles beyond author/admin/member, which role
// may take which action, and what a member's grant carries. The operator never
// enrolls anyone and never appears in these tables.
//
// Members are keyed by the consumer's auth uid (e.g. a Cognito sub). These
// tables never hold an identity_hash or a ledger submission id: who someone is
// on the ledger is the enclave's to attest (tenantGovernance.cjs grants), so
// nothing here joins an account to a ballot.
//
// db: anything with query(text, params) -> { rows } (a pg Pool on Postgres or
// CockroachDB). Tables are created on first use.

const crypto = require("node:crypto");

const BASE_ROLES = ["author", "admin", "member"];

/**
 * Contract presets: data, no UI. actions map an action to the roles that may
 * take it. weighted: a vote carries the member's admin-set weight.
 * grant: which member fields a grant carries to the enclave.
 */
const PRESETS = Object.freeze({
  // Shareholder-style governance (bigglom): proposals, weighted votes.
  shares: Object.freeze({
    contract: "shyshares-v1",
    roles: BASE_ROLES,
    weighted: true,
    grant: ["role", "weight"],
    actions: Object.freeze({
      propose: ["author", "admin"],
      vote: ["author", "admin", "member"],
      invite: ["author", "admin"],
      set_weight: ["author", "admin"],
      set_role: ["author", "admin"],
      remove: ["author", "admin"],
      view_members: ["author", "admin", "member"],
      list: ["author", "admin"],
    }),
  }),
  // Revenue-based financing (vau-money, shycontracts-v1). A grant carries the
  // role only, never an amount: amounts are the wire core's, not a ballot's.
  rbf: Object.freeze({
    contract: "shycontracts-v1",
    roles: [...BASE_ROLES, "lender", "borrower", "remittance_approver"],
    weighted: false,
    grant: ["role"],
    actions: Object.freeze({
      propose: ["author", "admin"],
      vote: ["lender"],
      approve_remittance: ["remittance_approver"],
      confirm_goal: ["lender"],
      // Org recipients (orgKeys + sealedProgram recipient "org"): the lender opens its contracts,
      // reads the sealed commitments made to it and acts on them; the platform reads none of it.
      open_item: ["author", "admin", "lender"],
      read_sealed: ["author", "admin", "lender", "remittance_approver"],
      act: ["author", "admin", "lender", "remittance_approver"],
      manage_org_key: ["author", "admin"],
      invite: ["author", "admin"],
      set_role: ["author", "admin"],
      remove: ["author", "admin"],
      view_members: ["author", "admin", "lender", "borrower", "remittance_approver"],
      list: ["author", "admin"],
    }),
  }),
  // A report desk (informant-stream, shystore-v1): staff open the org's inbox
  // and answer. Reporters are never members; they reach the org by its public
  // listing or link, so nothing here names who reported.
  desk: Object.freeze({
    contract: "shystore-v1",
    roles: [...BASE_ROLES, "desk"],
    weighted: false,
    grant: ["role"],
    actions: Object.freeze({
      open_inbox: ["author", "admin", "desk"],
      reply: ["author", "admin", "desk"],
      manage_desk_key: ["author", "admin"],
      read_sealed: ["author", "admin", "desk"],
      manage_org_key: ["author", "admin"],
      invite: ["author", "admin"],
      set_role: ["author", "admin"],
      remove: ["author", "admin"],
      view_members: ["author", "admin", "desk"],
      list: ["author", "admin"],
    }),
  }),
  // A seller on a private lot market (shylots-yard, shylots-v1): the seller opens its lots,
  // reads the sealed bids on them and awards by the lot's fixed rule. Bidders are never members.
  lots: Object.freeze({
    contract: "shylots-v1",
    roles: [...BASE_ROLES, "seller"],
    weighted: false,
    grant: ["role"],
    actions: Object.freeze({
      open_item: ["author", "admin", "seller"],
      read_sealed: ["author", "admin", "seller"],
      act: ["author", "admin", "seller"],
      manage_org_key: ["author", "admin"],
      invite: ["author", "admin"],
      set_role: ["author", "admin"],
      remove: ["author", "admin"],
      view_members: ["author", "admin", "seller"],
      list: ["author", "admin"],
    }),
  }),
});

const ORG_ID = /^[a-z0-9]{8,32}$/;
const UID = /^[\w:@.|-]{1,128}$/;
const MAX_WEIGHT = 1_000_000;
const INVITE_TTL_S = 7 * 24 * 3600;
const MAX_DESCRIPTION = 280;

class OrgError extends Error {
  constructor(status, message, code) {
    super(message);
    this.status = status;
    this.code = code;
  }
}
const refuse = (status, message, code) => { throw new OrgError(status, message, code); };

// Other members see an opaque per-org reference, never the auth uid.
const memberRef = (tenant, orgId, uid) => crypto.createHash("sha256").update(`shyware-org-member:${tenant}:${orgId}:${uid}`).digest("hex").slice(0, 24);

const tokenHash = (token) => crypto.createHash("sha256").update("shyware-org-invite:" + token).digest("hex");
const cleanName = (v, max = 80) => String(v ?? "").replace(/[\u0000-\u001f\u007f]/g, "").trim().slice(0, max);

/**
 * @param {object} o
 * @param {{query: function}} o.db
 * @param {string} o.tenant              the consumer's tenant id
 * @param {object} [o.presets]           presets by name (default PRESETS)
 * @param {string} [o.defaultPreset]     preset for createOrg without one
 * @param {string} [o.table]             table prefix, default "shy_org"
 * @param {function} [o.now]             () => unix seconds
 */
function createOrgRoles({ db, tenant, presets = PRESETS, defaultPreset, table = "shy_org", now = () => Math.floor(Date.now() / 1000) } = {}) {
  if (typeof db?.query !== "function") throw new Error("createOrgRoles: db with query(text, params) is required");
  if (!/^[a-z0-9][a-z0-9_-]{0,62}$/.test(tenant || "")) throw new Error("createOrgRoles: tenant is required");
  if (!/^[a-z_]{1,32}$/.test(table)) throw new Error("createOrgRoles: invalid table prefix");
  const fallback = defaultPreset || Object.keys(presets)[0];
  const T = { orgs: `${table}s`, members: `${table}_members`, invites: `${table}_invites`, listings: `${table}_listings` };

  let ready;
  const ensure = () => (ready ||= (async () => {
    await db.query(`CREATE TABLE IF NOT EXISTS ${T.orgs} (
      tenant TEXT NOT NULL, org_id TEXT NOT NULL, name TEXT NOT NULL, preset TEXT NOT NULL,
      created_at INT8 NOT NULL, PRIMARY KEY (tenant, org_id))`);
    await db.query(`CREATE TABLE IF NOT EXISTS ${T.members} (
      tenant TEXT NOT NULL, org_id TEXT NOT NULL, uid TEXT NOT NULL, role TEXT NOT NULL,
      weight INT8 NOT NULL DEFAULT 1, display_name TEXT NOT NULL DEFAULT '', joined_at INT8 NOT NULL,
      PRIMARY KEY (tenant, org_id, uid))`);
    await db.query(`CREATE TABLE IF NOT EXISTS ${T.invites} (
      tenant TEXT NOT NULL, token_hash TEXT NOT NULL, org_id TEXT NOT NULL, role TEXT NOT NULL,
      weight INT8 NOT NULL DEFAULT 1, created_by TEXT NOT NULL, expires_at INT8 NOT NULL,
      used_by TEXT, PRIMARY KEY (tenant, token_hash))`);
    // Public face of an org, in its own table so older org tables need no change.
    await db.query(`CREATE TABLE IF NOT EXISTS ${T.listings} (
      tenant TEXT NOT NULL, org_id TEXT NOT NULL, listed INT8 NOT NULL DEFAULT 0,
      description TEXT NOT NULL DEFAULT '', updated_at INT8 NOT NULL, PRIMARY KEY (tenant, org_id))`);
  })().catch((e) => { ready = undefined; throw e; }));

  const presetOf = (name) => presets[name] || refuse(500, `unknown contract preset ${name}`, "unknown_preset");

  async function org(orgId) {
    if (!ORG_ID.test(orgId || "")) refuse(404, "No such organization", "no_org");
    await ensure();
    const { rows } = await db.query(`SELECT org_id, name, preset, created_at FROM ${T.orgs} WHERE tenant = $1 AND org_id = $2`, [tenant, orgId]);
    return rows[0] || refuse(404, "No such organization", "no_org");
  }

  async function membership(uid, orgId) {
    if (!UID.test(uid || "")) refuse(401, "Sign in first", "unauthenticated");
    await ensure();
    const { rows } = await db.query(`SELECT uid, role, weight, display_name, joined_at FROM ${T.members} WHERE tenant = $1 AND org_id = $2 AND uid = $3`, [tenant, orgId, uid]);
    return rows[0] ? { ...rows[0], weight: Number(rows[0].weight) } : null;
  }

  // The uid behind a member reference, among this org's members.
  async function resolve(orgId, ref) {
    if (!/^[0-9a-f]{24}$/.test(ref || "")) refuse(404, "No such member", "no_member");
    await ensure();
    const { rows } = await db.query(`SELECT uid FROM ${T.members} WHERE tenant = $1 AND org_id = $2`, [tenant, orgId]);
    const hit = rows.find((r) => memberRef(tenant, orgId, r.uid) === ref);
    return hit ? hit.uid : refuse(404, "No such member", "no_member");
  }

  /** The member and their org, if their role may take this action; else throws 403. */
  async function authorize(uid, orgId, action) {
    const o = await org(orgId);
    const m = await membership(uid, orgId);
    if (!m) refuse(403, "You aren't a member of this organization", "not_member");
    const preset = presetOf(o.preset);
    if (!(preset.actions[action] || []).includes(m.role)) refuse(403, `Your role can't ${action.replace(/_/g, " ")} here`, "role_refused");
    return { org: o, member: m, preset };
  }

  function checkRole(preset, role) {
    if (!preset.roles.includes(role) || role === "author") refuse(400, "Invalid role", "invalid_role");
  }
  function checkWeight(preset, weight) {
    if (!preset.weighted) return 1;
    const w = weight === undefined ? 1 : weight;
    if (!Number.isSafeInteger(w) || w < 1 || w > MAX_WEIGHT) refuse(400, "Weight must be a whole number from 1", "invalid_weight");
    return w;
  }
  // Only the author can make or unmake admins; admins manage everyone else.
  function mayManage(actor, target, newRole) {
    if (target.role === "author") refuse(403, "The author's role changes only by handing over authorship", "author_fixed");
    if (actor.role !== "author" && (target.role === "admin" || newRole === "admin")) refuse(403, "Only the author can make or change admins", "author_only");
  }

  async function listingOf(orgId) {
    const { rows } = await db.query(`SELECT listed, description FROM ${T.listings} WHERE tenant = $1 AND org_id = $2`, [tenant, orgId]);
    return { listed: Number(rows[0]?.listed || 0) === 1, description: rows[0]?.description || "" };
  }
  async function writeListing(orgId, { listed, description } = {}) {
    const cur = await listingOf(orgId);
    const next = { listed: listed === undefined ? cur.listed : listed === true,
      description: description === undefined ? cur.description : cleanName(description, MAX_DESCRIPTION) };
    await db.query(`INSERT INTO ${T.listings} (tenant, org_id, listed, description, updated_at) VALUES ($1, $2, $3, $4, $5)
      ON CONFLICT (tenant, org_id) DO UPDATE SET listed = excluded.listed, description = excluded.description, updated_at = excluded.updated_at`,
      [tenant, orgId, next.listed ? 1 : 0, next.description, now()]);
    return next;
  }

  return {
    tenant,
    presets,

    /**
     * The public directory: listed orgs only, by name, with no member or
     * count of any kind. No sign-in needed.
     */
    async directory({ q = "", limit = 50, preset } = {}) {
      await ensure();
      const n = Math.min(Math.max(Number(limit) || 50, 1), 200);
      const like = `%${cleanName(q, 80).toLowerCase().replace(/[\\%_]/g, "")}%`;
      const { rows } = await db.query(
        `SELECT o.org_id, o.name, o.preset, l.description FROM ${T.orgs} o JOIN ${T.listings} l ON l.tenant = o.tenant AND l.org_id = o.org_id
         WHERE o.tenant = $1 AND l.listed = 1 AND LOWER(o.name) LIKE $2 ${preset ? "AND o.preset = $4" : ""} ORDER BY LOWER(o.name) LIMIT $3`,
        preset ? [tenant, like, n, preset] : [tenant, like, n]);
      return rows.map((r) => ({ org_id: r.org_id, name: r.name, preset: r.preset, description: r.description }));
    },

    /** An org's public face by its id (a report or join link), listed or not. */
    async publicOrg(orgId) {
      const o = await org(orgId);
      const l = await listingOf(orgId);
      return { org_id: o.org_id, name: o.name, preset: o.preset, description: l.description, listed: l.listed };
    },

    /** Author or admin: list or unlist the org, and set its public description. */
    async setListing(uid, orgId, { listed, description } = {}) {
      await authorize(uid, orgId, "list");
      if (listed !== undefined && typeof listed !== "boolean") refuse(400, "listed is true or false", "invalid_listed");
      return { org_id: orgId, ...(await writeListing(orgId, { listed, description })) };
    },

    async createOrg(uid, { name, preset = fallback, displayName, listed, description } = {}) {
      if (!UID.test(uid || "")) refuse(401, "Sign in first", "unauthenticated");
      presetOf(preset);
      const n = cleanName(name);
      if (!n) refuse(400, "Name the organization", "invalid_name");
      await ensure();
      const orgId = crypto.randomBytes(10).toString("hex");
      const at = now();
      await db.query(`INSERT INTO ${T.orgs} (tenant, org_id, name, preset, created_at) VALUES ($1, $2, $3, $4, $5)`, [tenant, orgId, n, preset, at]);
      await db.query(`INSERT INTO ${T.members} (tenant, org_id, uid, role, weight, display_name, joined_at) VALUES ($1, $2, $3, 'author', 1, $4, $5)`, [tenant, orgId, uid, cleanName(displayName, 60), at]);
      const listing = await writeListing(orgId, { listed, description });
      return { org_id: orgId, name: n, preset, role: "author", weight: 1, ...listing };
    },

    /** The orgs this uid belongs to, with their role and weight. */
    async listOrgs(uid) {
      if (!UID.test(uid || "")) refuse(401, "Sign in first", "unauthenticated");
      await ensure();
      const { rows } = await db.query(
        `SELECT o.org_id, o.name, o.preset, m.role, m.weight FROM ${T.members} m JOIN ${T.orgs} o ON o.tenant = m.tenant AND o.org_id = m.org_id
         WHERE m.tenant = $1 AND m.uid = $2 ORDER BY o.created_at DESC`, [tenant, uid]);
      return rows.map((r) => ({ ...r, weight: Number(r.weight) }));
    },

    /** The org, the caller's own membership, and (if their role may see them) its members. */
    async getOrg(uid, orgId) {
      const o = await org(orgId);
      const m = await membership(uid, orgId);
      if (!m) refuse(403, "You aren't a member of this organization", "not_member");
      const preset = presetOf(o.preset);
      let members = null;
      if ((preset.actions.view_members || []).includes(m.role)) {
        const { rows } = await db.query(`SELECT uid, role, weight, display_name, joined_at FROM ${T.members} WHERE tenant = $1 AND org_id = $2 ORDER BY joined_at`, [tenant, orgId]);
        members = rows.map((r) => ({ member_id: memberRef(tenant, orgId, r.uid), role: r.role, weight: Number(r.weight), display_name: r.display_name, joined_at: Number(r.joined_at), you: r.uid === uid }));
      }
      const can = Object.fromEntries(Object.entries(preset.actions).map(([a, roles]) => [a, roles.includes(m.role)]));
      const listing = await listingOf(orgId);
      return { org_id: o.org_id, name: o.name, preset: o.preset, weighted: preset.weighted, ...listing, roles: preset.roles.filter((r) => r !== "author"),
        you: { member_id: memberRef(tenant, orgId, uid), role: m.role, weight: m.weight }, can, members };
    },

    /** A one-time invite token for a role and weight. Show it as a link or QR; it is stored only as a hash. */
    async createInvite(uid, orgId, { role = "member", weight, ttlSeconds = INVITE_TTL_S } = {}) {
      const { member, preset } = await authorize(uid, orgId, "invite");
      checkRole(preset, role);
      if (role === "admin" && member.role !== "author") refuse(403, "Only the author can invite admins", "author_only");
      const w = checkWeight(preset, weight);
      const token = crypto.randomBytes(24).toString("base64url");
      const exp = now() + Math.min(Math.max(Number(ttlSeconds) || INVITE_TTL_S, 300), 30 * 24 * 3600);
      await db.query(`INSERT INTO ${T.invites} (tenant, token_hash, org_id, role, weight, created_by, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
        [tenant, tokenHash(token), orgId, role, w, uid, exp]);
      return { token, org_id: orgId, role, weight: w, expires_at: exp };
    },

    /** What an invite is for, before accepting it (no membership needed). */
    async peekInvite(token) {
      await ensure();
      const { rows } = await db.query(`SELECT org_id, role, weight, expires_at, used_by FROM ${T.invites} WHERE tenant = $1 AND token_hash = $2`, [tenant, tokenHash(String(token || ""))]);
      const i = rows[0];
      if (!i || i.used_by || Number(i.expires_at) < now()) refuse(404, "This invite has expired or was already used", "invite_gone");
      const o = await org(i.org_id);
      return { org_id: o.org_id, name: o.name, role: i.role, weight: Number(i.weight) };
    },

    async acceptInvite(uid, token, { displayName } = {}) {
      if (!UID.test(uid || "")) refuse(401, "Sign in first", "unauthenticated");
      await ensure();
      const h = tokenHash(String(token || ""));
      // Claim the token first, so one link admits one person even under a race.
      const { rows } = await db.query(
        `UPDATE ${T.invites} SET used_by = $3 WHERE tenant = $1 AND token_hash = $2 AND used_by IS NULL AND expires_at >= $4 RETURNING org_id, role, weight`,
        [tenant, h, uid, now()]);
      const i = rows[0] || refuse(404, "This invite has expired or was already used", "invite_gone");
      const existing = await membership(uid, i.org_id);
      if (existing) return { org_id: i.org_id, role: existing.role, weight: existing.weight, already: true };
      await db.query(`INSERT INTO ${T.members} (tenant, org_id, uid, role, weight, display_name, joined_at) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
        [tenant, i.org_id, uid, i.role, Number(i.weight), cleanName(displayName, 60), now()]);
      return { org_id: i.org_id, role: i.role, weight: Number(i.weight) };
    },

    async setRole(uid, orgId, ref, role) {
      const memberId = await resolve(orgId, ref);
      const { member, preset } = await authorize(uid, orgId, "set_role");
      checkRole(preset, role);
      const target = (await membership(memberId, orgId)) || refuse(404, "No such member", "no_member");
      mayManage(member, target, role);
      await db.query(`UPDATE ${T.members} SET role = $4 WHERE tenant = $1 AND org_id = $2 AND uid = $3`, [tenant, orgId, memberId, role]);
      return { member_id: ref, role };
    },

    /** A new weight applies to grants from now on; ballots already cast keep theirs until the member changes their vote. */
    async setWeight(uid, orgId, ref, weight) {
      const memberId = await resolve(orgId, ref);
      const { member, preset } = await authorize(uid, orgId, "set_weight");
      if (!preset.weighted) refuse(400, "This organization doesn't weigh votes", "not_weighted");
      const w = checkWeight(preset, weight);
      const target = (await membership(memberId, orgId)) || refuse(404, "No such member", "no_member");
      if (target.role === "admin" && member.role !== "author") refuse(403, "Only the author can change an admin's weight", "author_only");
      await db.query(`UPDATE ${T.members} SET weight = $4 WHERE tenant = $1 AND org_id = $2 AND uid = $3`, [tenant, orgId, memberId, w]);
      return { member_id: ref, weight: w };
    },

    async removeMember(uid, orgId, ref) {
      const memberId = await resolve(orgId, ref);
      const { member } = await authorize(uid, orgId, "remove");
      const target = (await membership(memberId, orgId)) || refuse(404, "No such member", "no_member");
      mayManage(member, target);
      await db.query(`DELETE FROM ${T.members} WHERE tenant = $1 AND org_id = $2 AND uid = $3`, [tenant, orgId, memberId]);
      return { removed: ref };
    },

    async leave(uid, orgId) {
      const m = (await membership(uid, orgId)) || refuse(404, "You aren't a member of this organization", "not_member");
      if (m.role === "author") refuse(409, "Hand authorship to an admin before you leave", "author_must_transfer");
      await db.query(`DELETE FROM ${T.members} WHERE tenant = $1 AND org_id = $2 AND uid = $3`, [tenant, orgId, uid]);
      return { left: orgId };
    },

    /** The author hands authorship to an admin and becomes an admin. */
    async transferAuthorship(uid, orgId, ref) {
      const memberId = await resolve(orgId, ref);
      await org(orgId);
      const m = await membership(uid, orgId);
      if (m?.role !== "author") refuse(403, "Only the author can hand over authorship", "author_only");
      const target = (await membership(memberId, orgId)) || refuse(404, "No such member", "no_member");
      if (target.role !== "admin") refuse(400, "Authorship goes to an admin; make them an admin first", "not_admin");
      await db.query(`UPDATE ${T.members} SET role = 'admin' WHERE tenant = $1 AND org_id = $2 AND uid = $3`, [tenant, orgId, uid]);
      await db.query(`UPDATE ${T.members} SET role = 'author' WHERE tenant = $1 AND org_id = $2 AND uid = $3`, [tenant, orgId, memberId]);
      return { author: ref };
    },

    authorize,
    membership,
    org,
    presetOf,
    /** Every member's reference and role, for server-side modules (orgKeys); never served as is. */
    async getOrgAsSystem(orgId) {
      await org(orgId);
      const { rows } = await db.query(`SELECT uid, role FROM ${T.members} WHERE tenant = $1 AND org_id = $2 ORDER BY joined_at`, [tenant, orgId]);
      return { org_id: orgId, members: rows.map((r) => ({ member_id: memberRef(tenant, orgId, r.uid), role: r.role })) };
    },
  };
}

/**
 * Mounts the org routes on the consumer's Express app. uidOf(req) returns the
 * signed-in uid (after the consumer's own auth middleware), or null.
 *
 *   GET    <prefix>/directory?q=&preset=     public: listed orgs (no sign-in)
 *   GET    <prefix>/public/:orgId            public: one org's name and description (no sign-in)
 *   PATCH  <prefix>/:orgId                   {listed?, description?} (author/admin)
 *   GET    <prefix>                          your orgs
 *   POST   <prefix>                          {name, preset?, display_name?}
 *   GET    <prefix>/:orgId                   org, your role, members (if visible), can{}
 *   POST   <prefix>/:orgId/invites           {role?, weight?} -> {token, ...}
 *   GET    <prefix>/invites/:token           what the invite is for
 *   POST   <prefix>/invites/:token/accept    {display_name?}
 *   PATCH  <prefix>/:orgId/members/:memberId {role?, weight?}
 *   DELETE <prefix>/:orgId/members/:memberId
 *   POST   <prefix>/:orgId/leave
 *   POST   <prefix>/:orgId/author            {member_id}
 */
function mountOrgRoutes(app, { orgs, uidOf, prefix = "/api/orgs", middleware = [] } = {}) {
  if (!orgs || typeof uidOf !== "function") throw new Error("mountOrgRoutes: orgs and uidOf are required");
  const handle = (fn) => async (req, res) => {
    res.set("Cache-Control", "no-store");
    try {
      res.json(await fn(req, await uidOf(req)));
    } catch (e) {
      if (e instanceof OrgError) return res.status(e.status).json({ error: e.message, code: e.code });
      console.error(`orgs: ${e.message}`);
      res.status(503).json({ error: "Organizations are unavailable" });
    }
  };
  const b = (req) => req.body || {};
  // Public routes first and without the consumer's auth middleware.
  app.get(`${prefix}/directory`, handle((req) => orgs.directory({ q: req.query?.q, limit: req.query?.limit, preset: req.query?.preset })));
  app.get(`${prefix}/public/:orgId`, handle((req) => orgs.publicOrg(req.params.orgId)));
  app.get(prefix, ...middleware, handle((_req, uid) => orgs.listOrgs(uid)));
  app.post(prefix, ...middleware, handle((req, uid) => orgs.createOrg(uid, { name: b(req).name, preset: b(req).preset, displayName: b(req).display_name,
    listed: b(req).listed === true, description: b(req).description })));
  app.get(`${prefix}/invites/:token`, ...middleware, handle((req) => orgs.peekInvite(req.params.token)));
  app.post(`${prefix}/invites/:token/accept`, ...middleware, handle((req, uid) => orgs.acceptInvite(uid, req.params.token, { displayName: b(req).display_name })));
  app.get(`${prefix}/:orgId`, ...middleware, handle((req, uid) => orgs.getOrg(uid, req.params.orgId)));
  app.patch(`${prefix}/:orgId`, ...middleware, handle((req, uid) => orgs.setListing(uid, req.params.orgId, { listed: b(req).listed, description: b(req).description })));
  app.post(`${prefix}/:orgId/invites`, ...middleware, handle((req, uid) => orgs.createInvite(uid, req.params.orgId, { role: b(req).role, weight: b(req).weight })));
  app.patch(`${prefix}/:orgId/members/:memberId`, ...middleware, handle(async (req, uid) => {
    const out = { member_id: req.params.memberId };
    if (b(req).role !== undefined) Object.assign(out, await orgs.setRole(uid, req.params.orgId, req.params.memberId, b(req).role));
    if (b(req).weight !== undefined) Object.assign(out, await orgs.setWeight(uid, req.params.orgId, req.params.memberId, b(req).weight));
    return out;
  }));
  app.delete(`${prefix}/:orgId/members/:memberId`, ...middleware, handle((req, uid) => orgs.removeMember(uid, req.params.orgId, req.params.memberId)));
  app.post(`${prefix}/:orgId/leave`, ...middleware, handle((req, uid) => orgs.leave(uid, req.params.orgId)));
  app.post(`${prefix}/:orgId/author`, ...middleware, handle((req, uid) => orgs.transferAuthorship(uid, req.params.orgId, b(req).member_id)));
}

module.exports = { memberRef, PRESETS, BASE_ROLES, OrgError, createOrgRoles, mountOrgRoutes };
