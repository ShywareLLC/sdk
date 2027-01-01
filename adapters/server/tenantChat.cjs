"use strict";

// tenantChat.cjs -- a tenant's messenger on the shychat core, server side
// (clients/utilities/messengerClient.js is the device's side).
//
//   createTenantChat({tenant, chainId, authorityKey, sealerSecret, query})
//     open(conversationId)   opens the conversation on the ledger (a mailbox
//                            the tenant authority signs for, surface "chat")
//     keyFor(conversationId) the conversation's AES-256-GCM key, derived from
//                            the sealer secret (never stored)
//     members, invites, sealed titles, and the RA's linkage (onQueued)
//   mountMessengerRoutes(app, {chat, uidOf, middleware, ...twoListOptions})
//     the account's routes (/conversations...) behind `middleware`, and the
//     ledger routes (twoListRoutes core "chat") at `${prefix}/ledger` WITHOUT
//     it: an envelope proves itself by its enrollment, so this server never
//     sees an account next to a message.
//
// What this server holds, as the sealer and reconciling authority: the
// conversation keys (it can read every message), who is a member of which
// conversation (keyed by an HMAC of the account, not the account id), and per
// message the identity hash the enclave issued. It does not hold which
// account sent which message: each message's identity hash is keyed by the
// enclave over a fresh nonce, so naming a sender takes the enclave too.
// The ledger holds sealed payloads and one unlinkable identity hash each.

const crypto = require("node:crypto");
const { createReconcilingAuthority, mountLinkageRoutes, mountMembershipReinstateRoute } = require("./reconcilingAuthority.cjs");
const { createTenantAuthority, TenantAuthorityError } = require("./tenantAuthority.cjs");
const { mountTwoListRoutes, mountMembers } = require("./twoListRoutes.cjs");

const TENANT = /^[a-z0-9][a-z0-9_-]{0,62}$/;
const CONVERSATION = /^c-[0-9a-f]{32}$/;
const CODE = /^[A-Za-z0-9_-]{22,64}$/;

class TenantChatError extends TenantAuthorityError {}

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS shychat_conversations (
     tenant TEXT NOT NULL, conversation_id TEXT NOT NULL, title_sealed JSONB,
     created_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY (tenant, conversation_id))`,
  `CREATE TABLE IF NOT EXISTS shychat_members (
     tenant TEXT NOT NULL, conversation_id TEXT NOT NULL, member_ref TEXT NOT NULL,
     joined_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY (tenant, conversation_id, member_ref))`,
  `CREATE TABLE IF NOT EXISTS shychat_invites (
     tenant TEXT NOT NULL, code_hash TEXT NOT NULL, conversation_id TEXT NOT NULL,
     created_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY (tenant, code_hash))`,
];

/**
 * createTenantChat({tenant, chainId, authorityKey, sealerSecret, query, apiBase?, fetchImpl?})
 *   authorityKey: the tenant authority's ML-DSA-65 key (manifest governance.authority_keys)
 *   sealerSecret: 32+ bytes (hex) only this server holds; every conversation key derives from it
 *   query: async (sql, params) => {rows} (CockroachDB / Postgres)
 */
function createTenantChat({ tenant, chainId, authorityKey, sealerSecret, query, raSeed, reconcileKey, enclavePubKeyHex, apiBase = "http://127.0.0.1:8095", fetchImpl = globalThis.fetch } = {}) {
  if (!TENANT.test(tenant || "")) throw new Error("createTenantChat: tenant is required");
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(chainId || "")) throw new Error("createTenantChat: chainId (shyconfig app.chain_id) is required");
  if (!/^[0-9a-f]{64,}$/i.test(sealerSecret || "")) throw new Error("createTenantChat: sealerSecret (32+ bytes, hex) is required");
  if (typeof query !== "function") throw new Error("createTenantChat: query(sql, params) is required");
  if (!authorityKey) throw new Error("createTenantChat: authorityKey is required");
  const ledger = createTenantAuthority({ tenant, chainId, authorityKey, apiBase, fetchImpl, Err: TenantChatError, label: "createTenantChat" });
  const secret = Buffer.from(sealerSecret, "hex");
  let ready;
  const migrate = () => (ready ||= (async () => { for (const sql of SCHEMA) await query(sql, []); })().catch((e) => { ready = null; throw e; }));
  // raSeed (32-byte hex): the linkage RA signs its checkpoints and archives its
  // journal with it. It gives no recovery: chat entries are per message.
  // reconcileKey + enclavePubKeyHex (the manifest's deployment.reconcile_authority and identity.issuer_pubkey_hex):
  // the RA co-signs a suspended phone's reinstatement (and, as on the store core, a recovery).
  const reconciler = createReconcilingAuthority({ db: { query }, tenant, core: "chat", apiBase, fetchImpl, ...(raSeed ? { archiveSeedHex: raSeed } : {}),
    ...(reconcileKey ? { reconcileKey, enclavePubKeyHex } : {}) });

  const memberRef = (uid) => crypto.createHmac("sha256", secret).update(`shychat-member-v1\0${tenant}\0${uid}`).digest("hex");
  const codeHash = (code) => crypto.createHash("sha256").update(`shychat-invite-v1\0${tenant}\0${code}`).digest("hex");
  const checkId = (id) => { if (!CONVERSATION.test(id || "")) throw new TenantChatError(400, "Invalid conversation id", "invalid_conversation"); return id; };

  const ledgerTx = (type, data, refused) => ledger.send("chat", type, data, refused);

  async function requireMember(id, uid) {
    await migrate();
    checkId(id);
    const { rows } = await query(`SELECT 1 FROM shychat_members WHERE tenant = $1 AND conversation_id = $2 AND member_ref = $3`, [tenant, id, memberRef(uid)]);
    if (!rows.length) throw new TenantChatError(404, "No such conversation", "not_member");
  }

  return {
    tenant,
    linkage: reconciler,
    isConversationId: (id) => CONVERSATION.test(id || ""),
    /** The conversation's 32-byte AES-256-GCM key (base64), for members only (see keyForMember). */
    keyFor(id) {
      checkId(id);
      return Buffer.from(crypto.hkdfSync("sha256", secret, Buffer.alloc(0), Buffer.from(`shychat-conversation-key-v1\0${tenant}\0${id}`), 32)).toString("base64");
    },
    async keyForMember(id, uid) { await requireMember(id, uid); return this.keyFor(id); },

    /** Opens a new conversation on the ledger with `uid` as its first member. */
    async create(uid) {
      await migrate();
      const id = "c-" + crypto.randomBytes(16).toString("hex");
      const opened = await ledgerTx(1, { mailbox_id: id, surface_model: "chat" }, "The ledger refused the conversation");
      await query(`INSERT INTO shychat_conversations (tenant, conversation_id) VALUES ($1, $2)`, [tenant, id]);
      await query(`INSERT INTO shychat_members (tenant, conversation_id, member_ref) VALUES ($1, $2, $3)`, [tenant, id, memberRef(uid)]);
      return { id, height: opened.height ?? null };
    },

    async list(uid) {
      await migrate();
      const { rows } = await query(
        `SELECT c.conversation_id, c.title_sealed, c.created_at FROM shychat_conversations c
           JOIN shychat_members m ON m.tenant = c.tenant AND m.conversation_id = c.conversation_id
          WHERE c.tenant = $1 AND m.member_ref = $2 ORDER BY c.created_at DESC LIMIT 500`, [tenant, memberRef(uid)]);
      return rows.map((r) => ({ id: r.conversation_id, title_sealed: r.title_sealed || null, created_at: r.created_at }));
    },

    /** A sealed title (the device seals it under the conversation key). */
    async setTitle(id, uid, sealed) {
      await requireMember(id, uid);
      if (!sealed || typeof sealed.iv !== "string" || typeof sealed.ct !== "string" || JSON.stringify(sealed).length > 2048) throw new TenantChatError(400, "A title is sealed {v, iv, ct}", "invalid_title");
      await query(`UPDATE shychat_conversations SET title_sealed = $3 WHERE tenant = $1 AND conversation_id = $2`, [tenant, id, JSON.stringify(sealed)]);
    },

    /** A new invite code for a conversation; only its hash is stored. */
    async invite(id, uid) {
      await requireMember(id, uid);
      const code = crypto.randomBytes(18).toString("base64url");
      await query(`INSERT INTO shychat_invites (tenant, code_hash, conversation_id) VALUES ($1, $2, $3)`, [tenant, codeHash(code), id]);
      return code;
    },

    async join(code, uid) {
      await migrate();
      if (!CODE.test(code || "")) throw new TenantChatError(400, "Invalid invite code", "invalid_code");
      const { rows } = await query(`SELECT conversation_id FROM shychat_invites WHERE tenant = $1 AND code_hash = $2`, [tenant, codeHash(code)]);
      if (!rows.length) throw new TenantChatError(404, "This invite doesn't open a conversation", "invalid_code");
      const id = rows[0].conversation_id;
      await query(`INSERT INTO shychat_members (tenant, conversation_id, member_ref) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, [tenant, id, memberRef(uid)]);
      return { id };
    },

    async leave(id, uid) {
      await requireMember(id, uid);
      await query(`DELETE FROM shychat_members WHERE tenant = $1 AND conversation_id = $2 AND member_ref = $3`, [tenant, id, memberRef(uid)]);
    },

    /**
     * twoListRoutes' onQueued: the RA's per-message linkage, kept by the
     * shared reconciling authority (reconcilingAuthority.cjs, linkage only:
     * a message's identity hash is over its own nonce, so a lost key's
     * message can't be recovered, only found by the RA).
     */
    onQueued: (q) => reconciler.onQueued(q),
  };
}

/**
 * mountMessengerRoutes(app, {chat, uidOf, middleware, authorityPubKeyHex, prefix?, apiBase?, fetchImpl?})
 *   chat: createTenantChat(...); uidOf(req): the signed-in account's id (after middleware)
 *   authorityPubKeyHex: the enclave's ML-DSA-65 attestation key (shyconfig identity.issuer_pubkey_hex)
 */
function mountMessengerRoutes(app, { chat, uidOf, middleware = [], authorityPubKeyHex, prefix = "/api/messenger", apiBase, fetchImpl } = {}) {
  if (!chat || typeof uidOf !== "function") throw new Error("mountMessengerRoutes: chat and uidOf are required");
  if (!middleware.length) throw new Error("mountMessengerRoutes: middleware (the account's sign-in check) is required");
  const handle = (fn) => async (req, res) => {
    res.set("Cache-Control", "no-store");
    try {
      const uid = uidOf(req);
      if (!uid) return res.status(401).json({ error: "Sign in first" });
      res.json({ ok: true, ...(await fn(req, uid)) });
    } catch (e) {
      const status = e instanceof TenantChatError ? e.status : 500;
      res.status(status).json({ error: status === 500 ? "Messenger unavailable" : e.message, code: e.code });
    }
  };
  app.get(`${prefix}/conversations`, ...middleware, handle(async (_req, uid) => ({ conversations: await chat.list(uid) })));
  app.post(`${prefix}/conversations`, ...middleware, handle(async (_req, uid) => ({ conversation: await chat.create(uid) })));
  app.post(`${prefix}/conversations/join`, ...middleware, handle(async (req, uid) => ({ conversation: await chat.join(req.body?.code, uid) })));
  app.get(`${prefix}/conversations/:id/key`, ...middleware, handle(async (req, uid) => ({ key: await chat.keyForMember(req.params.id, uid) })));
  app.post(`${prefix}/conversations/:id/invite`, ...middleware, handle(async (req, uid) => ({ code: await chat.invite(req.params.id, uid) })));
  app.post(`${prefix}/conversations/:id/leave`, ...middleware, handle(async (req, uid) => { await chat.leave(req.params.id, uid); return {}; }));
  app.put(`${prefix}/conversations/:id/title`, ...middleware, handle(async (req, uid) => { await chat.setTitle(req.params.id, uid, req.body?.title_sealed); return {}; }));
  // The ledger routes carry no sign-in: see the header.
  mountTwoListRoutes(app, { tenant: chat.tenant, core: "chat", prefix: `${prefix}/ledger`, authorityPubKeyHex,
    scopes: (id) => chat.isConversationId(id), onQueued: (q) => chat.onQueued(q), ...(apiBase ? { apiBase } : {}), ...(fetchImpl ? { fetchImpl } : {}),
    signIn: middleware, uidOf });
  mountMembers(app, { tenant: chat.tenant, authorityPubKeyHex, ...(apiBase ? { apiBase } : {}), ...(fetchImpl ? { fetchImpl } : {}), signIn: middleware, uidOf });
  if (chat.linkage) mountLinkageRoutes(app, { ra: chat.linkage, prefix: `${prefix}/ledger` });
  if (chat.linkage?.reconcilePubKeyHex) mountMembershipReinstateRoute(app, { ra: chat.linkage, prefix: `${prefix}/ledger` });
}

module.exports = { createTenantChat, mountMessengerRoutes, TenantChatError };
