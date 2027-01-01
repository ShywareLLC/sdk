// messengerClient.js -- the device side of a messenger on the shychat core
// (adapters/server/tenantChat.cjs and twoListRoutes core "chat" are the
// server's side).
//
// A conversation is a mailbox on the ledger (a two-list scope the tenant
// authority opens). Each message is its own List 1 record: the device makes a
// fresh ML-DSA-65 key and a fresh 32-byte message nonce, the enclave enrolls
// that key under the signed-in account with an identity hash over the nonce
// (/enroll/oidc), and the gate publishes the message with one List 2 entry of
// its own. So the ledger shows how many messages a conversation has, never how
// many members it has or which messages came from the same account.
//
// The payload is sealed before it leaves the device: AES-256-GCM under the
// conversation's key, which the tenant's server (the sealer, its reconciling
// authority) derives and hands only to members. The sender's name and clock
// travel inside the ciphertext; nothing readable reaches the ledger.
//
// Write-only by default: send() drops the message key, so a seized device
// holds nothing that finds its messages. Pass keep: true to get the seed back
// for unsend().

import { buildEnvelope, createDeviceKey, createTwoListClient, deviceKeyFromSeed, entryNonce } from "./twoListClient.js";
import { enrollWithAccount } from "./enrollment.js";
import { toHex, toBase64, fromBase64 } from "./encoding.js";
import { defaultAdmit } from "./browserDevice.js";

export const MESSAGE_CONTRACT = "shychat-message-v1";
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const ID = /^[A-Za-z0-9._:-]{1,128}$/;
const MAX_TEXT = 16 * 1024;

const webCrypto = () => globalThis.crypto;

/** The scope string a conversation's messages are signed and enrolled under. */
export const conversationScope = (tenant, conversationId) => ({ tenant, core: "chat", scopingId: conversationId });
const scopeText = (tenant, id) => `${tenant}/chat/${id}`;

async function importKey(keyBase64) {
  const raw = fromBase64(keyBase64);
  if (raw.length !== 32) throw new Error("A conversation key is 32 bytes");
  return webCrypto().subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

/** Seals {text, from, at} for one conversation (AAD: the conversation's scope). */
export async function sealMessage(key, scope, message) {
  const iv = webCrypto().getRandomValues(new Uint8Array(12));
  const ct = await webCrypto().subtle.encrypt({ name: "AES-GCM", iv, additionalData: encoder.encode(scope) }, key, encoder.encode(JSON.stringify(message)));
  return { v: MESSAGE_CONTRACT, iv: toBase64(iv), ct: toBase64(new Uint8Array(ct)) };
}

/** Opens a sealed payload, or null when it isn't this conversation's. */
export async function openMessage(key, scope, payload) {
  if (payload?.v !== MESSAGE_CONTRACT || typeof payload.iv !== "string" || typeof payload.ct !== "string") return null;
  try {
    const plain = await webCrypto().subtle.decrypt({ name: "AES-GCM", iv: fromBase64(payload.iv), additionalData: encoder.encode(scope) }, key, fromBase64(payload.ct));
    const message = JSON.parse(decoder.decode(plain));
    return typeof message?.text === "string" ? message : null;
  } catch {
    return null;
  }
}

/**
 * createMessenger({tenant, ledger, gateBase, getIdToken, getHeaders, base?, fetchImpl?})
 *   tenant      the tenant on the shared ledger (shyconfig app.id)
 *   ledger      the ledger's name at the enclave (e.g. "community")
 *   gateBase    the enclave's URL (shyconfig identity / attestation service)
 *   getIdToken  async () => the signed-in account's OIDC ID token (auth.oidc)
 *   getHeaders  async () => the consumer server's auth headers (conversations, keys)
 *   base        the consumer server's messenger prefix (default "/api/messenger");
 *               its ledger routes are mounted at `${base}/ledger` (twoListRoutes, no auth)
 */
export function createMessenger({ tenant, ledger, gateBase, getIdToken, getHeaders, base = "/api/messenger", fetchImpl = globalThis.fetch, browserDevice } = {}) {
  if (!tenant || !ledger || !gateBase || typeof getIdToken !== "function") throw new Error("createMessenger: tenant, ledger, gateBase and getIdToken are required");
  const root = base.replace(/\/$/, "");
  // Envelopes go out without the account's headers: each proves itself by its
  // enrollment, and the server never sees an account next to a message.
  // A browser proves it is a registered device on each message (browserDevice.js): no account, no leaf.
  const chain = createTwoListClient({ base: `${root}/ledger`, core: "chat", fetchImpl, admit: defaultAdmit({ browserDevice, tenant, ledger, gateBase, getIdToken, getHeaders, fetchImpl }) });
  const keys = new Map();

  async function api(path, init = {}) {
    const headers = { ...(init.body ? { "Content-Type": "application/json" } : {}), ...(getHeaders ? await getHeaders() : {}) };
    const res = await fetchImpl(root + path, { ...init, headers });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw Object.assign(new Error(body.error || `HTTP ${res.status}`), { status: res.status, code: body.code });
    return body;
  }

  function checkId(id) {
    if (!ID.test(id || "")) throw new Error("Invalid conversation id");
    return id;
  }

  async function keyOf(conversationId) {
    checkId(conversationId);
    if (!keys.has(conversationId)) {
      const pending = api(`/conversations/${encodeURIComponent(conversationId)}/key`).then((b) => importKey(b.key));
      keys.set(conversationId, pending);
      pending.catch(() => keys.delete(conversationId));
    }
    return keys.get(conversationId);
  }

  return {
    /** The conversations this account is a member of: [{id, title_sealed, created_at}]. */
    listConversations: async () => (await api("/conversations")).conversations || [],

    /** Opens a conversation on the ledger with this account as its first member. */
    async createConversation({ title } = {}) {
      const { conversation } = await api("/conversations", { method: "POST", body: "{}" });
      if (title) await this.setTitle(conversation.id, title);
      return conversation;
    },

    /** A member's invite code for a conversation (anyone holding it can join). */
    invite: async (conversationId) => (await api(`/conversations/${encodeURIComponent(checkId(conversationId))}/invite`, { method: "POST", body: "{}" })).code,

    /** Joins with an invite code; returns the conversation. */
    join: async (code) => (await api("/conversations/join", { method: "POST", body: JSON.stringify({ code }) })).conversation,

    /** Leaves; the server forgets this account's membership. Its messages stay. */
    leave: async (conversationId) => api(`/conversations/${encodeURIComponent(checkId(conversationId))}/leave`, { method: "POST", body: "{}" }),

    /** The title, sealed under the conversation key (the server stores only ciphertext). */
    async setTitle(conversationId, title) {
      const scope = scopeText(tenant, conversationId);
      const sealed = await sealMessage(await keyOf(conversationId), scope + "#title", { text: String(title).slice(0, 200) });
      return api(`/conversations/${encodeURIComponent(conversationId)}/title`, { method: "PUT", body: JSON.stringify({ title_sealed: sealed }) });
    },
    async titleOf(conversation) {
      if (!conversation?.title_sealed) return null;
      const opened = await openMessage(await keyOf(conversation.id), scopeText(tenant, conversation.id) + "#title", conversation.title_sealed);
      return opened?.text ?? null;
    },

    /**
     * Sends one message: a fresh key and nonce, enrolled for this account by
     * the enclave, sealed, signed and queued for the gate. Returns
     * {submissionId, at}, plus {seedHex, enrollment} with keep: true (unsend).
     */
    async send({ conversationId, text, from = "", keep = false }) {
      checkId(conversationId);
      if (typeof text !== "string" || !text.trim() || encoder.encode(text).length > MAX_TEXT) throw new Error("A message is 1 to 16 KiB of text");
      const scope = conversationScope(tenant, conversationId);
      const key = await keyOf(conversationId);
      const device = await createDeviceKey();
      const beacon = await chain.beacon();
      const entry = await entryNonce(beacon);
      const enrollment = await enrollWithAccount({ gateBase, ledger, scope: scopeText(tenant, conversationId), devicePubHex: device.devicePubHex,
        idToken: await getIdToken(), messageNonce: entry.id, fetchImpl });
      const at = new Date().toISOString();
      const payload = await sealMessage(key, scopeText(tenant, conversationId), { text, from: String(from).slice(0, 80), at });
      const { envelope, submissionId } = await buildEnvelope({ op: "submit", scope, keypair: device.keypair, devicePubHex: device.devicePubHex, enrollment, beacon, payload, nonce: entry.nonce });
      await chain.submit(envelope);
      return { submissionId, at, ...(keep ? { seedHex: device.seedHex, enrollment } : {}) };
    },

    /** Withdraws a message this device kept the key for (send({keep: true})). */
    async unsend({ conversationId, submissionId, seedHex, enrollment }) {
      checkId(conversationId);
      const device = await deviceKeyFromSeed(seedHex);
      const beacon = await chain.beacon();
      const { envelope } = await buildEnvelope({ op: "withdraw", scope: conversationScope(tenant, conversationId), keypair: device.keypair,
        devicePubHex: device.devicePubHex, enrollment, beacon, oldSubmissionId: submissionId });
      return chain.submit(envelope);
    },

    /**
     * The conversation's published messages, opened: [{submissionId, text, from, at}]
     * by the sender's clock. Messages still waiting for the gate aren't here yet.
     */
    async read(conversationId) {
      const key = await keyOf(conversationId);
      const scope = scopeText(tenant, conversationId);
      const { records } = await chain.records(conversationId);
      const out = [];
      for (const s of records?.submissions || []) {
        const m = await openMessage(key, scope, s.payload);
        if (m) out.push({ submissionId: s.submission_id, text: m.text, from: m.from || "", at: m.at || "" });
      }
      return out.sort((a, b) => (a.at < b.at ? -1 : a.at > b.at ? 1 : a.submissionId < b.submissionId ? -1 : 1));
    },
  };
}
