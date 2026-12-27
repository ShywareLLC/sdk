"use strict";

// tenantCam.cjs -- a tenant's own acts on its shycam channels (core
// domain/state/shycam), as tenantNotes.cjs does for notes:
//
//   openChannel   the tenant authority (manifest governance.authority_keys)
//                 opens a channel; source "creator" (devices hash their
//                 originals) or "provider" (a named key hashes what it serves)
//   provider      a provider channel's record signer, for the key the channel
//                 names (e.g. this server hashing what Mux delivers): start a
//                 stream, append its batches, end it
//   channel, stream, records   the ledger's public view
//
// The authority key opens channels, nothing else: it cannot sign a creator's
// records (each stream has its own key) and holds no linkage. Devices use
// clients/utilities/shycam.js through twoListRoutes.cjs with core "cam".

const crypto = require("node:crypto");
const mldsa = require("./mldsaKey.cjs");
const { openScopeMessage } = require("./tenantPolls.cjs");

const TENANT = /^[a-z0-9][a-z0-9_-]{0,62}$/;
const CHANNEL = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const HEX32 = /^[0-9a-f]{64}$/;

class TenantCamError extends Error {
  constructor(status, message, code) { super(message); this.status = status; this.code = code; }
}

let shycam;
const client = async () => (shycam ||= await import("../../clients/utilities/shycam.js"));

/**
 * createTenantCam({tenant, chainId, authorityKey?, apiBase?, fetchImpl?})
 *   chainId: the chain's id (shyconfig app.chain_id); every signature is bound to it.
 *   authorityKey: the tenant authority's ML-DSA-65 private key (seed hex, PEM
 *     or KeyObject), needed only to open channels.
 */
function createTenantCam({ tenant, chainId, authorityKey, apiBase = "http://127.0.0.1:8095", fetchImpl = globalThis.fetch } = {}) {
  if (!TENANT.test(tenant || "")) throw new Error("createTenantCam: tenant is required");
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(chainId || "")) throw new Error("createTenantCam: chainId (shyconfig app.chain_id) is required");
  const authority = authorityKey ? mldsa.privateKey(authorityKey, "createTenantCam: authorityKey") : null;
  const root = apiBase.replace(/\/$/, "") + "/v1";

  async function call(path, init, refused = "The ledger refused it") {
    let r;
    try { r = await fetchImpl(root + path, { ...init, signal: AbortSignal.timeout(15000) }); }
    catch { throw new TenantCamError(503, "Ledger unavailable", "ledger_unavailable"); }
    const body = await r.json().catch(() => ({}));
    if (r.status === 404 && !init) throw new TenantCamError(404, body.error || "Not found", "not_found");
    if (r.status >= 300 || body?.ok === false) throw new TenantCamError(r.status === 422 ? 422 : 503, body.error || refused, "ledger_refused");
    return body;
  }
  const sendTx = (tx) => call(`/${tenant}/cam/tx`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(tx) });

  const reads = {
    channel: (channelId) => call(`/${tenant}/cam/query/channel/${encodeURIComponent(channelId)}`),
    stream: (channelId, streamId) => call(`/${tenant}/cam/query/stream/${encodeURIComponent(channelId)}/${streamId}`),
    records: (channelId, streamId, from = 0) => call(`/${tenant}/cam/query/segments/${encodeURIComponent(channelId)}/${streamId}/${from}`),
  };

  return {
    ...reads,

    /** Opens a channel. source "provider" needs providerKeyHex (the ML-DSA-65 public key that will sign its records). */
    async openChannel({ channelId, name, source, providerKeyHex }) {
      if (!authority) throw new TenantCamError(500, "createTenantCam: authorityKey is needed to open channels", "no_authority");
      if (!CHANNEL.test(channelId || "") || !name || String(name).length > 128) throw new TenantCamError(400, "A channel needs an id and a name", "invalid_channel");
      if (!["creator", "provider"].includes(source) || (source === "provider") !== Boolean(providerKeyHex)) throw new TenantCamError(400, "A provider channel names its key; a creator channel names none", "invalid_channel");
      const data = { channel_id: channelId, name: String(name), source, ...(providerKeyHex ? { provider_key: providerKeyHex } : {}) };
      const dataJSON = JSON.stringify(data);
      const signature = crypto.sign(null, openScopeMessage(chainId, tenant, "shycam", dataJSON), authority).toString("base64");
      return call(`/${tenant}/cam/tx`, { method: "POST", headers: { "Content-Type": "application/json" },
        body: `{"type":1,"signature":${JSON.stringify(signature)},"data":${dataJSON}}` }, "The ledger refused the channel");
    },

    /**
     * A provider channel's signer: providerKey is the private key whose public
     * half the channel names. stream({streamId?, kind}) starts (or resumes)
     * one stream; its append({segmentHashes, startMs, endMs, final}) records a batch.
     */
    provider({ channelId, providerKey }) {
      if (!CHANNEL.test(channelId || "")) throw new TenantCamError(400, "Invalid channel id", "invalid_channel");
      const key = mldsa.privateKey(providerKey, "provider: providerKey");
      const signer = { publicKeyHex: mldsa.rawPublicHex(key), sign: async (m) => new Uint8Array(crypto.sign(null, Buffer.from(m), key)) };
      return {
        publicKeyHex: signer.publicKeyHex,
        async stream({ streamId = crypto.randomBytes(32).toString("hex"), kind = "live" } = {}) {
          if (!HEX32.test(streamId)) throw new TenantCamError(400, "A stream id is 32 bytes of hex", "invalid_stream");
          const head = await reads.stream(channelId, streamId).catch((e) => (e.code === "not_found" ? null : Promise.reject(e)));
          const records = (await client()).createRecordSigner({ chainId, tenant, channelId, streamId, key: signer, source: "provider", kind: head?.kind || kind, head });
          return {
            streamId,
            async append(batch) {
              const { tx, hash } = await records.next(batch);
              await sendTx(tx);
              return { seq: tx.data.seq, hash };
            },
          };
        },
      };
    },
  };
}

module.exports = { createTenantCam, TenantCamError };
