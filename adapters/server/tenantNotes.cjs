"use strict";

// tenantNotes.cjs -- a tenant's own acts on its wire notes (core
// domain/state/shynotes), with the tenant authority's key (manifest
// governance.authority_keys), as tenantPolls.cjs does for polls:
//
//   openAsset   opens an asset (its notes' scope)
//   mint        records a mint issuance on the chain, then places it in a
//               note to the holder's receive address (the gate publishes it)
//   redemption  records a burn issuance a holder's payment will carry out
//   cosignBurn  checks the holder's burning payment against the issuance and
//               adds the authority's co-signature, then queues it
//   supply      the asset's public record (supply from the ledger alone)
//
// The key opens assets and issues, nothing else: it can't spend a holder's
// notes (that needs the holder's spend secret) and holds no linkage.
// Device-side notes are clients/utilities/notesClient.js; the server routes
// devices call are twoListRoutes.cjs with core "notes".

const crypto = require("node:crypto");
const mldsa = require("./mldsaKey.cjs");
const { openScopeMessage } = require("./tenantPolls.cjs");

const TENANT = /^[a-z0-9][a-z0-9_-]{0,62}$/;
const ASSET = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const HEX32 = /^[0-9a-f]{64}$/;

class TenantNotesError extends Error {
  constructor(status, message, code) { super(message); this.status = status; this.code = code; }
}

let notesClient;
const client = async () => (notesClient ||= await import("../../clients/utilities/notesClient.js"));

/**
 * createTenantNotes({tenant, chainId, authorityKey, apiBase?, fetchImpl?})
 *   chainId: the chain's id (shyconfig app.chain_id); every signature is bound to it.
 *   authorityKey: the tenant authority's ML-DSA-65 private key (32-byte seed
 *     in hex, a PEM, or a KeyObject), whose public key the manifest names in
 *     governance.authority_keys.
 *   onQueued: the RA's linkage hook, called with {core: "notes", op, scoping_id,
 *     data} for every envelope this queues (mints, co-signed burns), as
 *     twoListRoutes calls it for holders' payments.
 */
function createTenantNotes({ tenant, chainId, authorityKey, apiBase = "http://127.0.0.1:8095", fetchImpl = globalThis.fetch, onQueued } = {}) {
  if (!TENANT.test(tenant || "")) throw new Error("createTenantNotes: tenant is required");
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(chainId || "")) throw new Error("createTenantNotes: chainId (shyconfig app.chain_id) is required");
  const authority = mldsa.privateKey(authorityKey, "createTenantNotes: authorityKey");
  const signer = { sign: async (message) => new Uint8Array(crypto.sign(null, Buffer.from(message), authority)) };
  const root = apiBase.replace(/\/$/, "") + "/v1";

  async function call(path, init, refused) {
    let r;
    try { r = await fetchImpl(root + path, { ...init, signal: AbortSignal.timeout(15000) }); }
    catch { throw new TenantNotesError(503, "Ledger unavailable", "ledger_unavailable"); }
    const body = await r.json().catch(() => ({}));
    if (r.status === 404 && !init) throw new TenantNotesError(404, body.error || "Not found", "not_found");
    if (r.status >= 300) throw new TenantNotesError(r.status === 422 ? 422 : 503, body.error || refused, "ledger_refused");
    return body;
  }

  async function send(type, data, refused) {
    const dataJSON = JSON.stringify(data);
    const signature = crypto.sign(null, openScopeMessage(chainId, tenant, "shynotes", dataJSON), authority).toString("base64");
    const body = await call(`/${tenant}/notes/tx`, { method: "POST", headers: { "Content-Type": "application/json" },
      body: `{"type":${type},"signature":${JSON.stringify(signature)},"data":${dataJSON}}` }, refused);
    if (body.ok === false) throw new TenantNotesError(422, body.error || refused, "ledger_refused");
    return body;
  }

  async function queue(envelope) {
    const body = await call(`/${tenant}/notes/submit`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(envelope) }, "The ledger API refused the envelope");
    if (typeof onQueued === "function") {
      await Promise.resolve(onQueued({ core: "notes", op: envelope.op, scoping_id: envelope.data?.scoping_id, data: envelope.data })).catch((err) => console.error(`notes linkage for ${tenant}: ${err.message}`));
    }
    return body;
  }
  const beacon = () => call("/beacon");
  const query = (what, assetId) => call(`/${tenant}/notes/query/${what}/${encodeURIComponent(assetId)}`);

  const assetRecord = (assetId) => { checkAsset(assetId); return call(`/${tenant}/notes/query/asset/${encodeURIComponent(assetId)}`); };

  function checkAsset(assetId) {
    if (!ASSET.test(assetId || "")) throw new TenantNotesError(400, "Invalid asset id", "invalid_asset");
  }

  // A mint names the outputs hash of the notes it places (mintOutputs), so
  // the chain checks the gate placed exactly those.
  async function issue(assetId, delta, reference, mintOutputs) {
    checkAsset(assetId);
    if (reference !== undefined && !HEX32.test(reference)) throw new TenantNotesError(400, "A reference is 32 bytes of hex", "invalid_reference");
    const issuanceId = crypto.randomBytes(32).toString("hex");
    const body = await send(2, { asset_id: assetId, issuance_id: issuanceId, delta, ...(reference ? { reference } : {}), ...(mintOutputs ? { mint_outputs: mintOutputs } : {}) }, "The ledger refused the issuance");
    return { issuance_id: issuanceId, height: body.height };
  }

  return {
    /**
     * Opens an asset. Returns {asset_id, committed, height}. committed: its
     * notes carry amount commitments instead of amounts (a vault's holdings);
     * the gate checks conservation, mints and redemptions are public. Fixed
     * at opening.
     */
    async openAsset({ assetId, name, decimals = 2, committed = false }) {
      checkAsset(assetId);
      if (!String(name || "").trim() || !Number.isInteger(decimals) || decimals < 0 || decimals > 18) throw new TenantNotesError(400, "An asset needs a name and 0 to 18 decimals", "invalid_asset");
      const body = await send(1, { asset_id: assetId, name: String(name).trim().slice(0, 128), decimals, ...(committed ? { committed: true } : {}) }, "The ledger refused the asset");
      return { asset_id: assetId, committed: !!committed, height: body.height };
    },

    /**
     * Mints `amount` into one note to `address` (a holder's receive address).
     * reference: optional 32-byte hex commitment to what caused it (a settled
     * deposit). Returns {issuance_id, note_ids}; the gate publishes the note.
     */
    async mint({ assetId, address, amount, reference }) {
      if (!Number.isSafeInteger(amount) || amount < 1) throw new TenantNotesError(400, "An amount is a positive integer", "invalid_amount");
      const { payTo, buildMint, outputsHash } = await client();
      const asset = await assetRecord(assetId);
      const output = await payTo(address, amount, { committed: asset?.committed === true, assetId });
      const { issuance_id: issuanceId } = await issue(assetId, amount, reference, await outputsHash([output]));
      const { envelope, noteIds } = await buildMint({ tenant, assetId, beacon: await beacon(), issuanceId, outputs: [output], authorityKey: signer });
      await queue(envelope);
      return { issuance_id: issuanceId, note_ids: noteIds };
    },

    /** Records a burn of `amount` for a holder to carry out. Returns {issuance_id}. */
    async redemption({ assetId, amount, reference }) {
      if (!Number.isSafeInteger(amount) || amount < 1) throw new TenantNotesError(400, "An amount is a positive integer", "invalid_amount");
      return issue(assetId, -amount, reference);
    },

    /**
     * Co-signs a holder's burning payment (data.burn names a pending burn
     * issuance) once its notes in, less its notes out, equal the burn, then
     * queues it. Returns {issuance_id, amount, note_ids}.
     */
    async cosignBurn(envelope) {
      const d = envelope?.data;
      if (envelope?.op !== "pay" || !d || !HEX32.test(d.burn || "")) throw new TenantNotesError(400, "Not a burning payment", "invalid_envelope");
      checkAsset(d.scoping_id);
      const [pending, snapshot] = await Promise.all([query("issuances", d.scoping_id), query("records", d.scoping_id)]);
      const issuance = (Array.isArray(pending) ? pending : []).find((i) => i.issuance_id === d.burn);
      if (!issuance || !(issuance.delta < 0)) throw new TenantNotesError(409, "That burn is not pending", "issuance_not_pending");
      const records = typeof snapshot.records === "string" ? JSON.parse(snapshot.records) : snapshot.records;
      const inputs = Array.isArray(d.inputs) ? d.inputs : [];
      // A committed asset's notes show no amount: a redemption opens the
      // whole notes it burns, and each opening must match its commitment.
      const { amountCommitment } = await client();
      const notes = new Map();
      for (const n of records?.submissions || []) {
        if (n.payload?.commitment === undefined) { notes.set(n.submission_id, n.payload?.amount); continue; }
        const input = inputs.find((i) => i?.note_id === n.submission_id);
        if (input && Number.isSafeInteger(input.amount) && HEX32.test(input.blind || "") &&
          await amountCommitment(d.scoping_id, input.amount, input.blind) === n.payload.commitment) notes.set(n.submission_id, input.amount);
      }
      if (!inputs.length || inputs.some((i) => !Number.isSafeInteger(notes.get(i?.note_id)))) throw new TenantNotesError(409, "A note it spends is not unspent", "note_spent");
      const spent = inputs.reduce((t, i) => t + notes.get(i.note_id), 0);
      const paid = (Array.isArray(d.outputs) ? d.outputs : []).reduce((t, o) => t + (Number.isSafeInteger(o?.amount) ? o.amount : NaN), 0);
      if (!(spent - paid === -issuance.delta)) throw new TenantNotesError(409, "The payment does not burn the issuance's amount", "value_not_conserved");
      const { signAsAuthority } = await client();
      const { envelope: cosigned, noteIds } = await signAsAuthority(tenant, envelope, signer);
      await queue(cosigned);
      return { issuance_id: d.burn, amount: -issuance.delta, note_ids: noteIds };
    },

    /** The asset's public record: {asset_id, name, decimals, supply, committed?}. */
    supply: assetRecord,
    pendingIssuances: (assetId) => { checkAsset(assetId); return query("issuances", assetId); },
  };
}

module.exports = { createTenantNotes, TenantNotesError };
