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
const { createTenantAuthority, TenantAuthorityError } = require("./tenantAuthority.cjs");

const ASSET = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const HEX32 = /^[0-9a-f]{64}$/;

class TenantNotesError extends TenantAuthorityError {}

let notesClient;
const client = async () => (notesClient ||= await import("../../clients/utilities/notesClient.js"));

/**
 * createTenantNotes({tenant, chainId, authorityKey, apiBase?, fetchImpl?})
 *   chainId: the chain's id (shyconfig app.chain_id); every signature is bound to it.
 *   authorityKey: the tenant authority's ML-DSA-65 private key (32-byte seed
 *     in hex, a PEM, or a KeyObject), whose public key the manifest names in
 *     governance.authority_keys.
 */
function createTenantNotes({ tenant, chainId, authorityKey, apiBase = "http://127.0.0.1:8095", fetchImpl = globalThis.fetch } = {}) {
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(chainId || "")) throw new Error("createTenantNotes: chainId (shyconfig app.chain_id) is required");
  if (!authorityKey) throw new Error("createTenantNotes: authorityKey is required");
  const authority = mldsa.privateKey(authorityKey, "createTenantNotes: authorityKey");
  const signer = { sign: async (message) => new Uint8Array(crypto.sign(null, Buffer.from(message), authority)) };
  const ledger = createTenantAuthority({ tenant, chainId, authorityKey: authority, apiBase, fetchImpl, Err: TenantNotesError, label: "createTenantNotes" });
  const call = ledger.call;
  const send = (type, data, refused) => ledger.send("notes", type, data, refused);

  async function queue(envelope) {
    return call(`/${tenant}/notes/submit`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(envelope) }, "The ledger API refused the envelope");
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
     * Opens an asset. Returns {asset_id, height}. Every note's amount is
     * hidden; mints and burns are public, so supply is.
     */
    async openAsset({ assetId, name, decimals = 2 }) {
      checkAsset(assetId);
      if (!String(name || "").trim() || !Number.isInteger(decimals) || decimals < 0 || decimals > 18) throw new TenantNotesError(400, "An asset needs a name and 0 to 18 decimals", "invalid_asset");
      const body = await send(1, { asset_id: assetId, name: String(name).trim().slice(0, 128), decimals }, "The ledger refused the asset");
      return { asset_id: assetId, height: body.height };
    },

    /**
     * Mints `amount` into one note to `address` (a holder's receive address),
     * with the issuer's proof that the hidden note holds the issuance.
     * reference: optional 32-byte hex commitment to what caused it (a settled
     * deposit). Returns {issuance_id, note_ids}; the gate publishes the note.
     */
    async mint({ assetId, address, amount, reference }) {
      if (!Number.isSafeInteger(amount) || amount < 1) throw new TenantNotesError(400, "An amount is a positive integer", "invalid_amount");
      const { payTo, buildMint, outputsHash, MAX_AMOUNT } = await client();
      if (amount > MAX_AMOUNT) throw new TenantNotesError(400, "One mint places at most 2^48-1", "invalid_amount");
      checkAsset(assetId);
      const paid = await payTo(address, amount);
      const { issuance_id: issuanceId } = await issue(assetId, amount, reference, await outputsHash([paid.output]));
      const { envelope, noteIds } = await buildMint({ tenant, assetId, beacon: await beacon(), issuanceId, outputs: [paid], authorityKey: signer });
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
     * issuance) and queues it. The amounts are hidden: the transfer proof,
     * checked by the gate and the chain against the issuance's public
     * amount, shows the notes spent cover exactly the burn plus the change.
     * Returns {issuance_id, amount, note_ids}.
     */
    async cosignBurn(envelope) {
      const d = envelope?.data;
      if (envelope?.op !== "pay" || !d || !HEX32.test(d.burn || "") || typeof d.proof !== "string") throw new TenantNotesError(400, "Not a burning payment", "invalid_envelope");
      checkAsset(d.scoping_id);
      const pending = await query("issuances", d.scoping_id);
      const issuance = (Array.isArray(pending) ? pending : []).find((i) => i.issuance_id === d.burn);
      if (!issuance || !(issuance.delta < 0)) throw new TenantNotesError(409, "That burn is not pending", "issuance_not_pending");
      const { signAsAuthority } = await client();
      const { envelope: cosigned, noteIds } = await signAsAuthority(tenant, envelope, signer);
      await queue(cosigned);
      return { issuance_id: d.burn, amount: -issuance.delta, note_ids: noteIds };
    },

    /** The asset's public record: {asset_id, name, decimals, supply}. */
    supply: assetRecord,
    pendingIssuances: (assetId) => { checkAsset(assetId); return query("issuances", assetId); },
  };
}

module.exports = { createTenantNotes, TenantNotesError };
