"use strict";

// notesTenant.cjs -- the one server flow for a wire-notes tenant (core
// domain/state/shynotes): every config whose money is notes (Oneway's usdce,
// Vaults' silo, ...) mounts this and declares only what is its own.
//
//   holders   GET  {prefix}/beacon | /assets | /records/:asset | /issuances/:asset
//                  | /tree/:asset | /nullifiers/:asset | /registry
//             POST {prefix}/submit | /dispatch   a payment its device proved (twoListRoutes, core "notes")
//             GET  {members}/registry, POST {members}/submit | /suspend   device registrations
//             POST {prefix}/wire-half             the RA's half of the person's wire key
//             POST /api/identity/didit-session    the device's one Didit check (when configured)
//   public    GET  /api/supply/:asset, /api/assets/:asset   supply as the chain records it
//   operator  POST {prefix}/asset                 open the manifest's asset (once)
//             POST {prefix}/mint {address, amount, ...}   mint into a holder's receive address
//   holder    POST {prefix}/redemptions {amount, ...}     a burn for the signed-in holder to carry out
//             POST {prefix}/redeem {envelope}             the holder's burning payment, co-signed
//
// No sign-in in front of submit, wire-half or the registry: the device's proofs
// authorize them, and a session would tie an account to the notes it spends.
//
// A config's own rules come in as hooks, each given the request:
//   mint(req)        -> {address, amount, reference?}  (default: the body's)
//   redemption(req)  -> {amount, reference?}           (default: the body's)
//   minted(req, r) / redeemed(req, r) / redemptionOpened(req, r)
//                    -> extra fields for the reply (and the config's own records)
// A hook throws an error with .status to refuse.

const { mountTwoListRoutes } = require("./twoListRoutes.cjs");
const { createReconcilingAuthority, mountWireHalfRoute, mountMembershipReinstateRoute } = require("./reconcilingAuthority.cjs");
const { createTenantNotes } = require("./tenantNotes.cjs");

/**
 * mountNotesTenant(app, {shyconfig, assetId, assetName, decimals?, ledgerApi?, authorityKey?, db,
 *   requireAuth, requireOperator, middleware?, prefix?, membersPrefix?, didit?, hooks?})
 *   authorityKey: the tenant authority's ML-DSA-65 seed (hex) or null (issuance off).
 *   didit: {apiKey, workflowId, callbackUrl} or null (Didit sessions off).
 * Returns {issuer, ra}.
 */
function mountNotesTenant(app, {
  shyconfig, assetId, assetName, decimals = 2, ledgerApi = "http://127.0.0.1:8095", authorityKey = null, db,
  requireAuth, requireOperator, middleware = [], prefix = "/api/notes", membersPrefix = "/api/members", didit = null, hooks = {},
  reconcileKey = null,
} = {}) {
  const tenant = shyconfig?.app?.id;
  if (!tenant || !assetId) throw new Error("mountNotesTenant: shyconfig.app.id and assetId are required");
  if (typeof requireAuth !== "function" || typeof requireOperator !== "function") throw new Error("mountNotesTenant: requireAuth and requireOperator are required");
  const enclavePubKeyHex = shyconfig.identity?.issuer_pubkey_hex;

  mountTwoListRoutes(app, { tenant, core: "notes", prefix, scopes: [assetId], authorityPubKeyHex: enclavePubKeyHex, apiBase: ledgerApi, signIn: [requireAuth] });
  mountTwoListRoutes(app, { tenant, core: "membership", prefix: membersPrefix, authorityPubKeyHex: enclavePubKeyHex, apiBase: ledgerApi, signIn: [requireAuth] });

  // reconcileKey (the manifest's deployment.reconcile_authority): the RA co-signs a suspended phone's reinstatement.
  const ra = createReconcilingAuthority({ db, tenant, core: "notes", apiBase: ledgerApi, enclavePubKeyHex, ...(reconcileKey ? { reconcileKey } : {}) });
  mountWireHalfRoute(app, { ra, prefix });
  if (ra.reconcilePubKeyHex) mountMembershipReinstateRoute(app, { ra, prefix });

  const issuer = authorityKey ? createTenantNotes({ tenant, chainId: shyconfig.app.chain_id, authorityKey, apiBase: ledgerApi }) : null;
  const route = (handler) => async (req, res) => {
    if (!issuer) return res.status(503).json({ error: "issuance is not configured" });
    try { res.status(201).json({ ok: true, ...(await handler(req)) }); }
    catch (e) { res.status(e.status || 500).json({ error: e.message, code: e.code }); }
  };
  const extra = async (name, req, result) => (hooks[name] ? { ...result, ...(await hooks[name](req, result)) } : result);

  app.get(["/api/supply/:assetId", "/api/assets/:assetId"], ...middleware, async (req, res) => {
    if (req.params.assetId !== assetId) return res.status(404).json({ error: "unknown asset" });
    try {
      const r = await fetch(`${ledgerApi}/v1/${tenant}/notes/query/asset/${encodeURIComponent(assetId)}`, { signal: AbortSignal.timeout(15000) });
      if (r.status !== 200) return res.status(r.status === 404 || r.status === 422 ? 404 : 503).json({ error: r.status === 503 ? "ledger unavailable" : "asset not open yet" });
      const asset = await r.json();
      res.json({ ok: true, assetId: asset.asset_id, name: asset.name, decimals: asset.decimals, supply: asset.supply, asset });
    } catch {
      res.status(503).json({ error: "ledger unavailable" });
    }
  });

  app.post(`${prefix}/asset`, ...middleware, requireAuth, requireOperator, route((req) =>
    issuer.openAsset({ assetId, name: req.body?.name || assetName, decimals: req.body?.decimals ?? decimals })));

  app.post(`${prefix}/mint`, ...middleware, requireAuth, requireOperator, route(async (req) => {
    const m = hooks.mint ? await hooks.mint(req) : { address: req.body?.address, amount: req.body?.amount, reference: req.body?.reference };
    return extra("minted", req, await issuer.mint({ assetId, ...m }));
  }));

  app.post(`${prefix}/redemptions`, ...middleware, requireAuth, route(async (req) => {
    const r = hooks.redemption ? await hooks.redemption(req) : { amount: req.body?.amount, reference: req.body?.reference };
    return extra("redemptionOpened", req, await issuer.redemption({ assetId, ...r }));
  }));

  app.post(`${prefix}/redeem`, ...middleware, requireAuth, route(async (req) =>
    extra("redeemed", req, await issuer.cosignBurn(req.body?.envelope))));

  if (didit?.apiKey && didit?.workflowId) {
    const { mountDiditSessionRoute } = require("./diditSession.cjs");
    // The session's user id is "<Didit application>:<uid>"; the enclave reads it with
    // that application's key, and each config's Didit application is its app id.
    mountDiditSessionRoute(app, { tenant, middleware: [requireAuth], getUid: (req) => req.uid, apiKey: didit.apiKey, workflowId: didit.workflowId, callbackUrl: didit.callbackUrl });
  }

  return { issuer, ra };
}

module.exports = { mountNotesTenant };
