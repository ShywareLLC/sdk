"use strict";

// twoListRoutes.cjs -- the consumer server's half of a two-list core
// (clients/utilities/twoListClient.js is the device's half).
//
// Mounts, for one tenant and core, on the consumer's own Express app:
//   GET  <prefix>/beacon             a recent block hash for submission ids
//   GET  <prefix>/records/:scopingId the scope's public two lists
//   POST <prefix>/submit             a device-signed envelope, queued by the
//                                    ledger API until the admission gate
//                                    publishes it as a separated release
//
// The tenant is fixed here, never taken from the request. The server never
// signs for the device and never writes to the chain itself: the ledger API
// (shyware-api, localhost) accepts store writes only through the gate.
// onQueued receives (identity_hash, submission id) for the reconciling
// authority's off-chain linkage store, which is this server's to keep.

const crypto = require("node:crypto");

const HEX32 = /^[0-9a-f]{64}$/;
const SCOPE = /^[A-Za-z0-9._:-]{1,128}$/;

const edKey = (hex) => crypto.createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(hex, "hex")]), format: "der", type: "spki" });
const sha256 = (v) => crypto.createHash("sha256").update(v).digest("hex");

// The checks the gate makes on the envelope itself (enrollment and device
// signature), made here too so a forged envelope never reaches the linkage store.
function envelopeSigned({ op, data }, scope, authorityKey) {
  try {
    if (!HEX32.test(data.device_pub_key || "")) return false;
    const payloadHash = op === "withdraw" ? "" : (typeof data.payload_json === "string" ? sha256(data.payload_json) : null);
    if (payloadHash === null) return false;
    const message = `${op}:${data.submission_nonce}:${scope}:${payloadHash}`;
    if (!crypto.verify(null, Buffer.from(message), edKey(data.device_pub_key), Buffer.from(data.device_sig || "", "base64"))) return false;
    const enrollment = crypto.createHash("sha256").update(data.device_pub_key + scope + data.identity_hash).digest();
    return crypto.verify(null, enrollment, authorityKey, Buffer.from(data.idv_attestation_sig || "", "base64"));
  } catch {
    return false;
  }
}

function submissionId(beaconHex, nonceHex) {
  return crypto.createHash("sha256").update(Buffer.concat([Buffer.from(beaconHex, "hex"), Buffer.from(nonceHex, "hex")])).digest("hex");
}

/**
 * @param {import("express").Router} app
 * @param {object}   o
 * @param {string}   o.tenant          this consumer's tenant id on the ledger
 * @param {string}  [o.core]           "store" (the only gated core today)
 * @param {string}  [o.apiBase]        ledger API, default http://127.0.0.1:8095
 * @param {string}  [o.prefix]         default "/api/ledger"
 * @param {string[]|function} [o.scopes] scopes this consumer serves (array or (id) => bool)
 * @param {function}[o.onQueued]       async ({op, scoping_id, submission_id, identity_hash, old_submission_id})
 * @param {function[]}[o.middleware]   e.g. [requireAuth] in front of submit
 * @param {string}   o.authorityPubKeyHex the admission gate's Ed25519 key (hex): envelopes
 *                                   it did not enroll, or not signed by their device, are refused
 * @param {function}[o.fetchImpl]
 */
function mountTwoListRoutes(app, o) {
  const { tenant, authorityPubKeyHex, core = "store", apiBase = "http://127.0.0.1:8095", prefix = "/api/ledger", scopes, onQueued, middleware = [], fetchImpl = globalThis.fetch } = o || {};
  if (!/^[a-z0-9][a-z0-9_-]{0,62}$/.test(tenant || "")) throw new Error("mountTwoListRoutes: tenant is required");
  if (!HEX32.test(authorityPubKeyHex || "")) throw new Error("mountTwoListRoutes: authorityPubKeyHex is required");
  const authorityKey = edKey(authorityPubKeyHex);
  const root = apiBase.replace(/\/$/, "") + "/v1";
  const served = (id) => SCOPE.test(id || "") && (!scopes || (typeof scopes === "function" ? scopes(id) : scopes.includes(id)));

  async function relay(res, url, init) {
    try {
      const r = await fetchImpl(url, { ...init, signal: AbortSignal.timeout(15000) });
      const body = await r.json().catch(() => ({}));
      res.status(r.status).json(body);
      return { status: r.status, body };
    } catch {
      res.status(503).json({ error: "ledger unavailable" });
      return { status: 503 };
    }
  }

  app.get(`${prefix}/beacon`, (_req, res) => relay(res, `${root}/beacon`));

  app.get(`${prefix}/records/:scopingId`, (req, res) => {
    if (!served(req.params.scopingId)) return res.status(404).json({ error: "unknown scope" });
    return relay(res, `${root}/${tenant}/${core}/query/records/${encodeURIComponent(req.params.scopingId)}`);
  });

  app.post(`${prefix}/submit`, ...middleware, async (req, res) => {
    const { op, data } = req.body || {};
    if (!["submit", "replace", "withdraw"].includes(op) || !data || typeof data !== "object") return res.status(400).json({ error: "the body must be {op, data}" });
    if (!served(data.scoping_id)) return res.status(404).json({ error: "unknown scope" });
    if (!HEX32.test(data.identity_hash || "") || !HEX32.test(data.submission_nonce || "") || !HEX32.test(data.beacon_block_hash || "")) return res.status(400).json({ error: "invalid envelope" });
    if (!envelopeSigned({ op, data }, `${tenant}/${core}/${data.scoping_id}`, authorityKey)) return res.status(403).json({ error: "envelope not enrolled or not signed by its device" });
    const { status } = await relay(res, `${root}/${tenant}/${core}/submit`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ op, data }),
    });
    if (status === 202 && typeof onQueued === "function") {
      await Promise.resolve(onQueued({
        op, scoping_id: data.scoping_id, identity_hash: data.identity_hash, old_submission_id: data.old_submission_id || null,
        submission_id: submissionId(data.beacon_block_hash, data.submission_nonce),
      })).catch((err) => console.error(`two-list linkage for ${tenant}: ${err.message}`));
    }
  });
}

module.exports = { mountTwoListRoutes, submissionId };
