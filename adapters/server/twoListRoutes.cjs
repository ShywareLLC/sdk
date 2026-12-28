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
// core "voting" (tenant polls, e.g. an org's proposals): envelopes are
// Thumbprint's ballot shape, {type: 2 (cast) | 6 (update) | 8 (sealed reveal), data}, and
// records/:scopingId answers the poll's inspection records. A weighted poll's
// ballot carries data.weight, which the enrollment binds.
//
// core "notes" (wire notes, clients/utilities/notesClient.js): envelopes are
// {op: "pay" | "mint", data} against one asset (scoping_id); records/:asset
// answers the asset's notes, and issuances/:asset, tree/:asset,
// nullifiers/:asset, registry (the tenant's member registry) and assets are
// added. Every output address must be one the gate issued and every pay and
// mint must carry its transfer proof (checked by the gate and the chain). A
// notes envelope names no identity, no amount and no note it spends (a pay
// names nullifiers and roots), and no RA links notes. A person's devices
// derive the same keys from the wire key's two halves (reconcilingAuthority.cjs
// mountWireHalfRoute serves the RA's).
//
// core "cam" (video integrity, clients/utilities/shycam.js): envelopes are a
// creator stream's registration {op: "submit", data} with payload
// {stream_key, kind}; POST append passes a record tx (type 3, signed by its
// stream's key, checked by the chain) straight to the ledger, and channel,
// stream and segments read the ledger. A registration's identity hash is over
// a fresh stream nonce, so onQueued gets one linkage entry per stream.
//
// The tenant is fixed here, never taken from the request. The server never
// signs for the device and never writes to the chain itself: the ledger API
// (shyware-api, localhost) accepts store writes only through the gate.
// onQueued receives (identity_hash, submission id) for the reconciling
// authority's off-chain linkage store, which is this server's to keep.

const crypto = require("node:crypto");
const mldsa = require("./mldsaKey.cjs");

const HEX32 = /^[0-9a-f]{64}$/;
const SCOPE = /^[A-Za-z0-9._:-]{1,128}$/;

const sha256 = (v) => crypto.createHash("sha256").update(v).digest("hex");

// The checks the gate makes on the envelope itself (enrollment and device
// signature), made here too so a forged envelope never reaches the linkage store.
// /attest answers base64, /identus/attest hex (mldsa.verify reads either).

// Thumbprint's ballot signature (core ballotrules): "[update:]nonce:poll:" +
// count, then each choice as "|<utf8 byte length>:<choice>".
function encodeChoices(choices) {
  const list = Array.isArray(choices) ? choices : [];
  return [String(list.length), ...list.map((c) => Buffer.byteLength(String(c), "utf8") + ":" + c)].join("|");
}
function ballotMessage(type, nonce, pollId, choices) {
  return (type === 6 ? "update:" : "") + nonce + ":" + pollId + ":" + encodeChoices(choices);
}

/** What the enrollment authority signs for a device key; a weighted poll's also binds the weight. */
function enrollmentDigest(pub, scope, identityHash, weight) {
  return crypto.createHash("sha256").update(pub + scope + identityHash + (weight === undefined ? "" : ":weight:" + weight)).digest();
}

// A sealed poll's cast or change signs its commitment in place of the choices;
// a reveal (type 8) signs the ballot id, choices and salt.
const sealedBallotMessage = (type, nonce, pollId, commitment) => (type === 6 ? "update:" : "") + nonce + ":" + pollId + ":sealed:" + commitment;
const revealMessage = (ballotId, pollId, choices, salt) => "reveal:" + ballotId + ":" + pollId + ":" + encodeChoices(choices) + ":" + salt;

function ballotSigned({ type, data }, scope, authorityKey) {
  try {
    if (!mldsa.PUB_HEX.test(data.voter_pub_key || "")) return false;
    const nonce = type === 2 ? data.submission_nonce : data.new_submission_nonce;
    const choices = type === 2 ? data.choices : data.new_choices;
    if (!Array.isArray(choices) || choices.some((c) => typeof c !== "string")) return false;
    if (data.weight !== undefined && !(Number.isSafeInteger(data.weight) && data.weight >= 1)) return false;
    if (data.commitment !== undefined && (!HEX32.test(data.commitment) || choices.length)) return false;
    const message = data.commitment !== undefined ? sealedBallotMessage(type, nonce, data.scoping_id, data.commitment) : ballotMessage(type, nonce, data.scoping_id, choices);
    if (!mldsa.verify(data.voter_pub_key, message, Buffer.from(data.voter_sig || "", "base64"))) return false;
    return mldsa.verify(authorityKey, enrollmentDigest(data.voter_pub_key, scope, data.identity_hash, data.weight), data.idv_attestation_sig);
  } catch {
    return false;
  }
}

// A reveal names no identity and changes no linkage: the gate checks that
// the key owns the ballot and that the choices open its commitment.
function revealSigned(data) {
  try {
    if (!mldsa.PUB_HEX.test(data.voter_pub_key || "") || !HEX32.test(data.old_submission_id || "") || !HEX32.test(data.salt || "")) return false;
    if (!Array.isArray(data.choices) || !data.choices.length || data.choices.some((c) => typeof c !== "string")) return false;
    return mldsa.verify(data.voter_pub_key, revealMessage(data.old_submission_id, data.scoping_id, data.choices, data.salt), Buffer.from(data.voter_sig || "", "base64"));
  } catch {
    return false;
  }
}

// chat and cam enrollments may name the entry's own submission id (cam's must).
function envelopeSigned({ op, data }, scope, authorityKey, entry) {
  try {
    if (!mldsa.PUB_HEX.test(data.device_pub_key || "")) return false;
    const payloadHash = op === "withdraw" ? "" : (typeof data.payload_json === "string" ? sha256(data.payload_json) : null);
    if (payloadHash === null) return false;
    const message = `${op}:${data.submission_nonce}:${scope}:${payloadHash}`;
    if (!mldsa.verify(data.device_pub_key, message, Buffer.from(data.device_sig || "", "base64"))) return false;
    const enrolled = (suffix) => mldsa.verify(authorityKey, crypto.createHash("sha256").update(data.device_pub_key + scope + data.identity_hash + suffix).digest(), data.idv_attestation_sig);
    return Boolean((entry && enrolled(":entry:" + submissionId(data.beacon_block_hash, data.submission_nonce))) || (entry !== "required" && enrolled("")));
  } catch {
    return false;
  }
}

// Wire notes (the gate's notesPublication.cjs builds the same address id).
// The transfer proof is the gate's and the chain's to verify (it needs the
// note tree and the registry); this only refuses what can't be admitted.
const addressMessage = (a) => crypto.createHash("sha256").update(`shynotes-address-v4\0${a.tenant}\0${a.kem_pub}\0${a.spend_point}\0${a.holder}`).digest();

function notesSigned(tenant, { op, data }, authorityKey) {
  try {
    const nullifiers = op === "pay" ? data.nullifiers : [];
    if (!Array.isArray(data.outputs) || !data.outputs.length || data.outputs.length > 8 || !Array.isArray(nullifiers) || nullifiers.length > 8) return false;
    if (op === "pay" && (!nullifiers.length || nullifiers.some((n) => !HEX32.test(n || "")) || !HEX32.test(data.notes_root || "") || !HEX32.test(data.registry_root || ""))) return false;
    if ("inputs" in data) return false; // a v4 pay names nullifiers, never the notes it spends
    if (data.outputs.some((o) => "amount" in o || "blind" in o)) return false; // an opening never leaves the payer
    if (data.outputs.some((a) => !a?.address || a.address.tenant !== tenant || !HEX32.test(a.address.spend_point || "") || !mldsa.verify(authorityKey, addressMessage(a.address), Buffer.from(String(a.address.sig || ""), "base64")))) return false;
    const proof = Buffer.from(String(data.proof || ""), "base64");
    return proof.length > 0 && proof.length <= 256 * 1024;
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
 * @param {string}  [o.core]           "store", "chat", "voting", "notes" or "cam"
 * @param {string}  [o.apiBase]        ledger API, default http://127.0.0.1:8095
 * @param {string}  [o.prefix]         default "/api/ledger"
 * @param {string[]|function} [o.scopes] scopes this consumer serves (array or (id) => bool)
 * @param {function}[o.onQueued]       async ({op, scoping_id, submission_id, identity_hash, old_submission_id});
 *                                   op is "cast" or "update" on voting
 * @param {function[]}[o.middleware]   e.g. [requireAuth] in front of submit
 * @param {string}   o.authorityPubKeyHex the admission gate's ML-DSA-65 key (hex): envelopes
 *                                   it did not enroll, or not signed by their device, are refused
 * @param {function}[o.fetchImpl]
 */
function mountTwoListRoutes(app, o) {
  const { tenant, authorityPubKeyHex, core = "store", apiBase = "http://127.0.0.1:8095", prefix = "/api/ledger", scopes, onQueued, middleware = [], fetchImpl = globalThis.fetch } = o || {};
  if (!/^[a-z0-9][a-z0-9_-]{0,62}$/.test(tenant || "")) throw new Error("mountTwoListRoutes: tenant is required");
  if (!mldsa.PUB_HEX.test(authorityPubKeyHex || "")) throw new Error("mountTwoListRoutes: authorityPubKeyHex (ML-DSA-65, hex) is required");
  if (!["store", "chat", "voting", "notes", "cam", "membership"].includes(core)) throw new Error("mountTwoListRoutes: core must be store, chat, voting, notes, cam or membership");
  const authorityKey = mldsa.publicKeyFromHex(authorityPubKeyHex, "authorityPubKeyHex");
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

  if (core === "membership") {
    // The member registry zk polls prove membership in: every leaf, so a
    // device building its proof never names its own.
    app.get(`${prefix}/registry`, (_req, res) => relay(res, `${root}/${tenant}/members/query/registry`));
    // A person's suspension of their own devices (registry tx 17): the enclave
    // signs it after the tenant's identity check (membership.js suspendDevices)
    // and the chain verifies that signature; this only forwards a tx 17 to the
    // ledger API, which is private. It removes the leaves from the registry from
    // the next block on: earlier payments, notes and releases stay as they are.
    app.post(`${prefix}/suspend`, ...middleware, async (req, res) => {
      const tx = req.body || {};
      if (tx.type !== 17 || !tx.data || typeof tx.data !== "object" || !Array.isArray(tx.data.commitments) || !tx.data.commitments.length ||
        tx.data.commitments.some((c) => !HEX32.test(c || ""))) return res.status(400).json({ error: "a suspension is the enclave-signed registry tx 17" });
      return relay(res, `${root}/${tenant}/members/tx`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(tx) });
    });
    app.post(`${prefix}/submit`, ...middleware, async (req, res) => {
      const { op, data } = req.body || {};
      if (op !== "register" || !data || typeof data !== "object" || data.scoping_id !== "registry") return res.status(400).json({ error: "a registration is {op: register, data} for scoping_id registry" });
      if (!HEX32.test(data.identity_hash || "") || !HEX32.test(data.commitment || "") || !HEX32.test(data.submission_nonce || "") || !HEX32.test(data.beacon_block_hash || "")) return res.status(400).json({ error: "invalid envelope" });
      let ok = false;
      try {
        ok = mldsa.verify(authorityKey, enrollmentDigest(data.voter_pub_key, `${tenant}/membership/${data.commitment}`, data.identity_hash), data.idv_attestation_sig) &&
          mldsa.verify(data.voter_pub_key, `membership-${op}:${data.submission_nonce}:${data.commitment}`, Buffer.from(String(data.voter_sig || ""), "base64"));
      } catch { ok = false; }
      if (!ok) return res.status(403).json({ error: "registration not enrolled or not signed by its device" });
      const body = { op, data: { ...data } };
      const { status } = await relay(res, `${root}/${tenant}/membership/submit`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      if (status === 202 && typeof onQueued === "function") {
        await Promise.resolve(onQueued({ op, scoping_id: "registry", identity_hash: data.identity_hash, old_submission_id: null, submission_id: data.commitment }))
          .catch((err) => console.error(`membership linkage for ${tenant}: ${err.message}`));
      }
    });
    return;
  }

  app.get(`${prefix}/records/:scopingId`, (req, res) => {
    if (!served(req.params.scopingId)) return res.status(404).json({ error: "unknown scope" });
    return relay(res, `${root}/${tenant}/${core}/query/${core === "voting" ? "inspection" : "records"}/${encodeURIComponent(req.params.scopingId)}`);
  });

  if (core === "notes") {
    app.get(`${prefix}/assets`, (_req, res) => relay(res, `${root}/${tenant}/notes/query/assets`));
    for (const q of ["issuances", "tree", "nullifiers"]) {
      app.get(`${prefix}/${q}/:scopingId`, (req, res) => {
        if (!served(req.params.scopingId)) return res.status(404).json({ error: "unknown scope" });
        return relay(res, `${root}/${tenant}/notes/query/${q}/${encodeURIComponent(req.params.scopingId)}`);
      });
    }
    // The tenant's member registry: a payer's device proves under its current root.
    app.get(`${prefix}/registry`, (_req, res) => relay(res, `${root}/${tenant}/members/query/registry`));
  }

  if (core === "cam") {
    const channelOk = (id) => /^[a-z0-9][a-z0-9._-]{0,63}$/.test(id || "") && served(id);
    app.get(`${prefix}/channel/:channelId`, (req, res) => {
      if (!channelOk(req.params.channelId)) return res.status(404).json({ error: "unknown channel" });
      return relay(res, `${root}/${tenant}/cam/query/channel/${req.params.channelId}`);
    });
    app.get(`${prefix}/stream/:channelId/:streamId`, (req, res) => {
      if (!channelOk(req.params.channelId) || !HEX32.test(req.params.streamId)) return res.status(404).json({ error: "unknown stream" });
      return relay(res, `${root}/${tenant}/cam/query/stream/${req.params.channelId}/${req.params.streamId}`);
    });
    const segments = (req, res) => {
      const from = req.params.from ?? "0";
      if (!channelOk(req.params.channelId) || !HEX32.test(req.params.streamId) || !/^\d{1,15}$/.test(from)) return res.status(404).json({ error: "unknown stream" });
      return relay(res, `${root}/${tenant}/cam/query/segments/${req.params.channelId}/${req.params.streamId}/${from}`);
    };
    app.get(`${prefix}/segments/:channelId/:streamId`, segments);
    app.get(`${prefix}/segments/:channelId/:streamId/:from`, segments);
    // A record proves itself (its stream's key signs it, bound to the chain
    // and tenant); the chain checks it, so no sign-in is asked for.
    app.post(`${prefix}/append`, (req, res) => {
      const { type, signature, data } = req.body || {};
      if (type !== 3 || typeof signature !== "string" || !data || typeof data !== "object" || !channelOk(data.channel_id)) return res.status(400).json({ error: "the body must be a cam record tx {type: 3, signature, data}" });
      return relay(res, `${root}/${tenant}/cam/tx`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ type, signature, data }) });
    });
  }

  app.post(`${prefix}/submit`, ...middleware, async (req, res) => {
    if (core === "voting") return submitBallot(req, res);
    if (core === "notes") return submitNotes(req, res);
    const { op, data } = req.body || {};
    if (!(core === "cam" ? ["submit"] : ["submit", "replace", "withdraw"]).includes(op) || !data || typeof data !== "object") return res.status(400).json({ error: core === "cam" ? "a stream registration is {op: submit, data}" : "the body must be {op, data}" });
    if (!served(data.scoping_id)) return res.status(404).json({ error: "unknown scope" });
    if (!HEX32.test(data.identity_hash || "") || !HEX32.test(data.submission_nonce || "") || !HEX32.test(data.beacon_block_hash || "")) return res.status(400).json({ error: "invalid envelope" });
    if (!envelopeSigned({ op, data }, `${tenant}/${core}/${data.scoping_id}`, authorityKey, { chat: "optional", cam: "required" }[core])) return res.status(403).json({ error: "envelope not enrolled or not signed by its device" });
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

  async function submitNotes(req, res) {
    const { op, data } = req.body || {};
    if (!["pay", "mint"].includes(op) || !data || typeof data !== "object") return res.status(400).json({ error: "the body must be {op: pay or mint, data}" });
    if (!served(data.scoping_id)) return res.status(404).json({ error: "unknown scope" });
    if (!HEX32.test(data.submission_nonce || "") || !HEX32.test(data.beacon_block_hash || "")) return res.status(400).json({ error: "invalid envelope" });
    if (!notesSigned(tenant, { op, data }, authorityKey)) return res.status(403).json({ error: "an address the gate did not issue, or a transfer without its proof" });
    await relay(res, `${root}/${tenant}/notes/submit`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ op, data }) });
  }

  async function submitBallot(req, res) {
    const { type, data } = req.body || {};
    if (![2, 6, 8].includes(type) || !data || typeof data !== "object") return res.status(400).json({ error: "the body must be {type: 2, 6 or 8, data}" });
    if (!served(data.scoping_id)) return res.status(404).json({ error: "unknown scope" });
    if (type === 8) {
      if (!HEX32.test(data.submission_nonce || "") || !HEX32.test(data.beacon_block_hash || "")) return res.status(400).json({ error: "invalid envelope" });
      if (!revealSigned(data)) return res.status(403).json({ error: "reveal not signed by the ballot's key" });
      return relay(res, `${root}/${tenant}/voting/submit`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ type, data }) });
    }
    const nonce = type === 2 ? data.submission_nonce : data.new_submission_nonce;
    if (!HEX32.test(data.identity_hash || "") || !HEX32.test(nonce || "") || !HEX32.test(data.beacon_block_hash || "") || (type === 6 && !HEX32.test(data.old_submission_id || ""))) return res.status(400).json({ error: "invalid envelope" });
    if (!ballotSigned({ type, data }, `${tenant}/voting/${data.scoping_id}`, authorityKey)) return res.status(403).json({ error: "ballot not enrolled or not signed by its device" });
    const { status } = await relay(res, `${root}/${tenant}/voting/submit`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ type, data }),
    });
    if (status === 202 && typeof onQueued === "function") {
      await Promise.resolve(onQueued({
        op: type === 2 ? "cast" : "update", scoping_id: data.scoping_id, identity_hash: data.identity_hash, old_submission_id: data.old_submission_id || null,
        submission_id: submissionId(data.beacon_block_hash, nonce),
      })).catch((err) => console.error(`two-list linkage for ${tenant}: ${err.message}`));
    }
  }
}

module.exports = { mountTwoListRoutes, submissionId, ballotMessage, enrollmentDigest };
