"use strict";

// twoListRoutes.cjs -- the consumer server's half of a two-list core
// (clients/utilities/twoListClient.js is the device's half).
//
// Mounts, for one tenant and core, on the consumer's own Express app:
//   GET  <prefix>/beacon             a recent block hash for submission ids
//   GET  <prefix>/records/:scopingId the scope's public two lists
//   POST <prefix>/submit             a device-signed envelope, queued by the
//                                    ledger API until the admission gate
//                                    publishes it as a separated release; a
//                                    browser's carries admission {root, tag,
//                                    proof}, a one-time membership proof
//
// core "membership" (the tenant's member registry): submit is a device's
// registration; POST <prefix>/register-browser is a browser's, behind the
// sign-in, with the enclave's account_binding (browserDevice.js).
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
// Every core also gets, from the ledger API's per-tenant guard (core api/guard,
// the same checks Thumbprint's relay makes):
//   GET  <prefix>/presence           the request's assessed location and a
//                                    presence challenge for the device's verdict
//   POST <prefix>/attest/register    an iOS App Attest key's one-time registration
//   POST <prefix>/attest/integrity   its tripwire report (raw body, assertion over it)
//   POST <prefix>/attest/key-token       the asserting key's signed key token, for the enclave's /membership/bind (raw body)
//   POST <prefix>/dispatch           fixed-size cover traffic (DISPATCH_BYTES,
//                                    sent as application/octet-stream): kind
//                                    "dummy" is discarded by the ledger API,
//                                    kind <core> is checked here exactly as
//                                    /submit is, then the same bytes go on
// Every submission gets the tenant's posture from the ledger API (manifest
// default_posture and runtime_fallbacks; device attestation, carried by a
// dispatch). A "write_only" one leaves nothing on the device, but its linkage
// is kept, so it is recoverable once the person is in a safe country
// (recoveryLocationGate guards the RA's recovery routes), as on Thumbprint's
// relay. Only a tenant whose default is coercion_resistant keeps none: the
// ledger API answers linkage "none" and onQueued is not called.
// The country is the one Cloudflare saw, passed on with o.locationProof (the
// secret shyware-api --location-secret-file holds) only when the request came
// through Cloudflare. Without locationProof nothing is assessed.
//
// The tenant is fixed here, never taken from the request. The server never
// signs for the device and never writes to the chain itself: the ledger API
// (shyware-api, localhost) accepts store writes only through the gate.
// onQueued receives (identity_hash, submission id) for the reconciling
// authority's off-chain linkage store, which is this server's to keep.

const crypto = require("node:crypto");
const mldsa = require("./mldsaKey.cjs");
const { cloudflare } = require("./ohttpGateway.cjs");

/** core guard.DispatchBytes: every dispatch and its reply are exactly this long. */
const DISPATCH_BYTES = 131072;

const HEX32 = /^[0-9a-f]{64}$/;
const SCOPE = /^[A-Za-z0-9._:-]{1,128}$/;

const sha256 = (v) => crypto.createHash("sha256").update(v).digest("hex");

// The checks the gate makes on the envelope itself (enrollment and device
// signature), made here too so a forged envelope never reaches the linkage store.
// /attest answers base64, /identus/attest hex (mldsa.verify reads either).

// The ballot rules (core ballotrules) are shared: ballotRules.cjs.
const { encodeChoices, ballotMessage, sealedBallotMessage, revealMessage } = require("./ballotRules.cjs");

/** What the enrollment authority signs for a device key; a weighted poll's also binds the weight. */
function enrollmentDigest(pub, scope, identityHash, weight) {
  return crypto.createHash("sha256").update(pub + scope + identityHash + (weight === undefined ? "" : ":weight:" + weight)).digest();
}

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
    // A per-entry enrollment names its entry: a new entry's own id, or, for a
    // withdraw or replace, the entry it acts on (enrolled for this same key).
    const entryId = (op === "withdraw" || op === "replace") && HEX32.test(data.old_submission_id || "") ? data.old_submission_id : submissionId(data.beacon_block_hash, data.submission_nonce);
    return Boolean((entry && enrolled(":entry:" + entryId)) || (entry !== "required" && enrolled("")));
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

/** The account tag a tenant's web sessions are kept under (base64url, 43 chars). */
function webSessionAccount(tenant, uid) {
  return crypto.createHash("sha256").update(`shyware-web-session-account-v1\0${tenant}\0${uid}`).digest("base64url");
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
 * @param {string}  [o.locationProof]  the location secret shared with the ledger API (>= 32 bytes);
 *                                   default: the mode-600 file SHYWARE_LOCATION_PROOF_FILE names
 * @param {function}[o.uidOf]          the signed-in account of a request (default req.uid): names the
 *                                   account of a browser's web session (<prefix>/web-sessions/*)
 * @param {function[]}[o.signIn]       the sign-in check that sets it (e.g. [requireAuth]), on the web-session
 *                                   routes only: a write never carries the account (the server must not
 *                                   see an account next to a submission)
 * @param {function}[o.fetchImpl]
 */
function mountTwoListRoutes(app, o) {
  const { tenant, authorityPubKeyHex, core = "store", apiBase = "http://127.0.0.1:8095", prefix = "/api/ledger", scopes, onQueued, middleware = [], uidOf = (req) => req.uid, signIn = [], fetchImpl = globalThis.fetch } = o || {};
  const sessionAuth = signIn.length ? signIn : middleware;
  const locationProof = o?.locationProof !== undefined ? o.locationProof : deploymentLocationProof();
  if (locationProof !== undefined && String(locationProof).length < 32) throw new Error("mountTwoListRoutes: locationProof must be at least 32 bytes");
  if (!/^[a-z0-9][a-z0-9_-]{0,62}$/.test(tenant || "")) throw new Error("mountTwoListRoutes: tenant is required");
  if (!mldsa.PUB_HEX.test(authorityPubKeyHex || "")) throw new Error("mountTwoListRoutes: authorityPubKeyHex (ML-DSA-65, hex) is required");
  if (!["store", "chat", "voting", "notes", "cam", "membership"].includes(core)) throw new Error("mountTwoListRoutes: core must be store, chat, voting, notes, cam or membership");
  const authorityKey = mldsa.publicKeyFromHex(authorityPubKeyHex, "authorityPubKeyHex");
  const root = apiBase.replace(/\/$/, "") + "/v1";
  const served = (id) => SCOPE.test(id || "") && (!scopes || (typeof scopes === "function" ? scopes(id) : scopes.includes(id)));

  // The country Cloudflare saw, proved to the ledger API, only when this
  // request really came through Cloudflare.
  const located = (req) => {
    const country = typeof req.get === "function" ? req.get("cf-ipcountry") : "";
    return locationProof && country && cloudflare(req.ip) ? { "X-Shyware-Country": String(country), "X-Shyware-Location-Proof": String(locationProof) } : {};
  };

  // A submission's device posture inputs. Its attestation travels only with
  // a dispatch, whose exact bytes the token signs (a /submit body has been
  // re-encoded by the JSON parser); the device may ask for write-only.
  const submitHeaders = (req) => {
    const asked = typeof req.get === "function" && String(req.get("x-shyware-posture") || "").toLowerCase() === "write_only";
    return { ...located(req), ...(asked ? { "X-Shyware-Posture": "write_only" } : {}) };
  };
  // The signed-in account, as the ledger API's web sessions know it: an
  // opaque tag of this tenant and the account, set here only (a client's own
  // X-Shyware-Account is never forwarded).
  const accountHeaders = (req) => {
    const uid = uidOf(req);
    return typeof uid === "string" && uid ? { "X-Shyware-Account": webSessionAccount(tenant, uid) } : {};
  };
  const attestHeaders = (req) => {
    const token = typeof req.get === "function" ? req.get("x-attest-token") : "";
    const platform = typeof req.get === "function" ? req.get("x-attest-platform") : "";
    return token && /^(ios|android)$/.test(platform || "") ? { "X-Attest-Token": String(token), "X-Attest-Platform": platform } : {};
  };

  async function relay(res, url, init) {
    // Inside a dispatch (below): the checks above it have passed, so the
    // dispatch's own bytes go to the ledger API's dispatch, not a re-encoded body.
    if (res.dispatch) return res.dispatch.send();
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

  app.get(`${prefix}/presence`, (req, res) => {
    res.set("Cache-Control", "no-store");
    return relay(res, `${root}/${tenant}/presence`, { headers: located(req) });
  });

  // Browser sessions approved in the tenant's app (core api/guard/websession.go):
  // the browser opens one and shows its two-digit code; the person enters it in
  // the app, whose approval carries the phone's attestation over the exact body
  // (so /approve takes application/octet-stream, forwarded untouched). Every leg
  // is for the signed-in account only.
  for (const leg of ["", "/status", "/pending", "/approve", "/deny", "/receipt"]) {
    app.post(`${prefix}/web-sessions${leg}`, ...sessionAuth, async (req, res) => {
      res.set("Cache-Control", "no-store");
      if (!accountHeaders(req)["X-Shyware-Account"]) return res.status(401).json({ error: "authentication required" });
      let raw = await readRaw(req);
      if (raw === null) {
        if (leg === "/approve") return res.status(415).json({ error: "send an approval as application/octet-stream, before any JSON body parser" });
        raw = Buffer.from(JSON.stringify(req.body ?? {}));
      }
      if (raw.length > 32768) return res.status(400).json({ error: "invalid request" });
      const headers = { "Content-Type": "application/json", ...located(req), ...accountHeaders(req), ...(leg === "/approve" ? attestHeaders(req) : {}) };
      return relay(res, `${root}/${tenant}/web-sessions${leg}`, { method: "POST", headers, body: raw.length ? raw : Buffer.from("{}") });
    });
  }

  // An iOS App Attest key's one-time registration, under this tenant's app
  // identity (its manifest's deployment.device_attestation).
  app.post(`${prefix}/attest/register`, ...middleware, (req, res) => {
    const { keyId, attestation, challenge } = req.body || {};
    if (![keyId, attestation, challenge].every((v) => typeof v === "string" && v.length && v.length < 16384)) return res.status(400).json({ error: "the body is {keyId, attestation, challenge}" });
    return relay(res, `${root}/${tenant}/attest/register`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ keyId, attestation, challenge }) });
  });

  // An iOS app's device memory (core api device_memory.go): the tripwire report, and the key token the device
  // takes to the enclave to bind its key to its registry leaf (a tripped bound key is suspended on the registry).
  // The App Attest assertion covers the exact body, so the client sends it as application/octet-stream and
  // this proxy forwards those bytes untouched (no JSON parser may run first).
  for (const leg of ["integrity", "key-token"]) {
    app.post(`${prefix}/attest/${leg}`, ...middleware, async (req, res) => {
      res.set("Cache-Control", "no-store");
      const raw = await readRaw(req);
      if (raw === null) return res.status(415).json({ error: "send this body as application/octet-stream, before any JSON body parser" });
      if (!raw.length || raw.length > 16384) return res.status(400).json({ error: "invalid request" });
      return relay(res, `${root}/${tenant}/attest/${leg}`, { method: "POST", headers: { "Content-Type": "application/json", ...attestHeaders(req) }, body: raw });
    });
  }

  // Cover traffic. A dummy goes straight on (the ledger API discards it); a
  // real kind runs this core's /submit handler on the inner body, whose relay
  // then sends the dispatch's exact bytes, so an attestation over the whole
  // dispatch still covers it. Every reply is DISPATCH_BYTES long.
  app.post(`${prefix}/dispatch`, ...middleware, async (req, res) => {
    const raw = await readRaw(req);
    const forward = async () => {
      try {
        const r = await fetchImpl(`${root}/${tenant}/dispatch`, { method: "POST", headers: { "Content-Type": "application/octet-stream", ...submitHeaders(req), ...attestHeaders(req) }, body: raw, signal: AbortSignal.timeout(30000) });
        const text = Buffer.from(await r.arrayBuffer());
        if (r.status !== 200 || text.length !== DISPATCH_BYTES) throw new Error("bad dispatch reply");
        return text;
      } catch {
        return null;
      }
    };
    const padded = async (status, body) => {
      let frame = {};
      try {
        const r = await fetchImpl(`${root}/${tenant}/presence`, { headers: located(req), signal: AbortSignal.timeout(15000) });
        if (r.ok) frame = await r.json();
      } catch { /* not assessed */ }
      const json = JSON.stringify({ location_assessed: Boolean(frame.location_assessed), recovery_location_allowed: Boolean(frame.recovery_location_allowed),
        presence_challenge: String(frame.presence_challenge || ""), restricted_regions: Array.isArray(frame.restricted_regions) ? frame.restricted_regions : [], status, body });
      return Buffer.concat([Buffer.from(json), Buffer.alloc(DISPATCH_BYTES - Buffer.byteLength(json), " ")]);
    };
    const reply = (bytes) => res.status(200).set({ "Content-Type": "application/json", "Cache-Control": "no-store" }).send(bytes);
    if (raw === null) return res.status(415).json({ error: "send a dispatch as application/octet-stream, before any JSON body parser" });
    let envelope = null;
    try { envelope = JSON.parse(raw.toString("utf8")); } catch { envelope = null; }
    if (raw.length !== DISPATCH_BYTES || !envelope || envelope.kind === "dummy" || envelope.version !== 1) {
      const out = await forward(); // the ledger API refuses or discards it, padded
      return out ? reply(out) : reply(await padded(503, { error: "ledger unavailable" }));
    }
    if (envelope.kind !== core) return reply(await padded(400, { error: "invalid dispatch kind" }));
    let status = 200, body = {}, sent = null;
    const inner = { body: envelope.body, get: (h) => req.get(h), ip: req.ip, headers: req.headers };
    const capture = {
      dispatch: {
        send: async () => {
          sent = await forward();
          if (!sent) return { status: 503 };
          try { ({ status, body } = JSON.parse(sent.toString("utf8"))); } catch { status = 502; }
          return { status, body };
        },
      },
      status(code) { status = code; return this; },
      json(b) { body = b; return this; },
      set() { return this; },
    };
    await submitHandler(inner, capture);
    if (sent) return reply(sent);
    return reply(await padded(status, body));
  });

  if (core === "membership") {
    // The member registry zk polls prove membership in: every leaf, so a
    // device building its proof never names its own.
    app.get(`${prefix}/registry`, (_req, res) => relay(res, `${root}/${tenant}/members/query/registry`));
    // A person's suspension of their own devices (registry tx 17): the enclave
    // signs it after the tenant's identity check (membership.js suspendDevices)
    // and the chain verifies that signature; this only forwards a tx 17 to the
    // ledger API, which is private. The devices stay registered and stop counting
    // from the next block on: earlier payments, notes and releases stay as they are.
    app.post(`${prefix}/suspend`, ...middleware, async (req, res) => {
      const tx = req.body || {};
      if (tx.type !== 17 || !tx.data || typeof tx.data !== "object" || !Array.isArray(tx.data.commitments) || !tx.data.commitments.length ||
        tx.data.commitments.some((c) => !HEX32.test(c || ""))) return res.status(400).json({ error: "a suspension is the enclave-signed registry tx 17" });
      return relay(res, `${root}/${tenant}/members/tx`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(tx) });
    });
    // A reinstatement (registry tx 19): the gate's signature after the person's identity check and
    // the tenant RA's co-signature; the chain checks both. Forwarded as is.
    app.post(`${prefix}/reinstate`, ...middleware, async (req, res) => {
      const tx = req.body || {};
      const r = tx.data?.reinstatement;
      if (tx.type !== 19 || !r || typeof r !== "object" || !Array.isArray(r.commitments) || !r.commitments.length ||
        r.commitments.some((c) => !HEX32.test(c || "")) || typeof tx.data.reconciliation_signature !== "string") return res.status(400).json({ error: "a reinstatement is the gate- and RA-signed registry tx 19" });
      return relay(res, `${root}/${tenant}/members/tx`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(tx) });
    });
    app.post(`${prefix}/submit`, ...middleware, (req, res) => submitHandler(req, res));
    // A browser's registration (core embodiments/shyware/api/browser.go): the
    // one account-linked step a browser takes. Behind the sign-in, it names the
    // account to the ledger API, which admits it only under a web session the
    // account's phone approved for this leaf, with the enclave's binding of the
    // enrollment to the account. The browser's writes then prove membership in
    // zero knowledge (admission) and never name the account.
    app.post(`${prefix}/register-browser`, ...sessionAuth, (req, res) => {
      const account = accountHeaders(req);
      if (!account["X-Shyware-Account"]) return res.status(401).json({ error: "authentication required" });
      const b = req.body?.account_binding;
      if (!b || typeof b !== "object" || typeof b.account_tag !== "string" || typeof b.account_sig !== "string" || b.account_sig.length > 8192) {
        return res.status(400).json({ error: "a browser's registration carries the enclave's account_binding" });
      }
      return submitRegistration(req, res, { headers: account, extra: { account_binding: { account_tag: b.account_tag, account_sig: b.account_sig } } });
    });
  }

  async function submitRegistration(req, res, browser = null) {
    const { op, data } = req.body || {};
    if (op !== "register" || !data || typeof data !== "object" || data.scoping_id !== "registry") return res.status(400).json({ error: "a registration is {op: register, data} for scoping_id registry" });
    if (!HEX32.test(data.identity_hash || "") || !HEX32.test(data.commitment || "") || !HEX32.test(data.submission_nonce || "") || !HEX32.test(data.beacon_block_hash || "")) return res.status(400).json({ error: "invalid envelope" });
    let ok = false;
    try {
      ok = mldsa.verify(authorityKey, enrollmentDigest(data.voter_pub_key, `${tenant}/membership/${data.commitment}`, data.identity_hash), data.idv_attestation_sig) &&
        mldsa.verify(data.voter_pub_key, `membership-${op}:${data.submission_nonce}:${data.commitment}`, Buffer.from(String(data.voter_sig || ""), "base64"));
    } catch { ok = false; }
    if (!ok) return res.status(403).json({ error: "registration not enrolled or not signed by its device" });
    const body = { op, data: { ...data }, ...(browser?.extra || {}) };
    const { status, body: queued } = await relay(res, `${root}/${tenant}/membership/submit`, { method: "POST", headers: { "Content-Type": "application/json", ...submitHeaders(req), ...(browser?.headers || {}) }, body: JSON.stringify(body) });
    if (status === 202 && queued?.linkage !== "none" && typeof onQueued === "function") {
      await Promise.resolve(onQueued({ op, scoping_id: "registry", identity_hash: data.identity_hash, old_submission_id: null, submission_id: data.commitment }))
        .catch((err) => console.error(`membership linkage for ${tenant}: ${err.message}`));
    }
  }

  if (core === "membership") return;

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

  if (core !== "membership") app.post(`${prefix}/submit`, ...middleware, (req, res) => submitHandler(req, res));

  // A browser's write carries admission {root, tag, proof}: a one-time
  // membership proof that a registered, unsuspended device of the tenant made
  // it (core browser.go). It names no device and no account; anything else
  // in the body is dropped.
  const admissionOf = (body) => {
    const a = body?.admission;
    if (a === undefined) return {};
    if (!a || typeof a !== "object" || !HEX32.test(a.root || "") || !HEX32.test(a.tag || "") || typeof a.proof !== "string" || a.proof.length > 98304) return null;
    return { admission: { root: a.root, tag: a.tag, proof: a.proof } };
  };

  async function submitHandler(req, res) {
    if (core === "membership") return submitRegistration(req, res);
    if (core === "voting") return submitBallot(req, res);
    if (core === "notes") return submitNotes(req, res);
    const { op, data } = req.body || {};
    const admission = admissionOf(req.body);
    if (!admission) return res.status(400).json({ error: "admission is {root, tag, proof}" });
    if (!(core === "cam" ? ["submit"] : ["submit", "replace", "withdraw"]).includes(op) || !data || typeof data !== "object") return res.status(400).json({ error: core === "cam" ? "a stream registration is {op: submit, data}" : "the body must be {op, data}" });
    if (!served(data.scoping_id)) return res.status(404).json({ error: "unknown scope" });
    if (!HEX32.test(data.identity_hash || "") || !HEX32.test(data.submission_nonce || "") || !HEX32.test(data.beacon_block_hash || "")) return res.status(400).json({ error: "invalid envelope" });
    if (!envelopeSigned({ op, data }, `${tenant}/${core}/${data.scoping_id}`, authorityKey, { chat: "optional", cam: "required" }[core])) return res.status(403).json({ error: "envelope not enrolled or not signed by its device" });
    const { status, body: queued } = await relay(res, `${root}/${tenant}/${core}/submit`, {
      method: "POST", headers: { "Content-Type": "application/json", ...submitHeaders(req) }, body: JSON.stringify({ op, data, ...admission }),
    });
    if (status === 202 && queued?.linkage !== "none" && typeof onQueued === "function") {
      await Promise.resolve(onQueued({
        op, scoping_id: data.scoping_id, identity_hash: data.identity_hash, old_submission_id: data.old_submission_id || null,
        submission_id: submissionId(data.beacon_block_hash, data.submission_nonce),
      })).catch((err) => console.error(`two-list linkage for ${tenant}: ${err.message}`));
    }
  }

  async function submitNotes(req, res) {
    const { op, data } = req.body || {};
    if (!["pay", "mint"].includes(op) || !data || typeof data !== "object") return res.status(400).json({ error: "the body must be {op: pay or mint, data}" });
    if (!served(data.scoping_id)) return res.status(404).json({ error: "unknown scope" });
    if (!HEX32.test(data.submission_nonce || "") || !HEX32.test(data.beacon_block_hash || "")) return res.status(400).json({ error: "invalid envelope" });
    if (!notesSigned(tenant, { op, data }, authorityKey)) return res.status(403).json({ error: "an address the gate did not issue, or a transfer without its proof" });
    await relay(res, `${root}/${tenant}/notes/submit`, { method: "POST", headers: { "Content-Type": "application/json", ...submitHeaders(req) }, body: JSON.stringify({ op, data }) });
  }

  async function submitBallot(req, res) {
    const { type, data } = req.body || {};
    const admission = admissionOf(req.body);
    if (!admission) return res.status(400).json({ error: "admission is {root, tag, proof}" });
    if (![2, 6, 8].includes(type) || !data || typeof data !== "object") return res.status(400).json({ error: "the body must be {type: 2, 6 or 8, data}" });
    if (!served(data.scoping_id)) return res.status(404).json({ error: "unknown scope" });
    if (type === 8) {
      if (!HEX32.test(data.submission_nonce || "") || !HEX32.test(data.beacon_block_hash || "")) return res.status(400).json({ error: "invalid envelope" });
      if (!revealSigned(data)) return res.status(403).json({ error: "reveal not signed by the ballot's key" });
      return relay(res, `${root}/${tenant}/voting/submit`, { method: "POST", headers: { "Content-Type": "application/json", ...submitHeaders(req) }, body: JSON.stringify({ type, data, ...admission }) });
    }
    const nonce = type === 2 ? data.submission_nonce : data.new_submission_nonce;
    if (!HEX32.test(data.identity_hash || "") || !HEX32.test(nonce || "") || !HEX32.test(data.beacon_block_hash || "") || (type === 6 && !HEX32.test(data.old_submission_id || ""))) return res.status(400).json({ error: "invalid envelope" });
    if (!ballotSigned({ type, data }, `${tenant}/voting/${data.scoping_id}`, authorityKey)) return res.status(403).json({ error: "ballot not enrolled or not signed by its device" });
    const { status, body: queued } = await relay(res, `${root}/${tenant}/voting/submit`, {
      method: "POST", headers: { "Content-Type": "application/json", ...submitHeaders(req) }, body: JSON.stringify({ type, data, ...admission }),
    });
    if (status === 202 && queued?.linkage !== "none" && typeof onQueued === "function") {
      await Promise.resolve(onQueued({
        op: type === 2 ? "cast" : "update", scoping_id: data.scoping_id, identity_hash: data.identity_hash, old_submission_id: data.old_submission_id || null,
        submission_id: submissionId(data.beacon_block_hash, nonce),
      })).catch((err) => console.error(`two-list linkage for ${tenant}: ${err.message}`));
    }
  }
}

/**
 * Express middleware for recovery routes: the request must come through
 * Cloudflare from a country the ledger API assessed for this tenant and found
 * outside its restricted regions (its presence frame), else 403. A write-only
 * submission becomes recoverable only from there.
 */
function recoveryLocationGate({ tenant, apiBase = "http://127.0.0.1:8095", locationProof, fetchImpl = globalThis.fetch } = {}) {
  if (!/^[a-z0-9][a-z0-9_-]{0,62}$/.test(tenant || "")) throw new Error("recoveryLocationGate: tenant is required");
  const proof = locationProof !== undefined ? locationProof : deploymentLocationProof();
  const url = `${apiBase.replace(/\/$/, "")}/v1/${tenant}/presence`;
  return async (req, res, next) => {
    const country = typeof req.get === "function" ? req.get("cf-ipcountry") : "";
    let allowed = false;
    if (proof && country && cloudflare(req.ip)) {
      try {
        const r = await fetchImpl(url, { headers: { "X-Shyware-Country": String(country), "X-Shyware-Location-Proof": String(proof) }, signal: AbortSignal.timeout(15000) });
        allowed = r.ok && (await r.json()).recovery_location_allowed === true;
      } catch { allowed = false; }
    }
    if (!allowed) return res.status(403).set("Cache-Control", "no-store").json({ error: "recovery requires an assessed location outside restricted regions", code: "recovery_location" });
    next();
  };
}

// The deployment's location secret (one for every consumer on the host, the
// file shyware-api --location-secret-file reads), or undefined.
function deploymentLocationProof() {
  const file = process.env.SHYWARE_LOCATION_PROOF_FILE;
  if (!file) return undefined;
  const fs = require("node:fs");
  const info = fs.statSync(file);
  if ((info.mode & 0o077) !== 0) throw new Error(`${file} must be readable only by its owner`);
  return fs.readFileSync(file, "utf8").trim();
}

// The dispatch's exact bytes (an attestation may cover them), or null when a
// JSON body parser already consumed the stream.
function readRaw(req) {
  if (Buffer.isBuffer(req.body)) return Promise.resolve(req.body);
  if (req._body || req.readableEnded) return Promise.resolve(null);
  return new Promise((resolve) => {
    const chunks = [];
    let size = 0;
    req.on("data", (c) => { size += c.length; if (size <= DISPATCH_BYTES + 1) chunks.push(c); });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", () => resolve(Buffer.alloc(0)));
  });
}

/**
 * The tenant's member registry routes at <prefix> (default /api/members):
 * registry, submit (a device's registration), register-browser (a browser's,
 * behind signIn), suspend, reinstate, and the web sessions a phone approves a
 * browser's leaf through. Every per-core adapter calls this, so each consumer's
 * browsers can register; mounted once per app and prefix.
 */
const membersMounted = new WeakMap();
function mountMembers(app, { prefix = "/api/members", ...o } = {}) {
  const done = membersMounted.get(app) || new Set();
  membersMounted.set(app, done);
  if (done.has(prefix)) return;
  done.add(prefix);
  mountTwoListRoutes(app, { ...o, core: "membership", prefix });
}

module.exports = { mountTwoListRoutes, mountMembers, recoveryLocationGate, webSessionAccount, submissionId, ballotMessage, enrollmentDigest, DISPATCH_BYTES };
