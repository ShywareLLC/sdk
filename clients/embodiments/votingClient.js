/**
 * App-facing web SDK for the shyware anonymous submission protocol layer.
 *
 * Apps should treat this client as the only entrypoint into the protocol:
 * submission type reads, submission construction, payload submission, and receipt policy all flow
 * through this module so product surfaces cannot silently skip steps.
 */

import { CoverTrafficDispatcher, DISPATCH_BYTES } from "../../adapters/ledger/coverTraffic.js";

import { createIdentityResolver } from "../../protocol/identity/identityClient.js";
import { enrollDeviceSecret as sharedEnrollDeviceSecret, attestScope } from "../utilities/enrollment.js";
import { ledgerTenant, voteScope } from "../utilities/tenancy.js";
import { generateKey as generateMldsaKey } from "../utilities/mldsa.js";
import { MEMBERSHIP_SCOPE, buildRegistration, isRegistered, proveMembership } from "../utilities/membership.js";

export { createBrowserKey, openDelegatedCredential, sealDelegatedCredential, encodeApprovalQr, parseApprovalQr, delegationReceipt, browserKeyCommitment } from "./browserDelegation.js";

export const SUBMISSION_MANIFEST_CONTRACT_VERSION = "shyvoting-v1"; // For compatibility, but protocol is general
export const VOTING_MANIFEST_CONTRACT_VERSION = "shyvoting-v1";

function requiredWebCrypto() {
  if (!globalThis.crypto?.subtle) {
    throw new Error("Web Crypto API is required by the shyware voting client.");
  }
  return globalThis.crypto;
}

function normalizeBase(base) {
  if (base == null || base === "") return "";
  return String(base).endsWith("/") ? String(base).slice(0, -1) : String(base);
}

function joinBaseAndPath(base, path) {
  const normalizedBase = normalizeBase(base);
  return `${normalizedBase}${path}`;
}

async function sha256hex(str) {
  const buf = new TextEncoder().encode(str);
  const hash = await requiredWebCrypto().subtle.digest("SHA-256", buf);
  return Array.from(new Uint8Array(hash))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function hexToBytes(hexStr) {
  if (!/^[0-9a-f]{64}$/i.test(hexStr)) {
    throw new Error("A 32-byte hexadecimal beacon and nonce are required.");
  }
  const bytes = new Uint8Array(hexStr.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hexStr.substr(i * 2, 2), 16);
  }
  return bytes;
}

// Matches ShywareLLC/core's protocol/submission/nonce.go DeriveSubmissionID
// EXACTLY: submission_id = SHA-256(beacon_block_hash_bytes || nonce_bytes),
// raw byte concatenation after hex-decoding each input, not a textual/string
// concatenation (sha256hex(str) above hashes UTF-8 bytes of a string, which
// is a different computation entirely -- found live 2026-10-07: the
// previous callers of this used sha256hex(hexNonce) alone, omitting the
// beacon entirely, so the client-computed submissionId never matched the
// chain's real on-chain value for any ballot that actually fetched a live
// beacon. See OPS.md's 2026-10-07 entry for the full finding.
async function deriveSubmissionIdHex(beaconBlockHash, nonceHex) {
  const beaconBytes = hexToBytes(beaconBlockHash);
  const nonceBytes = hexToBytes(nonceHex);
  const combined = new Uint8Array(beaconBytes.length + nonceBytes.length);
  combined.set(beaconBytes, 0);
  combined.set(nonceBytes, beaconBytes.length);
  const hash = await requiredWebCrypto().subtle.digest("SHA-256", combined);
  return Array.from(new Uint8Array(hash))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function stableStringify(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }

  if (Array.isArray(value)) {
    return `[${value.map((item) => stableStringify(item)).join(",")}]`;
  }

  const keys = Object.keys(value).sort();
  const entries = keys.map(
    (key) => `${JSON.stringify(key)}:${stableStringify(value[key])}`
  );
  return `{${entries.join(",")}}`;
}

function resolveSubmissionIdentifierDerivationMode(manifest) {
  const mode =
    manifest?.anon_layer?.submission_identifier_derivation ?? "nonce_only";
  if (mode === "nonce_only" || mode === "nonce_plus_payload") {
    return mode;
  }
  return "nonce_only";
}

// Matches ShywareLLC/core's protocol/ballotrules.DeriveBallotID exactly:
// nonce_plus_payload mode never involves the beacon (SHA-256(nonce:payload));
// nonce_only mode (the default) is SHA-256(beacon||nonce) when a beacon hash
// is available, falling back to SHA-256(nonce) alone only for the same
// test/legacy case Go's own ComputeBallotID documents (empty beacon).
async function deriveSubmissionIdentifier({ nonceHex, payload, manifest, beaconBlockHash = "" }) {
  const mode = resolveSubmissionIdentifierDerivationMode(manifest);
  if (mode === "nonce_plus_payload") {
    const canonicalPayload = stableStringify(payload);
    return sha256hex(`${nonceHex}:${canonicalPayload}`);
  }
  if (beaconBlockHash) {
    return deriveSubmissionIdHex(beaconBlockHash, nonceHex);
  }
  return sha256hex(nonceHex);
}

// Fetches a fresh beacon (recent canonical block hash + height) from the
// relay's own CometBFT-backed /health endpoint. Required on every ballot:
// the Go core's ValidateBeacon does an exact (post-lowercasing) string
// comparison against its own beacon window, and rejects anything stale or
// malformed (ShywareLLC/core domain/state -- see VotingClient.swift's
// fetchBeacon for the exact iOS-side equivalent this mirrors).
async function fetchBeacon(getFn) {
  const status = await getFn("/health");
  const height = Number(status?.result?.sync_info?.latest_block_height);
  if (!Number.isFinite(height)) {
    throw new Error("Invalid latest_block_height in /health response");
  }
  const hash = String(status?.result?.sync_info?.latest_block_hash ?? "").toLowerCase();
  return { hash, height };
}

// Device enrollment and ballot-key attestation against the deployment's IDV
// enclave (identity.attestation_service_base_url). Mirrors
// EnclaveAttestationClient in ShywareLLC/sdk-ios: right after Didit
// verification the device trades the session, once, for a device secret and
// an identity key (POST /device-secret/enroll); each ballot key is then
// attested with an HMAC over the request made with that secret plus the
// identity key (POST /attest). No Didit session id is ever sent with a ballot
// or put on the ledger -- session ids are not secret (Populist's server and
// past ledger entries hold them). Browsers can't pin the enclave's
// certificate on fetch(); this relies on ordinary browser TLS trust, a known
// platform limitation the iOS client doesn't share.
const enclaveBase = (manifest) => manifest?.identity?.attestation_service_base_url?.replace(/\/$/, "") || null;

// The enrollment itself is shared by every core (clients/utilities/enrollment.js).
export { createEnrollmentCommitment } from "../utilities/enrollment.js";

/// Trades a just-Approved Didit session (once) for this device's credential:
/// { userId, deviceId, secretHex, identityKeyHex }. `enrollmentSecretHex` is
/// the secret from createEnrollmentCommitment for this verification. A 409
/// (error.code "session_used") means the session was already used.
export async function enrollDeviceSecret({ manifest, sessionId, userId, enrollmentSecretHex, idToken }) {
  return sharedEnrollDeviceSecret({ gateBase: enclaveBase(manifest), sessionId, userId, enrollmentSecretHex, idToken });
}

// Returns { idvAttestationSigHex, identityHash } or null without a device
// credential. identityHash is the enclave's person-stable
// sha256(document_key || poll_id); it goes on the wire as data.identity_hash
// so the chain can verify the enclave's signature, which covers it.
async function attestWithEnclave({ manifest, device, voterPubKeyHex, pollId }) {
  if (!device || !enclaveBase(manifest)) return null;
  // A tenant on a shared ledger attests "<tenant>/voting/<poll>" on it (tenancy.js).
  const a = await attestScope({ gateBase: enclaveBase(manifest), device, devicePubHex: voterPubKeyHex,
    scope: voteScope(manifest, pollId), ledger: ledgerTenant(manifest)?.ledger });
  return { idvAttestationSigHex: a.idvAttestationSigHex, identityHash: a.identity_hash };
}

function hexToBase64(hexStr) {
  const bytes = new Uint8Array(hexStr.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hexStr.substr(i * 2, 2), 16);
  }
  return btoa(String.fromCharCode(...bytes));
}

function bufToHex(buf) {
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function bufToBase64(buf) {
  return btoa(String.fromCharCode(...new Uint8Array(buf)));
}

// Finding your own ballot on the public ledger. Each ballot record carries
// voter_pub_key_hash = sha256("partition-migration-auth:" + voter_pub_key +
// ":" + poll) (ShywareLLC/core types.VoteRecord). The device holds the
// per-poll key that cast the ballot, so it recomputes that commitment and
// picks its own current (not superseded) ballot from the poll's public
// records, with no server telling it which one is its own and no direction
// stored anywhere but the ledger. Only a device holding the key can do this;
// a device that lost it goes through recovery.
export async function ballotOwnerCommitment(voterPubKeyHex, scopingId) {
  return sha256hex(`partition-migration-auth:${voterPubKeyHex}:${scopingId}`);
}

export function pickOwnBallot(votes, ownerCommitment) {
  const records = Array.isArray(votes) ? votes : Object.values(votes || {});
  const mine = records.filter((v) => v && v.voter_pub_key_hash === ownerCommitment && !v.superseded);
  if (mine.length !== 1) return null;
  return { submissionId: mine[0].ballot_id, choices: mine[0].choices || [] };
}

// The device-signed form of a ballot's choices, matching
// ballotrules.EncodeChoices in ShywareLLC/core: the count, then each choice
// as its UTF-8 byte length and the choice, joined by "|" ("2|3:yes|2:no";
// a withdrawal is "0"). The signature covers the direction, so nothing
// between this device and the chain can change which way the ballot points.
export function encodeChoices(choices) {
  const list = choices || [];
  const utf8 = new TextEncoder();
  return [String(list.length), ...list.map((c) => `${utf8.encode(String(c)).length}:${c}`)].join("|");
}

export function castSigMessage(nonceHex, scopingId, choices) {
  return new TextEncoder().encode(`${nonceHex}:${scopingId}:${encodeChoices(choices)}`);
}

export function updateSigMessage(nonceHex, scopingId, newChoices) {
  return new TextEncoder().encode(`update:${nonceHex}:${scopingId}:${encodeChoices(newChoices)}`);
}

/// Builds a TxTypeBallotCast envelope matching the real server's wire schema
/// exactly (ShywareLLC/core protocol/tx/tx.go BallotCastData) -- field names,
/// the oracle-forgery-prevention device signature, the beacon, and the IDV
/// attestation are all required by the Go core's validateBallotCast; a
/// previous version of this function sent none of them (a client-computed
/// identity_hash instead, which the server never reads off the wire -- it
/// always re-derives identity_hash itself from voter_pub_key) and would
/// have been rejected outright by the real relay. Mirrors
/// VotingClient.buildBallot in ShywareLLC/sdk-ios field-for-field.
async function buildVoteEnvelope({
  manifest,
  scopingId,
  payload,
  device = null,
  partitionId = undefined,
  getFn,
  keypair = null,
  membershipSecretHex = null
}) {
  const nonceBytes = requiredWebCrypto().getRandomValues(new Uint8Array(32));
  const hexNonce = bufToHex(nonceBytes);
  const choices = Array.isArray(payload) ? payload : [payload];

  // Per-poll ML-DSA-65 key (clients/utilities/voteKeys, or mldsa.generateKey)
  // -- the IDV provider never holds this private
  // key (oracle-forgery prevention), only the resulting voter_pub_key/
  // voter_sig ever leave this function.
  //
  // Pass an existing keypair (e.g. persisted in localStorage, one per
  // (user, poll)) rather than relying on the default fresh-every-call
  // generation below whenever a call might be retried -- generating a new
  // keypair on every attempt means every retry after a transient failure
  // (network blip, an unrelated downstream error) looks like a *different*
  // voter to the IDV attestation enclave's one-time-use-per-poll replay
  // guard, permanently orphaning that poll for the underlying Didit
  // session on the very first failed attempt. Found live 2026-10-03 on the
  // iOS client, which had exactly this bug (VotingClient.buildBallot
  // generated Curve25519.Signing.PrivateKey() fresh every call) --
  // mirroring it here would just move the same bug to the web client.
  if (!keypair) keypair = await generateMldsaKey();
  const voterPubKeyHex = keypair.publicKeyHex;
  const deviceMsg = castSigMessage(hexNonce, scopingId, choices);
  const voterSigBuf = await keypair.sign(deviceMsg);
  const voterSigBase64 = bufToBase64(voterSigBuf);

  const beacon = await fetchBeacon(getFn);

  const data = {
    scoping_id: scopingId,
    choices,
    submission_nonce: hexNonce,
    beacon_block_hash: beacon.hash,
    beacon_block_height: beacon.height,
    timestamp: Math.floor(Date.now() / 1000),
    voter_pub_key: voterPubKeyHex,
    voter_sig: voterSigBase64,
    ...(partitionId ? { partition_id: partitionId } : {})
  };

  // A zk poll (Thumbprint's own ledger): the cast proves membership in the
  // member registry for this key and nonce (clients/utilities/membership.js).
  if (!ledgerTenant(manifest)) {
    const poll = await getFn(`/polls/${encodeURIComponent(scopingId)}`).catch(() => null);
    if ((poll?.poll || poll)?.zk === true) {
      if (!membershipSecretHex) throw Object.assign(new Error("This poll needs this device's membership; verify your identity on it first"), { code: "membership_required" });
      const registry = await getFn("/membership");
      if (!(await isRegistered({ secretHex: membershipSecretHex, registry }))) {
        throw Object.assign(new Error("Your membership is being registered on the ledger; try again in a minute"), { code: "membership_pending" });
      }
      data.membership = await proveMembership({ secretHex: membershipSecretHex, registry, pollId: scopingId, voterPubHex: voterPubKeyHex, nonce: hexNonce });
    }
  }

  // identity_hash is enclave-attested (sha256(didit_document_key || poll_id),
  // computed inside the enclave -- this client never sees the document data
  // behind it), required on the wire for the chain to verify
  // idv_attestation_sig, which covers it: the chain has no way to recompute
  // this value itself. Also used for local receipt bookkeeping, same value.
  let identityHash = null;
  // No didit_session_id on the ballot: it would be public on the ledger.
  const attestation = await attestWithEnclave({ manifest, device, voterPubKeyHex, pollId: scopingId });
  if (attestation?.idvAttestationSigHex) {
    data.idv_attestation_sig = hexToBase64(attestation.idvAttestationSigHex);
    data.identity_hash = attestation.identityHash;
    identityHash = attestation.identityHash;
  }

  return {
    txJson: JSON.stringify({ type: 2, signature: "AQ==", data }),
    submissionId: await deriveSubmissionIdHex(beacon.hash, hexNonce),
    hexNonce,
    beaconBlockHash: beacon.hash,
    identityHash,
    voterPubKeyHex
  };
}

// Generalized: verifyReceipt for submission.
// beaconBlockHash must be the same one returned by the original
// buildVote/voteSubmission call (now persisted in the receipt) -- without
// it, nonce_only-mode submissionId cannot be reproduced at all, since the
// chain's own value is SHA-256(beacon||nonce), not SHA-256(nonce) alone.
async function verifyReceipt(
  hexNonce,
  expectedPayload,
  submissions,
  { manifest = null, beaconBlockHash = "" } = {}
) {
  if (resolveSubmissionIdentifierDerivationMode(manifest) === "nonce_only" && !beaconBlockHash) {
    throw new Error("Receipt verification requires the original beacon block hash.");
  }
  const submissionId = await deriveSubmissionIdentifier({
    nonceHex: hexNonce,
    payload: expectedPayload,
    manifest,
    beaconBlockHash
  });
  return submissions.some(
    (sub) =>
      sub.submission_id === submissionId && sub.payload === expectedPayload
  );
}

function normalizeRuntimeSignals(runtimeSignals = {}) {
  const rawWebSession = runtimeSignals.webSession ?? {};
  const webSessionExpiry = Number(
    rawWebSession.expiresAt ?? rawWebSession.expires_at ?? 0
  );
  const webSessionApproved =
    Boolean(rawWebSession.approved) &&
    (!Number.isFinite(webSessionExpiry) ||
      webSessionExpiry <= 0 ||
      webSessionExpiry > Date.now());

  // serverPosture is set by the app after calling the public posture endpoint
  // (GET /api/v1/posture), which resolves the participant's country from IP and
  // returns the operator-configured posture for that country. Pass
  // { serverPosture: 'write_only' } when the server reports a write-only country.
  // 'write_only' escalates over the manifest default; 'recoverable' does not
  // downgrade a manifest coercion_resistant default.
  const serverPosture =
    runtimeSignals.serverPosture === 'write_only' ? 'write_only' : null;

  return {
    playIntegrity: {
      available: Boolean(runtimeSignals.playIntegrity?.available),
      passed: Boolean(runtimeSignals.playIntegrity?.passed)
    },
    deviceAttestation: {
      trusted: Boolean(runtimeSignals.deviceAttestation?.trusted)
    },
    network: {
      hostile: Boolean(runtimeSignals.network?.hostile)
    },
    hsm: {
      available: runtimeSignals.hsm?.available !== false
    },
    serverPosture,
    webSession: {
      approved: webSessionApproved,
      expiresAt:
        Number.isFinite(webSessionExpiry) && webSessionExpiry > 0
          ? webSessionExpiry
          : null,
      allowedFunctions: Array.isArray(
        rawWebSession.allowedFunctions ?? rawWebSession.allowed_functions
      )
        ? [
            ...(rawWebSession.allowedFunctions ??
              rawWebSession.allowed_functions)
          ]
        : []
    }
  };
}

function parseRuntimeValue(raw) {
  if (raw == null || raw === "") return null;
  if (typeof raw === "object") return raw;
  try {
    return JSON.parse(raw);
  } catch {
    return raw;
  }
}

function normalizeWebSessionMode(rawValue) {
  const value = parseRuntimeValue(rawValue);
  if (value == null) return { approved: false };
  if (typeof value === "object") {
    const approved = Boolean(value.approved);
    const expiresAt = Number(value.expiresAt ?? value.expires_at ?? 0);
    if (
      approved &&
      Number.isFinite(expiresAt) &&
      expiresAt > 0 &&
      expiresAt <= Date.now()
    ) {
      return { approved: false, expiresAt };
    }
    return {
      approved,
      expiresAt: Number.isFinite(expiresAt) && expiresAt > 0 ? expiresAt : null,
      allowedFunctions: Array.isArray(
        value.allowedFunctions ?? value.allowed_functions
      )
        ? [...(value.allowedFunctions ?? value.allowed_functions)]
        : []
    };
  }

  const normalized = String(value).toLowerCase();
  return {
    approved:
      normalized === "approved" ||
      normalized === "pass" ||
      normalized === "trusted"
  };
}

export function readBrowserRuntimeSignals(
  manifest = null,
  {
    globalKeys = ["__SHYWARE_RUNTIME_SIGNALS__"],
    storagePrefix = "shyware_runtime",
    legacyStorageKeys = {},
    query = null
  } = {}
) {
  if (typeof window === "undefined") {
    return {};
  }

  const params = query ?? new URLSearchParams(window.location.search);
  const appId = manifest?.app?.id ?? "default";
  const globalSignals =
    globalKeys
      .map((key) => window[key])
      .find((value) => value && typeof value === "object") ?? {};

  const getStoredMode = (suffix) => {
    const scopedKey = `${storagePrefix}:${appId}:${suffix}`;
    const legacyKey = legacyStorageKeys[suffix];
    const readStore = (store) => {
      if (!store || typeof store.getItem !== "function") return null;
      return (
        store.getItem(scopedKey) ??
        (legacyKey ? store.getItem(legacyKey) : null)
      );
    };

    return (
      readStore(globalThis.sessionStorage) ?? readStore(globalThis.localStorage)
    );
  };

  const playIntegrityMode =
    params.get("pi") ??
    getStoredMode("play_integrity") ??
    globalSignals.playIntegrity?.mode ??
    "unavailable";

  const deviceIntegrityMode =
    params.get("device") ??
    getStoredMode("device_attestation") ??
    globalSignals.deviceAttestation?.mode ??
    "untrusted";

  const networkMode =
    params.get("network") ??
    getStoredMode("network") ??
    globalSignals.network?.mode ??
    "public";

  const hsmMode =
    params.get("hsm") ??
    getStoredMode("hsm") ??
    globalSignals.hsm?.mode ??
    globalSignals.hsm?.available ??
    "available";

  const webSessionMode = params.get("web") ??
    params.get("web_session") ??
    getStoredMode("web_session_approval") ??
    globalSignals.webSession ??
    globalSignals.webSession?.mode ?? { approved: false };

  return {
    playIntegrity: {
      available: playIntegrityMode !== "unavailable",
      passed: playIntegrityMode === "pass"
    },
    deviceAttestation: {
      trusted: deviceIntegrityMode === "trusted"
    },
    network: {
      hostile: networkMode === "hostile"
    },
    hsm: {
      available: !(
        hsmMode === false ||
        String(hsmMode).toLowerCase() === "unavailable" ||
        String(hsmMode).toLowerCase() === "false"
      )
    },
    webSession: normalizeWebSessionMode(webSessionMode)
  };
}

function buildFallbackReasons(fallbacks, normalized) {
  const reasons = [];

  if (
    fallbacks.write_only_on_missing_play_integrity &&
    (!normalized.playIntegrity.available || !normalized.playIntegrity.passed)
  ) {
    reasons.push("missing_play_integrity");
  }

  if (fallbacks.write_only_on_hostile_network && normalized.network.hostile) {
    reasons.push("hostile_network");
  }

  if (
    fallbacks.write_only_on_untrusted_device_attestation &&
    !normalized.deviceAttestation.trusted
  ) {
    reasons.push("untrusted_device_attestation");
  }

  if (fallbacks.write_only_on_hsm_unavailable && !normalized.hsm.available) {
    reasons.push("hsm_unavailable");
  }

  if (
    fallbacks.write_only_on_missing_web_session_approval &&
    !normalized.webSession.approved
  ) {
    reasons.push("missing_web_session_approval");
  }

  return reasons;
}

function webSessionField(webSession) {
  return webSession?.id && webSession?.secret ? { web_session: { id: webSession.id, secret: webSession.secret } } : {};
}

export function resolveEffectivePosture(manifest, runtimeSignals = {}) {
  const normalized = normalizeRuntimeSignals(runtimeSignals);
  const deployment = manifest?.deployment ?? null;
  const defaultPosture = deployment?.default_posture ?? "recoverable";
  const fallbacks = deployment?.runtime_fallbacks ?? {};
  const fallbackReasons = buildFallbackReasons(fallbacks, normalized);

  // Claim 9 — Browser write-only enforcement (attestation-unavailable instantiation
  // of Claim 3). In a browser environment, Play Integrity and native device
  // attestation (App Attest, Play Integrity API) are structurally unavailable: there
  // is no attested execution environment capable of suppressing readback at the OS
  // layer. When neither trust signal is present the SDK enforces write-only posture
  // regardless of the manifest's runtime_fallbacks configuration — suppressing all
  // participant-facing receipt-readback and payload-visibility paths.
  // If the caller supplies explicit attestation signals (e.g. via a native web-view
  // bridge that proxies Play Integrity), those signals are respected and the
  // manifest-governed fallback logic takes over as normal.
  const isBrowser = typeof window !== "undefined";
  const browserAttestationUnavailable =
    isBrowser &&
    !normalized.playIntegrity.available &&
    !normalized.playIntegrity.passed &&
    !normalized.deviceAttestation.trusted;

  const effectiveFallbackReasons = [...fallbackReasons];
  if (
    browserAttestationUnavailable &&
    !effectiveFallbackReasons.includes("browser_attestation_unavailable")
  ) {
    effectiveFallbackReasons.push("browser_attestation_unavailable");
  }

  let effectivePosture =
    defaultPosture === "coercion_resistant" ? "write_only" : "recoverable";
  if (effectiveFallbackReasons.length > 0) {
    effectivePosture = "write_only";
  }

  // Server-reported country posture: escalates to write_only when the operator
  // has configured this country as write-only via the posture dashboard.
  // Never downgrades — a manifest coercion_resistant default is unchanged.
  if (normalized.serverPosture === "write_only") {
    effectivePosture = "write_only";
  }

  return {
    configuredPosture: defaultPosture,
    effectivePosture,
    fallbackActive: effectiveFallbackReasons.length > 0,
    fallbackReasons: effectiveFallbackReasons,
    runtimeSignals: normalized,
    serverPostureActive: normalized.serverPosture === "write_only",
    writeOnly: effectivePosture === "write_only"
  };
}

function resolveEffectiveReceiptPolicy(manifest, runtimeSignals = {}) {
  const posture = resolveEffectivePosture(manifest, runtimeSignals);
  const receipts = manifest?.receipts ?? null;
  if (!receipts) return null;

  if (!posture.writeOnly) {
    return {
      ...receipts,
      effective_user_access: receipts.user_access,
      write_only: false
    };
  }

  return {
    ...receipts,
    match_store: "none",
    user_access: "never",
    effective_user_access: "never",
    write_only: true
  };
}

function isManagedReceiptStore(matchStore) {
  return [
    "firestore_plaintext",
    "firestore_encrypted",
    "cockroach_plaintext",
    "cockroach_encrypted"
  ].includes(matchStore);
}

function buildAuthorityMatrix(manifest, runtimeSignals = {}) {
  const posture = resolveEffectivePosture(manifest, runtimeSignals);

  return [
    {
      authority: "voter_hostile_state",
      canonical_blockchain_read: "anonymous_public_state_only",
      canonical_blockchain_write: "ballot_submission_only",
      private_reconcile_read: posture.writeOnly ? "none" : "policy_gated",
      private_reconcile_write: "none"
    },
    {
      authority: "voter_safe_recovery_context",
      canonical_blockchain_read: "anonymous_public_state_only",
      canonical_blockchain_write: "none",
      private_reconcile_read: posture.writeOnly ? "none" : "policy_gated",
      private_reconcile_write: "none"
    },
    {
      authority: "reconciling_authority",
      canonical_blockchain_read: "anonymous_public_state_only",
      canonical_blockchain_write: "none",
      private_reconcile_read: posture.writeOnly ? "disabled" : "read_only",
      private_reconcile_write: "none"
    },
    {
      authority: "adversary_public_chain_only",
      canonical_blockchain_read: "anonymous_public_state_only",
      canonical_blockchain_write: "none",
      private_reconcile_read: "none",
      private_reconcile_write: "none"
    }
  ];
}

export function assertVotingManifest(shyconfig) {
  if (shyconfig?.contract_version !== VOTING_MANIFEST_CONTRACT_VERSION) {
    throw new Error(
      `shyconfig must declare contract_version=${VOTING_MANIFEST_CONTRACT_VERSION} for voting apps.`
    );
  }

  if (!shyconfig?.anon_layer?.black_box_required) {
    throw new Error(
      "shyconfig must require the anonymous layer as a black box."
    );
  }

  const requiredFlows = new Set(shyconfig.anon_layer.required_flows ?? []);
  for (const flow of [
    "poll_read",
    "ballot_build",
    "ballot_submit",
    "receipt_verify"
  ]) {
    if (!requiredFlows.has(flow)) {
      throw new Error(`shyconfig is missing required voting flow: ${flow}`);
    }
  }

  if (!shyconfig.identity || shyconfig.identity.provider === "none") {
    throw new Error(
      "shyconfig must declare a real identity provider for voting apps."
    );
  }

  if (!shyconfig.receipts?.match_store) {
    throw new Error("shyconfig must declare receipt handling for voting apps.");
  }

  if (!shyconfig.receipts?.double_vote_enforcement) {
    throw new Error(
      "shyconfig must declare duplicate-vote enforcement for voting apps."
    );
  }

  if (!shyconfig.deployment?.default_posture) {
    throw new Error(
      "shyconfig must declare deployment posture for voting apps."
    );
  }

  if (!shyconfig.deployment?.runtime_fallbacks) {
    throw new Error(
      "shyconfig must declare runtime fallback posture rules for voting apps."
    );
  }

  // Claim 56 — operator-separation enforcement.
  // The RA must be a different legal and operational entity from the canonical ledger operator.
  // Two symmetric failure modes exist:
  //   (a) self_hosted: the deployment operator runs the ABCI node. If the same entity also
  //       runs the RA (ledger_operator), or omits the RA declaration, the chain collapses.
  //       Valid RA operators: 'shyware' or 'independent_third_party'.
  //   (b) community/hosted_dedicated: Shyware runs the canonical ledger. If Shyware also
  //       runs the RA ('shyware'), the chain collapses. The RA must be the deployment
  //       operator ('operator') or a contracted third party ('independent_third_party').
  const tier = shyconfig.deployment?.deployment_tier;
  const raOperator = shyconfig.deployment?.reconcile_authority?.operator;

  if (tier === "self_hosted") {
    if (!raOperator) {
      throw new Error(
        "self_hosted voting deployments must declare deployment.reconcile_authority.operator. " +
        "The RA must be a different entity from the canonical ledger operator (Claim 56). " +
        "Use 'shyware' (Shyware hosts your RA) or 'independent_third_party'."
      );
    }
    if (raOperator === "ledger_operator" || raOperator === "operator") {
      throw new Error(
        `self_hosted voting deployments cannot set reconcile_authority.operator to '${raOperator}'. ` +
        "The deployment operator is the ledger operator in a BYOL configuration. " +
        "An entity running both the ABCI node and the RA can join identity_hash → submission_id " +
        "without any collusion event, eliminating anonymity-to-operator. " +
        "Use 'shyware' or 'independent_third_party'."
      );
    }
  }

  if (tier === "community" || tier === "hosted_dedicated") {
    if (raOperator === "shyware") {
      throw new Error(
        `${tier} voting deployments cannot set reconcile_authority.operator to 'shyware'. ` +
        "Shyware is the canonical ledger operator in this tier. " +
        "An entity running both the canonical chain and the RA can join identity_hash → submission_id " +
        "without any collusion event, eliminating anonymity-to-operator. " +
        "Use 'operator' (you run your own RA) or 'independent_third_party'."
      );
    }
    if (raOperator === "ledger_operator") {
      throw new Error(
        `${tier} voting deployments cannot set reconcile_authority.operator to 'ledger_operator'. ` +
        "Use 'operator' or 'independent_third_party'."
      );
    }
  }
}

export function createVotingClient({
  defaultBase = "/api",
  defaultSubmitBase = null,
  voterRevealBase = null,
  storageKey = "shyware_api_base",
  fetchImpl = globalThis.fetch?.bind(globalThis),
  getAuthHeaders = null,
  manifest = null
} = {}) {
  if (!fetchImpl) {
    throw new Error("fetch is required by the shyware voting client.");
  }

  let runtimeSignals = normalizeRuntimeSignals();
  const identityResolver = createIdentityResolver(manifest);

  function getBase() {
    if (typeof localStorage === "undefined") return defaultBase;
    return localStorage.getItem(storageKey) || defaultBase;
  }

  function setBase(url) {
    if (typeof localStorage === "undefined") return;
    if (!url) {
      localStorage.removeItem(storageKey);
      return;
    }
    localStorage.setItem(storageKey, url);
  }

  function getSubmitBase() {
    return defaultSubmitBase == null ? getBase() : defaultSubmitBase;
  }

  async function resolveHeaders(extraHeaders = {}) {
    if (!getAuthHeaders) return extraHeaders;
    const authHeaders = await getAuthHeaders();
    return {
      ...authHeaders,
      ...extraHeaders
    };
  }

  async function get(path, { allowEmptyPolls = false } = {}) {
    let res;
    try {
      res = await fetchImpl(joinBaseAndPath(getBase(), path), {
        headers: await resolveHeaders()
      });
    } catch {
      if (allowEmptyPolls) return { polls: [] };
      throw new Error(
        "API not reachable - check Settings or your network connection."
      );
    }
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new Error(body.error ?? `HTTP ${res.status}`);
    }
    return res.json();
  }

  const cover = manifest?.deployment?.submission_dispatch === "cover_traffic"
    ? new CoverTrafficDispatcher(async encoded => {
        const res = await fetchImpl(joinBaseAndPath(getSubmitBase(), "/dispatch"), {
          method: "POST",
          headers: await resolveHeaders({ "Content-Type": "application/json" }),
          body: encoded,
          cache: "no-store",
          signal: AbortSignal.timeout(30000)
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const raw = await res.text();
        if (new TextEncoder().encode(raw).length !== DISPATCH_BYTES) throw new Error("Invalid dispatch response size");
        const result = JSON.parse(raw);
        if (!Number.isInteger(result.status) || result.status < 200 || result.status >= 300) {
          throw new Error(result.body?.error ?? `HTTP ${result.status}`);
        }
        return result.body;
      }, { ratePerMinute: manifest.deployment.cover_traffic_rate ?? 10 })
    : null;

  async function post(path, body) {
    if (cover && (path === "/ballots" || path === "/ballots/update")) {
      return cover.submit(path === "/ballots" ? "cast" : "update", body);
    }
    let res;
    try {
      res = await fetchImpl(joinBaseAndPath(getSubmitBase(), path), {
        method: "POST",
        headers: await resolveHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(body)
      });
    } catch {
      throw new Error(
        "API not reachable - check Settings or your network connection."
      );
    }
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw Object.assign(new Error(err.error ?? `HTTP ${res.status}`), { status: res.status });
    }
    return res.json();
  }

  /// Builds a TxTypeUpdateBallot envelope matching the real server's wire
  /// schema (ShywareLLC/core protocol/tx/tx.go BallotUpdateData). The
  /// previous version (buildUpdateFields) had the exact same bug
  /// buildVoteEnvelope had before being fixed: no voter_pub_key/voter_sig/
  /// beacon, a client-computed identity_hash the server never reads off
  /// BallotUpdateData at all. `newChoices: []` represents a rescission.
  ///
  /// `keypair` is required (not optional, unlike buildVoteEnvelope's default
  /// generate-if-absent) -- it must be the SAME keypair used for the
  /// original cast, since the chain re-derives identity_hash from
  /// voter_pub_key; a different key here would register as a different
  /// voter, not an update to the existing one.
  async function buildUpdateEnvelope({
    manifest,
    scopingId,
    oldSubmissionId,
    newChoices,
    device = null,
    getFn,
    keypair
  }) {
    if (!keypair) {
      throw new Error("buildUpdateEnvelope requires the same keypair used to cast the original ballot.");
    }
    const nonceBytes = requiredWebCrypto().getRandomValues(new Uint8Array(32));
    const hexNonce = bufToHex(nonceBytes);
    const voterPubKeyHex = keypair.publicKeyHex;
    // Matches ballotrules.BallotUpdateDeviceSigMessage in ShywareLLC/core:
    // the "update:" prefix keeps a cast signature from being replayed as an
    // update, and the new choices are signed with it.
    const deviceMsg = updateSigMessage(hexNonce, scopingId, newChoices);
    const voterSigBuf = await keypair.sign(deviceMsg);

    const beacon = await fetchBeacon(getFn);

    const data = {
      scoping_id: scopingId,
      old_submission_id: oldSubmissionId,
      new_submission_nonce: hexNonce,
      beacon_block_hash: beacon.hash,
      beacon_block_height: beacon.height,
      new_choices: newChoices,
      timestamp: Math.floor(Date.now() / 1000),
      voter_pub_key: voterPubKeyHex,
      voter_sig: bufToBase64(voterSigBuf)
    };

    // identity_hash is enclave-attested -- see buildVoteEnvelope's identical
    // comment above.
    const attestation = await attestWithEnclave({ manifest, device, voterPubKeyHex, pollId: scopingId });
    if (attestation?.idvAttestationSigHex) {
      data.idv_attestation_sig = hexToBase64(attestation.idvAttestationSigHex);
      data.identity_hash = attestation.identityHash;
      }

    return {
      txJson: JSON.stringify({ type: 6, signature: "AQ==", data }),
      submissionId: await deriveSubmissionIdHex(beacon.hash, hexNonce),
      hexNonce,
      beaconBlockHash: beacon.hash
    };
  }

  return {
    async getVoterReveal(pollId) {
      if (!voterRevealBase) throw new Error("A consumer voter reveal API base is required");
      const response = await fetchImpl(`${normalizeBase(voterRevealBase)}/polls/${encodeURIComponent(pollId)}/voter-reveal`);
      if (!response.ok) throw new Error("Voter reveal is unavailable");
      return response.json();
    },
    async registerVoterReveal({ pollId, sessionId }) {
      if (!voterRevealBase || !getAuthHeaders) throw new Error("Authenticated consumer voter reveal API is required");
      const response = await fetchImpl(`${normalizeBase(voterRevealBase)}/polls/${encodeURIComponent(pollId)}/voter-reveal`, {
        method: "POST", headers: { ...await getAuthHeaders(), "Content-Type": "application/json" },
        body: JSON.stringify({ sessionId })
      });
      if (!response.ok) throw new Error("Voter reveal registration failed; the vote is unchanged");
      return response.json();
    },
    initialize() {
      const posture = resolveEffectivePosture(manifest, runtimeSignals);
      const ra = manifest?.deployment?.reconcile_authority ?? null;
      return {
        contractVersion: manifest?.contract_version ?? null,
        appId: manifest?.app?.id ?? null,
        chainId: manifest?.app?.chain_id ?? null,
        apiBase: getBase(),
        submitBase: getSubmitBase(),
        raEndpoint: ra?.endpoint ?? getBase(),
        raOperator: ra?.operator ?? null,
        deploymentTier: manifest?.deployment?.deployment_tier ?? null,
        storageKey,
        identity: manifest?.identity ?? null,
        identityProfile: identityResolver.profile,
        signing: manifest?.signing ?? null,
        deployment: manifest?.deployment ?? null,
        receipts: resolveEffectiveReceiptPolicy(manifest, runtimeSignals),
        posture,
        requiredFlows: manifest?.anon_layer?.required_flows ?? []
      };
    },
    startCoverTraffic: () => cover?.start(),
    stopCoverTraffic: () => cover?.stop(),
    getBase,
    setBase,
    getSubmitBase,
    setRuntimeSignals(signals = {}) {
      runtimeSignals = normalizeRuntimeSignals(signals);
      return this.getEffectivePosture();
    },
    getRuntimeSignals: () => runtimeSignals,
    getManifest: () => manifest,
    getConfiguredPosture: () => manifest?.deployment?.default_posture ?? null,
    getEffectivePosture: () =>
      resolveEffectivePosture(manifest, runtimeSignals),
    getReceiptPolicy: () =>
      resolveEffectiveReceiptPolicy(manifest, runtimeSignals),
    getAuthorityMatrix: () => buildAuthorityMatrix(manifest, runtimeSignals),
    identityResolver,
    createIdentityCommitment(input, options = {}) {
      return identityResolver.createCommitment(input, options);
    },
    createIdentityProofHash(input, options = {}) {
      return identityResolver.createProofHash(input, options);
    },
    normalizeManagedIdentity(status) {
      return identityResolver.normalizeManagedIdentity(status);
    },
    normalizeByoid(input) {
      return identityResolver.normalizeByoid(input);
    },
    // Path suffixes below are matched against the real relay's actual routes
    // (ShywareLLC/core api/server/router.go) -- "/records" and
    // "/participants" were never real routes on this relay; the real ones
    // are "/votes" and "/voters".
    getAllSubmissions: (type = "polls") =>
      get(`/${type}`, { allowEmptyPolls: true }),
    getSubmission: (type, id) => get(`/${type}/${id}`),
    getSubmissionTally: (type, id) => get(`/${type}/${id}/tally`),
    getSubmissionRecords: (type, id) => get(`/${type}/${id}/votes`),
    getSubmissionParticipantCount: (type, id) =>
      get(`/${type}/${id}/voters`),
    getSubmissionConfirmedCount: (type, id) => get(`/${type}/${id}/confirms`),

    // personId/identityInput/proofHash were accepted here historically but
    // never actually reached the wire -- the Go core's BallotCastData has no
    // identity_hash field at all; it always re-derives identity_hash itself
    // from voter_pub_key. For the default Didit-attestation embodiment
    // (identity.provider: "didit"), the identity binding comes from the IDV
    // enclave's attestation, proven with this device's enrolled credential
    // (`device`, from enrollDeviceSecret) -- never a Didit session id.
    // Other identity modes (wallet, identus) are not yet wired into this
    // corrected envelope -- narrowing this fix to the embodiment this
    // deployment actually uses rather than guessing at the other two.
    async buildVote({ scopingId, payload, device = null, partitionId, keypair = null, membershipSecretHex = null }) {
      if (!scopingId || !payload) {
        throw new Error("scopingId and payload are required.");
      }
      const envelope = await buildVoteEnvelope({
        manifest,
        scopingId,
        payload,
        device,
        partitionId,
        getFn: get,
        keypair,
        membershipSecretHex
      });
      const posture = resolveEffectivePosture(manifest, runtimeSignals);
      if (posture.writeOnly) {
        return { writeOnly: true };
      }
      return envelope;
    },

    // Defaults to "ballots" -- the real relay's actual route
    // (ShywareLLC/core api/server/router.go: POST /ballots). The previous
    // default, "submissions", is not a route this relay has at all.
    submitVote: (txJson, type = "ballots") =>
      post(`/${type}`, { tx: txJson }),

    flushQueuedSubmissions: (type, id) => post(`/${type}/${id}/flush`, {}),

    // Recovery index: looks up every (poll_id, identity_hash) pair the
    // CALLER'S OWN Firebase account has used (server-verified from the
    // caller's own auth header, not a client-supplied id) -- a recovery aid
    // for the rare case where Didit's id_verification document matching
    // produces a different identity_hash for the same real person on a
    // later device. See ShywareLLC/core's UserIdentityIndexer.
    listMyIdentities: () => post("/recovery/identities", {}),

    // `webSession` ({id, secret}): an approval from the attested app. In a
    // location-gated deployment a browser votes only under one, unless its
    // exit country is restricted (then write-only); the relay says which in
    // `write_only`, and the result reports it.
    async voteSubmission({ scopingId, payload, device = null, partitionId, keypair = null, webSession = null, membershipSecretHex = null }) {
      const envelope = await buildVoteEnvelope({
        manifest,
        scopingId,
        payload,
        device,
        partitionId,
        getFn: get,
        keypair,
        membershipSecretHex
      });
      const response = await post("/ballots", { tx: envelope.txJson, ...webSessionField(webSession) });
      const posture = resolveEffectivePosture(manifest, runtimeSignals);
      if (posture.writeOnly || response?.write_only === true) {
        return { writeOnly: true };
      }
      return envelope;
    },

    // The member registry (zk polls) on Thumbprint's own ledger: registers
    // this device's commitment once, after its scan, or replaces it for the
    // same enrolled identity (a lost device; the relay, as reconciling
    // authority, approves). secretHex: 32 bytes the caller keeps with the
    // device's credential (newMembershipSecret), never sent. Resolves true
    // once the commitment is on the ledger, false while a registration just
    // sent waits for the next release. A member holds one commitment, so a
    // person already registered from another device gets code
    // "membership_elsewhere" unless the caller asks to move it here
    // (replace: true, the person's choice: the other device stops proving).
    async ensureMembership({ device, secretHex, replace = false }) {
      if (ledgerTenant(manifest)) throw new Error("A tenant's members register through its server (twoListRoutes core membership)");
      if (!device) throw new Error("This device isn't enrolled; verify your identity on it first");
      const registry = await get("/membership");
      if (await isRegistered({ secretHex, registry })) return true;
      const keypair = await generateMldsaKey();
      const a = await attestScope({ gateBase: enclaveBase(manifest), device, devicePubHex: keypair.publicKeyHex, scope: MEMBERSHIP_SCOPE });
      const op = (registry?.members || []).includes(a.identity_hash) ? "replace" : "register";
      if (op === "replace" && !replace) throw Object.assign(new Error("Your membership is on another device; move it to this one to vote in this poll here"), { code: "membership_elsewhere" });
      const beacon = await fetchBeacon(get);
      const envelope = await buildRegistration({ op, secretHex, keypair, voterPubHex: keypair.publicKeyHex,
        enrollment: { identity_hash: a.identity_hash, idv_attestation_sig: a.idvAttestationSigHex }, beacon });
      await post("/membership/register", envelope);
      return false;
    },

    // Device-receipt path (matches the real relay's two supported paths for
    // POST /ballots/update): the client already holds oldSubmissionId from
    // its own local receipt, so it builds and signs the full envelope
    // itself rather than sending bare fields for the server to reconcile.
    async rescindVote({ scopingId, oldSubmissionId, device = null, keypair }) {
      const envelope = await buildUpdateEnvelope({ manifest, scopingId, oldSubmissionId, newChoices: [], device, getFn: get, keypair });
      await post("/ballots/update", { tx: envelope.txJson });
      return envelope;
    },

    async replaceVote({ scopingId, oldSubmissionId, newPayload, device = null, keypair }) {
      const envelope = await buildUpdateEnvelope({ manifest, scopingId, oldSubmissionId, newChoices: [newPayload], device, getFn: get, keypair });
      await post("/ballots/update", { tx: envelope.txJson });
      return envelope;
    },

    // Your own current ballot on the ledger: {submissionId, choices}, or null.
    // First by the per-poll key (a read-cache device still holds the key that
    // cast it). With no ballot under that key and a Didit device credential
    // (`device`), the reconciled read: the enclave attests this key, the
    // relay's POST /recovery/target answers the submission id only (the RA
    // never returns choices, claim 56), and the choices are read from the
    // public ledger. Write-only polls are refused by the relay (404 -> null).
    // Deployments decide when a client may show it.
    async findMyBallot({ scopingId, keypair, device = null }) {
      if (!keypair) throw new Error("findMyBallot requires a per-poll keypair (the one that cast, or a fresh one with `device`).");
      const voterPubKeyHex = keypair.publicKeyHex;
      const votes = await get(`/polls/${encodeURIComponent(scopingId)}/votes`);
      const mine = pickOwnBallot(votes, await ballotOwnerCommitment(voterPubKeyHex, scopingId));
      if (mine || !device) return mine;
      const attestation = await attestWithEnclave({ manifest, device, voterPubKeyHex, pollId: scopingId });
      if (!attestation?.idvAttestationSigHex) return null;
      const timestamp = Math.floor(Date.now() / 1000);
      const deviceSig = await keypair.sign(
        new TextEncoder().encode(`shyware-recovery-target:v1:${voteScope(manifest, scopingId)}:${attestation.identityHash}:${timestamp}`));
      let target;
      try {
        target = await post("/recovery/target", {
          poll_id: scopingId, identity_hash: attestation.identityHash, voter_pub_key: voterPubKeyHex,
          idv_attestation_sig: attestation.idvAttestationSigHex, timestamp, device_sig: bufToBase64(deviceSig)
        });
      } catch (error) {
        if (error?.status === 404) return null;
        throw error;
      }
      const id = target?.submission_id;
      const record = id ? Object.values(Array.isArray(votes?.votes) ? votes.votes : votes || {}).find((v) => v?.ballot_id === id && !v.superseded) : null;
      return record ? { submissionId: id, choices: record.choices } : null;
    },

    // Reconciled update (the relay's other /ballots/update path): the client
    // holds no receipt; the relay finds the ballot through the reconciling
    // authority by the enclave-attested identity_hash and fills
    // old_submission_id itself. `newChoices: []` withdraws. The relay
    // requires the ballot's own per-poll key (same `keypair` as the cast) or
    // a fresh-scan recovery session, and recovery trust: App Attest, or for
    // a browser an app-approved `webSession` ({id, secret}). Resolves
    // {submissionId} of the new ballot (null when withdrawn).
    async updateVoteReconciled({ scopingId, newChoices, device = null, keypair, webSession = null }) {
      if (!keypair) throw new Error("updateVoteReconciled requires the per-poll keypair the ballot was cast with.");
      const nonceHex = bufToHex(requiredWebCrypto().getRandomValues(new Uint8Array(32)));
      const voterPubKeyHex = keypair.publicKeyHex;
      const voterSig = await keypair.sign(
        updateSigMessage(nonceHex, scopingId, newChoices));
      const attestation = await attestWithEnclave({ manifest, device, voterPubKeyHex, pollId: scopingId });
      if (!attestation?.idvAttestationSigHex) throw new Error("Reconciled update needs an attesting device credential.");
      const beacon = await fetchBeacon(get);
      await post("/ballots/update", {
        identity_hash: attestation.identityHash,
        scoping_id: scopingId,
        new_submission_nonce: nonceHex,
        beacon_block_hash: beacon.hash,
        beacon_block_height: beacon.height,
        new_choices: newChoices,
        timestamp: Math.floor(Date.now() / 1000),
        voter_pub_key: voterPubKeyHex,
        voter_sig: bufToBase64(voterSig),
        idv_attestation_sig: hexToBase64(attestation.idvAttestationSigHex),
        ...webSessionField(webSession),
      });
      return { submissionId: newChoices.length ? await deriveSubmissionIdHex(beacon.hash, nonceHex) : null };
    },

    // Web sessions approved by the attested app (relay web_session.go):
    // a browser opens one and shows `code`; the person enters it in the app.
    // Resolves {session_id, secret, code, expires_at, approved_ttl_s}.
    // The browser's key never goes to the relay: the browser shows it in its
    // QR code (encodeApprovalQr) and the phone seals its delegated credential
    // to it; status then carries the sealed credential as `credential`.
    // browserKeyXWing: a v2 browser key's publicKey (createBrowserKey({postQuantum: true})),
    // which the relay carries to the phone; the QR code carries its commitment.
    openWebSession: ({ browserKeyXWing } = {}) => post("/web-sessions", browserKeyXWing ? { browser_key_xwing: browserKeyXWing } : {}),
    // The browser's proof that it opened the credential (delegationReceipt),
    // which the approving phone checks.
    webSessionReceipt: ({ id, secret, receipt }) => post("/web-sessions/receipt", { session_id: id, secret, receipt }),
    // {state: "pending" | "approved" | "denied" | "expired", approved_until?}
    webSessionStatus: ({ id, secret }) => post("/web-sessions/status", { session_id: id, secret }),
    verifyReceipt: (hexNonce, expectedPayload, submissions, options = {}) =>
      verifyReceipt(hexNonce, expectedPayload, submissions, {
        manifest,
        ...options
      }),
    async getPrivateReceipt(scopingId) {
      const posture = resolveEffectivePosture(manifest, runtimeSignals);
      if (posture.writeOnly) return null;
      const receiptPolicy = resolveEffectiveReceiptPolicy(
        manifest,
        runtimeSignals
      );
      if (!isManagedReceiptStore(receiptPolicy?.match_store)) {
        return null;
      }
      return get(`/submission/receipt/${scopingId}`);
    },
    async savePrivateReceipt(scopingId, receipt) {
      const posture = resolveEffectivePosture(manifest, runtimeSignals);
      if (posture.writeOnly) return null;
      const receiptPolicy = resolveEffectiveReceiptPolicy(
        manifest,
        runtimeSignals
      );
      if (!isManagedReceiptStore(receiptPolicy?.match_store)) {
        return null;
      }
      return post("/submission/receipt", {
        scopingId,
        payload: receipt.payload,
        submissionId: receipt.submissionId,
        submissionNonce: receipt.submissionNonce,
        identityHash: receipt.identityHash,
        submittedAt: receipt.submittedAt
      });
    },
    // checkSubmissionPresence / getReattestationAudit / getIdvAudit /
    // getEligibilityActions below call routes that do not exist anywhere in
    // the currently deployed relay (ShywareLLC/core api/server/router.go's
    // route list is exhaustive: /health, /polls, /polls/{id}[/tally|/votes|
    // /voters|/confirms|/confirm|/flush], /ballots, /ballots/update -- no
    // /vote_exists, /reattestation_audit, /idv_audit, or /authority_actions
    // route exists). These are left in place rather than silently pointed
    // at a guessed path, since no server-side equivalent exists yet to
    // guess at; calling any of them today will 404. Building the
    // corresponding Go endpoints is a separate, larger task, not a client-
    // side wiring fix.
    checkSubmissionPresence: (submissionId) => get(`/vote_exists/${submissionId}`),

    getReattestationAudit: (scopingId) => get(`/reattestation_audit/${scopingId}`),

    getIdvAudit: (scopingId) => get(`/idv_audit/${scopingId}`),

    async getEligibilityActions({ scopingId, identityInput = null, personId = "" }) {
      const identityCommitment = await identityResolver.createCommitment(
        identityInput ?? personId,
        { namespace: "stable_identity" }
      );
      const identityHash = await sha256hex(identityCommitment + scopingId);
      return get(`/authority_actions/${scopingId}/${identityHash}`);
    }
  };
}

export function initializeFromShyConfig(shyconfig, options = {}) {
  assertVotingManifest(shyconfig);

  if (
    shyconfig.api?.requires_auth &&
    typeof options.getAuthHeaders !== "function"
  ) {
    throw new Error(
      "shyconfig requires authenticated voting API access, but no auth header provider was supplied."
    );
  }

  const client = createVotingClient({
    defaultBase: shyconfig.api?.base_url ?? "/api",
    defaultSubmitBase: shyconfig.api?.submit_base_url ?? null,
    voterRevealBase: shyconfig.api?.voter_reveal_base_url ?? null,
    storageKey:
      shyconfig.api?.storage_key ?? options.storageKey ?? "shyware_api_base",
    fetchImpl: options.fetchImpl,
    getAuthHeaders: options.getAuthHeaders,
    manifest: shyconfig
  });

  if (options.runtimeSignals) {
    client.setRuntimeSignals(options.runtimeSignals);
  }

  return client;
}
