// tenantBallot.js -- device side of a tenant's polls on a shared shyware
// ledger (an organization's proposals). Callers only, no UI.
//
// The ballot is Thumbprint's: a per-poll ML-DSA-65 key that never leaves the
// device signs "[update:]nonce:poll:<choices>", the enclave enrolls that key
// for the full scope "tenant/voting/<poll>", and the consumer's server queues
// the envelope for the admission gate (twoListRoutes core "voting").
//
// Keep each poll's key (persist its seed, clients/utilities/voteKeys or mldsa): it is
// what owns the ballot, so "change my vote" works without asking anyone.
// After an erase the key is gone; the ballot stays counted, and a new key
// changes it through a recovery update: the enclave signs the identity approval
// (the person verifies again), the tenant's reconciling authority the other
// (only for a ballot in that identity's linkage).

import { deviceProof, enclavePost, hexToBase64 } from "./enrollment.js";
import { submissionId, sha256Hex, recoveryTargetMessage } from "./twoListClient.js";
import { proveMembership } from "./membership.js";
import { toHex, toBase64 } from "./encoding.js";
import { createTwoListClient } from "./twoListClient.js";

const encoder = new TextEncoder();
const HEX32 = /^[0-9a-f]{64}$/;
const KEY_HEX = /^[0-9a-f]{3904}$/; // ML-DSA-65 public key

/** "tenant/voting/<poll>". */
export function pollScope(tenant, pollId) {
  if (!/^[a-z0-9][a-z0-9_-]{0,62}$/.test(tenant || "") || !/^[A-Za-z0-9._:-]{1,128}$/.test(pollId || "")) throw new Error("invalid tenant or poll id");
  return `${tenant}/voting/${pollId}`;
}

/** What the device signs (core ballotrules): "[update:]nonce:poll:" + count, then "|<utf8 length>:<choice>" each. */
export function ballotMessage(type, nonceHex, pollId, choices) {
  return (type === 6 ? "update:" : "") + nonceHex + ":" + pollId + ":" + encodeChoices(choices);
}

function encodeChoices(choices) {
  const list = Array.isArray(choices) ? choices : [];
  return [String(list.length), ...list.map((c) => encoder.encode(String(c)).length + ":" + c)].join("|");
}

/**
 * A sealed poll's ballot commitment (core ballotrules.SealedCommitment):
 * sha256("shyvoting-sealed-v1\0" + poll + "\0" + encoded choices + "\0" + salt), hex.
 */
export function sealedCommitment(pollId, choices, saltHex) {
  return sha256Hex("shyvoting-sealed-v1\0" + pollId + "\0" + encodeChoices(choices) + "\0" + saltHex);
}

/** What the device signs to cast or change a sealed ballot: the commitment stands for the choices. */
export const sealedBallotMessage = (type, nonceHex, pollId, commitment) => (type === 6 ? "update:" : "") + nonceHex + ":" + pollId + ":sealed:" + commitment;

/** What the device signs to reveal its sealed ballot while the poll is paused. */
export const revealMessage = (ballotId, pollId, choices, saltHex) => "reveal:" + ballotId + ":" + pollId + ":" + encodeChoices(choices) + ":" + saltHex;

/** The owner hash on this key's ballot: finds the device's own ballot in a poll's records. */
export function ballotOwnerHash(voterPubHex, pollId) {
  return sha256Hex(`partition-migration-auth:${voterPubHex}:${pollId}`);
}

/** What the device signs to ask its server which ballot of its person's to recover. */
export { recoveryTargetMessage };

/**
 * Builds and signs one ballot. type 2 casts; type 6 updates oldSubmissionId
 * (choices [] withdraws). enrollment: {identity_hash, idv_attestation_sig,
 * weight?} from the enclave for this key and poll; weight is required on a
 * weighted poll and must be the enrolled one. recoveryAuthorization: the
 * enclave's identity approval and the RA's co-signature, for an update from a key that doesn't own the ballot.
 * sealed: the poll is sealed; the envelope carries only the commitment, and
 * the result's `sealed` {choices, salt} must be kept with the poll's key to
 * reveal the ballot once the poll is paused (buildReveal). A sealed change
 * with choices [] withdraws.
 * membership: on a zk poll's cast, {secretHex, registry} (clients/utilities/
 * membership.js): the cast proves its member's registration for this key and
 * nonce. Changes need none; the ballot key owns the ballot.
 */
export async function buildBallot({ type = 2, pollId, keypair, voterPubHex, enrollment, beacon, choices, oldSubmissionId, recoveryAuthorization, sealed = false, membership }) {
  if (![2, 6].includes(type)) throw new Error("type is 2 (cast) or 6 (update); a reveal is buildReveal");
  if (!KEY_HEX.test(voterPubHex || "")) throw new Error("voterPubHex must be a 1952-byte ML-DSA-65 key in hex");
  if (!Array.isArray(choices) || (type === 2 && !choices.length)) throw new Error("choices are required");
  if (type === 6 && !HEX32.test(oldSubmissionId || "")) throw new Error("an update needs oldSubmissionId");
  const beaconHash = String(beacon?.hash || "").toLowerCase();
  if (!HEX32.test(beaconHash)) throw new Error("beacon {hash, height} is required");
  const nonce = toHex(globalThis.crypto.getRandomValues(new Uint8Array(32)));
  const salt = sealed && choices.length ? toHex(globalThis.crypto.getRandomValues(new Uint8Array(32))) : null;
  const commitment = salt ? await sealedCommitment(pollId, choices, salt) : null;
  const message = commitment ? sealedBallotMessage(type, nonce, pollId, commitment) : ballotMessage(type, nonce, pollId, sealed ? [] : choices);
  const sig = await keypair.sign(encoder.encode(message));
  const data = {
    scoping_id: pollId,
    voter_pub_key: voterPubHex,
    identity_hash: enrollment.identity_hash,
    idv_attestation_sig: enrollment.idv_attestation_sig,
    beacon_block_hash: beaconHash,
    beacon_block_height: Number(beacon.height),
    voter_sig: toBase64(sig),
    ...(Number.isSafeInteger(enrollment.weight) ? { weight: enrollment.weight } : {}),
  };
  const sent = sealed ? [] : [...choices];
  if (commitment) data.commitment = commitment;
  if (type === 2) Object.assign(data, { submission_nonce: nonce, choices: sent });
  if (membership) {
    if (type !== 2) throw new Error("only a cast proves membership");
    data.membership = await proveMembership({ ...membership, pollId, voterPubHex, nonce });
  }
  else Object.assign(data, { old_submission_id: oldSubmissionId, new_submission_nonce: nonce, new_choices: sent, ...(recoveryAuthorization ? { recovery_authorization: recoveryAuthorization } : {}) });
  // The outer signature is a placeholder, as in the Android and iOS clients:
  // the relay authenticates voter_sig inside data, and the admission gate
  // ignores the field.
  const id = await submissionId(beaconHash, nonce);
  return { envelope: { type, signature: "AQ==", data }, submissionId: id, ...(salt ? { sealed: { choices: [...choices], salt, commitment } } : {}) };
}

/**
 * Reveals a sealed ballot while its poll is paused (envelope type 8). The
 * key, choices and salt are the ones the cast kept. The beacon and nonce only
 * satisfy the queue's envelope shape; the ballot keeps its id.
 */
export async function buildReveal({ pollId, keypair, voterPubHex, ballotId, choices, salt, beacon }) {
  if (!KEY_HEX.test(voterPubHex || "")) throw new Error("voterPubHex must be a 1952-byte ML-DSA-65 key in hex");
  if (!HEX32.test(ballotId || "") || !HEX32.test(salt || "") || !Array.isArray(choices) || !choices.length) throw new Error("a reveal needs the ballot id, its choices and its salt");
  const beaconHash = String(beacon?.hash || "").toLowerCase();
  if (!HEX32.test(beaconHash)) throw new Error("beacon {hash, height} is required");
  const sig = await keypair.sign(encoder.encode(revealMessage(ballotId, pollId, choices, salt)));
  const data = { scoping_id: pollId, old_submission_id: ballotId, choices: [...choices], salt, voter_pub_key: voterPubHex, voter_sig: toBase64(sig),
    submission_nonce: toHex(globalThis.crypto.getRandomValues(new Uint8Array(32))), beacon_block_hash: beaconHash, beacon_block_height: Number(beacon.height) };
  return { envelope: { type: 8, signature: "AQ==", data }, submissionId: ballotId };
}

/** The signed body for the server's POST <ledger>/recovery/target. */
export async function recoveryTargetRequest({ tenant, pollId, keypair, voterPubHex, enrollment, now = () => Math.floor(Date.now() / 1000) }) {
  const scope = pollScope(tenant, pollId);
  const timestamp = now();
  const sig = await keypair.sign(encoder.encode(recoveryTargetMessage(scope, enrollment.identity_hash, timestamp)));
  return { poll_id: pollId, identity_hash: enrollment.identity_hash, voter_pub_key: voterPubHex, idv_attestation_sig: enrollment.idv_attestation_sig,
    ...(Number.isSafeInteger(enrollment.weight) ? { weight: enrollment.weight } : {}), timestamp, device_sig: toBase64(sig) };
}

/**
 * The enclave's identity approval of a recovery update (/recovery/tenant/authorize),
 * proven with the Didit device credential for the new key.
 * data: {scoping_id, identity_hash, old_submission_id, voter_pub_key, new_submission_nonce, new_choices}
 */
export async function authorizeRecovery({ gateBase, ledger, tenant, device, data, fetchImpl }) {
  const scope = pollScope(tenant, data.scoping_id);
  const proof = await deviceProof({ device, devicePubHex: data.voter_pub_key, scope });
  return enclavePost(gateBase, "/recovery/tenant/authorize", { ledger, scope, voter_pub_key: data.voter_pub_key, data, ...proof }, fetchImpl);
}

/**
 * The consumer server's org, proposal and ballot routes (orgRoles.cjs,
 * tenantGovernance.cjs, twoListRoutes.cjs core "voting").
 */
export function createOrgClient({ base = "/api/orgs", ledgerBase = "/api/ledger/voting", fetchImpl = globalThis.fetch, getHeaders, transport, writeOnly } = {}) {
  const chain = createTwoListClient({ base: ledgerBase, core: "voting", fetchImpl, getHeaders, transport, writeOnly });
  const join = (root, path) => root.replace(/\/$/, "") + path;
  async function call(url, init = {}) {
    const headers = { ...(init.body ? { "Content-Type": "application/json" } : {}), ...(getHeaders ? await getHeaders() : {}) };
    const res = await fetchImpl(url, { ...init, headers });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw Object.assign(new Error(body.error || `HTTP ${res.status}`), { status: res.status, code: body.code });
    return body;
  }
  const o = (p, init) => call(join(base, p), init);
  const post = (body) => ({ method: "POST", body: JSON.stringify(body ?? {}) });
  const id = encodeURIComponent;
  return {
    listOrgs: () => o(""),
    createOrg: ({ name, preset, displayName } = {}) => o("", post({ name, preset, display_name: displayName })),
    getOrg: (orgId) => o(`/${id(orgId)}`),
    createInvite: (orgId, { role, weight } = {}) => o(`/${id(orgId)}/invites`, post({ role, weight })),
    peekInvite: (token) => o(`/invites/${id(token)}`),
    acceptInvite: (token, { displayName } = {}) => o(`/invites/${id(token)}/accept`, post({ display_name: displayName })),
    updateMember: (orgId, memberId, { role, weight }) => o(`/${id(orgId)}/members/${id(memberId)}`, { method: "PATCH", body: JSON.stringify({ role, weight }) }),
    removeMember: (orgId, memberId) => o(`/${id(orgId)}/members/${id(memberId)}`, { method: "DELETE" }),
    leave: (orgId) => o(`/${id(orgId)}/leave`, post()),
    transferAuthorship: (orgId, memberId) => o(`/${id(orgId)}/author`, post({ member_id: memberId })),
    listProposals: (orgId) => o(`/${id(orgId)}/proposals`),
    openProposal: (orgId, { question, options, votingMethod, durationSeconds, displayName }) => o(`/${id(orgId)}/proposals`, post({ question, options, voting_method: votingMethod, duration_seconds: durationSeconds, display_name: displayName })),
    closeProposal: (orgId, pollId) => o(`/${id(orgId)}/proposals/${id(pollId)}/close`, post()),
    reopenProposal: (orgId, pollId, { durationSeconds } = {}) => o(`/${id(orgId)}/proposals/${id(pollId)}/reopen`, post({ duration_seconds: durationSeconds })),
    /** Deletes the proposal and all its records, on the chain and off it. */
    deleteProposal: (orgId, pollId) => o(`/${id(orgId)}/proposals/${id(pollId)}`, { method: "DELETE" }),
    records: (orgId, pollId) => o(`/${id(orgId)}/proposals/${id(pollId)}/records`),
    fetchGrant: (orgId, pollId, holderRef) => o(`/${id(orgId)}/proposals/${id(pollId)}/grant`, post({ holder_ref: holderRef })),
    beacon: chain.beacon,
    /** Sends a cast, change or reveal through the one submitter (a dispatch of kind "voting"). */
    submitBallot: chain.submit,
    presence: chain.presence,
    startCoverTraffic: chain.startCoverTraffic,
    stopCoverTraffic: chain.stopCoverTraffic,
    recoveryTarget: chain.recoveryTarget,
    cosignRecovery: chain.cosignRecovery,
    /** This key's ballot in the poll's records, or null. */
    async ownBallot(orgId, pollId, voterPubHex) {
      const { records } = await this.records(orgId, pollId);
      const owner = await ballotOwnerHash(voterPubHex, pollId);
      return (records?.votes || []).find((v) => v.voter_pub_key_hash === owner) || null;
    },
  };
}

/**
 * After an erase: change the person's ballot with a new key. enrollment is the
 * new key's (a fresh presentation with a grant). Returns the queued update.
 * sealed: the poll is sealed; the ballot recommits under the new key, which
 * then owns it, and the result's `sealed` {choices, salt} must be kept with
 * that key to reveal it once the poll is paused.
 */
export async function recoverAndChangeVote({ org, gateBase, ledger, tenant, orgId, pollId, device, keypair, voterPubHex, enrollment, choices, sealed = false }) {
  const target = await org.recoveryTarget(await recoveryTargetRequest({ tenant, pollId, keypair, voterPubHex, enrollment }));
  const beacon = await org.beacon();
  // The nonce must be the one the approval binds, so build first, then authorize that exact update.
  const draft = await buildBallot({ type: 6, pollId, keypair, voterPubHex, enrollment, beacon, choices, oldSubmissionId: target.old_submission_id, sealed });
  const d = draft.envelope.data;
  const approval = await authorizeRecovery({ gateBase, ledger, tenant, device,
    data: { scoping_id: pollId, identity_hash: d.identity_hash, old_submission_id: d.old_submission_id, voter_pub_key: voterPubHex, new_submission_nonce: d.new_submission_nonce, new_choices: d.new_choices, ...(d.commitment ? { commitment: d.commitment } : {}) } });
  const { reconciliation_signature, chain_reconciliation_signature } = await org.cosignRecovery(approval);
  d.recovery_authorization = { ...approval, reconciliation_signature, ...(chain_reconciliation_signature ? { chain_reconciliation_signature } : {}) };
  return { ...(await org.submitBallot(draft.envelope)), submissionId: draft.submissionId, oldSubmissionId: target.old_submission_id, ...(draft.sealed ? { sealed: draft.sealed } : {}) };
}

export { hexToBase64 };
