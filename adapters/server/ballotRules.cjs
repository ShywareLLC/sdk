// ballotRules.cjs -- the voting core's ballot rules, once, for every server
// adapter and consumer (core ballotrules; the client half is
// clients/utilities/ballotRules.js). Byte for byte with the chain and the enclave.
"use strict";

const crypto = require("node:crypto");

const sha256Hex = (s) => crypto.createHash("sha256").update(s).digest("hex");

/** Sorted-key JSON (must match the enclave's tenantGrants.cjs). */
function canonical(value) {
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (value && typeof value === "object") return "{" + Object.keys(value).sort().map((k) => JSON.stringify(k) + ":" + canonical(value[k])).join(",") + "}";
  return JSON.stringify(value);
}

/** core ballotrules.EncodeChoices: the count, then each choice as "|<utf8 byte length>:<choice>". */
function encodeChoices(choices) {
  const list = Array.isArray(choices) ? choices : [];
  return [String(list.length), ...list.map((c) => Buffer.byteLength(String(c), "utf8") + ":" + c)].join("|");
}

/** What a device signs to cast (type 2) or change (type 6) an open ballot. */
const ballotMessage = (type, nonce, pollId, choices) => (type === 6 ? "update:" : "") + nonce + ":" + pollId + ":" + encodeChoices(choices);
/** A sealed poll's cast or change signs its commitment in place of the choices. */
const sealedBallotMessage = (type, nonce, pollId, commitment) => (type === 6 ? "update:" : "") + nonce + ":" + pollId + ":sealed:" + commitment;
/** A reveal (type 8) signs the ballot id, choices and salt. */
const revealMessage = (ballotId, pollId, choices, salt) => "reveal:" + ballotId + ":" + pollId + ":" + encodeChoices(choices) + ":" + salt;
/** core ballotrules.SealedCommitment, hex. */
const sealedCommitment = (pollId, choices, saltHex) => sha256Hex("shyvoting-sealed-v1\0" + pollId + "\0" + encodeChoices(choices) + "\0" + saltHex);
/** The owner hash on a ballot (core VoteRecord.VoterPubKeyHash): names the key, never a person. */
const ballotOwnerHash = (voterPubHex, pollId) => sha256Hex("partition-migration-auth:" + voterPubHex + ":" + pollId);

module.exports = { canonical, encodeChoices, ballotMessage, sealedBallotMessage, revealMessage, sealedCommitment, ballotOwnerHash };
