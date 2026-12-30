// ballotRules.js -- the voting core's ballot rules, once, for every client
// (core ballotrules; the server half is adapters/server/ballotRules.cjs).

import { sha256Hex } from "./encoding.js";

const utf8 = new TextEncoder();

/** core ballotrules.EncodeChoices: the count, then each choice as "|<utf8 byte length>:<choice>" ("2|3:yes|2:no"; a withdrawal is "0"). */
export function encodeChoices(choices) {
  const list = Array.isArray(choices) ? choices : [];
  return [String(list.length), ...list.map((c) => utf8.encode(String(c)).length + ":" + c)].join("|");
}

/** What a device signs to cast (type 2) or change (type 6) an open ballot. */
export const ballotMessage = (type, nonceHex, pollId, choices) => (type === 6 ? "update:" : "") + nonceHex + ":" + pollId + ":" + encodeChoices(choices);
/** A sealed poll's cast or change signs its commitment in place of the choices. */
export const sealedBallotMessage = (type, nonceHex, pollId, commitment) => (type === 6 ? "update:" : "") + nonceHex + ":" + pollId + ":sealed:" + commitment;
/** What the device signs to reveal its sealed ballot while the poll is paused. */
export const revealMessage = (ballotId, pollId, choices, saltHex) => "reveal:" + ballotId + ":" + pollId + ":" + encodeChoices(choices) + ":" + saltHex;
/** core ballotrules.SealedCommitment, hex. */
export const sealedCommitment = (pollId, choices, saltHex) => sha256Hex("shyvoting-sealed-v1\0" + pollId + "\0" + encodeChoices(choices) + "\0" + saltHex);
/** The owner hash on a ballot (core VoteRecord.VoterPubKeyHash): finds a device's own ballot in a poll's records. */
export const ballotOwnerHash = (voterPubHex, pollId) => sha256Hex(`partition-migration-auth:${voterPubHex}:${pollId}`);

/** core ballotrules canonical JSON (adapters/server/ballotRules.cjs canonical): sorted keys, no spaces. */
export function canonical(value) {
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (value && typeof value === "object") return "{" + Object.keys(value).sort().map((k) => JSON.stringify(k) + ":" + canonical(value[k])).join(",") + "}";
  return JSON.stringify(value);
}
