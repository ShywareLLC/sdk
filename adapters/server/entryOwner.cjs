"use strict";

// entryOwner.cjs -- a consumer server's check of the enclave's ownership
// statement (POST /entry/owner; the device asks with clients/enrollment
// entryOwner). The statement says the person presenting it proved, within
// the last 5 minutes, that they own one per-entry entry (a cam stream, a chat
// message). Nothing is stored here or on the device: the proof is recomputed
// from a fresh sign-in or Didit scan each time, so a lost phone loses nothing.

const crypto = require("node:crypto");
const mldsa = require("./mldsaKey.cjs");

/**
 * @param {{statement:string, signature:string}} proof
 * @param {string} enclavePubKeyHex   shyconfig identity.issuer_pubkey_hex
 * @param {{ledger:string, scope:string, submissionId:string}} want
 * @returns {boolean}
 */
function verifyEntryOwner(proof, enclavePubKeyHex, { ledger, scope, submissionId }, now = Math.floor(Date.now() / 1000)) {
  if (!proof || typeof proof.statement !== "string" || proof.statement.length > 4096) return false;
  let m;
  try { m = JSON.parse(proof.statement); } catch { return false; }
  if (m?.contract !== "shyware-entry-owner-v1" || m.ledger !== ledger || m.scope !== scope || m.submission_id !== submissionId) return false;
  if (!Number.isSafeInteger(m.expires_at) || m.expires_at < now || m.expires_at > now + 300) return false;
  const digest = crypto.createHash("sha256").update("shyware-entry-owner-v1\0" + proof.statement).digest();
  try { return mldsa.verify(enclavePubKeyHex, digest, Buffer.from(String(proof.signature || ""), "base64")); } catch { return false; }
}

module.exports = { verifyEntryOwner };
