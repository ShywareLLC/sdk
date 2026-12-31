// sealedProgramClient.js -- a sealed program's terms sealed to an org (adapters/server/sealedProgram.cjs, recipient "org").
//
// The committer's device seals its terms once, as an item under its own key
// (the account's split key: grants.js), grants it to the org's address, and
// signs the item with the ballot key so the server can tie it to the ballot
// without reading it. The org's members open every grant with the org key
// (orgKeys.js) and check each opening against the chain themselves; the
// config's fixed rule (an award, a payout split) then runs on their device.
//
//   committer: const body = await sealTermsForOrg({...}); POST /api/<items>/:id/terms body
//              const mine = await openMine(ownerKeyHex, scope, reply)      // own terms + the org's answers
//   org:       const opened = await openSealedTerms({ orgVersions, rows, ... })
//              await sealAnswerFor(opened[i], scope, message)               // -> POST /api/<items>/:id/answers
//
// Wire format, shared with sdk-android and sdk-ios:
//   entry     = {terms, salt, proof: {voter_pub_key, signature}}   signature = ballot key over termsMessage
//   signature = ballot key over sealedTermsMessage(domain, tenant, poll, ballot, sha256(sealed), grant_id)

import { sha256, sha256Hex, toBase64, fromBase64 } from "./encoding.js";
import { canonical, sealedCommitment, ballotOwnerHash } from "./ballotRules.js";
import { verify } from "./mldsa.js";
import { newItem, sealItem, makeGrant, openGrant, openItem, openOwnItem, itemOf, sealAnswer, openAnswer } from "./grants.js";

const encoder = new TextEncoder();

export const termsScope = (tenant, domain, pollId) => `${tenant}/${domain}/${pollId}/terms`;
export const termsMessage = (domain, tenant, pollId, ballotId, terms) =>
  sha256(`${domain}-commitment-terms-v1\0` + tenant + "\0" + pollId + "\0" + ballotId + "\0" + canonical(terms));
export const sealedTermsMessage = async (domain, tenant, pollId, ballotId, sealed, grantId) =>
  sha256(`${domain}-sealed-terms-v1\0` + tenant + "\0" + pollId + "\0" + ballotId + "\0" + (await sha256Hex(encoder.encode(sealed))) + "\0" + grantId);

/**
 * The body of POST /api/<items>/:id/terms in org mode.
 * @param {object} o
 * @param {string} o.ownerKeyHex   the committer's own key (split key): it alone re-opens the item
 * @param {{publicKeyHex: string, sign: (m: Uint8Array) => Promise<Uint8Array>}} o.ballotKey  the item's ballot key
 * @param {{kem_pub: string}} o.recipient  the item's recipient (GET /api/<items>/:id .recipient)
 */
export async function sealTermsForOrg({ ownerKeyHex, ballotKey, domain, tenant, pollId, ballotId, terms, salt, recipient, purpose }) {
  if (!recipient?.kem_pub) throw Object.assign(new Error("This item has no recipient key yet"), { code: "no_recipient" });
  const scope = termsScope(tenant, domain, pollId);
  const proof = { voter_pub_key: ballotKey.publicKeyHex, signature: toBase64(await ballotKey.sign(await termsMessage(domain, tenant, pollId, ballotId, terms))) };
  const it = newItem();
  const sealed = await sealItem(ownerKeyHex, scope, it, { terms, salt, proof });
  const grant = await makeGrant(ownerKeyHex, scope, it, recipient.kem_pub, purpose || `${domain} terms`);
  const signature = toBase64(await ballotKey.sign(await sealedTermsMessage(domain, tenant, pollId, ballotId, sealed, grant.grant_id)));
  return { voter_pub_key: ballotKey.publicKeyHex, ballot_id: ballotId, sealed, grant, signature };
}

/**
 * The org opens every row of GET /api/<items>/:id/sealed and checks each opening against the chain:
 * the ballot key's hash, the commitment and the key's signature over the terms.
 * @param {Map<number, object>} o.orgVersions   orgKeys.open(...).versions
 * @param {(terms: object) => string} o.choiceOf
 * Returns [{ballot_id, valid, reason?, terms, salt, proof, itemId, itemKeyHex}].
 */
export async function openSealedTerms({ orgVersions, domain, tenant, pollId, rows, choiceOf }) {
  const scope = termsScope(tenant, domain, pollId);
  const byAddress = new Map([...orgVersions.values()].map((k) => [k.address, k]));
  const out = [];
  for (const r of rows) {
    const keys = byAddress.get(r.grant?.grantee);
    const base = { ballot_id: r.ballot_id, valid: false };
    if (!keys) { out.push({ ...base, reason: "not sealed to a key this member holds" }); continue; }
    let entry, itemKeyHex;
    try {
      itemKeyHex = await openGrant(keys, r.grant);
      if (itemOf(r.sealed)?.item_id !== r.grant.item_id) throw new Error("grant and item differ");
      entry = await openItem(itemKeyHex, scope, r.sealed);
    } catch { out.push({ ...base, reason: "does not open" }); continue; }
    const opened = { ...base, terms: entry.terms, salt: entry.salt, proof: entry.proof, itemId: r.grant.item_id, itemKeyHex };
    const pub = entry.proof?.voter_pub_key || "";
    let reason = null;
    if ((await ballotOwnerHash(pub, pollId)) !== r.voter_pub_key_hash) reason = "not the ballot's key";
    else if ((await sealedCommitment(pollId, [choiceOf(entry.terms)], entry.salt || "")) !== r.commitment) reason = "does not open the ballot's commitment";
    else if (!(await verify(pub, await termsMessage(domain, tenant, pollId, r.ballot_id, entry.terms), fromBase64(entry.proof?.signature || "")))) reason = "not signed by the ballot's key";
    out.push(reason ? { ...opened, reason } : { ...opened, valid: true });
  }
  return out;
}

/** An answer to one committer, sealed under its item key (only it and the org read it). */
export const sealAnswerFor = async (opened, scope, message) => ({ ballot_id: opened.ballot_id, sealed: await sealAnswer(opened.itemKeyHex, scope, opened.itemId, message) });

/** The committer opens its own reply from /mine: {terms, salt, proof, answers: [message]}. */
export async function openMine(ownerKeyHex, scope, mine) {
  const own = await openOwnItem(ownerKeyHex, scope, mine.sealed);
  const answers = [];
  for (const a of mine.answers || []) {
    try { answers.push({ ...(await openAnswer(own.itemKeyHex, scope, own.itemId, a.sealed)), created_at: a.created_at }); } catch { /* not for this item */ }
  }
  return { ...own.entry, answers };
}
