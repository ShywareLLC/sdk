// grants.js -- one sealed copy, delegated access.
//
// An item (a report thread, a health record, a profile) is sealed once, under
// its own random item key. Its owner reaches that key through a wrap under the
// owner's own key (the account's split key); anyone else reaches it only
// through a grant the owner's device signs. A grant names the grantee by
// address -- sha256 of the grantee's ML-KEM-768 public key in the ledger's key
// directory -- and carries the item key sealed to that public key (mail-style,
// mailClient.sealMail). The server keeps grants as it keeps items, as
// ciphertext, serves a grant only while it is live and logs every read.
// Revoking drops the grant; what a grantee already opened, it has seen.
//
// Same scheme as Thumbprint's vote-share grants (owner-signed, grantee named,
// checked on every read, withdrawal effective on the next request), applied to
// sealed items, so there is never a second copy per reader.
//
// Wire format (shared byte for byte with sdk-android and sdk-ios):
//   item  = base64(JSON {v: "shystore-item-v1", item_id, signer, ct, key})
//           ct  = AES-256-GCM(item key, aad "vault:<scope>/item")   of the entry
//           key = AES-256-GCM(owner key, aad "vault:<scope>/item-key/<item_id>") of {item_key}
//   grant = {v: "shyware-grant-v1", grant_id, scope, item_id, grantee, purpose,
//            issued_at, wrap, signer, sig}
//           wrap = base64(JSON(sealMail(grantee KEM key, "<scope>/grant/<item_id>", {text: item key hex})))
//           sig  = ML-DSA-65 by signer over grantMessage(grant)
//   signer = ML-DSA-65 from seed SHA-512("shyware-grant-signer-v1\0" || owner key)[0..32]

import { sha256, sha256Hex, toBase64, fromBase64, fromHex, concat } from "./encoding.js";
import { openMail, sealMail } from "./mailClient.js";
import { keyFromSeed } from "./mldsa.js";
import { sealVault, openVault } from "./sealedVaultClient.js";

export const ITEM_CONTRACT = "shystore-item-v1";
export const GRANT_CONTRACT = "shyware-grant-v1";
const encoder = new TextEncoder();
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const sha512 = async (label, keyHex) => new Uint8Array(await crypto.subtle.digest("SHA-512", concat(encoder.encode(label), fromHex(keyHex))));
const randomHex = (n) => hex(crypto.getRandomValues(new Uint8Array(n)));

/** The owner's grant-signing key, re-derived from its own key (nothing stored). */
export async function grantSigner(ownerKeyHex) {
  return keyFromSeed((await sha512("shyware-grant-signer-v1\0", ownerKeyHex)).subarray(0, 32));
}
/** A key-directory address: sha256 of the ML-KEM-768 public key, hex. */
export const addressOf = (kemPubHex) => sha256Hex(fromHex(kemPubHex));
export const itemScope = (scope) => `${scope}/item`;
export const itemKeyScope = (scope, itemId) => `${scope}/item-key/${itemId}`;
export const grantScope = (scope, itemId) => `${scope}/grant/${itemId}`;
export const answerScope = (scope, itemId) => `${scope}/answer/${itemId}`;

/** A fresh item: {itemId, itemKeyHex}. */
export const newItem = () => ({ itemId: randomHex(32), itemKeyHex: randomHex(32) });

/** Seals an entry once as an item the owner can re-open. */
export async function sealItem(ownerKeyHex, scope, { itemId, itemKeyHex }, entry) {
  const signer = await grantSigner(ownerKeyHex);
  const body = { v: ITEM_CONTRACT, item_id: itemId, signer: signer.publicKeyHex,
    ct: await sealVault(itemKeyHex, itemScope(scope), entry),
    key: await sealVault(ownerKeyHex, itemKeyScope(scope, itemId), { item_key: itemKeyHex }) };
  return toBase64(encoder.encode(JSON.stringify(body)));
}
/** The item's outer fields (no key needed), or null when it isn't an item. */
export function itemOf(sealed) {
  try {
    const o = JSON.parse(new TextDecoder().decode(fromBase64(sealed)));
    return o?.v === ITEM_CONTRACT && /^[0-9a-f]{64}$/.test(o.item_id || "") ? o : null;
  } catch { return null; }
}
/** The owner opens its own item: {itemId, itemKeyHex, entry}. */
export async function openOwnItem(ownerKeyHex, scope, sealed) {
  const o = itemOf(sealed);
  if (!o) throw Object.assign(new Error("This entry is not a sealed item"), { code: "not_openable" });
  const { item_key } = await openVault(ownerKeyHex, itemKeyScope(scope, o.item_id), o.key);
  return { itemId: o.item_id, itemKeyHex: item_key, entry: await openVault(item_key, itemScope(scope), o.ct) };
}
/** Anyone holding the item key opens the item's entry. */
export async function openItem(itemKeyHex, scope, sealed) {
  const o = itemOf(sealed);
  if (!o) throw Object.assign(new Error("This entry is not a sealed item"), { code: "not_openable" });
  return openVault(itemKeyHex, itemScope(scope), o.ct);
}

/** The bytes a grant's signature covers. */
export async function grantMessage(g) {
  return sha256([GRANT_CONTRACT, g.grant_id, g.scope, g.item_id, g.grantee, g.purpose, String(g.issued_at), await sha256Hex(encoder.encode(g.wrap))].join("\0"));
}
/** The owner grants one item to the holder of granteeKemPubHex, for a stated purpose. */
export async function makeGrant(ownerKeyHex, scope, { itemId, itemKeyHex }, granteeKemPubHex, purpose, issuedAt = Math.floor(Date.now() / 1000)) {
  const signer = await grantSigner(ownerKeyHex);
  const g = { v: GRANT_CONTRACT, grant_id: randomHex(16), scope, item_id: itemId, grantee: await addressOf(granteeKemPubHex),
    purpose: String(purpose || "").slice(0, 80), issued_at: issuedAt,
    wrap: toBase64(encoder.encode(JSON.stringify(await sealMail(granteeKemPubHex, grantScope(scope, itemId), { text: itemKeyHex })))), signer: signer.publicKeyHex };
  return { ...g, sig: toBase64(await signer.sign(await grantMessage(g))) };
}
/** The grantee opens a grant with its directory keys ({decapsulate, ...} from mailKeysFromSeed): the item key hex. */
export async function openGrant(granteeKeys, g) {
  let payload = null;
  try { payload = JSON.parse(new TextDecoder().decode(fromBase64(g.wrap))); } catch { /* not a wrap */ }
  const m = payload && (await openMail(granteeKeys, grantScope(g.scope, g.item_id), payload));
  if (!m || !/^[0-9a-f]{64}$/.test(m.text)) throw Object.assign(new Error("This grant was not sealed to this key"), { code: "not_openable" });
  return m.text;
}

/** What a grant's signer signs to revoke it. */
export const revokeMessage = (scope, grantId, timestamp) => sha256(`shyware-grant-revoke-v1\0${scope}\0${grantId}\0${timestamp}`);
/** What a grantee signs (its directory owner key) to read the grants made to it. */
export const accessMessage = (scope, address, timestamp) => sha256(`shyware-grant-access-v1\0${scope}\0${address}\0${timestamp}`);
/** What a grantee signs to add an answer to an item granted to it. */
export const answerMessage = async (scope, itemId, sealed, timestamp) =>
  sha256(`shyware-grant-answer-v1\0${scope}\0${itemId}\0${await sha256Hex(encoder.encode(sealed))}\0${timestamp}`);

/** An answer to an item, sealed under the item's key (readable by the owner and every live grantee). */
export const sealAnswer = (itemKeyHex, scope, itemId, message) => sealVault(itemKeyHex, answerScope(scope, itemId), message);
export const openAnswer = (itemKeyHex, scope, itemId, sealed) => openVault(itemKeyHex, answerScope(scope, itemId), sealed);
