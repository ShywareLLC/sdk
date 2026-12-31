// splitKey.js -- a key split between the IDV enclave and the tenant's
// reconciling authority, so neither alone holds it, re-derived on any device
// from the config's identity check (sign-in by default, Didit where the
// config opts in). Nothing is stored on the device.
//
//   1. The enclave (POST /split-key, Oblivious HTTP only) answers its half
//      and a five-minute ticket naming the person by a pseudonym it keys per
//      scope, for a one-time ML-KEM-768 key made here.
//   2. The RA (its server's /wire-half, no sign-in: asking for an account
//      would hand it account -> pseudonym) checks the ticket and returns its
//      half, a random 32 bytes kept per (tenant, pseudonym), sealed to that
//      one-time key.
//   3. key = sha256(label || enclave half || RA half).
//
// Scopes (idv-enclave notesPublication splitKeyScope): "<tenant>/notes/wire"
// (a person's wire key, notesClient) and "<tenant>/store/<bucket>/seal" (a
// store's default sealer, sealedVaultClient).
import { toHex, fromHex, fromBase64, concat, sha256, sha256Hex } from "./encoding.js";
import { enclaveFetch } from "./enclaveTransport.js";
import { ownerKeyWithFactor } from "./ownerFactor.js";

const encoder = new TextEncoder();
const HEX32 = /^[0-9a-f]{64}$/;
const KEM_CIPHERTEXT_BYTES = 1088;
const RA_SEAL = "shynotes-wire-ra-seal-v1\0";
const raAad = (tenant, person) => encoder.encode(`shynotes-wire-ra-half-v1\0${tenant}\0${person}`);

function webCrypto() {
  const c = globalThis.crypto;
  if (!c?.subtle) throw new Error("WebCrypto is required");
  return c;
}
let kem;
async function mlKem768() {
  kem ||= (await import("@noble/post-quantum/ml-kem.js")).ml_kem768;
  return kem;
}

/** "<tenant>/store/<bucket>/seal": the scope of a store bucket's default sealer. */
export const storeSealScope = (tenant, bucket) => `${tenant}/store/${bucket}/seal`;

/** sha256(label || enclave half || RA half), hex. */
export async function keyFromHalves(label, enclaveHalfHex, raHalfHex) {
  if (!HEX32.test(enclaveHalfHex || "") || !HEX32.test(raHalfHex || "")) throw new Error("each half is 32 bytes of hex");
  return sha256Hex(concat(encoder.encode(label), fromHex(enclaveHalfHex), fromHex(raHalfHex)));
}

/**
 * Both halves of the person's key for a scope: {enclaveHalfHex, raHalfHex}.
 * enclave(path, body) -> Response: this app's sealed way to the enclave
 * (enclaveTransport.enclaveFetch). raHalf(ticket) -> {kem_ct, iv, ct}: posts
 * the ticket to the tenant's RA. proof: {id_token} on sign-in tenants, a Didit
 * device proof MAC'd for the scope on Didit tenants. path: "/split-key"
 * (default) or the older "/notes/wire".
 */
export async function fetchKeyHalves({ enclave, raHalf, ledger, tenant, scope, proof = {}, path = "/split-key" }) {
  const ml = await mlKem768();
  const once = ml.keygen(webCrypto().getRandomValues(new Uint8Array(64)));
  const kemPub = toHex(once.publicKey);
  const r = await enclave(path, { ...proof, ledger, tenant, scope, kem_pub: kemPub });
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error(body.error || "the enclave refused the key"), { status: r.status, code: body.code });
  const { half, ticket } = body;
  if (!HEX32.test(half || "") || ticket?.tenant !== tenant || ticket.kem_pub !== kemPub || !HEX32.test(ticket.person || "")) throw new Error("unexpected split key response");
  const sealed = await raHalf(ticket);
  const ct = fromBase64(sealed?.kem_ct || ""), iv = fromBase64(sealed?.iv || ""), box = fromBase64(sealed?.ct || "");
  if (ct.length !== KEM_CIPHERTEXT_BYTES || iv.length !== 12 || box.length !== 48) throw new Error("unexpected RA response");
  const ss = ml.decapsulate(ct, once.secretKey);
  const key = await webCrypto().subtle.importKey("raw", await sha256(concat(encoder.encode(RA_SEAL), ss)), "AES-GCM", false, ["decrypt"]);
  let raw;
  try { raw = new Uint8Array(await webCrypto().subtle.decrypt({ name: "AES-GCM", iv, additionalData: raAad(tenant, ticket.person) }, key, box)); }
  catch { throw new Error("the RA's half didn't open: not sealed to this device"); }
  return { enclaveHalfHex: half, raHalfHex: toHex(raw), ticket, factorWraps: Array.isArray(sealed.factor_wraps) ? sealed.factor_wraps : [] };
}

/** The store sealer's label: the vault key is sha256(this || enclave half || RA half). */
export const STORE_SEAL_LABEL = "shyware-store-seal-key-v1\0";

/**
 * A person's owner key for a scope, end to end: the enclave's half over
 * Oblivious HTTP, the RA's half from raHalfUrl (the consumer server's
 * <...>/wire-half), combined under label, and with a factor
 * (ownerFactor.passkeyFactor) the passkey part on top. proof: {id_token} on
 * sign-in tenants, a Didit device proof MAC'd for the scope
 * (enrollment.deviceProof) on Didit ones. Nothing is stored.
 * Returns {key, splitKey}: splitKey is the two-half key alone (what was sealed
 * before the factor), key the one to seal under now.
 */
export async function ownerKeysFor({ gateBase, ohttpConfigs, raHalfUrl, ledger, tenant, scope, proof, label = STORE_SEAL_LABEL, factor = null, fetchImpl = globalThis.fetch,
  enclave = (path, body) => enclaveFetch(gateBase, path, body, { configs: ohttpConfigs, fetchImpl }) }) {
  const post = async (url, body) => {
    const res = await fetchImpl(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const out = await res.json().catch(() => ({}));
    if (!res.ok) throw Object.assign(new Error(out.error || `HTTP ${res.status}`), { status: res.status, code: out.code });
    return out;
  };
  const halves = await fetchKeyHalves({ ledger, tenant, scope, proof, enclave, raHalf: (ticket) => post(raHalfUrl, { ticket }) });
  const splitKey = await keyFromHalves(label, halves.enclaveHalfHex, halves.raHalfHex);
  if (!factor) return { key: splitKey, splitKey };
  const factorHex = await factor.unlock({ tenant, person: halves.ticket.person, wraps: halves.factorWraps,
    add: (w) => post(`${raHalfUrl}/factor`, { ticket: halves.ticket, ...w }) });
  return { key: await ownerKeyWithFactor(splitKey, factorHex), splitKey };
}

/** The owner key alone (ownerKeysFor(...).key), hex. */
export async function splitKeyFor(o) {
  return (await ownerKeysFor(o)).key;
}
