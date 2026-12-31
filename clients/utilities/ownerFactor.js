// ownerFactor.js -- the passkey factor of an account's owner key.
//
// The split key (splitKey.js) is the enclave's half and the RA's half, so an
// enclave and an RA that collude hold it. The owner factor adds a third part
// that no operator component has: a random 32 bytes F made on the account's
// first device, kept by the RA only as wraps, one per passkey, each sealed
// under that passkey's PRF output (WebAuthn's prf extension, hmac-secret
// underneath). Synced passkeys (iCloud Keychain, Google Password Manager)
// return the same PRF output on every device signed in to them, so F opens
// everywhere the person's passkey is, and nothing is stored on a device.
//
//   prf       = PRF(passkey, salt = SHA-256("shyware-owner-factor-v1"))
//   wrap key  = HKDF-SHA256(prf, info "shyware-owner-factor-wrap-v1\0" tenant "\0" person "\0" cred)
//   wrap      = base64(iv(12) || AES-256-GCM(F))
//   owner key = sha256("shyware-owner-key-v1\0" || split key || F)
//
// person is the enclave's per-scope pseudonym from the split-key ticket; cred
// is the passkey's credential id (base64url, not a secret). The RA keeps
// (tenant, person, cred) -> wrap and adds wraps, never replaces one. A device
// trusts only a wrap its own passkey opens, and makes a new F only when the
// person has no wrap at all, so a wrap someone else adds opens nothing for the
// person. Losing every passkey that holds a wrap loses F: that is what keeps
// it outside every operator component.
//
//   const factor = passkeyFactor({ rpId: location.hostname })
//   splitKeyFor({ ..., factor })     // or createSealedVault({ ..., factor })
//   await factor.addPasskey()        // another passkey (another ecosystem) for the same F

import { toHex, fromHex, toBase64, fromBase64, concat, sha256Hex } from "./encoding.js";

const encoder = new TextEncoder();
const OWNER_KEY_LABEL = "shyware-owner-key-v1\0";
const HEX32 = /^[0-9a-f]{64}$/;
const b64url = (bytes) => toBase64(new Uint8Array(bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const fromB64url = (s) => fromBase64(String(s).replace(/-/g, "+").replace(/_/g, "/") + "===".slice((String(s).length + 3) % 4));
const subtle = () => {
  const c = globalThis.crypto;
  if (!c?.subtle) throw new Error("WebCrypto is required");
  return c.subtle;
};

/** The PRF salt every owner-factor passkey is asked with. */
export async function ownerFactorSalt() {
  return new Uint8Array(await subtle().digest("SHA-256", encoder.encode("shyware-owner-factor-v1")));
}

/** sha256("shyware-owner-key-v1\0" || split key || F), hex. */
export async function ownerKeyWithFactor(splitKeyHex, factorHex) {
  if (!HEX32.test(splitKeyHex || "") || !HEX32.test(factorHex || "")) throw new Error("the split key and the factor are 32 bytes of hex");
  return sha256Hex(concat(encoder.encode(OWNER_KEY_LABEL), fromHex(splitKeyHex), fromHex(factorHex)));
}

async function wrapKey(prf, { tenant, person, cred }, usage) {
  if (!(prf instanceof Uint8Array) || prf.length < 32) throw new Error("the passkey secret is 32 bytes");
  const ikm = await subtle().importKey("raw", prf, "HKDF", false, ["deriveKey"]);
  return subtle().deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: encoder.encode(`shyware-owner-factor-wrap-v1\0${tenant}\0${person}\0${cred}`) },
    ikm, { name: "AES-GCM", length: 256 }, false, [usage]);
}
const aad = ({ tenant, person, cred }) => encoder.encode(`shyware-owner-factor-v1\0${tenant}\0${person}\0${cred}`);

/** F sealed under one passkey's PRF output: base64(iv || ciphertext || tag). */
export async function wrapFactor(prf, ctx, factorHex) {
  if (!HEX32.test(factorHex || "")) throw new Error("the factor is 32 bytes of hex");
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await subtle().encrypt({ name: "AES-GCM", iv, additionalData: aad(ctx) }, await wrapKey(prf, ctx, "encrypt"), fromHex(factorHex)));
  return toBase64(concat(iv, ct));
}

/** F from a wrap, or an error with code "factor_unopenable". */
export async function unwrapFactor(prf, ctx, wrap) {
  try {
    const b = fromBase64(wrap);
    const plain = new Uint8Array(await subtle().decrypt({ name: "AES-GCM", iv: b.subarray(0, 12), additionalData: aad(ctx) }, await wrapKey(prf, ctx, "decrypt"), b.subarray(12)));
    if (plain.length !== 32) throw new Error("bad factor");
    return toHex(plain);
  } catch {
    throw Object.assign(new Error("This passkey doesn't open this account's key"), { code: "factor_unopenable" });
  }
}

/**
 * The passkey factor source. credentials: a WebAuthn CredentialsContainer
 * (navigator.credentials by default; tests pass a software one). One passkey
 * prompt per unlock; F stays in memory until forget().
 *   unlock({tenant, person, wraps, add}) -> F (hex)
 *     wraps: [{cred, wrap}] the RA returned with its half
 *     add({cred, wrap}) -> stores a new wrap (POST <raHalfUrl>/factor)
 *   addPasskey() -> {cred}: another passkey for the unlocked F
 */
export function passkeyFactor({ rpId, rpName = rpId, userName = "Your key", credentials = globalThis.navigator?.credentials } = {}) {
  let unlocked = null; // {factorHex, ctx, add}

  async function prfOf(allow) {
    if (!credentials?.get) throw Object.assign(new Error("This browser has no passkeys"), { code: "prf_unsupported" });
    const a = await credentials.get({ publicKey: {
      rpId, challenge: globalThis.crypto.getRandomValues(new Uint8Array(32)), userVerification: "required",
      allowCredentials: allow.map((id) => ({ type: "public-key", id: fromB64url(id) })),
      extensions: { prf: { eval: { first: await ownerFactorSalt() } } },
    } });
    const first = a?.getClientExtensionResults?.()?.prf?.results?.first;
    if (!first) throw Object.assign(new Error("This passkey can't hold your key here (no PRF support)"), { code: "prf_unsupported" });
    return { cred: b64url(a.rawId), prf: new Uint8Array(first) };
  }
  async function newPasskey() {
    if (!credentials?.create) throw Object.assign(new Error("This browser has no passkeys"), { code: "prf_unsupported" });
    const c = await credentials.create({ publicKey: {
      rp: { id: rpId, name: rpName },
      user: { id: globalThis.crypto.getRandomValues(new Uint8Array(16)), name: userName, displayName: userName },
      challenge: globalThis.crypto.getRandomValues(new Uint8Array(32)),
      pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
      authenticatorSelection: { residentKey: "required", userVerification: "required" },
      extensions: { prf: { eval: { first: await ownerFactorSalt() } } },
    } });
    const cred = b64url(c.rawId);
    const ext = c.getClientExtensionResults?.()?.prf || {};
    if (ext.enabled === false) throw Object.assign(new Error("This passkey can't hold your key here (no PRF support)"), { code: "prf_unsupported" });
    // Some platforms answer the PRF only on a sign-in with the new passkey.
    return ext.results?.first ? { cred, prf: new Uint8Array(ext.results.first) } : prfOf([cred]);
  }

  return {
    async unlock({ tenant, person, wraps = [], add }) {
      if (unlocked && unlocked.ctx.tenant === tenant && unlocked.ctx.person === person) {
        if (typeof add === "function") unlocked.add = add; // a fresh ticket's, for addPasskey()
        return unlocked.factorHex;
      }
      const ctxOf = (cred) => ({ tenant, person, cred });
      let factorHex;
      if (wraps.length) {
        const { cred, prf } = await prfOf(wraps.map((w) => w.cred));
        const w = wraps.find((x) => x.cred === cred);
        if (!w) throw Object.assign(new Error("This passkey doesn't open this account's key"), { code: "factor_unopenable" });
        factorHex = await unwrapFactor(prf, ctxOf(cred), w.wrap);
      } else {
        if (typeof add !== "function") throw new Error("unlock: add is required to set up the first passkey");
        const { cred, prf } = await newPasskey();
        factorHex = toHex(globalThis.crypto.getRandomValues(new Uint8Array(32)));
        await add({ cred, wrap: await wrapFactor(prf, ctxOf(cred), factorHex) });
      }
      unlocked = { factorHex, ctx: { tenant, person }, add };
      return factorHex;
    },
    async addPasskey() {
      if (!unlocked) throw new Error("Unlock with a passkey you already use first");
      if (typeof unlocked.add !== "function") throw new Error("This key source can't add passkeys");
      const { cred, prf } = await newPasskey();
      await unlocked.add({ cred, wrap: await wrapFactor(prf, { ...unlocked.ctx, cred }, unlocked.factorHex) });
      return { cred };
    },
    forget() { unlocked = null; },
  };
}

/**
 * passkeyFactor for a site and its subdomains: rpId is apex whenever this page
 * is on apex or under it (so email.keybox.fyi and keybox.fyi share passkeys),
 * this page's own host otherwise (local development), null without passkeys.
 */
export function sitePasskeyFactor(apex, rpName = apex) {
  const host = globalThis.location?.hostname || "";
  if (!globalThis.navigator?.credentials?.get || !host) return null;
  const rpId = host === apex || host.endsWith(`.${apex}`) ? apex : host;
  return passkeyFactor({ rpId, rpName, userName: `${rpName} key` });
}
