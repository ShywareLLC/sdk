// passkeyKeys.js -- mail keys from the owner's passkey (Keybox, the lite tier).
//
// A passkey can return a stable secret for this site (the WebAuthn PRF
// extension, hmac-secret underneath). Synced passkeys (iCloud Keychain, Google
// Password Manager) give the same secret on every device the owner signs in
// on, so the mail keys re-derive everywhere and nothing is stored or
// remembered. The server never sees the secret or the keys.
//
//   root        = PRF(passkey, salt = SHA-256("keybox-mail-root-v1"))      (one prompt per session)
//   kem || owner = HKDF-SHA256(root, info "keybox-mail-keys-v1\0" mailbox_id "\0" version, 96)
//                kem_seed = [0:64] (ML-KEM-768), owner_seed = [64:96] (ML-DSA-65)
//
// Supported where WebAuthn PRF is: Safari 18 / iOS 18, Chrome and Android with
// Google Password Manager, recent Windows Hello. Where it isn't, prfSupported
// is false and the app should say so rather than fall back to a stored key.

const encoder = new TextEncoder();
const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const b64url = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const fromB64url = (s) => Uint8Array.from(atob(String(s).replace(/-/g, "+").replace(/_/g, "/") + "===".slice((String(s).length + 3) % 4)), (c) => c.charCodeAt(0));
const MAILBOX = /^m-[0-9a-f]{32}$/;

async function rootSalt() {
  return new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", encoder.encode("keybox-mail-root-v1")));
}

/** {kem_seed, owner_seed} (hex) for one entry's version, from the 32-byte root. */
export async function mailKeySeedsFromRoot(root, mailboxId, version) {
  if (!(root instanceof Uint8Array) || root.length < 32) throw new Error("the passkey secret is 32 bytes");
  if (!MAILBOX.test(mailboxId || "") || !Number.isInteger(version) || version < 1) throw new Error("Invalid mailbox id or version");
  const ikm = await globalThis.crypto.subtle.importKey("raw", root, "HKDF", false, ["deriveBits"]);
  const bits = new Uint8Array(await globalThis.crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0),
    info: encoder.encode(`keybox-mail-keys-v1\0${mailboxId}\0${version}`) }, ikm, 96 * 8));
  return { kem_seed: toHex(bits.subarray(0, 64)), owner_seed: toHex(bits.subarray(64, 96)) };
}

/**
 * Registers a passkey for mail keys with PRF on. Returns {credentialId, prfSupported};
 * keep credentialId (it is not a secret) to ask for that passkey later.
 */
export async function createMailPasskey({ rpId, rpName = "Keybox", userName, userId, credentials = globalThis.navigator?.credentials } = {}) {
  if (!credentials?.create) throw new Error("This browser has no passkeys");
  const cred = await credentials.create({ publicKey: {
    rp: { id: rpId, name: rpName },
    user: { id: userId || globalThis.crypto.getRandomValues(new Uint8Array(16)), name: userName, displayName: userName },
    challenge: globalThis.crypto.getRandomValues(new Uint8Array(32)),
    pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
    authenticatorSelection: { residentKey: "required", userVerification: "required" },
    extensions: { prf: { eval: { first: await rootSalt() } } },
  } });
  const ext = cred.getClientExtensionResults?.() || {};
  return { credentialId: b64url(cred.rawId), prfSupported: ext.prf?.enabled === true || Boolean(ext.prf?.results?.first) };
}

/**
 * A key source for createMail({keySource}): one passkey prompt per session
 * gives the root; each entry's keys are derived from it on the device.
 * credentialIds: the passkeys to offer (omit to let the platform pick).
 */
export function passkeyKeySource({ rpId, credentialIds = [], credentials = globalThis.navigator?.credentials } = {}) {
  let root = null;
  async function getRoot() {
    if (root) return root;
    if (!credentials?.get) throw new Error("This browser has no passkeys");
    const assertion = await credentials.get({ publicKey: {
      rpId,
      challenge: globalThis.crypto.getRandomValues(new Uint8Array(32)),
      allowCredentials: credentialIds.map((id) => ({ type: "public-key", id: fromB64url(id) })),
      userVerification: "required",
      extensions: { prf: { eval: { first: await rootSalt() } } },
    } });
    const first = assertion.getClientExtensionResults?.()?.prf?.results?.first;
    if (!first) throw Object.assign(new Error("This passkey can't make mail keys here (no PRF support)"), { code: "prf_unsupported" });
    root = new Uint8Array(first);
    return root;
  }
  const source = async ({ mailboxId, version }) => mailKeySeedsFromRoot(await getRoot(), mailboxId, version);
  source.forget = () => { if (root) root.fill(0); root = null; };
  return source;
}
