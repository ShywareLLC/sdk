// sealedVaultClient.js -- the device side of adapters/server/sealedVault.cjs:
// one account's sealed vault in a store bucket, on a sign-in config.
//
// Keybox's flow (no key is stored): each open page makes a fresh device key in
// memory and enrolls it from the sign-in (POST /enroll/oidc; the identity hash
// is over the account and the bucket). A page whose key holds no entry yet
// takes the account's entry over through the shared recovery (the RA names it
// by id only, the enclave approves from the ID token, the RA co-signs), keeping
// the commitment it names, and then opens the vault with that key. Every save
// seals the vault here, under the store's default sealer: a key split between
// the enclave and the server's RA (splitKey.js, scope
// "<tenant>/store/<bucket>/seal"), fetched after sign-in and kept in memory, so
// neither the enclave nor the RA alone can read a vault. The server keeps the
// ciphertext; the entry names its commitment. The ledger sees a commitment,
// never the vault, the account or the key's owner.
//
//   const vault = createSealedVault({ tenant, bucket, domain, idToken })
//   await vault.load()   -> the vault object, or null (nothing saved yet)
//   await vault.save(v)  -> {content_commitment, submissionId}
//   await vault.erase()  -> drops the vault and withdraws the entry

import { buildEnvelope, createDeviceKey, createTwoListClient, recoverAndReplace } from "./twoListClient.js";
import { enrollWithAccount } from "./enrollment.js";
import { canonical } from "./ballotRules.js";
import { sha256, sha256Hex, toBase64, fromBase64, fromHex, concat } from "./encoding.js";
import { enclaveFetch } from "./enclaveTransport.js";
import { fetchKeyHalves, keyFromHalves, storeSealScope, STORE_SEAL_LABEL } from "./splitKey.js";

const encoder = new TextEncoder();
const now = () => Math.floor(Date.now() / 1000);

/** core/SDK sealedVault messages (adapters/server/sealedVault.cjs): a seal signs the sealed vault's commitment. */
export const sealMessage = (domain, tenant, bucket, timestamp, commitment, replaces) =>
  sha256(`${domain}-vault-seal-v2\0${tenant}\0${bucket}\0${timestamp}\0${replaces || ""}\0${commitment}`);
/** The commitment an entry names: sha256 of the sealed text (base64). */
export const commitmentOfSealed = (sealed) => sha256Hex(new TextEncoder().encode(sealed));

/** AES-256-GCM under the split seal key: base64(iv(12) || ciphertext || tag(16)), bound to the vault's scope. */
export async function sealVault(keyHex, scope, vault) {
  const key = await crypto.subtle.importKey("raw", fromHex(keyHex), "AES-GCM", false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: encoder.encode(`vault:${scope}`) }, key, encoder.encode(canonical(vault))));
  return toBase64(concat(iv, ct));
}
export async function openVault(keyHex, scope, sealed) {
  const b = fromBase64(sealed);
  const key = await crypto.subtle.importKey("raw", fromHex(keyHex), "AES-GCM", false, ["decrypt"]);
  let plain;
  try { plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b.subarray(0, 12), additionalData: encoder.encode(`vault:${scope}`) }, key, b.subarray(12)); }
  catch { throw Object.assign(new Error("This vault was not sealed under this account's key"), { code: "not_openable" }); }
  return JSON.parse(new TextDecoder().decode(plain));
}
export const keyMessage = (domain, op, tenant, bucket, timestamp) => `${domain}-vault-${op}-v1:${tenant}:${bucket}:${timestamp}`;

/**
 * @param {object} o
 * @param {string} o.tenant
 * @param {string} o.bucket
 * @param {string} o.domain                     the server's message prefix
 * @param {() => Promise<string|null>} o.idToken the signed-in account's ID token
 * @param {string} [o.items]                     route noun (default "vault")
 * @param {string} [o.base]                      the server's API root (default "/api")
 * @param {string} [o.gateBase]                  the enclave
 * @param {string[]} [o.ohttpConfigs]           the enclave's pinned key configurations (default: the shared enclave's)
 * @param {string} [o.ledger]                    default "community"
 * @param {Function} [o.fetchImpl]
 * @param {number} [o.publishTries]              polls for the gate's release (1.5 s apart)
 */
export function createSealedVault({ tenant, bucket, domain, idToken, items = "vault", base = "/api", gateBase = "https://attest.thumbprint.us:8443",
  ledger = "community", ohttpConfigs, fetchImpl = globalThis.fetch, publishTries = 20, waitMs = 1500 } = {}) {
  if (!tenant || !bucket || !domain || typeof idToken !== "function") throw new Error("createSealedVault: tenant, bucket, domain and idToken are required");
  const scope = { tenant, core: "store", scopingId: bucket };
  const scopeStr = `${tenant}/store/${bucket}`;
  const root = base.replace(/\/$/, "");
  const client = createTwoListClient({ base: `${root}/ledger`, fetchImpl });
  let device = null, enrolling = null, owns = false, sealKey = null;
  const sealScope = storeSealScope(tenant, bucket);

  async function call(path, body) {
    const res = await fetchImpl(`${root}/${items}/${path}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const out = await res.json().catch(() => ({}));
    if (!res.ok) throw Object.assign(new Error(out.error || `HTTP ${res.status}`), { status: res.status, code: out.code });
    return out;
  }
  async function token() {
    const t = await idToken();
    if (!t) throw Object.assign(new Error("Sign in first."), { code: "signed_out" });
    return t;
  }

  /** This page's key, enrolled for the bucket from the sign-in (one per page). */
  async function enrolled() {
    if (device) return device;
    return (enrolling ||= (async () => {
      const { keypair, devicePubHex } = await createDeviceKey();
      const enrollment = await enrollWithAccount({ gateBase, ledger, scope: scopeStr, devicePubHex, idToken: await token(), fetchImpl, configs: ohttpConfigs });
      device = { keypair, devicePubHex, enrollment };
      return device;
    })().finally(() => { enrolling = null; }));
  }

  /** The account's seal key from the enclave's half and the RA's (in memory until forget()). */
  async function keyOf() {
    if (sealKey) return sealKey;
    const halves = await fetchKeyHalves({ ledger, tenant, scope: sealScope, proof: { id_token: await token() },
      enclave: (path, body) => enclaveFetch(gateBase, path, body, { configs: ohttpConfigs, fetchImpl }),
      raHalf: async (ticket) => {
        const res = await fetchImpl(`${root}/ledger/wire-half`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ ticket }) });
        const out = await res.json().catch(() => ({}));
        if (!res.ok) throw Object.assign(new Error(out.error || `HTTP ${res.status}`), { status: res.status, code: out.code });
        return out;
      } });
    sealKey = await keyFromHalves(STORE_SEAL_LABEL, halves.enclaveHalfHex, halves.raHalfHex);
    return sealKey;
  }
  const opened = async (out) => (out.sealed ? openVault(await keyOf(), scopeStr, out.sealed) : null);

  const signed = async (op) => {
    const d = await enrolled();
    const timestamp = now();
    const sig = await d.keypair.sign(encoder.encode(keyMessage(domain, op, tenant, bucket, timestamp)));
    return { device_pub_key: d.devicePubHex, timestamp, signature: toBase64(sig) };
  };

  /** Waits until the gate has published this key's write (or its withdrawal). */
  async function published(submissionId, gone = false) {
    for (let i = 0; i < publishTries; i++) {
      await new Promise((r) => setTimeout(r, waitMs));
      const own = await client.ownEntry({ scope, devicePubHex: device.devicePubHex });
      if (gone ? !own : own?.submission_id === submissionId) return true;
    }
    throw new Error("The ledger has not published this yet");
  }
  const payloadOf = (entry) => {
    let p = entry?.payload;
    if (typeof p === "string") { try { p = JSON.parse(p); } catch { p = null; } }
    return p || null;
  };

  /**
   * Makes this page's key the owner of the account's entry, if the account
   * has one: the entry is taken over with the commitment it already names.
   * @returns {Promise<string|null>} the live entry's commitment, or null (no entry)
   */
  async function takeOver() {
    const d = await enrolled();
    const own = await client.ownEntry({ scope, devicePubHex: d.devicePubHex });
    if (own) { owns = true; return payloadOf(own)?.content_commitment || null; }
    let kept = null;
    try {
      const out = await recoverAndReplace({ client, gateBase, ledger, scope, idToken: await token(), keypair: d.keypair, devicePubHex: d.devicePubHex,
        enrollment: d.enrollment, fetchImpl, payload: async (oldId) => {
          const { records } = await client.records(bucket);
          const old = (records?.submissions || []).find((s) => s.submission_id === oldId);
          kept = payloadOf(old)?.content_commitment || null;
          if (!kept) throw Object.assign(new Error("the account's entry names no vault"), { status: 404 });
          return { content_commitment: kept };
        } });
      await published(out.submissionId);
      owns = true;
      return kept;
    } catch (e) {
      if (e.status === 404) return null; // nothing saved by this account yet
      throw e;
    }
  }

  // One save at a time; saves made while one is in flight collapse into the newest.
  let inFlight = null, pending = null;
  function serialize(task) {
    if (inFlight) {
      const replaced = Boolean(pending);
      pending = task;
      return replaced ? Promise.resolve({ superseded: true }) : inFlight.catch(() => {}).then(() => { const t = pending; pending = null; return serialize(t); });
    }
    inFlight = task().finally(() => { inFlight = null; });
    return inFlight;
  }

  return {
    scope: scopeStr,
    /** The account's vault, or null when it has saved nothing yet. */
    async load() {
      const commitment = await takeOver();
      if (!commitment) return null;
      return opened(await call("open", await signed("open")));
    },
    /** The vault this page's key owns now, without taking anything over (null: this key holds no entry). */
    async peek() {
      try { return await opened(await call("open", await signed("open"))); }
      catch (e) { if (e.code === "no_entry") return null; throw e; }
    },
    /** Seals and saves the vault (the newest of overlapping saves wins). */
    save(vault) {
      return serialize(async () => {
        const d = await enrolled();
        const previous = owns ? payloadOf(await client.ownEntry({ scope, devicePubHex: d.devicePubHex }))?.content_commitment : await takeOver();
        const sealed = await sealVault(await keyOf(), scopeStr, vault);
        const timestamp = now();
        const sig = await d.keypair.sign(await sealMessage(domain, tenant, bucket, timestamp, await commitmentOfSealed(sealed), previous || undefined));
        const { content_commitment } = await call("seal", { sealed, device_pub_key: d.devicePubHex, identity_hash: d.enrollment.identity_hash,
          idv_attestation_sig: d.enrollment.idv_attestation_sig, timestamp, signature: toBase64(sig), ...(previous ? { replaces: previous } : {}) });
        const own = await client.ownEntry({ scope, devicePubHex: d.devicePubHex });
        const { envelope, submissionId } = await buildEnvelope({ op: own ? "replace" : "submit", scope, keypair: d.keypair, devicePubHex: d.devicePubHex,
          enrollment: d.enrollment, beacon: await client.beacon(), payload: { content_commitment }, oldSubmissionId: own?.submission_id });
        await client.submit(envelope);
        await published(submissionId);
        owns = true;
        return { content_commitment, submissionId };
      });
    },
    /** Drops the vault and withdraws the account's entry. */
    erase() {
      return serialize(async () => {
        if (!(await takeOver()) && !owns) return { erased: false };
        const d = await enrolled();
        await call("erase", await signed("erase"));
        const own = await client.ownEntry({ scope, devicePubHex: d.devicePubHex });
        if (own) {
          const { envelope } = await buildEnvelope({ op: "withdraw", scope, keypair: d.keypair, devicePubHex: d.devicePubHex,
            enrollment: d.enrollment, beacon: await client.beacon(), oldSubmissionId: own.submission_id });
          await client.submit(envelope);
          await published(null, true);
        }
        owns = false;
        return { erased: true };
      });
    },
    /** Forgets this page's key (sign-out). */
    forget() { device = null; owns = false; sealKey = null; },
  };
}
