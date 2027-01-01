// browserDevice.js -- a browser as a registered device, on every tenant whose
// manifest names its app (core embodiments/shyware/api/browser.go).
//
// A browser has no device attestation, so it can't write the way a phone
// does. It registers a leaf in the tenant's member registry instead, once,
// and every write after that proves membership in zero knowledge:
//
//   register()  makes the browser's secret and its leaf C, opens a web session
//               naming C (the person's phone shows C's code and approves it,
//               with its own attestation), enrolls C's registration with the
//               sign-in (the enclave binds the enrollment to the account), and
//               posts the registration to <membershipBase>/register-browser,
//               behind the consumer's sign-in. This is the one step that names
//               the account: registering a device is an identity act.
//   admit(envelope, core)
//               adds admission {root, tag, proof} to a write: a one-time proof
//               (its scope names the write's nonce) that some registered,
//               unsuspended device of the tenant made it, bound to the write's
//               nonce and beacon. It names no leaf and no account, so the
//               consumer's server can't tell which browser, or whose, wrote it.
//               Pass it to createTwoListClient({admit}).
//
// The secret is this browser's device credential (it is kept in `storage`,
// localStorage by default). It is re-issuable, not a key to anything: lost or
// cleared, the browser registers a new leaf under a new approval. Suspending
// the browser (membership.js suspendDevices) takes its leaf out of the root,
// so its proofs stop counting.

import { membershipEngine, newMembershipSecret, registrationScope, buildRegistration } from "./membership.js";
import { openWebSession, showApprovalPrompt } from "./webSession.js";
import { createDeviceKey } from "./twoListClient.js";
import { enrollWithAccount } from "./enrollment.js";

const encoder = new TextEncoder();
const HEX32 = /^[0-9a-f]{64}$/;
const TENANT = /^[a-z0-9][a-z0-9_-]{0,62}$/;

/** The scope an admission proof is made for (core registry.AdmissionScope): one tag per write. */
export function admissionScope(tenant, core, scopingId, nonce) {
  return `${tenant}/${core}/${scopingId}/admission/${nonce}`;
}

/** What an admission proof binds (core registry.AdmissionMessage): the write's nonce and beacon. */
export function admissionMessage(tenant, core, scopingId, nonce, beacon) {
  return encoder.encode(`shyware-admission-v1\0${tenant}\0${core}\0${scopingId}\0${nonce}\0${beacon}`);
}

/**
 * The admission for one write. registry: the tenant's {root, leaves}
 * (<membershipBase>/registry); the browser reads every leaf, so asking names
 * nobody. Returns {root, tag, proof (base64)}.
 */
export async function proveAdmission({ secretHex, registry, tenant, core, scopingId, nonce, beacon, engine }) {
  if (!HEX32.test(secretHex || "") || !HEX32.test(nonce || "") || !HEX32.test(beacon || "")) throw new Error("a secret, a nonce and a beacon hash are 32 bytes of hex");
  const e = engine || (await membershipEngine());
  const leaves = registry?.leaves || [];
  const index = leaves.indexOf(await e.commitment(secretHex));
  if (index < 0) throw Object.assign(new Error("this browser isn't registered (yet)"), { code: "not_registered" });
  const root = await e.root(leaves);
  if (registry.root && registry.root !== root) throw new Error("the registry changed while reading it; read it again");
  const scope = admissionScope(tenant, core, scopingId, nonce);
  const proof = await e.prove({ secretHex, leaves, index, pollId: scope, msg: admissionMessage(tenant, core, scopingId, nonce, beacon) });
  let bin = "";
  for (const b of proof) bin += String.fromCharCode(b);
  return { root, tag: await e.tag(secretHex, scope), proof: btoa(bin) };
}

/**
 * This browser's device for one tenant.
 *
 * @param {object}   o
 * @param {string}   o.tenant
 * @param {string}   o.ledger          the ledger id the enclave attests for
 * @param {string}   o.gateBase        the enclave (OHTTP, enrollment.js)
 * @param {string}  [o.membershipBase] the consumer's twoListRoutes mount for core "membership"
 * @param {function} o.getIdToken      the sign-in's current ID token
 * @param {function}[o.enroll]         ({scope, devicePubHex}) -> {identity_hash, idv_attestation_sig, account_binding}:
 *                                     how this tenant's identity check enrolls (default: the sign-in, /enroll/oidc)
 * @param {function}[o.getHeaders]     the consumer's sign-in headers, for register() only
 * @param {function}[o.approvalGate]   (session {code, expiresAt, wait}) -> Promise: the approval UI (default: a built-in dialog)
 * @param {string}  [o.appName]
 * @param {Storage} [o.storage]
 */
export function createBrowserDevice({ tenant, ledger, gateBase, membershipBase = "/api/members", getIdToken, enroll, getHeaders, approvalGate, appName = "the app", storage = globalThis.localStorage, fetchImpl = globalThis.fetch, engine, ohttpConfigs, autoRegister = true } = {}) {
  if (!TENANT.test(tenant || "")) throw new Error("createBrowserDevice: tenant is required");
  const base = membershipBase.replace(/\/$/, "");
  const slot = `shyware.browser-device.${tenant}`;
  const get = async (path) => {
    const res = await fetchImpl(base + path);
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw Object.assign(new Error(body.error || `HTTP ${res.status}`), { status: res.status });
    return body;
  };
  const registry = () => get("/registry");
  const prover = () => engine || membershipEngine();
  const secret = () => {
    const kept = storage?.getItem(slot);
    if (HEX32.test(kept || "")) return kept;
    const made = newMembershipSecret();
    storage?.setItem(slot, made);
    return made;
  };

  async function commitment() {
    return (await prover()).commitment(secret());
  }

  async function registered() {
    const [c, reg] = await Promise.all([commitment(), registry()]);
    return (reg.leaves || []).includes(c);
  }

  async function register({ signal, waitMs = 120_000 } = {}) {
    const e = await prover();
    const secretHex = secret();
    const c = await e.commitment(secretHex);
    if (((await registry()).leaves || []).includes(c)) return { commitment: c, registered: true };
    // 1. The person's phone approves this leaf (it shows the code and C's start).
    const session = await openWebSession({ base, fetchImpl, getHeaders, commitment: c });
    await (approvalGate ? approvalGate(session) : showApprovalPrompt(session, appName, { commitment: c, note: "This browser keeps only its device credential. What you write isn't saved here." }));
    // 2. The enrollment of C's registration, bound to the account by the enclave.
    const { keypair, devicePubHex } = await createDeviceKey();
    const scope = registrationScope(c, tenant);
    const enrollment = enroll ? await enroll({ scope, devicePubHex }) : await enrollWithAccount({ gateBase, ledger, scope, devicePubHex, idToken: await getIdToken(), fetchImpl, configs: ohttpConfigs });
    if (!enrollment?.account_binding) throw new Error("the enclave returned no account binding for this registration");
    // 3. The registration, behind the sign-in.
    const beacon = await get("/beacon");
    const envelope = await buildRegistration({ secretHex, keypair, voterPubHex: devicePubHex, enrollment, beacon, engine: e });
    const res = await fetchImpl(base + "/register-browser", {
      method: "POST",
      headers: { "Content-Type": "application/json", ...(getHeaders ? await getHeaders() : {}) },
      body: JSON.stringify({ ...envelope, account_binding: enrollment.account_binding }),
    });
    const out = await res.json().catch(() => ({}));
    if (!res.ok) throw Object.assign(new Error(out.error || `HTTP ${res.status}`), { status: res.status });
    // 4. It counts once the gate publishes it.
    const until = Date.now() + waitMs;
    while (Date.now() < until) {
      if (signal?.aborted) throw Object.assign(new Error("Registration cancelled."), { name: "AbortError" });
      if (((await registry()).leaves || []).includes(c)) return { commitment: c, registered: true };
      await new Promise((r) => setTimeout(r, 3000));
    }
    return { commitment: c, registered: false };
  }

  /**
   * The write with its admission (a voting update proves for its new nonce).
   * A browser not registered yet registers first (autoRegister): the person
   * approves it in the app once, and the write goes on.
   */
  async function admit(envelope, core) {
    const data = envelope?.data || {};
    const nonce = envelope?.type === 6 ? data.new_submission_nonce : data.submission_nonce;
    let reg = await registry();
    const e = await prover();
    if (autoRegister && !(reg.leaves || []).includes(await e.commitment(secret()))) {
      const out = await register();
      if (!out.registered) throw Object.assign(new Error("This browser is approved; its registration hasn't been published yet. Try again in a minute."), { code: "not_registered" });
      reg = await registry();
    }
    const admission = await proveAdmission({ secretHex: secret(), registry: reg, tenant, core, scopingId: data.scoping_id, nonce, beacon: data.beacon_block_hash, engine: e });
    return { ...envelope, admission };
  }

  /** Drops this browser's credential (a new registration makes a new leaf). */
  function forget() { storage?.removeItem(slot); }

  return { tenant, commitment, registered, register, admit, forget };
}

/**
 * The admit a core client uses by default: this browser's device when it runs
 * in a browser (localStorage) and the client knows the tenant's enclave and
 * sign-in; nothing elsewhere (a server or a test, whose writes an attestation
 * or nothing admits). browserDevice: false for none, or a device to share.
 */
export function defaultAdmit({ browserDevice, tenant, ledger, gateBase, getIdToken, getHeaders, fetchImpl, ohttpConfigs, appName } = {}) {
  if (browserDevice === false) return undefined;
  if (browserDevice && typeof browserDevice.admit === "function") return browserDevice.admit;
  if (typeof document === "undefined" || !globalThis.localStorage || !tenant || !ledger || !gateBase || typeof getIdToken !== "function") return undefined;
  return createBrowserDevice({ tenant, ledger, gateBase, getIdToken, getHeaders, fetchImpl, ohttpConfigs, appName }).admit;
}
