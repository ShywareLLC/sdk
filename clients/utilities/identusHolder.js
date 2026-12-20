// identusHolder.js -- an in-app Identus holder (edge agent) for a tenant's
// membership credential, so the person needs no separate wallet app.
//
// It wraps @hyperledger/identus-sdk (an optional peer dependency: install it
// only in apps that use this util). The agent receives DIDComm messages
// through the tenant's mediator and resolves PRISM DIDs (the issuer's) through
// the tenant's public, read-only Cloud Agent resolver route.
//
// The two flows it covers are the two links the rest of the SDK already hands
// out:
//   acceptOffer(invitationUrl)   clients/credentialRecovery requestCredential()
//                                -> { invitationUrl } (connectionless offer)
//   answerRequest(invitationUrl) clients/identusPresentation requestPresentation()
//                                -> { invitationUrl } (connectionless proof request)
//
// Keys: the agent's seed and its store password are derived from the Didit
// device credential's secret (HKDF, per tenant), so the holder adds no secret
// of its own to keep: losing the device credential loses the wallet, and the
// person gets a new credential through credentialRecovery after Didit.
//
// Storage: IndexedDB in browsers (database holderDatabaseName(tenant)), memory
// elsewhere. The panic wipe (clients/wipe erase) removes it with the rest of
// the origin, or by name with { origin:false, databases:[holderDatabaseName(t)] }.
// Revoke the credential before wiping (credentialRecovery revokeCredential):
// the wipe removes the copy, revocation makes every copy useless.
//
// No UI: callers decide when to show links, progress or errors.

const OFFER = "https://didcomm.org/issue-credential/3.0/offer-credential";
const ISSUE = "https://didcomm.org/issue-credential/3.0/issue-credential";
const REQUEST_PRESENTATION = "https://didcomm.atalaprism.io/present-proof/3.0/request-presentation";

/** The IndexedDB database the holder keeps for a tenant. */
export const holderDatabaseName = (tenant) => `shyware_identus_${tenant}`;

const subtle = () => {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new Error("Web Crypto is not available");
  return s;
};
const fromHex = (hex) => {
  if (!/^(?:[0-9a-f]{2})+$/i.test(hex || "")) throw new Error("expected a hex string");
  return Uint8Array.from(hex.match(/../g), (b) => parseInt(b, 16));
};
const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");

/**
 * Derives the holder's seed (64 bytes) and store password from the Didit
 * device credential's secret. Same device + tenant -> same wallet.
 * @param {{secretHex:string}} device  from enrollment enrollDeviceSecret
 * @param {string} tenant
 */
export async function holderKeys(device, tenant) {
  if (!tenant) throw new Error("tenant is required");
  const ikm = await subtle().importKey("raw", fromHex(device?.secretHex), "HKDF", false, ["deriveBits"]);
  const derive = async (info, bytes) => new Uint8Array(await subtle().deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: new TextEncoder().encode(`shyware-identus-holder:${info}:${tenant}`) },
    ikm, bytes * 8));
  return { seed: await derive("seed", 64), password: toHex(await derive("store", 32)) };
}

/** The mediator's DID, from its out-of-band invitation endpoint. */
export async function mediatorDid(mediatorUrl, fetchImpl = globalThis.fetch) {
  const res = await fetchImpl(`${mediatorUrl.replace(/\/$/, "")}/invitationOOB`);
  if (!res.ok) throw new Error(`mediator HTTP ${res.status}`);
  const text = (await res.text()).trim();
  let invitation;
  if (text.startsWith("{")) invitation = JSON.parse(text);
  else {
    const oob = new URL(text, `${mediatorUrl.replace(/\/$/, "")}/`).searchParams.get("_oob");
    if (!oob) throw new Error("mediator invitation has no _oob");
    const b64 = oob.replace(/-/g, "+").replace(/_/g, "/");
    invitation = JSON.parse(typeof atob === "function" ? atob(b64) : Buffer.from(b64, "base64").toString("utf8"));
  }
  if (!invitation?.from) throw new Error("mediator invitation has no DID");
  return invitation.from;
}

// Resolves with the first received message matching `match`, or rejects after timeoutMs.
function nextMessage(agent, ListenerKey, match, timeoutMs, signal) {
  return new Promise((resolve, reject) => {
    const done = (fn, v) => { clearTimeout(timer); agent.removeListener(ListenerKey.MESSAGE, onMessage); signal?.removeEventListener?.("abort", onAbort); fn(v); };
    const onMessage = (messages) => {
      for (const m of [].concat(messages || [])) if (match(m)) return done(resolve, m);
    };
    const onAbort = () => done(reject, Object.assign(new Error("cancelled"), { code: "cancelled" }));
    const timer = setTimeout(() => done(reject, Object.assign(new Error("timed out waiting for the agent"), { code: "timeout" })), timeoutMs);
    agent.addListener(ListenerKey.MESSAGE, onMessage);
    if (signal?.aborted) onAbort(); else signal?.addEventListener?.("abort", onAbort);
  });
}

/**
 * Starts the holder agent for one tenant.
 * @param {object} o
 * @param {string} o.tenant
 * @param {{secretHex:string}} [o.device]  Didit device credential; or give seed + password
 * @param {Uint8Array} [o.seed]            64 bytes
 * @param {string} [o.password]            store password (hex)
 * @param {string} o.mediatorUrl           e.g. https://quorum.bigglom.com/mediator
 * @param {string} o.resolverUrl           PRISM resolver prefix, e.g. https://quorum.bigglom.com/cloud-agent/dids/
 * @param {"indexeddb"|"memory"} [o.storage]  default: indexeddb when available
 * @param {object} [o.sdk]                 the @hyperledger/identus-sdk module (default: dynamic import)
 * @returns {Promise<{acceptOffer:Function, answerRequest:Function, credentials:Function, stop:Function, databaseName:string, agent:object}>}
 */
export async function startHolder({ tenant, device, seed, password, mediatorUrl, resolverUrl, storage, sdk, fetchImpl = globalThis.fetch }) {
  if (!tenant) throw new Error("tenant is required");
  if (!mediatorUrl || !resolverUrl) throw new Error("mediatorUrl and resolverUrl are required");
  if (!seed || !password) ({ seed, password } = await holderKeys(device, tenant));
  // The Identus SDK expects Node's Buffer as a global; browsers lack it. The
  // `buffer` package is one of the SDK's own dependencies.
  if (!globalThis.Buffer) globalThis.Buffer = (await import("buffer")).Buffer;
  const SDK = sdk ?? await import("@hyperledger/identus-sdk");
  const { Agent, Apollo, Castor, Pluto, PrismDIDMethod, ListenerKey, StorageType } = SDK;
  const { OfferCredential, IssueCredential } = SDK.plugins?.didcomm ?? await import("@hyperledger/identus-sdk/plugins/didcomm");
  const { RequestPresentation } = SDK.plugins?.oea ?? await import("@hyperledger/identus-sdk/plugins/oea");

  const useIdb = (storage ?? (globalThis.indexedDB ? "indexeddb" : "memory")) === "indexeddb";
  const databaseName = holderDatabaseName(tenant);
  const apollo = new Apollo();
  const didMethods = [new PrismDIDMethod(resolverUrl.endsWith("/") ? resolverUrl : `${resolverUrl}/`)];
  const pluto = await Pluto.create({
    dbName: databaseName,
    startOptions: { password, storageType: useIdb ? StorageType.IndexDB : StorageType.InMemory },
    keyRestoration: apollo,
  });
  const agent = Agent.initialize({
    apollo, pluto, didMethods,
    castor: new Castor(apollo, didMethods),
    mediatorDID: await mediatorDid(mediatorUrl, fetchImpl),
    seed: async () => seed,
  });
  await agent.start();

  const piuri = (m) => m?.piuri;

  /**
   * Accepts a connectionless credential offer and waits for the credential.
   * @returns {Promise<object>} the stored credential
   */
  async function acceptOffer(invitationUrl, { timeoutMs = 120000, signal } = {}) {
    const oob = await agent.parseOOBInvitation(new URL(invitationUrl));
    const offered = nextMessage(agent, ListenerKey, (m) => piuri(m) === OFFER, timeoutMs, signal);
    await agent.acceptInvitation(oob);
    const offer = OfferCredential.fromMessage(await offered);
    const request = await agent.prepareRequestCredentialWithIssuer(offer);
    const requestMessage = request.makeMessage();
    const thid = requestMessage.thid ?? offer.thid;
    const issued = nextMessage(agent, ListenerKey, (m) => piuri(m) === ISSUE && (!thid || m.thid === thid), timeoutMs, signal);
    await agent.send(requestMessage);
    return agent.processIssuedCredentialMessage(IssueCredential.fromMessage(await issued));
  }

  /**
   * Answers a connectionless proof request with a stored credential.
   * @param {object} [o.credential]  default: the newest credential from o.issuer, else the newest
   * @param {string} [o.issuer]      the tenant's issuer DID (shyconfig identus.issuer_did)
   */
  async function answerRequest(invitationUrl, { credential, issuer, timeoutMs = 60000, signal } = {}) {
    const oob = await agent.parseOOBInvitation(new URL(invitationUrl));
    const requested = nextMessage(agent, ListenerKey, (m) => piuri(m) === REQUEST_PRESENTATION, timeoutMs, signal);
    await agent.acceptInvitation(oob);
    const request = RequestPresentation.fromMessage(await requested);
    const chosen = credential ?? pick(await agent.verifiableCredentials(), issuer);
    if (!chosen) throw Object.assign(new Error("no credential to present"), { code: "no_credential" });
    const presentation = await agent.createPresentationForRequestProof(request, chosen);
    await agent.send(presentation.makeMessage());
  }

  return {
    agent,
    databaseName,
    acceptOffer,
    answerRequest,
    credentials: () => agent.verifiableCredentials(),
    stop: () => agent.stop(),
  };
}

function pick(credentials, issuer) {
  const list = issuer ? credentials.filter((c) => c.issuer === issuer) : credentials;
  return list.at(-1) ?? null;
}
