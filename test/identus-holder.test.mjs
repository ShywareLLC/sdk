import { test } from "node:test";
import assert from "node:assert/strict";
import { holderKeys, holderDatabaseName, mediatorDid, startHolder } from "../clients/utilities/identusHolder.js";

const OFFER = "https://didcomm.org/issue-credential/3.0/offer-credential";
const ISSUE = "https://didcomm.org/issue-credential/3.0/issue-credential";
const REQ = "https://didcomm.atalaprism.io/present-proof/3.0/request-presentation";
const MEDIATOR_DID = "did:peer:2.mediator";
const oobFetch = async () => ({ ok: true, text: async () => `?_oob=${Buffer.from(JSON.stringify({ from: MEDIATOR_DID })).toString("base64url")}` });

function fakeSdk({ credentials = [], replyOnSend = true } = {}) {
  const calls = { pluto: null, init: null, sent: [], presented: null };
  const listeners = new Set();
  const emit = (m) => setTimeout(() => listeners.forEach((l) => l([m])), 0);
  const agent = {
    start: async () => {}, stop: async () => { calls.stopped = true; },
    addListener: (_k, cb) => listeners.add(cb), removeListener: (_k, cb) => listeners.delete(cb),
    parseOOBInvitation: async (url) => ({ url: url.href }),
    acceptInvitation: async (oob) => emit({ piuri: oob.url.includes("offer") ? OFFER : REQ, thid: "t1" }),
    prepareRequestCredentialWithIssuer: async () => ({ makeMessage: () => ({ piuri: "request", thid: "t1" }) }),
    send: async (m) => { calls.sent.push(m); if (replyOnSend && m.piuri === "request") emit({ piuri: ISSUE, thid: "t1" }); },
    processIssuedCredentialMessage: async () => { const c = { issuer: "did:prism:issuer", id: "new" }; credentials.push(c); return c; },
    verifiableCredentials: async () => credentials,
    createPresentationForRequestProof: async (_req, cred) => { calls.presented = cred; return { makeMessage: () => ({ piuri: "presentation" }) }; },
  };
  return {
    calls,
    Agent: { initialize: (p) => { calls.init = p; return agent; } },
    Apollo: class {}, Castor: class { constructor(_a, m) { this.methods = m; } },
    PrismDIDMethod: class { constructor(url) { this.url = url; } },
    Pluto: { create: async (o) => { calls.pluto = o; return {}; } },
    ListenerKey: { MESSAGE: "message" }, StorageType: { InMemory: "InMemory", IndexDB: "IndexDB" },
    plugins: {
      didcomm: { OfferCredential: { fromMessage: (m) => m }, IssueCredential: { fromMessage: (m) => m } },
      oea: { RequestPresentation: { fromMessage: (m) => m } },
    },
  };
}

const device = { secretHex: "11".repeat(32) };
const base = { tenant: "bigglom", device, mediatorUrl: "https://x.test/mediator", resolverUrl: "https://x.test/cloud-agent/dids", fetchImpl: oobFetch };

test("holderKeys: deterministic per device and tenant", async () => {
  const a = await holderKeys(device, "bigglom"), b = await holderKeys(device, "bigglom"), c = await holderKeys(device, "vaults");
  assert.equal(a.seed.length, 64);
  assert.match(a.password, /^[0-9a-f]{64}$/);
  assert.deepEqual(a, b);
  assert.notDeepEqual(a.seed, c.seed);
  assert.notEqual(a.password, c.password);
  await assert.rejects(holderKeys({ secretHex: "zz" }, "bigglom"));
});

test("mediatorDid: relative ?_oob= link and JSON body", async () => {
  assert.equal(await mediatorDid("https://x.test/mediator/", oobFetch), MEDIATOR_DID);
  assert.equal(await mediatorDid("https://x.test/mediator", async () => ({ ok: true, text: async () => JSON.stringify({ from: "did:peer:j" }) })), "did:peer:j");
  await assert.rejects(mediatorDid("https://x.test/m", async () => ({ ok: false, status: 502 })), /502/);
});

test("startHolder: wires storage, mediator and resolver", async () => {
  const sdk = fakeSdk();
  const h = await startHolder({ ...base, sdk, storage: "indexeddb" });
  assert.equal(h.databaseName, holderDatabaseName("bigglom"));
  assert.equal(sdk.calls.pluto.dbName, "shyware_identus_bigglom");
  assert.equal(sdk.calls.pluto.startOptions.storageType, "IndexDB");
  assert.equal(sdk.calls.pluto.startOptions.password, (await holderKeys(device, "bigglom")).password);
  assert.equal(sdk.calls.init.mediatorDID, MEDIATOR_DID);
  assert.equal(sdk.calls.init.didMethods[0].url, "https://x.test/cloud-agent/dids/");
  assert.deepEqual(await sdk.calls.init.seed(), (await holderKeys(device, "bigglom")).seed);
  await h.stop();
  assert.ok(sdk.calls.stopped);
});

test("acceptOffer: requests and stores the issued credential", async () => {
  const sdk = fakeSdk();
  const h = await startHolder({ ...base, sdk, storage: "memory" });
  const cred = await h.acceptOffer("https://x.test/?_oob=offer");
  assert.equal(cred.id, "new");
  assert.equal(sdk.calls.sent[0].piuri, "request");
  assert.equal((await h.credentials()).length, 1);
});

test("acceptOffer: times out when the credential never arrives", async () => {
  const h = await startHolder({ ...base, sdk: fakeSdk({ replyOnSend: false }), storage: "memory" });
  await assert.rejects(h.acceptOffer("https://x.test/?_oob=offer", { timeoutMs: 30 }), (e) => e.code === "timeout");
});

test("answerRequest: presents the newest credential from the issuer", async () => {
  const credentials = [{ issuer: "did:prism:issuer", id: "old" }, { issuer: "did:prism:other", id: "x" }, { issuer: "did:prism:issuer", id: "newest" }, { issuer: "did:prism:other", id: "y" }];
  const sdk = fakeSdk({ credentials });
  const h = await startHolder({ ...base, sdk, storage: "memory" });
  await h.answerRequest("https://x.test/?_oob=req", { issuer: "did:prism:issuer" });
  assert.equal(sdk.calls.presented.id, "newest");
  assert.equal(sdk.calls.sent.at(-1).piuri, "presentation");
});

test("answerRequest: no_credential when the wallet is empty", async () => {
  const h = await startHolder({ ...base, sdk: fakeSdk(), storage: "memory" });
  await assert.rejects(h.answerRequest("https://x.test/?_oob=req", { issuer: "did:prism:issuer" }), (e) => e.code === "no_credential");
});
