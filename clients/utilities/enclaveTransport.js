// enclaveTransport.js -- every call to the IDV enclave sealed with Oblivious
// HTTP, as the mobile SDKs' EnclaveTransport: the request goes to
// `<gateBase>/ohttp` as ciphertext, so the edge in front of the enclave
// (Cloudflare) never reads an ID token, a scope or a device proof. The pins
// are the caller's, or the shared enclave's (the list every shyconfig
// carries) when gateBase is the shared host. A page that already seals every
// request itself (installSealedFetch, Thumbprint's and Seda Haqq's web) is
// left to do so, so nothing is sealed twice.
import { sealedFetch, preferredConfig } from "./ohttp.js";

export const SHARED_HOST = "attest.thumbprint.us";
/** The shared enclave's OHTTP key configurations, most preferred (X-Wing) first. */
export const SHARED_OHTTP_KEY_CONFIGS_HEX = Object.freeze([
  "02647a845c29273b2f0f15c93fc052f63278989075c23664da696f9e559e1d82233645c99ab31ac2c331473b2b6d3b9f38d4412ec69586b203bfe76b0ad899c5c31bc548a42e544ba017b30514a1138b9732295f1d8a06cb23a8c298a9d0357bd9d3bb244362d7f86b2dc48ab7e181eca68174cca0dcf62d04a15c000978697cc85b86989ed8bc95e9560774b60d225112ba611a474106d772b8d3a01873377ea6c4c4641b24668988b6ab752359bac4b70ed44488021db81b09073baa4e9246df417af9d3b958f4a8dee3b98df6354f78ad7d9393eeb1bf2ad29f5003c369d0427e2bceda37c13f47c794981a19e786179b81f88cc8b5bb9c12f936164046e7489d37eab400946e823b1d5ee583f8f198cac8cbc9bc6233700aaa1292db0baf5a244bf2f715ce64635a50784bc14c8333c9d299508e9c41f16952f2330f668c0535e13e7804596fe10458e32ab59b2809e72ae0e572e5101ded090bf975a9e9b5b72be03095086f34490b18393235a7890ee0a60f80aaade5c0fd1bc851798445536e892393497a27a61a6a9f37a8e8f1000e91589eb978039bc2aed1760d998952524594940857056484a7b36fc41769a87f939b56f46a921e7c49e246b7d08c862528af1bc1266d185923cc7d10c60c9b4a9643594c50db5a167483ee8495b4085fea18975cec17ce01871b8906b2358bf9662e873a5c03d66d175917bebcce33431a05205670167ab171b8f6231b1fdb9d9ee245cc2799d9865d0b848d9ff19158713f86a5829aa774dfe2c048313b343cb917099d3e214778e7ba2f994fc2d59e43f0bb2cd28f8fc2032846155f3b31e2473bbcaa1ae05440ce87aaf890c8e8e0b1c9d700181a80de750806452bec4a9abbd76116cbabdbf4264b85cd3f334eba608c167352b55c787ea8aa7804619a9564abb5a1b36a594c0951a43c6147b0621c107cd7d46c687aa1aab2a74d980893720e2ef26aab5866c3e54348fca28bba8cefe65dca77970e3aa602d7938c42c7fc70987f6c6acd6a13c98301f84078f1c256975cb83dfa8c7e01101271b499b4a4b1b91d79abcc438555d3854e5241570fd498c825b492932ec89482e9325c5180a6f4362e65265c190174f844872c987a034668bdd46f38ab2a41bb06d2257fcf06830989789acb8b2f4211100987a57650c1f816071baae7259ea5a3bdfc7372ae53c9b8ab03891728aa3ccb65733ae4f8c10d86146a931a4d50adf232b39c4320ddfc068a426dd809545f4b2d432b7e4eb3bfa35049086c7efd30026bfbbc0342b4d5ab32f4d3668b968f0c90375f94651d64a54878290099cf5cb69fc462af851c15f3863464583bf32aa0a1ecbadc88b6827bc2bb7b28bedb373d391fdea0856a0c343b1387037603a722118a661c1c641d9fe88a292268351cadd7d71b3eaa5ce06b99a0ac4e24578a1583b4f743a7ea47573758382bd3b52861cbc4ea4096fa68222a53905115286269117015b4895fcb3709f9c50b76f111712835e5dc5a996c68c51ac2728ca5c7f45dd6a6b0f5e8b01b9105144006f08c9c5d389a2094c9a4b14b07c0917763ce69aa64e1806b0e33bfa7e933c32094b4a3193627164b29827ad572cd6c4e6a022a0b45b15f62dc45cad0f16ecb162384b05200d906c8e61e1b01d792c2cbca18cb51ebfd05d6ece1b55ba0b6cf6ac0332b8efe34e31006fe6786a74738bf636d25044211000400010002",
  "010020b536490881a857c7ddc4c1bf41638a9915e11b6c3ac70860b765211f36a0d119000400010001",
]);

const hostOf = (base) => { try { return new URL(base).hostname; } catch { return null; } };

/** The pins to seal to for gateBase: the caller's, the shared enclave's, or null (not sealed). */
export function enclavePins(gateBase, configs) {
  if (Array.isArray(configs) && configs.length) return configs;
  return hostOf(gateBase) === SHARED_HOST ? SHARED_OHTTP_KEY_CONFIGS_HEX : null;
}

/** Whether this page already seals its requests (installSealedFetch). */
const pageSeals = () => Boolean(globalThis.window?.__sealedFetchInstalled);

/**
 * POSTs JSON to the enclave and returns the Response: sealed when there are
 * pins (no plain fallback), plain otherwise (a test enclave, a page that
 * seals itself).
 */
export async function enclaveFetch(gateBase, path, body, { configs, fetchImpl = globalThis.fetch } = {}) {
  if (!gateBase) throw new Error("the enrollment authority's URL is not configured");
  const base = gateBase.replace(/\/$/, "");
  const init = { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) };
  const pins = pageSeals() ? null : enclavePins(base, configs);
  if (!pins) return fetchImpl(base + path, init);
  const config = preferredConfig(pins);
  if (!config) throw new Error("the enclave's pinned key configurations are invalid");
  return sealedFetch(path, init, { gateway: base, fetchImpl, config, authority: new URL(base).host });
}
