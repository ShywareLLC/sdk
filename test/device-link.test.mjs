import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createRequire } from "node:module";

import { createDeviceLink, sendDeviceLink, parseLinkQr, sealLink, openLink, linkConfirmation } from "../clients/utilities/deviceLink.js";
import { createReceiveKeys, notesLinkPayload, notesFromLink, findMyNotes, payTo } from "../clients/utilities/notesClient.js";

const require = createRequire(import.meta.url);
const { mountDeviceLinkRoutes } = require("../adapters/server/deviceLinkRoutes.cjs");

// A minimal Express stand-in that routes fetch() calls to the mounted handlers.
function relayApp(options = {}) {
  const table = [];
  const add = (method) => (path, ...handlers) => table.push({ method, re: new RegExp("^" + path.replace(/:id/, "([^/]+)") + "$"), handlers });
  const app = { get: add("GET"), post: add("POST") };
  mountDeviceLinkRoutes(app, { prefix: "/api/link", ...options });
  const fetchFor = (account) => async (url, init = {}) => {
    const u = new URL(url, "https://consumer");
    const route = table.find((r) => r.method === (init.method || "GET") && r.re.test(u.pathname));
    if (!route) return new Response("{}", { status: 404 });
    const [, id] = route.re.exec(u.pathname);
    return new Promise((resolve) => {
      const res = { statusCode: 200, set() { return this; }, status(c) { this.statusCode = c; return this; },
        json(b) { resolve(new Response(JSON.stringify(b), { status: this.statusCode })); return this; } };
      const req = { body: init.body ? JSON.parse(init.body) : {}, params: { id }, account };
      const run = (i) => route.handlers[i](req, res, () => run(i + 1));
      run(0);
    });
  };
  return { fetchFor };
}

test("vectors: a fixed shared secret's confirmation", async () => {
  const c = await linkConfirmation(new Uint8Array(32));
  const d = crypto.createHash("sha256").update(Buffer.concat([Buffer.from("shyware-device-link-confirm-v1\0"), Buffer.alloc(32)])).digest();
  assert.equal(c, String(d.readUInt32BE(0) % 1_000_000).padStart(6, "0"));
});

test("a laptop gets the phone's notes keys: same address, same notes, nothing the relay can open", async () => {
  const { fetchFor } = relayApp({ accountOf: (req) => req.account });
  const phone = await createReceiveKeys();
  const address = { tenant: "oneway", kem_pub: phone.kemPubHex, spend_pub: phone.spendPubHex, spend_point: phone.spendPointHex, holder: "aG9sZGVy", sig: "c2ln" };
  const laptop = await createDeviceLink({ base: "https://consumer/api/link", fetchImpl: fetchFor("acct-1") });
  assert.ok(parseLinkQr(laptop.qr));
  const waiting = laptop.wait({ intervalMs: 5 });
  const sent = await sendDeviceLink({ base: "https://consumer/api/link", qr: laptop.qr, payload: notesLinkPayload("oneway", phone, address), fetchImpl: fetchFor("acct-1") });
  const got = await waiting;
  assert.equal(got.confirmation, sent.confirmation, "both screens show the same code");
  const { keys, address: a } = await notesFromLink(got.payload, "oneway");
  assert.deepEqual(a, address);
  const records = { submissions: [(({ output: o }) => ({ submission_id: "01".repeat(32), payload: { commitment: o.commitment, amount_ct: o.amount_ct, kem_ct: o.kem_ct }, owner_hash: o.owner_hash }))(await payTo(address, 12))] };
  assert.deepEqual((await findMyNotes(records, keys)).map((m) => m.amount), [12], "the laptop reads the phone's notes");
  // Picked up once: the relay has forgotten it.
  await assert.rejects(sendDeviceLink({ base: "https://consumer/api/link", qr: laptop.qr, payload: {}, fetchImpl: fetchFor("acct-1") }), /No such link/);
});

test("the relay can't swap the key, and another account can't use the link", async () => {
  const { fetchFor } = relayApp({ accountOf: (req) => req.account });
  const laptop = await createDeviceLink({ base: "https://consumer/api/link", fetchImpl: fetchFor("acct-1") });
  await assert.rejects(sendDeviceLink({ base: "https://consumer/api/link", qr: laptop.qr, payload: {}, fetchImpl: fetchFor("acct-2") }), /same account/);
  // A QR whose commitment names another key: the sender refuses the relay's key.
  const other = await createDeviceLink({ base: "https://consumer/api/link", fetchImpl: fetchFor("acct-1") });
  const swapped = `shyware-link:1:${parseLinkQr(laptop.qr).linkId}:${parseLinkQr(other.qr).commitment}`;
  await assert.rejects(sendDeviceLink({ base: "https://consumer/api/link", qr: swapped, payload: {}, fetchImpl: fetchFor("acct-1") }), /not the one on the other device/);
});

// Sealed on the web to the ML-KEM-768 key from seed 07*64 (pub sha256 c12e9e39...);
// sdk-ios and sdk-android open the same bytes.
export const LINK_VECTOR = { linkId: "AAAAAAAAAAAAAAAAAAAAAA", sealed: "camO4obzcYZWhvNTzGQP9lr7w6xSs_T4rqZ8mzl-7pyGirXfCkIqn_7mYmMxb6oQVL5MZeYmSfhnXsutHQLZVurEtW9YLwL5wxVjIoCHvHBOIilNJbqbN_sil44rKE-OkY483-9-KHBQXr4GsNR-d65qoO8-uW789ZJq-ctdjH_sr5ElIdLmDP50idOIj-BO50IHVNnblk-g-2xcHCxOYUK85PsDV9Ki23OYJhsqKLHTg8JP7vvUoKlyIrtjLTitk4jLbiTmaG7MHCReTO4d14PKQR4PF8-1ld7T-vxQ8jLcxPQ2YQXIX-5s7pF5hf07kRCC8SFeWLSLlXJEj2QRUSruMwKArnRMenP1dQA_Ciecqu0Rtr0VfNryJYKomMkYTsCJO6VnLiF4tAR8FLW6A2dHL0DXo3f16-v98huJm4gKLH3xe-OVw8CE7nVLTWEuWj66LI-jdl7WvRmoSfcqpjeXMcJVcMuYGxv9ZzUnp8P2YjhMBI1BkIvclkbvUhlvn6NPSAbGlVhJJ2nfx0NMnlNr1JEN5jUt6fxM_P0IaqhxzLp5ogN3kXoIx7uzTDlnmjcLQjdDaIMBN-zxbEmEcZZUeW9vmeDZukVz9IYN6r0bEJjNznTG5Ua4B1V8zZb9sPnZr9yU9P-0rQUuU3pTCgwGH8fcrgqAQLmJ9UVW4rR9jj-WmTXEkvLjAS9Yi0meiXLMIQpTZO8a4L7rR3EGGxictLv2Oykpbx7kd9maqgAbL1S7gpi5gL4TL2pg1ppTPIikDImzliiA5huagSdUdWlIbLq_GjtBQXs3pxSTvg9YqOFE1l_jG23YGb3TQTJm0ZWxp9LOUcnPOVFvfzzDqcPk4pWp7LdvAS2RXeopZXe1zUlw1j730FT4MYKabsWoICmXt33hsZQKJmc0xpcc8kZqtSgPw4s7qheT9YeyEhCR47XN6AolVPA63bj9xzKNNLYkIS1sNqSNapAAHTp2nUwR0aSbSzFCFA7ZQeJWWD02Ye2xkZyAPnuBu4mx2w3z9cfaJCAV2P_UuUaXGFZ5pVxgC284TPKlIo6TJE5pjcBv9LjJHWA0QJ8eOQNCXQVG-I5W0O0xY8PsCSeJ0oUI9-u1D0UTdGg9SDtdD4KvDGPSq8rfMC_64B-bWQlnY7GfXj315pJO2vimjyR85xkWHi5O9GObeMC19RtweZH3q91GaWZP2m_OWC7Cuv7yfmtv2pcxX-QkLkarKsUo6CksSFmPHYL7eEqI1GoNYZYGyNdew0-fi5L8ESiGucs5Z4grqCBJmHhEDj91uYswyMAgyYrhe8W98OoLMJ1A52mZXVay60WO_qZ7UAEv8DNpMF5_dwvNSq9ky6TcMdlkOhfK43aI5zbQIKnS6hV-AJ4q1I8e24kims29OwmjUNRh8Sh4jTMQ_NwtVf_3D0FOpGt-XHUR8NHpFGqzTjaKZoUrUj_-BJkoaXDX0ogykkcl-RbIdth3jlJ_aC1dTlqIWWwzhROoRBbFvlj1Tcujc0jKOElKk9M", confirmation: "773633", payload: { kind: "vector", n: 1 } };

test("cross-platform vector: a fixed key opens the shared sealed link", async () => {
  const { ml_kem768 } = await import("@noble/post-quantum/ml-kem.js");
  const { secretKey } = ml_kem768.keygen(new Uint8Array(64).fill(7));
  assert.deepEqual(await openLink(secretKey, LINK_VECTOR.linkId, LINK_VECTOR.sealed), { payload: LINK_VECTOR.payload, confirmation: LINK_VECTOR.confirmation });
});

test("a sealed link opens only with its key and its link id", async () => {
  const { ml_kem768 } = await import("@noble/post-quantum/ml-kem.js");
  const { publicKey, secretKey } = ml_kem768.keygen(new Uint8Array(64).fill(7));
  const { sealed, confirmation } = await sealLink(publicKey, "AAAAAAAAAAAAAAAAAAAAAA", { x: 1 });
  assert.deepEqual(await openLink(secretKey, "AAAAAAAAAAAAAAAAAAAAAA", sealed), { payload: { x: 1 }, confirmation });
  await assert.rejects(openLink(secretKey, "BBBBBBBBBBBBBBBBBBBBBB", sealed));
});
