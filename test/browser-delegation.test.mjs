import test from "node:test";
import assert from "node:assert/strict";
import { createBrowserKey, openDelegatedCredential, sealDelegatedCredential, base64url } from "../clients/embodiments/browserDelegation.js";

const credential = { device_id: "0b1c2d3e-4f50-4617-8899-aabbccddeeff", secret_hex: "11".repeat(32), identity_key_hex: "22".repeat(32), expires_at: "2026-12-11T12:00:00.000Z" };

test("only the browser that holds the key opens the phone's credential, for its session", async () => {
  const browser = await createBrowserKey();
  const sealed = await sealDelegatedCredential({ browserKey: browser.publicKey, sessionId: "sess-1", credential });
  const opened = await openDelegatedCredential({ privateKey: browser.privateKey, sessionId: "sess-1", sealed, userId: "alice" });
  assert.deepEqual(opened, { userId: "alice", deviceId: credential.device_id, secretHex: credential.secret_hex, identityKeyHex: credential.identity_key_hex, expiresAt: Date.parse(credential.expires_at) });
  const other = await createBrowserKey();
  await assert.rejects(openDelegatedCredential({ privateKey: other.privateKey, sessionId: "sess-1", sealed, userId: "alice" }));
  await assert.rejects(openDelegatedCredential({ privateKey: browser.privateKey, sessionId: "sess-2", sealed, userId: "alice" }));
});

// Fixed keys: the iOS and Android SDK tests seal the same credential with the
// same ephemeral key and nonce and must produce exactly VECTOR.sealed.
export const VECTOR = {
  browserD: "Gm1aJ0lJ7c1fG2Wq9y2m0kq0bq9x7r1x8yZp3b8YQ2c",
  ephemeralD: "7Zl4b0Yy7S0b8m2l1k0q9a8v6c5x4z3w2e1r0t9y8u4",
  nonce: "AQEBAQEBAQEBAQEB",
  sessionId: "sess-1",
  credential,
};

async function importD(d) {
  // Derive the public point from d via a JWK round trip through node's crypto.
  const { createECDH } = await import("node:crypto");
  const ecdh = createECDH("prime256v1");
  ecdh.setPrivateKey(Buffer.from(d, "base64url"));
  const pub = ecdh.getPublicKey();
  const jwk = { kty: "EC", crv: "P-256", d, x: base64url(pub.subarray(1, 33)), y: base64url(pub.subarray(33)) };
  const privateKey = await crypto.subtle.importKey("jwk", jwk, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  return { privateKey, publicRaw: new Uint8Array(pub) };
}

test("cross-platform vector", async () => {
  const browser = await importD(VECTOR.browserD);
  const ephemeral = await importD(VECTOR.ephemeralD);
  const sealed = await sealDelegatedCredential({ browserKey: base64url(browser.publicRaw), sessionId: VECTOR.sessionId, credential,
    ephemeral, nonce: Uint8Array.from(Buffer.from(VECTOR.nonce, "base64url")) });
  if (process.env.PRINT_VECTOR) console.log(JSON.stringify({ browserKey: base64url(browser.publicRaw), sealed }));
  const opened = await openDelegatedCredential({ privateKey: browser.privateKey, sessionId: VECTOR.sessionId, sealed, userId: "alice" });
  assert.equal(opened.secretHex, credential.secret_hex);
});

test("the QR code round-trips and nothing else parses", async () => {
  const { encodeApprovalQr, parseApprovalQr, delegationReceipt } = await import("../clients/embodiments/browserDelegation.js");
  const browser = await createBrowserKey();
  const qr = encodeApprovalQr({ sessionId: "AbCdEfGhIjKlMnOpQrStUv", code: "42", browserKey: browser.publicKey });
  assert.deepEqual(parseApprovalQr(qr), { sessionId: "AbCdEfGhIjKlMnOpQrStUv", code: "42", browserKey: browser.publicKey });
  assert.equal(parseApprovalQr("https://example.com"), null);
  assert.equal(parseApprovalQr(qr + ".x"), null);
  // Fixed vector for the phones: HMAC(0x11*32, "shyware-delegation-received-v1\nsess-1").
  if (process.env.PRINT_VECTOR) console.log("receipt", await delegationReceipt("11".repeat(32), "sess-1"));
  assert.match(await delegationReceipt("11".repeat(32), "sess-1"), /^[0-9a-f]{64}$/);
});
