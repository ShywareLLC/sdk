"use strict";

// mldsaKey.cjs -- ML-DSA-65 keys for the server adapters (Node 24+, OpenSSL
// 3.5). Every Shyware signature is ML-DSA-65 (FIPS 204, pure, empty context),
// as core's protocol/pqsig verifies it. Public keys travel as raw hex (1952
// bytes, 3904 hex); a private key is portable as its 32-byte seed.

const crypto = require("node:crypto");

const PUB_HEX = /^[0-9a-f]{3904}$/;
const SEED_HEX = /^[0-9a-f]{64}$/;
const SIGNATURE_BYTES = 3309;
// PKCS#8 seed-only form (RFC 9881): OneAsymmetricKey { 0, id-ml-dsa-65, [0] seed }.
const PKCS8_SEED_PREFIX = Buffer.from("3034020100300b06096086480165030403120422" + "8020", "hex");

/** Raw public key hex of a KeyObject (public or private). */
function rawPublicHex(key) {
  const pub = key.type === "private" ? crypto.createPublicKey(key) : key;
  return Buffer.from(pub.export({ format: "jwk" }).pub, "base64url").toString("hex");
}

/** An ML-DSA-65 public key from raw hex; `what` names it in the error. */
function publicKeyFromHex(hex, what = "key") {
  if (!PUB_HEX.test(hex || "")) throw new Error(`${what} must be a 1952-byte ML-DSA-65 key in hex`);
  return crypto.createPublicKey({ key: { kty: "AKP", alg: "ML-DSA-65", pub: Buffer.from(hex, "hex").toString("base64url") }, format: "jwk" });
}

/** A private key from a KeyObject, a PEM, or a 32-byte seed (hex or Buffer). Refuses anything but ML-DSA-65. */
function privateKey(k, what = "key") {
  let key;
  if (k instanceof crypto.KeyObject) key = k;
  else if (Buffer.isBuffer(k) && k.length === 32) key = crypto.createPrivateKey({ key: Buffer.concat([PKCS8_SEED_PREFIX, k]), format: "der", type: "pkcs8" });
  else if (typeof k === "string" && SEED_HEX.test(k.trim())) key = privateKey(Buffer.from(k.trim(), "hex"), what);
  else key = crypto.createPrivateKey(k);
  if (key.type !== "private" || key.asymmetricKeyType !== "ml-dsa-65") throw new Error(`${what} must be an ML-DSA-65 private key`);
  return key;
}

/** A fresh key; seedHex is what to store (0600). */
function generateSeedHex() {
  return crypto.randomBytes(32).toString("hex");
}

/** Signature bytes from base64, or hex when it is exactly a signature's length in hex. */
function signatureBytes(v) {
  const s = String(v || "");
  return Buffer.from(s, s.length === SIGNATURE_BYTES * 2 && /^[0-9a-f]+$/.test(s) ? "hex" : "base64");
}

/** Whether signature (Buffer, or base64/hex text) is key's ML-DSA-65 signature of message. key: KeyObject or raw hex. */
function verify(key, message, signature) {
  try {
    const pub = typeof key === "string" ? publicKeyFromHex(key) : key;
    const sig = Buffer.isBuffer(signature) ? signature : signatureBytes(signature);
    return sig.length === SIGNATURE_BYTES && crypto.verify(null, Buffer.from(message), pub, sig);
  } catch {
    return false;
  }
}

const sign = (key, message) => crypto.sign(null, Buffer.from(message), key);

module.exports = { PUB_HEX, SEED_HEX, SIGNATURE_BYTES, rawPublicHex, publicKeyFromHex, privateKey, generateSeedHex, signatureBytes, verify, sign };
