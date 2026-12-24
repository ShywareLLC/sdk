// Test helpers: ML-DSA-65 keys as Node and the SDK hold them.
import crypto from "node:crypto";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
export const mldsaKey = require("../adapters/server/mldsaKey.cjs");

/** A Node ML-DSA-65 keypair, with its raw public key hex. */
export function nodeKey() {
  const k = crypto.generateKeyPairSync("ml-dsa-65");
  return { ...k, hex: mldsaKey.rawPublicHex(k.publicKey) };
}

/** Raw public key hex of a Node keypair or KeyObject. */
export const pub = (k) => mldsaKey.rawPublicHex(k.publicKey || k);

/** Whether sig (base64, hex or bytes) is pubHex's signature of message. */
export const verifies = (pubHex, message, sig) => mldsaKey.verify(pubHex, typeof message === "string" ? Buffer.from(message) : Buffer.from(message), sig instanceof Uint8Array ? Buffer.from(sig) : sig);
