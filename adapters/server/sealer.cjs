// sealer.cjs -- a server's sealed records, once for every consumer: AES-256-GCM,
// stored as base64(iv(12) || tag(16) || ciphertext), with optional additional
// data that binds a record to its place (e.g. "terms:<contract>:<owner>").
//
//   createSealer({ key })                       a 32-byte key (Buffer or hex)
//   createSealer({ seed, salt, info })          HKDF-SHA256 from a seed the server
//                                               already keeps (no second key to keep)
//   -> { seal(text, aad?), open(b64, aad?), sealJSON(value, aad?), openJSON(b64, aad?) }
"use strict";

const crypto = require("node:crypto");

function createSealer({ key, seed, salt = "", info } = {}) {
  let k;
  if (key !== undefined) {
    k = Buffer.isBuffer(key) ? key : /^[0-9a-f]{64}$/i.test(String(key)) ? Buffer.from(String(key), "hex") : null;
  } else if (seed !== undefined) {
    if (typeof info !== "string" || !info) throw new Error("createSealer: info (a derivation label) is required with a seed");
    const s = Buffer.isBuffer(seed) ? seed : Buffer.from(String(seed), "hex");
    if (s.length < 32) throw new Error("createSealer: seed must be 32+ bytes");
    k = Buffer.from(crypto.hkdfSync("sha256", s, Buffer.from(salt), Buffer.from(info), 32));
  }
  if (!k || k.length !== 32) throw new Error("createSealer: a 32-byte key, or a seed and info, is required");

  function seal(text, aad) {
    const iv = crypto.randomBytes(12);
    const c = crypto.createCipheriv("aes-256-gcm", k, iv);
    if (aad !== undefined) c.setAAD(Buffer.from(aad));
    const ct = Buffer.concat([c.update(String(text), "utf8"), c.final()]);
    return Buffer.concat([iv, c.getAuthTag(), ct]).toString("base64");
  }
  function open(b64, aad) {
    const b = Buffer.from(String(b64), "base64");
    if (b.length < 28) throw new Error("sealer: not a sealed record");
    const d = crypto.createDecipheriv("aes-256-gcm", k, b.subarray(0, 12));
    if (aad !== undefined) d.setAAD(Buffer.from(aad));
    d.setAuthTag(b.subarray(12, 28));
    return Buffer.concat([d.update(b.subarray(28)), d.final()]).toString("utf8");
  }
  return { seal, open, sealJSON: (v, aad) => seal(JSON.stringify(v), aad), openJSON: (b64, aad) => JSON.parse(open(b64, aad)) };
}

module.exports = { createSealer };
