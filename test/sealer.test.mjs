import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createRequire } from "node:module";
const { createSealer } = createRequire(import.meta.url)("../adapters/server/sealer.cjs");

test("seals and opens, bound to its additional data", () => {
  const s = createSealer({ seed: "07".repeat(32), salt: "vau-money", info: "vau-servicer-seal-v1" });
  const ct = s.sealJSON({ tranche: "senior" }, "terms:c:o");
  assert.deepEqual(s.openJSON(ct, "terms:c:o"), { tranche: "senior" });
  assert.throws(() => s.openJSON(ct, "terms:c:other"));
});

test("the seed derivation and layout match the hand-written HKDF + AES-GCM it replaces", () => {
  const seed = Buffer.from("07".repeat(32), "hex");
  const k = Buffer.from(crypto.hkdfSync("sha256", seed, Buffer.from("vau-money"), Buffer.from("vau-servicer-seal-v1"), 32));
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", k, iv); c.setAAD(Buffer.from("state:c"));
  const old = Buffer.concat([iv, Buffer.alloc(0)]);
  const ct = Buffer.concat([c.update(JSON.stringify({ paid: 1 })), c.final()]);
  const record = Buffer.concat([old, c.getAuthTag(), ct]).toString("base64");
  assert.deepEqual(createSealer({ seed: "07".repeat(32), salt: "vau-money", info: "vau-servicer-seal-v1" }).openJSON(record, "state:c"), { paid: 1 });
});

test("a key or a seed with a label is required", () => {
  assert.throws(() => createSealer({}));
  assert.throws(() => createSealer({ seed: "07".repeat(32) }));
  assert.equal(createSealer({ key: "11".repeat(32) }).open(createSealer({ key: "11".repeat(32) }).seal("x")), "x");
});
