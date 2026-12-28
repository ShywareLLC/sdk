import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createRequire } from "node:module";
import { suspendDevices } from "../clients/utilities/membership.js";

const require = createRequire(import.meta.url);
const { createTenantAuthority } = require("../adapters/server/tenantAuthority.cjs");
const { openScopeMessage } = require("../adapters/server/tenantPolls.cjs");
const mldsa = require("../adapters/server/mldsaKey.cjs");

test("pause, resume and delete name their op and the scope's round, signed over the tenant-bound message", async () => {
  const seed = crypto.randomBytes(32).toString("hex");
  const key = mldsa.privateKey(seed);
  const sent = [];
  let round = 0;
  const fetchImpl = async (url, init) => {
    if (!init?.method) {
      assert.match(url, /\/v1\/keybox\/store\/query\/records\/vault-1$/);
      return new Response(JSON.stringify({ records: JSON.stringify({ period: { period_id: "vault-1", status: "open", ...(round ? { round } : {}) } }) }));
    }
    sent.push({ url, body: init.body });
    return new Response(JSON.stringify({ ok: true, height: 7 }));
  };
  const authority = createTenantAuthority({ tenant: "keybox", chainId: "c1", authorityKey: seed, fetchImpl });
  await authority.pause("store", "vault-1");
  round = 1;
  await authority.resume("store", "vault-1");
  await authority.delete("store", "vault-1");
  const parsed = sent.map((s) => ({ url: s.url, ...JSON.parse(s.body), raw: s.body }));
  assert.deepEqual(parsed.map((p) => [p.type, p.data.op, p.data.round]), [[18, "pause", 0], [13, "resume", 1], [14, "delete", 1]]);
  for (const p of parsed) {
    assert.match(p.url, /\/v1\/keybox\/store\/tx$/);
    const dataJSON = p.raw.slice(p.raw.indexOf('"data":') + 7, -1);
    const publicKey = crypto.createPublicKey(key);
    assert.ok(crypto.verify(null, openScopeMessage("c1", "keybox", "shystore", dataJSON), publicKey, Buffer.from(p.signature, "base64")));
  }
  await assert.rejects(authority.pause("notes", "x"), /Invalid scope|Unknown core/);
});

test("suspending devices posts the enclave's signed tx to the members core as is", async () => {
  const keep = ["a".repeat(64)];
  const signed = JSON.stringify({ type: 17, data: { contract: "shyware-membership-suspend-v1", expected_root: "e".repeat(64), commitments: ["b".repeat(64)], members: ["c".repeat(64)] }, signature: "sig" });
  let asked, posted;
  const enclave = async (path, body) => { asked = { path, body }; return new Response(signed); };
  const fetchImpl = async (url, init) => { posted = { url, body: init.body }; return new Response(JSON.stringify({ ok: true, height: 9 })); };
  const r = await suspendDevices({ enclave, apiBase: "https://ledger.example", ledger: "community", tenant: "oneway", keep, proof: { id_token: "t" }, fetchImpl });
  assert.equal(asked.path, "/membership/suspend");
  assert.deepEqual(asked.body, { id_token: "t", ledger: "community", tenant: "oneway", keep });
  assert.equal(posted.url, "https://ledger.example/v1/oneway/members/tx");
  assert.equal(posted.body, signed, "the gate's exact bytes");
  assert.deepEqual(r, { suspended: ["b".repeat(64)], height: 9 });
  await assert.rejects(suspendDevices({ enclave, apiBase: "x", ledger: "l", tenant: "t", fetchImpl }), /name the devices/);
});
