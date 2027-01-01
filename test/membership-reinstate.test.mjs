import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createRequire } from "node:module";
import { nodeKey, verifies } from "./_mldsa.mjs";
import { reinstateDevices, bindDevice } from "../clients/utilities/membership.js";

const require = createRequire(import.meta.url);
const { createReconcilingAuthority, membershipReinstateMessage, mountMembershipReinstateRoute, ReconcileError } = require("../adapters/server/reconcilingAuthority.cjs");

function memoryDb() {
  const seen = new Set();
  return { query: async (sql, p = []) => {
    if (/^CREATE/.test(sql.trim())) return { rows: [] };
    if (/INSERT INTO \w+_membership_reinstatements/.test(sql)) { const k = p.slice(0, 3).join("|"); if (seen.has(k)) return { rows: [] }; seen.add(k); return { rows: [{ tenant: p[0] }] }; }
    return { rows: [] };
  } };
}

const r = { contract: "shyware-membership-reinstate-v1", expected_root: "a".repeat(64), commitments: ["1".repeat(64)] };

test("the reinstatement message matches core's protocol/registry ReinstateMessage", () => {
  assert.equal(membershipReinstateMessage(r).toString("hex"), "639b6d83bb268c0f245cb7d39ea68ac62fb7c880e38d76ae4366ee0b93fffcca");
});

test("the RA co-signs a registry reinstatement only on the gate's signature, once", async () => {
  const gate = nodeKey(), raKey = nodeKey(), other = nodeKey();
  const ra = createReconcilingAuthority({ db: memoryDb(), tenant: "keybox", core: "store", reconcileKey: raKey.privateKey, enclavePubKeyHex: gate.hex });
  const signed = (x, k) => ({ reinstatement: x, signature: crypto.sign(null, membershipReinstateMessage(x), k.privateKey).toString("base64") });

  const out = await ra.cosignMembershipReinstate(signed(r, gate));
  assert.ok(verifies(raKey.hex, membershipReinstateMessage(r), Buffer.from(out.reconciliation_signature, "base64")), "the RA's signature over the same message");
  await assert.rejects(ra.cosignMembershipReinstate(signed(r, gate)), (e) => e.code === "already_cosigned");
  await assert.rejects(ra.cosignMembershipReinstate(signed({ ...r, expected_root: "b".repeat(64) }, other)), (e) => e.code === "invalid_identity_signature");
  await assert.rejects(ra.cosignMembershipReinstate(signed({ ...r, contract: "shyware-membership-suspend-v2" }, gate)), (e) => e.code === "invalid_request");
  await assert.rejects(ra.cosignMembershipReinstate(signed({ ...r, person: "x" }, gate)), (e) => e.code === "invalid_request");
  const noRa = createReconcilingAuthority({ db: memoryDb(), tenant: "keybox", core: "store", enclavePubKeyHex: gate.hex });
  await assert.rejects(noRa.cosignMembershipReinstate(signed(r, gate)), (e) => e.code === "no_reconciling_authority");
});

test("the co-sign route answers the RA's signature and the RA's refusals as status codes", async () => {
  const routes = {};
  const app = { post: (p, fn) => { routes[p] = fn; } };
  const ra = { cosignMembershipReinstate: async (b) => { if (!b.reinstatement) throw new ReconcileError(400, "invalid_request", "no reinstatement"); return { reconciliation_signature: "x" }; } };
  mountMembershipReinstateRoute(app, { ra, prefix: "/api/ledger" });
  const res = () => ({ status(c) { this.code = c; return this; }, json(b) { this.body = b; return this; }, set() { return this; } });
  const ok = res(); await routes["/api/ledger/membership-reinstate"]({ body: { reinstatement: {} } }, ok);
  assert.deepEqual(ok.body, { reconciliation_signature: "x" });
  const bad = res(); await routes["/api/ledger/membership-reinstate"]({ body: {} }, bad);
  assert.equal(bad.code, 400);
  assert.throws(() => mountMembershipReinstateRoute(app, {}), /ra and prefix/);
});

test("reinstateDevices: the gate's half, the RA's half, then tx 19 to the ledger", async () => {
  const gate = nodeKey(), raKey = nodeKey();
  const ra = createReconcilingAuthority({ db: memoryDb(), tenant: "keybox", core: "store", reconcileKey: raKey.privateKey, enclavePubKeyHex: gate.hex });
  const calls = [];
  const enclave = async (path, body) => {
    calls.push([path, body]);
    return new Response(JSON.stringify({ reinstatement: r, signature: crypto.sign(null, membershipReinstateMessage(r), gate.privateKey).toString("base64") }));
  };
  let posted;
  const fetchImpl = async (url, init) => {
    if (url === "https://keybox.example/api/ledger/membership-reinstate") return new Response(JSON.stringify(await ra.cosignMembershipReinstate(JSON.parse(init.body))));
    posted = [url, JSON.parse(init.body)];
    return new Response(JSON.stringify({ ok: true, height: "9" }));
  };
  const out = await reinstateDevices({ enclave, raUrl: "https://keybox.example/api/ledger/membership-reinstate", apiBase: "https://ledger.example",
    ledger: "community", tenant: "keybox", keep: [], proof: { id_token: "t" }, fetchImpl });
  assert.deepEqual(out, { reinstated: r.commitments, height: "9" });
  assert.deepEqual(calls[0], ["/membership/reinstate", { id_token: "t", ledger: "community", tenant: "keybox", keep: [] }]);
  assert.equal(posted[0], "https://ledger.example/v1/keybox/members/tx");
  assert.equal(posted[1].type, 19);
  assert.deepEqual(posted[1].data.reinstatement, r);
  assert.ok(verifies(gate.hex, membershipReinstateMessage(r), Buffer.from(posted[1].signature, "base64")));
  assert.ok(verifies(raKey.hex, membershipReinstateMessage(r), Buffer.from(posted[1].data.reconciliation_signature, "base64")));
});

test("bindDevice sends the relay's key token with the leaf and the proof to the enclave only", async () => {
  let sent;
  const enclave = async (path, body) => { sent = [path, body]; return new Response(JSON.stringify({ bound: true })); };
  assert.deepEqual(await bindDevice({ enclave, ledger: "community", tenant: "keybox", commitment: "1".repeat(64),
    keyToken: { key_token: "{}", key_token_sig: "s" }, proof: { id_token: "t" } }), { bound: true });
  assert.deepEqual(sent, ["/membership/bind", { id_token: "t", ledger: "community", tenant: "keybox", commitment: "1".repeat(64), key_token: "{}", key_token_sig: "s" }]);
  await assert.rejects(bindDevice({ enclave: async () => new Response("{}", { status: 404 }), ledger: "community", tenant: "keybox", commitment: "1".repeat(64),
    keyToken: { key_token: "{}", key_token_sig: "s" } }), (e) => e.code === "not_owner");
});
