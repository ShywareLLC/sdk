import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createRequire } from "node:module";
import { nodeKey, verifies } from "./_mldsa.mjs";

const require = createRequire(import.meta.url);
const { createReconcilingAuthority, deviceClearMessage, mountDeviceClearRoute } = require("../adapters/server/reconcilingAuthority.cjs");

function memoryDb() {
  const clears = new Set();
  return { query: async (sql, p = []) => {
    if (/^CREATE/.test(sql.trim())) return { rows: [] };
    if (/INSERT INTO \w+_device_clears/.test(sql)) { const k = p.slice(0, 3).join("|"); if (clears.has(k)) return { rows: [] }; clears.add(k); return { rows: [{ key_id: p[1] }] }; }
    return { rows: [] };
  } };
}

test("the device clear message matches core's and the enclave's vector", () => {
  assert.equal(deviceClearMessage({ ledger: "community", tenant: "keybox", key_id: "k1", person: "ab".repeat(32), expires_at: 1800000120 }).toString("hex"),
    "d5c7145abc987bb1b6d0a759fb4d305c58892ab001ed081fd6991b922ccba281");
});

test("the RA co-signs a device clear only on the enclave's approval, once", async () => {
  const enclave = nodeKey(), raKey = nodeKey(), other = nodeKey();
  const ra = createReconcilingAuthority({ db: memoryDb(), tenant: "keybox", core: "store", reconcileKey: raKey.privateKey, enclavePubKeyHex: enclave.hex });
  const now = Math.floor(Date.now() / 1000);
  const a = { contract: "shyware-device-clear-v1", ledger: "community", tenant: "keybox", key_id: "A".repeat(43), person: "cd".repeat(32), expires_at: now + 180 };
  const signed = (x, k) => ({ ...x, sig: crypto.sign(null, deviceClearMessage(x), k.privateKey).toString("base64") });

  const out = await ra.cosignDeviceClear({ approval: signed(a, enclave) });
  assert.ok(verifies(raKey.hex, deviceClearMessage(a), Buffer.from(out.ra_sig, "base64")), "the RA's signature over the same message");
  await assert.rejects(ra.cosignDeviceClear({ approval: signed(a, enclave) }), (e) => e.code === "already_cosigned");
  await assert.rejects(ra.cosignDeviceClear({ approval: signed({ ...a, expires_at: now + 181 }, other) }), (e) => e.code === "invalid_identity_signature");
  await assert.rejects(ra.cosignDeviceClear({ approval: signed({ ...a, tenant: "oneway-wiki" }, enclave) }), (e) => e.code === "invalid_request");
  await assert.rejects(ra.cosignDeviceClear({ approval: signed({ ...a, expires_at: now - 1 }, enclave) }), (e) => e.code === "expired");
  await assert.rejects(ra.cosignDeviceClear({ approval: signed({ ...a, expires_at: now + 3600 }, enclave) }), (e) => e.code === "expired");
  const noRa = createReconcilingAuthority({ db: memoryDb(), tenant: "keybox", core: "store", enclavePubKeyHex: enclave.hex });
  await assert.rejects(noRa.cosignDeviceClear({ approval: signed(a, enclave) }), (e) => e.code === "no_reconciling_authority");
});

test("the co-sign route answers the RA's signature and the RA's refusals as status codes", async () => {
  const routes = {};
  const app = { post: (p, fn) => { routes[p] = fn; } };
  const ra = { cosignDeviceClear: async (b) => { if (!b.approval) { const { ReconcileError } = require("../adapters/server/reconcilingAuthority.cjs"); throw new ReconcileError(400, "invalid_request", "no approval"); } return { ra_sig: "x" }; } };
  mountDeviceClearRoute(app, { ra, prefix: "/api/ledger" });
  const res = () => ({ status(c) { this.code = c; return this; }, json(b) { this.body = b; return this; }, set() { return this; } });
  const ok = res(); await routes["/api/ledger/device-clear"]({ body: { approval: {} } }, ok);
  assert.deepEqual(ok.body, { ra_sig: "x" });
  const bad = res(); await routes["/api/ledger/device-clear"]({ body: {} }, bad);
  assert.equal(bad.code, 400);
  assert.throws(() => mountDeviceClearRoute(app, {}), /ra and prefix/);
});
