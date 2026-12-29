import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const express = require("express");
const { mountNotesTenant } = require("../adapters/server/notesTenant.cjs");
const { generateSeedHex } = require("../adapters/server/mldsaKey.cjs");

const shyconfig = { app: { id: "vaults-biz", chain_id: "testchain" }, identity: { issuer_pubkey_hex: "ab".repeat(1952) } };

function listen(app) {
  return new Promise((resolve) => { const s = http.createServer(app).listen(0, "127.0.0.1", () => resolve(s)); });
}

/** A fake ledger API: the asset record for silo, 404 for anything else. */
async function fakeLedger() {
  const s = http.createServer((req, res) => {
    if (req.url === "/v1/vaults-biz/notes/query/asset/silo") { res.writeHead(200, { "content-type": "application/json" }); return res.end(JSON.stringify({ asset_id: "silo", name: "silo", decimals: 3, supply: 42000 })); }
    res.writeHead(404); res.end("{}");
  });
  await new Promise((r) => s.listen(0, "127.0.0.1", r));
  return s;
}

async function mount({ authorityKey = null, operator = true, hooks = {}, ledger }) {
  const app = express();
  app.use(express.json());
  const requireAuth = (req, _res, next) => { req.uid = "u1"; next(); };
  const requireOperator = (_req, res, next) => (operator ? next() : res.status(403).json({ error: "operator authority required" }));
  const db = { query: async () => ({ rows: [] }) };
  const out = mountNotesTenant(app, { shyconfig, assetId: "silo", assetName: "silo", decimals: 3, ledgerApi: `http://127.0.0.1:${ledger.address().port}`,
    authorityKey, db, requireAuth, requireOperator, hooks });
  const server = await listen(app);
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = (p, body) => fetch(base + p, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body || {}) });
  return { ...out, server, base, post };
}

test("supply is the chain's asset record; another asset is unknown", async () => {
  const ledger = await fakeLedger(); const t = await mount({ ledger });
  try {
    const r = await (await fetch(t.base + "/api/supply/silo")).json();
    assert.equal(r.supply, 42000); assert.equal(r.decimals, 3);
    assert.equal((await fetch(t.base + "/api/supply/usdce")).status, 404);
  } finally { t.server.close(); ledger.close(); }
});

test("without an authority key issuance is off (503); the operator gate runs first", async () => {
  const ledger = await fakeLedger();
  const off = await mount({ ledger }), noOp = await mount({ ledger, operator: false, authorityKey: generateSeedHex() });
  try {
    assert.equal(off.issuer, null);
    assert.equal((await off.post("/api/notes/mint", { address: "x", amount: 1 })).status, 503);
    assert.equal((await noOp.post("/api/notes/mint", { address: "x", amount: 1 })).status, 403);
    assert.equal((await noOp.post("/api/notes/asset", {})).status, 403);
  } finally { off.server.close(); noOp.server.close(); ledger.close(); }
});

test("a config's mint and redemption hooks decide, and their refusals keep their status", async () => {
  const ledger = await fakeLedger();
  const seen = [];
  const refuse = (msg, status) => Object.assign(new Error(msg), { status, code: "custody_rule" });
  const t = await mount({ ledger, authorityKey: generateSeedHex(), hooks: {
    mint: async (req) => { seen.push(["mint", req.body.lot]); throw refuse("SKU not accepted", 422); },
    redemption: async (req) => { seen.push(["redemption", req.body.warehouse]); throw refuse("unknown warehouse", 404); },
  } });
  try {
    const m = await t.post("/api/notes/mint", { lot: { sku: "gold" } });
    assert.equal(m.status, 422); assert.equal((await m.json()).code, "custody_rule");
    assert.equal((await t.post("/api/notes/redemptions", { warehouse: "nowhere" })).status, 404);
    assert.deepEqual(seen, [["mint", { sku: "gold" }], ["redemption", "nowhere"]]);
  } finally { t.server.close(); ledger.close(); }
});

test("the holder routes are mounted (submit, dispatch, registry, wire half)", async () => {
  const ledger = await fakeLedger(); const t = await mount({ ledger });
  try {
    for (const p of ["/api/notes/submit", "/api/notes/dispatch", "/api/members/submit", "/api/notes/wire-half"]) {
      const r = await t.post(p, {});
      assert.notEqual(r.status, 404, `${p} is mounted`);
    }
  } finally { t.server.close(); ledger.close(); }
});
