import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const sp = require('../adapters/server/sealedProgram.cjs');
const rules = require('../adapters/server/ballotRules.cjs');

test('messages carry the config domain and the canonical terms', () => {
  const terms = { b: 1, a: 'x' };
  const m = sp.termsMessage('vau', 'vau-money', 'p1', 'b'.repeat(64), terms);
  assert.equal(m.length, 32);
  assert.ok(!m.equals(sp.termsMessage('yard', 'vau-money', 'p1', 'b'.repeat(64), terms)), 'domains separate');
  assert.ok(m.equals(sp.termsMessage('vau', 'vau-money', 'p1', 'b'.repeat(64), { a: 'x', b: 1 })), 'key order does not matter');
  assert.equal(sp.mineMessage('yard', 'shylots-yard', 'l1', 7), 'yard-mine-v1:shylots-yard:l1:7');
  assert.equal(rules.canonical(terms), '{"a":"x","b":1}');
});

test('schema and mount refuse non-identifiers', () => {
  assert.throws(() => sp.sealedProgramSchema({ table: 'x; drop', idColumn: 'id', termsTable: 't' }));
  assert.match(sp.sealedProgramSchema({ table: 'yard_lots', idColumn: 'lot_id', termsTable: 'yard_bids' }), /PRIMARY KEY \(lot_id, owner_hash\)/);
  const app = { get() {}, post() {}, use() {} };
  assert.throws(() => sp.mountSealedProgram(app, { table: 'a b', idColumn: 'id', termsTable: 't', domain: 'yard', items: 'lots' }));
});

test('mounts the shared routes under the config noun', () => {
  const seen = [];
  const app = { get: (p) => seen.push('GET ' + p), post: (p) => seen.push('POST ' + p), use() {} };
  const db = { query: async () => ({ rows: [] }) };
  const shyconfig = { app: { id: 'shylots-yard', chain_id: 'c' }, identity: { issuer_pubkey_hex: 'ab'.repeat(1952) } };
  const p = sp.mountSealedProgram(app, { db, shyconfig, domain: 'yard', items: 'lots', table: 'yard_lots', idColumn: 'lot_id', termsTable: 'yard_bids',
    authoritySeed: null, requireAuth: [], operator: [], itemFrom() {}, optionsOf: () => [], parametersHash: () => '', termsFrom() {}, choiceOf() {}, publicView() {}, mineView() {} });
  assert.equal(p.enabled, false);
  for (const r of ['POST /api/lots', 'GET /api/lots/:id', 'POST /api/lots/:id/terms', 'POST /api/lots/:id/mine', 'POST /api/lots/:id/mine/recovered', 'POST /api/lots/:id/pause', 'POST /api/lots/:id/resume'])
    assert.ok(seen.includes(r), r);
});
