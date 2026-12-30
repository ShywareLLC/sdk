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

test('a public program checks terms against the ballot\'s on-chain choice and publishes them without the key', async () => {
  const crypto = await import('node:crypto');
  const mldsa = require('../adapters/server/mldsaKey.cjs');
  const voter = crypto.generateKeyPairSync('ml-dsa-65');
  const voterHex = mldsa.rawPublicHex(voter.publicKey);
  const pollId = '11111111-2222-3333-4444-555555555555';
  const ballotId = 'c'.repeat(64);
  const owner = rules.ballotOwnerHash(voterHex, pollId);
  const realFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response(JSON.stringify({ records: JSON.stringify({ votes: [{ ballot_id: ballotId, choices: ['home:back'], voter_pub_key_hash: owner }] }) }), { status: 200 });
  const kept = new Map();
  const db = { query: async (sql, args = []) => {
    if (/FROM book_events/.test(sql)) return { rows: [{ event_id: pollId, status: 'open', parameters: {} }] };
    if (/^UPSERT INTO book_orders/.test(sql)) { kept.set(args[1], { event_id: args[0], owner_hash: args[1], ballot_id: args[2], terms_ct: args[3] }); return { rows: [] }; }
    if (/FROM book_orders/.test(sql)) return { rows: [...kept.values()] };
    return { rows: [] };
  } };
  const routes = {};
  const app = { get: (p, ...h) => { routes['GET ' + p] = h.at(-1); }, post: (p, ...h) => { routes['POST ' + p] = h.at(-1); }, use() {} };
  const shyconfig = { app: { id: 'book-com', chain_id: 'c' }, identity: { issuer_pubkey_hex: 'ab'.repeat(1952) } };
  const p = sp.mountSealedProgram(app, { db, shyconfig, domain: 'book', items: 'events', table: 'book_events', idColumn: 'event_id', termsTable: 'book_orders',
    sealed: false, authoritySeed: mldsa.generateSeedHex(), requireAuth: [], operator: [], itemFrom() {}, optionsOf: () => [], parametersHash: () => '',
    termsFrom: (b) => ({ choice: b.choice, odds_bp: b.odds_bp, stake_cents: b.stake_cents }), choiceOf: (t) => t.choice, publicView() {}, mineView() {} });
  const call = async (route, params, body) => { let out; const res = { status(s) { out = { status: s }; return this; }, json(j) { out.json = j; } }; await routes[route]({ params, body }, res); return out; };
  const sign = (terms) => mldsa.sign(voter.privateKey, sp.termsMessage('book', 'book-com', pollId, ballotId, terms)).toString('base64');
  try {
    assert.equal(p.sealed, false);
    const good = { choice: 'home:back', odds_bp: 25000, stake_cents: 1000 };
    let r = await call('POST /api/events/:id/terms', { id: pollId }, { voter_pub_key: voterHex, ballot_id: ballotId, ...good, signature: sign(good) });
    assert.equal(r.status, 201, JSON.stringify(r.json));
    const wrong = { choice: 'away:lay', odds_bp: 25000, stake_cents: 1000 };
    r = await call('POST /api/events/:id/terms', { id: pollId }, { voter_pub_key: voterHex, ballot_id: ballotId, ...wrong, signature: sign(wrong) });
    assert.equal(r.status, 422);
    assert.equal(r.json.code, 'commitment_mismatch');
    r = await call('GET /api/events/:id/commitments', { id: pollId });
    assert.equal(r.status, 200);
    assert.deepEqual(r.json.commitments, [{ ballot_id: ballotId, choice: 'home:back', terms: good }]);
    assert.ok(!JSON.stringify(r.json).includes(voterHex.slice(0, 64)), 'no ballot key in the public book');
  } finally { globalThis.fetch = realFetch; }
});
