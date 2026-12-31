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

test('org recipient: the committer seals to the org, the platform holds ciphertext, the org opens, checks and answers', async () => {
  const crypto = await import('node:crypto');
  const { DatabaseSync } = await import('node:sqlite');
  const mldsa = require('../adapters/server/mldsaKey.cjs');
  const { createOrgRoles } = require('../adapters/server/orgRoles.cjs');
  const { createOrgKeys: serverOrgKeys } = require('../adapters/server/orgKeys.cjs');
  const { createOrgKeys } = await import('../clients/utilities/orgKeys.js');
  const client = await import('../clients/utilities/sealedProgramClient.js');
  const webMldsa = await import('../clients/utilities/mldsa.js');
  const webRules = await import('../clients/utilities/ballotRules.js');

  const d = new DatabaseSync(':memory:');
  d.function('now', () => new Date().toISOString());
  const db = { query: async (text, params = []) => {
    const st = d.prepare(text.replace(/DEFAULT now\(\)/g, 'DEFAULT (now())').replace(/\$(\d+)/g, '?$1'));
    return /^\s*(SELECT|UPDATE.*RETURNING|INSERT.*RETURNING)/is.test(text) ? { rows: st.all(...params) } : (st.run(...params), { rows: [] });
  } };
  const exec = async (sql) => { for (const s of sql.split(';').map((x) => x.trim()).filter(Boolean)) await db.query(s); };
  const TABLES = { table: 'yard_program_lots', idColumn: 'lot_id', termsTable: 'yard_bid_terms' };
  await exec(sp.sealedProgramSchema({ ...TABLES, orgs: true }));

  const tenant = 'shylots-yard';
  const orgs = createOrgRoles({ db, tenant });
  const orgKeys = serverOrgKeys({ db, tenant, orgs });
  const o = await orgs.createOrg('seller-1', { name: 'Harbor Surplus', preset: 'lots' });
  // The seller's device makes the org key.
  const asUid = (uid) => async (url, init = {}) => {
    const path = url.replace(/^\/api\/orgs/, ''); const m = path.match(/^\/(\w+)\/(.*)$/); const b = init.body ? JSON.parse(init.body) : {};
    const fn = { 'GET keys': () => orgKeys.keysFor(uid, m[1]), 'POST keys': () => orgKeys.publishVersion(uid, m[1], b), 'POST member-key': () => orgKeys.registerMemberKey(uid, m[1], b),
      'POST keys/wraps': () => orgKeys.addWraps(uid, m[1], b), 'GET address': () => orgKeys.address(m[1]) }[`${init.method || 'GET'} ${m[2]}`];
    try { return new Response(JSON.stringify(await fn()), { status: 200 }); } catch (e) { return new Response(JSON.stringify({ error: e.message }), { status: e.status || 500 }); }
  };
  const seller = await createOrgKeys({ fetchImpl: asUid('seller-1') }).open(o.org_id, '5'.repeat(64));

  // A lot belongs to the org; a bidder's sealed ballot is live on the (faked) chain.
  const lotId = '11111111-2222-3333-4444-555555555555';
  await db.query(`INSERT INTO yard_program_lots (lot_id, title, parameters, parameters_hash, org_id) VALUES ($1,$2,$3,$4,$5)`, [lotId, 'Pallets', '{"reserve_cents":100}', 'h', o.org_id]);
  const bidder = crypto.generateKeyPairSync('ml-dsa-65');
  const bidderHex = mldsa.rawPublicHex(bidder.publicKey);
  const ballotKey = { publicKeyHex: bidderHex, sign: async (m) => new Uint8Array(mldsa.sign(bidder.privateKey, Buffer.from(m))) };
  const ballotId = 'c'.repeat(64);
  const salt = 'd'.repeat(64);
  const terms = { choice: 'bid', amount_cents: 500 };
  const commitment = rules.sealedCommitment(lotId, ['bid'], salt);
  const realFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response(JSON.stringify({ records: JSON.stringify({ votes: [{ ballot_id: ballotId, commitment, voter_pub_key_hash: rules.ballotOwnerHash(bidderHex, lotId) }] }) }), { status: 200 });

  const routes = {};
  const app = { get: (p, ...h) => { routes['GET ' + p] = h.at(-1); }, post: (p, ...h) => { routes['POST ' + p] = h.at(-1); }, use() {} };
  const shyconfig = { app: { id: tenant, chain_id: 'c' }, identity: { issuer_pubkey_hex: 'ab'.repeat(1952) } };
  const p = sp.mountSealedProgram(app, { db, shyconfig, domain: 'yard', items: 'lots', ...TABLES, recipient: 'org', orgs, orgKeys,
    authoritySeed: mldsa.generateSeedHex(), requireAuth: [], operator: [], itemFrom() {}, optionsOf: () => ['bid'], parametersHash: () => '',
    termsFrom: (b) => ({ choice: b.choice, amount_cents: b.amount_cents }), choiceOf: (t) => t.choice, publicView: (c) => ({ lot_id: c.lot_id }),
    mineViewOrg: async () => ({ outcome: 'pending' }) });
  const call = async (route, params, body, uid) => { let out; const res = { status(s) { out = { status: s }; return this; }, json(j) { out.json = j; } }; await routes[route]({ params, body, uid }, res); return out; };
  try {
    // Disclosure: the item names who can open it.
    let r = await call('GET /api/lots/:id', { id: lotId });
    assert.equal(r.json.recipient.kind, 'org');
    assert.equal(r.json.recipient.name, 'Harbor Surplus');
    assert.equal(r.json.recipient.address, seller.current.address);
    assert.equal(r.json.recipient.operator_is_recipient, false);

    const ownerKeyHex = '7'.repeat(64);
    const body = await client.sealTermsForOrg({ ownerKeyHex, ballotKey, domain: 'yard', tenant, pollId: lotId, ballotId, terms, salt, recipient: r.json.recipient });
    r = await call('POST /api/lots/:id/terms', { id: lotId }, body);
    assert.equal(r.status, 201, JSON.stringify(r.json));
    const kept = (await db.query('SELECT terms_ct FROM yard_bid_terms')).rows[0].terms_ct;
    assert.ok(!Buffer.from(kept, 'base64').toString().includes('amount_cents'), 'the platform keeps ciphertext only');
    await assert.rejects(p.signedTerms({ lot_id: lotId }), /sealed to the org/);

    // A tampered signature is refused.
    r = await call('POST /api/lots/:id/terms', { id: lotId }, { ...body, signature: body.signature.replace(/^./, (c) => (c === 'A' ? 'B' : 'A')) });
    assert.equal(r.status, 403);

    // Only the org's members read the sealed terms; a stranger is refused.
    r = await call('GET /api/lots/:id/sealed', { id: lotId }, {}, 'stranger');
    assert.equal(r.status, 403);
    r = await call('GET /api/lots/:id/sealed', { id: lotId }, {}, 'seller-1');
    assert.equal(r.status, 200);
    const opened = await client.openSealedTerms({ orgVersions: seller.versions, domain: 'yard', tenant, pollId: lotId, rows: r.json.terms, choiceOf: (t) => t.choice });
    assert.equal(opened.length, 1);
    assert.equal(opened[0].valid, true, opened[0].reason);
    assert.deepEqual(opened[0].terms, terms);

    // The server checks what an act reveals (the winner's opening).
    const checked = await p.checkOpened({ lot_id: lotId, parameters: {} }, { ballot_id: ballotId, terms: opened[0].terms, salt: opened[0].salt, proof: opened[0].proof });
    assert.equal(checked.terms.amount_cents, 500);
    await assert.rejects(p.checkOpened({ lot_id: lotId, parameters: {} }, { ballot_id: ballotId, terms: { choice: 'bid', amount_cents: 900 }, salt, proof: opened[0].proof }), /not signed/);

    // The org answers the bidder, sealed under the bidder's item key; the bidder reads its own terms and the answer.
    const ans = await client.sealAnswerFor(opened[0], r.json.scope, { text: 'Not this time.' });
    assert.equal((await call('POST /api/lots/:id/answers', { id: lotId }, { answers: [ans] }, 'stranger')).status, 403);
    assert.equal((await call('POST /api/lots/:id/answers', { id: lotId }, { answers: [ans] }, 'seller-1')).status, 201);
    const ts = Math.floor(Date.now() / 1000);
    const sig = mldsa.sign(bidder.privateKey, Buffer.from(sp.mineMessage('yard', tenant, lotId, ts))).toString('base64');
    r = await call('POST /api/lots/:id/mine', { id: lotId }, { voter_pub_key: bidderHex, timestamp: ts, signature: sig });
    assert.equal(r.status, 200, JSON.stringify(r.json));
    const mine = await client.openMine(ownerKeyHex, client.termsScope(tenant, 'yard', lotId), r.json);
    assert.deepEqual(mine.terms, terms);
    assert.equal(mine.answers[0].text, 'Not this time.');
    assert.equal(r.json.outcome, 'pending');
    assert.ok(webMldsa && webRules);
  } finally { globalThis.fetch = realFetch; }
});
