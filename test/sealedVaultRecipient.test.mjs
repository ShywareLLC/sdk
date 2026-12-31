import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const sv = require('../adapters/server/sealedVault.cjs');
const mldsa = require('../adapters/server/mldsaKey.cjs');
const client = await import('../clients/utilities/sealedVaultClient.js');
const grants = await import('../clients/utilities/grants.js');

const TENANT = 'informant-stream', BUCKET = 'desk-1', SCOPE = `${TENANT}/store/${BUCKET}`;
const now = () => Math.floor(Date.now() / 1000);
const b64 = (u8) => Buffer.from(u8).toString('base64');

test('directory keys and the grant signer come from the owner key alone (same key, same keys)', async () => {
  const K = '07'.repeat(32);
  const a = await client.recipientKeys(K), b = await client.recipientKeys(K);
  assert.equal(a.kemPubHex, b.kemPubHex);
  assert.equal(a.ownerPubHex, b.ownerPubHex);
  assert.equal(a.address, await grants.addressOf(a.kemPubHex));
  assert.match(a.mailboxId, /^m-[0-9a-f]{32}$/);
  assert.equal((await grants.grantSigner(K)).publicKeyHex, (await grants.grantSigner(K)).publicKeyHex);
  assert.notEqual((await grants.grantSigner(K)).publicKeyHex, a.ownerPubHex, 'the grant signer is not the directory owner key');
});

test('one sealed item: the owner and a grantee open it; nobody else; answers under the same key', async () => {
  const owner = '0b'.repeat(32);
  const desk = await client.recipientKeys('0a'.repeat(32));
  const item = grants.newItem();
  const entry = { thread: [{ text: 'The loading dock door is propped open at night.' }], category: 'safety' };
  const sealed = await grants.sealItem(owner, SCOPE, item, entry);
  const outer = grants.itemOf(sealed);
  assert.equal(outer.v, grants.ITEM_CONTRACT);
  assert.equal(outer.item_id, item.itemId);
  assert.ok(!('to' in outer) && !('self' in outer), 'one copy, no per-reader copies');
  const own = await grants.openOwnItem(owner, SCOPE, sealed);
  assert.deepEqual(own.entry, entry);
  assert.equal(own.itemKeyHex, item.itemKeyHex);
  await assert.rejects(grants.openOwnItem('0d'.repeat(32), SCOPE, sealed), { code: 'not_openable' });

  const g = await grants.makeGrant(owner, SCOPE, item, desk.kemPubHex, 'recipient');
  assert.equal(g.grantee, desk.address);
  assert.ok(mldsa.verify(g.signer, sv.grantMessage(g), g.sig), 'the server checks the same signed bytes');
  assert.equal(g.signer, outer.signer, 'the item names its grant signer');
  const key = await grants.openGrant(desk, g);
  assert.deepEqual(await grants.openItem(key, SCOPE, sealed), entry);
  await assert.rejects(grants.openGrant(await client.recipientKeys('0c'.repeat(32)), g), { code: 'not_openable' });
  await assert.rejects(grants.openGrant(desk, { ...g, scope: `${TENANT}/store/other` }), { code: 'not_openable' }, 'bound to the scope');

  const answer = await grants.sealAnswer(key, SCOPE, item.itemId, { text: 'We looked at the dock.', at: 't' });
  assert.equal((await grants.openAnswer(own.itemKeyHex, SCOPE, item.itemId, answer)).text, 'We looked at the dock.');
  await assert.rejects(grants.openAnswer(own.itemKeyHex, SCOPE, 'f'.repeat(64), answer), 'bound to the item');
});

function harness() {
  const enclave = crypto.generateKeyPairSync('ml-dsa-65');
  const shyconfig = { app: { id: TENANT, chain_id: 'c' }, identity: { issuer_pubkey_hex: mldsa.rawPublicHex(enclave.publicKey) } };
  const kept = new Map(), grantRows = [], reads = [], answers = [];
  const db = { query: async (sql, args = []) => {
    if (/^UPSERT INTO desk_reports /.test(sql)) { kept.set(args[0], args[1]); return { rows: [] }; }
    if (/^SELECT sealed FROM desk_reports /.test(sql)) return { rows: kept.has(args[0]) ? [{ sealed: kept.get(args[0]) }] : [] };
    if (/^SELECT commitment, sealed, created_at FROM desk_reports /.test(sql)) return { rows: args[0].filter((c) => kept.has(c)).map((c) => ({ commitment: c, sealed: kept.get(c), created_at: 't' })) };
    if (/^DELETE FROM desk_reports /.test(sql)) { kept.delete(args[0]); return { rows: [] }; }
    if (/^SELECT grant_id FROM desk_reports_grants WHERE item_id/.test(sql)) return { rows: grantRows.filter((g) => g.item_id === args[0] && g.grantee === args[1] && !g.revoked) };
    if (/^INSERT INTO desk_reports_grants/.test(sql)) { grantRows.push({ grant_id: args[0], item_id: args[1], grantee: args[2], grant_json: args[3] }); return { rows: [] }; }
    if (/^SELECT grant_json FROM desk_reports_grants/.test(sql)) return { rows: grantRows.filter((g) => g.grant_id === args[0] && !g.revoked) };
    if (/^UPDATE desk_reports_grants SET revoked_at/.test(sql)) { grantRows.filter((g) => g.grant_id === args[0]).forEach((g) => { g.revoked = true; }); return { rows: [] }; }
    if (/^SELECT grant_id, item_id, grantee, grant_json FROM desk_reports_grants/.test(sql)) return { rows: grantRows.filter((g) => args[0].includes(g.grantee) && !g.revoked) };
    if (/^INSERT INTO desk_reports_grant_reads/.test(sql)) { reads.push(args[1]); return { rows: [] }; }
    if (/^DELETE FROM desk_reports_grant_reads/.test(sql)) { const ids = grantRows.filter((g) => g.item_id === args[0]).map((g) => g.grant_id); for (let i = reads.length - 1; i >= 0; i--) if (ids.includes(reads[i])) reads.splice(i, 1); return { rows: [] }; }
    if (/^DELETE FROM desk_reports_grants/.test(sql)) { for (let i = grantRows.length - 1; i >= 0; i--) if (grantRows[i].item_id === args[0]) grantRows.splice(i, 1); return { rows: [] }; }
    if (/^SELECT count\(\*\) AS n FROM desk_reports_answers/.test(sql)) return { rows: [{ n: answers.filter((r) => r.item_id === args[0]).length }] };
    if (/^INSERT INTO desk_reports_answers/.test(sql)) { answers.push({ id: args[0], item_id: args[1], sealed: args[2], created_at: 't' }); return { rows: [] }; }
    if (/^SELECT id, sealed, created_at FROM desk_reports_answers/.test(sql)) return { rows: answers.filter((r) => r.item_id === args[0]) };
    if (/^DELETE FROM desk_reports_answers/.test(sql)) { for (let i = answers.length - 1; i >= 0; i--) if (answers[i].item_id === args[0]) answers.splice(i, 1); return { rows: [] }; }
    return { rows: [] };
  } };
  let entries = [];
  const fetchImpl = async (url) => {
    if (String(url).includes(`/v1/${TENANT}/store/query/records/${BUCKET}`)) return new Response(JSON.stringify({ records: JSON.stringify({ submissions: entries }) }), { status: 200 });
    return new Response('{}', { status: 404 });
  };
  const directory = new Map();
  const mail = { premium: true,
    lookup: async (address) => directory.get(address) || null,
    create: async (uid, { stem, tier, mailbox_id, kem_pub, owner_pub }) => { assert.equal(tier, 'shyware'); directory.set(`${stem}@informant.stream`, { mailbox_id, kem_pub, owner_pub, version: 1 }); return { id: mailbox_id }; } };
  const routes = {};
  const app = { get: (p, ...h) => { routes['GET ' + p] = h.at(-1); }, post: (p, ...h) => { routes['POST ' + p] = h.at(-1); }, use() {} };
  sv.mountSealedVault(app, { db, shyconfig, domain: 'informant', items: 'reports', bucket: BUCKET, table: 'desk_reports', raSeed: mldsa.generateSeedHex(), fetchImpl,
    maxBytes: 8192, recipient: { mail, address: 'desk@informant.stream', uidOf: async (req) => (req.desk ? 'desk-uid' : null) } });
  const call = async (route, body, extra = {}) => { let out; const res = { status(s) { out = { status: s }; return this; }, json(j) { out.json = j; } }; await routes[route]({ body, params: extra.params || {}, desk: extra.desk }, res); return out; };
  const device = () => {
    const k = crypto.generateKeyPairSync('ml-dsa-65');
    const pub = mldsa.rawPublicHex(k.publicKey);
    const identity_hash = crypto.randomBytes(32).toString('hex');
    const idv_attestation_sig = mldsa.sign(enclave.privateKey, crypto.createHash('sha256').update(pub + SCOPE + identity_hash).digest()).toString('base64');
    return { pub, identity_hash, idv_attestation_sig, sign: (m) => mldsa.sign(k.privateKey, m).toString('base64') };
  };
  return { call, kept, grantRows, reads, answers, device, setEntries: (e) => { entries = e; } };
}

async function publishDesk(h) {
  const desk = await client.recipientKeys('0e'.repeat(32));
  const keys = { mailbox_id: desk.mailboxId, kem_pub: desk.kemPubHex, owner_pub: desk.ownerPubHex };
  assert.equal((await h.call('POST /api/reports/recipient', keys)).json.code, 'not_recipient');
  assert.equal((await h.call('POST /api/reports/recipient', keys, { desk: true })).status, 201);
  return desk;
}
async function sealAndList(h, owner, entry, item = grants.newItem()) {
  const d = h.device();
  const sealed = await grants.sealItem(owner, SCOPE, item, entry);
  const ts = now();
  const commitment = sv.commitmentOfSealed(sealed);
  const seal = await h.call('POST /api/reports/seal', { sealed, device_pub_key: d.pub, identity_hash: d.identity_hash, idv_attestation_sig: d.idv_attestation_sig,
    timestamp: ts, signature: d.sign(sv.sealMessage('informant', TENANT, BUCKET, ts, commitment)) });
  assert.equal(seal.status, 201);
  h.setEntries([{ submission_id: 's1', owner_hash: sv.ownerHash(d.pub, SCOPE), payload: { content_commitment: commitment } }]);
  return { d, item, commitment };
}
const signedBy = async (keys, message) => b64(await keys.owner.sign(message));

test('grant routes: the owner grants, the desk reads only live grants (logged) and answers; revoke and erase end it', async () => {
  const h = harness();
  const desk = await publishDesk(h);
  const owner = '10'.repeat(32);
  const { d, item, commitment } = await sealAndList(h, owner, { thread: [{ text: 'report one' }], category: 'grievance' });

  const g = await grants.makeGrant(owner, SCOPE, item, desk.kemPubHex, 'recipient');
  assert.equal((await h.call('POST /api/reports/grants', { grant: { ...g, purpose: 'x' }, content_commitment: commitment })).json.code, 'bad_signature');
  const stranger = await grants.makeGrant('11'.repeat(32), SCOPE, item, desk.kemPubHex, 'recipient');
  assert.equal((await h.call('POST /api/reports/grants', { grant: stranger, content_commitment: commitment })).json.code, 'not_owner', 'only the item\'s signer grants it');
  const elsewhere = await grants.makeGrant(owner, SCOPE, item, (await client.recipientKeys('12'.repeat(32))).kemPubHex, 'recipient');
  assert.equal((await h.call('POST /api/reports/grants', { grant: elsewhere, content_commitment: commitment })).json.code, 'grantee_refused');
  assert.equal((await h.call('POST /api/reports/grants', { grant: g, content_commitment: commitment })).status, 201);
  assert.equal((await h.call('POST /api/reports/grants', { grant: g, content_commitment: commitment })).json.already, true, 'one live grant per item and grantee');

  // The desk reads with a signature by its directory owner key, for its own address.
  const ts = now();
  const access = { address: desk.address, timestamp: ts, signature: await signedBy(desk, await grants.accessMessage(SCOPE, desk.address, ts)) };
  assert.equal((await h.call('POST /api/reports/inbox', access)).json.code, 'not_recipient', 'the desk sign-in is required too');
  const forged = { ...access, signature: await signedBy(await client.recipientKeys('13'.repeat(32)), await grants.accessMessage(SCOPE, desk.address, ts)) };
  assert.equal((await h.call('POST /api/reports/inbox', forged, { desk: true })).json.code, 'bad_signature');
  const inbox = (await h.call('POST /api/reports/inbox', access, { desk: true })).json.entries;
  assert.equal(inbox.length, 1);
  assert.equal(h.reads.length, 1, 'each read is logged against its grant');
  const key = await grants.openGrant(desk, inbox[0].grant);
  assert.equal((await grants.openItem(key, SCOPE, inbox[0].sealed)).thread[0].text, 'report one');

  // The desk answers under the item's key; the owner reads it with its own key.
  const sealed = await grants.sealAnswer(key, SCOPE, item.itemId, { text: 'Thank you.', at: 't' });
  const ats = now();
  const answer = { item_id: item.itemId, address: desk.address, sealed, timestamp: ats, signature: await signedBy(desk, await grants.answerMessage(SCOPE, item.itemId, sealed, ats)) };
  assert.equal((await h.call('POST /api/reports/reply', answer, { desk: true })).status, 201);
  const got = (await h.call('GET /api/reports/answers/:itemId', null, { params: { itemId: item.itemId } })).json.answers;
  assert.equal((await grants.openAnswer((await grants.openOwnItem(owner, SCOPE, h.kept.get(commitment))).itemKeyHex, SCOPE, item.itemId, got[0].sealed)).text, 'Thank you.');

  // Revoke: only the signer; then the desk reads nothing and can't answer.
  const rts = now();
  const bad = { grant_id: g.grant_id, timestamp: rts, signature: b64(await (await grants.grantSigner('11'.repeat(32))).sign(await grants.revokeMessage(SCOPE, g.grant_id, rts))) };
  assert.equal((await h.call('POST /api/reports/grants/revoke', bad)).json.code, 'bad_signature');
  const revoke = { grant_id: g.grant_id, timestamp: rts, signature: b64(await (await grants.grantSigner(owner)).sign(await grants.revokeMessage(SCOPE, g.grant_id, rts))) };
  assert.equal((await h.call('POST /api/reports/grants/revoke', revoke)).json.revoked, g.grant_id);
  assert.equal((await h.call('POST /api/reports/inbox', access, { desk: true })).json.entries.length, 0);
  assert.equal((await h.call('POST /api/reports/reply', answer, { desk: true })).json.code, 'not_granted');

  // Grant again, then erase: the item, its grants, reads and answers all go.
  const again = await grants.makeGrant(owner, SCOPE, item, desk.kemPubHex, 'recipient');
  assert.equal((await h.call('POST /api/reports/grants', { grant: again, content_commitment: commitment })).status, 201);
  const ets = now();
  const erased = await h.call('POST /api/reports/erase', { device_pub_key: d.pub, timestamp: ets, signature: d.sign(sv.keyMessage('informant', 'erase', TENANT, BUCKET, ets)) });
  assert.equal(erased.json.erased, true);
  assert.equal(h.kept.size, 0);
  assert.equal(h.grantRows.length, 0);
  assert.equal(h.answers.length, 0);
});

test('a seal from a key the enclave did not enroll is refused as such, before its format', async () => {
  const h = harness();
  const out = await h.call('POST /api/reports/seal', { sealed: Buffer.alloc(32).toString('base64'), device_pub_key: 'ab'.repeat(1952), identity_hash: 'c'.repeat(64),
    idv_attestation_sig: 'AA==', timestamp: now(), signature: 'AA==' });
  assert.equal(out.json.code, 'not_enrolled');
});

test('a recipient-class seal must be a sealed item', async () => {
  const h = harness();
  const d = h.device();
  const sealed = b64(Buffer.from(JSON.stringify({ v: 'shystore-recipient-v1', to: {}, self: 'x' })));
  const ts = now();
  const out = await h.call('POST /api/reports/seal', { sealed, device_pub_key: d.pub, identity_hash: d.identity_hash, idv_attestation_sig: d.idv_attestation_sig,
    timestamp: ts, signature: d.sign(sv.sealMessage('informant', TENANT, BUCKET, ts, sv.commitmentOfSealed(sealed))) });
  assert.equal(out.json.code, 'invalid_vault');
});

test('a config without a recipient mounts no recipient routes', () => {
  const routes = {};
  const app = { get: (p) => { routes['GET ' + p] = 1; }, post: (p) => { routes['POST ' + p] = 1; }, use() {} };
  sv.mountSealedVault(app, { db: { query: async () => ({ rows: [] }) }, shyconfig: { app: { id: TENANT }, identity: { issuer_pubkey_hex: '0'.repeat(3904) } }, domain: 'x', bucket: BUCKET, table: 't', raSeed: null });
  assert.ok(!routes['GET /api/vault/recipient'] && !routes['POST /api/vault/inbox'] && !routes['POST /api/vault/grants']);
  assert.throws(() => sv.mountSealedVault(app, { db: {}, shyconfig: { app: { id: TENANT }, identity: { issuer_pubkey_hex: '0'.repeat(3904) } }, domain: 'x', bucket: BUCKET, table: 't', raSeed: null,
    recipient: { mail: { premium: false }, address: 'desk@x.y', uidOf: () => null } }), /ledger tier/);
});

test('shared vectors for the mobile SDKs', async () => {
  const owner = '07'.repeat(32);
  const desk = await client.recipientKeys('0a'.repeat(32));
  const signer = await grants.grantSigner(owner);
  const g = { grant_id: '00'.repeat(16), scope: SCOPE, item_id: '01'.repeat(32), grantee: desk.address, purpose: 'recipient', issued_at: 1767139200, wrap: 'd3JhcA==' };
  console.log(JSON.stringify({ signer_pub_prefix: signer.publicKeyHex.slice(0, 32), desk_address: desk.address,
    grant_message: Buffer.from(await grants.grantMessage(g)).toString('hex'),
    access_message: Buffer.from(await grants.accessMessage(SCOPE, desk.address, 1767139200)).toString('hex'),
    revoke_message: Buffer.from(await grants.revokeMessage(SCOPE, g.grant_id, 1767139200)).toString('hex'),
    answer_message: Buffer.from(await grants.answerMessage(SCOPE, g.item_id, 'c2VhbGVk', 1767139200)).toString('hex') }));
  assert.equal(Buffer.from(await grants.grantMessage(g)).toString('hex'), sv.grantMessage(g).toString('hex'));
  assert.equal(Buffer.from(await grants.accessMessage(SCOPE, desk.address, 1)).toString('hex'), sv.accessMessage(SCOPE, desk.address, 1).toString('hex'));
  assert.equal(Buffer.from(await grants.answerMessage(SCOPE, g.item_id, 'c2VhbGVk', 1)).toString('hex'), sv.answerMessage(SCOPE, g.item_id, 'c2VhbGVk', 1).toString('hex'));
  assert.equal(Buffer.from(await grants.revokeMessage(SCOPE, g.grant_id, 1)).toString('hex'), sv.revokeMessage(SCOPE, g.grant_id, 1).toString('hex'));
});
