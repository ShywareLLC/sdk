import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const sv = require('../adapters/server/sealedVault.cjs');
const mldsa = require('../adapters/server/mldsaKey.cjs');
const client = await import('../clients/utilities/sealedVaultClient.js');
const { openMail } = await import('../clients/utilities/mailClient.js');

const TENANT = 'informant-stream', BUCKET = 'desk-1', SCOPE = `${TENANT}/store/${BUCKET}`;
const now = () => Math.floor(Date.now() / 1000);

test('recipient and reply keys come from the split seal key alone (same key, same keys)', async () => {
  const K = '07'.repeat(32);
  const a = await client.recipientKeys(K), b = await client.recipientKeys(K);
  assert.equal(a.kemPubHex, b.kemPubHex);
  assert.equal(a.ownerPubHex, b.ownerPubHex);
  assert.match(a.mailboxId, /^m-[0-9a-f]{32}$/);
  const r = await client.replyKeys(K);
  assert.notEqual(r.kemPubHex, a.kemPubHex, 'the reply key is not the recipient key');
  assert.match(r.tag, /^[0-9a-f]{64}$/);
  assert.notEqual((await client.replyKeys('09'.repeat(32))).tag, r.tag);
});

test('an entry sealed for the recipient opens for the recipient and for the account, not for anyone else', async () => {
  const desk = await client.recipientKeys('0a'.repeat(32));
  const mine = '0b'.repeat(32);
  const entry = { text: 'The loading dock door is propped open at night.', category: 'safety', at: 't' };
  const blob = await client.sealForRecipient(mine, desk.kemPubHex, SCOPE, entry);
  const packed = JSON.parse(Buffer.from(blob, 'base64').toString('utf8'));
  assert.equal(packed.v, client.RECIPIENT_CONTRACT);
  const opened = await openMail(desk, SCOPE, packed.to);
  assert.equal(opened.text, entry.text);
  assert.equal(opened.reply_kem_pub, (await client.replyKeys(mine)).kemPubHex, 'the reply key travels inside the sealed entry');
  assert.deepEqual(await client.openVault(mine, SCOPE, packed.self), entry);
  const other = await client.recipientKeys('0c'.repeat(32));
  assert.equal(await openMail(other, SCOPE, packed.to), null, 'another key opens nothing');
  await assert.rejects(client.openVault('0d'.repeat(32), SCOPE, packed.self), { code: 'not_openable' });
  assert.equal(await openMail(desk, `${TENANT}/store/other`, packed.to), null, 'bound to the bucket');
});

function harness() {
  const enclave = crypto.generateKeyPairSync('ml-dsa-65');
  const shyconfig = { app: { id: TENANT, chain_id: 'c' }, identity: { issuer_pubkey_hex: mldsa.rawPublicHex(enclave.publicKey) } };
  const kept = new Map(), replies = [];
  const db = { query: async (sql, args = []) => {
    if (/^UPSERT INTO desk_reports /.test(sql)) { kept.set(args[0], args[1]); return { rows: [] }; }
    if (/^SELECT sealed FROM desk_reports /.test(sql)) return { rows: kept.has(args[0]) ? [{ sealed: kept.get(args[0]) }] : [] };
    if (/^SELECT commitment, sealed, created_at FROM desk_reports /.test(sql)) return { rows: args[0].filter((c) => kept.has(c)).map((c) => ({ commitment: c, sealed: kept.get(c), created_at: 't' })) };
    if (/^DELETE FROM desk_reports /.test(sql)) { kept.delete(args[0]); return { rows: [] }; }
    if (/^SELECT count\(\*\) AS n FROM desk_reports_replies/.test(sql)) return { rows: [{ n: replies.filter((r) => r.tag === args[0]).length }] };
    if (/^INSERT INTO desk_reports_replies/.test(sql)) { replies.push({ id: args[0], tag: args[1], sealed: args[2], created_at: 't' }); return { rows: [] }; }
    if (/^SELECT id, sealed, created_at FROM desk_reports_replies/.test(sql)) return { rows: replies.filter((r) => r.tag === args[0]) };
    if (/^DELETE FROM desk_reports_replies/.test(sql)) { for (let i = replies.length - 1; i >= 0; i--) if (replies[i].tag === args[0]) replies.splice(i, 1); return { rows: [] }; }
    return { rows: [] };
  } };
  let entries = [];
  const fetchImpl = async (url) => {
    if (String(url).includes(`/v1/${TENANT}/store/query/records/${BUCKET}`)) return new Response(JSON.stringify({ records: JSON.stringify({ submissions: entries }) }), { status: 200 });
    return new Response('{}', { status: 404 });
  };
  // The key directory (tenantMail on the ledger tier), in memory.
  const directory = new Map();
  const mail = { premium: true,
    lookup: async (address) => directory.get(address) || null,
    create: async (uid, { stem, tier, mailbox_id, kem_pub, owner_pub }) => { assert.equal(tier, 'shyware'); directory.set(`${stem}@informant.stream`, { mailbox_id, kem_pub, owner_pub, version: 1 }); return { id: mailbox_id }; } };
  const routes = {};
  const app = { get: (p, ...h) => { routes['GET ' + p] = h.at(-1); }, post: (p, ...h) => { routes['POST ' + p] = h.at(-1); }, use() {} };
  const v = sv.mountSealedVault(app, { db, shyconfig, domain: 'informant', items: 'reports', bucket: BUCKET, table: 'desk_reports', raSeed: mldsa.generateSeedHex(), fetchImpl,
    maxBytes: 8192, recipient: { mail, address: 'desk@informant.stream', uidOf: async (req) => (req.desk ? 'desk-uid' : null) } });
  const call = async (route, body, extra = {}) => { let out; const res = { status(s) { out = { status: s }; return this; }, json(j) { out.json = j; } }; await routes[route]({ body, params: extra.params || {}, desk: extra.desk }, res); return out; };
  const device = () => {
    const k = crypto.generateKeyPairSync('ml-dsa-65');
    const pub = mldsa.rawPublicHex(k.publicKey);
    const identity_hash = crypto.randomBytes(32).toString('hex');
    const idv_attestation_sig = mldsa.sign(enclave.privateKey, crypto.createHash('sha256').update(pub + SCOPE + identity_hash).digest()).toString('base64');
    return { pub, identity_hash, idv_attestation_sig, sign: (m) => mldsa.sign(k.privateKey, m).toString('base64') };
  };
  return { v, call, kept, replies, directory, device, setEntries: (e) => { entries = e; } };
}

test('recipient routes: only the desk publishes, reads the inbox and answers; answers come back by tag; erase drops them', async () => {
  const h = harness();
  assert.equal((await h.call('GET /api/reports/recipient')).status, 404, 'no key before the desk publishes');
  const desk = await client.recipientKeys('0e'.repeat(32));
  const keys = { mailbox_id: desk.mailboxId, kem_pub: desk.kemPubHex, owner_pub: desk.ownerPubHex };
  assert.equal((await h.call('POST /api/reports/recipient', keys)).json.code, 'not_recipient');
  assert.equal((await h.call('POST /api/reports/recipient', keys, { desk: true })).status, 201);
  assert.equal((await h.call('POST /api/reports/recipient', keys, { desk: true })).status, 201, 'publishing the same keys again is a no-op');
  const other = await client.recipientKeys('0f'.repeat(32));
  assert.equal((await h.call('POST /api/reports/recipient', { ...keys, kem_pub: other.kemPubHex }, { desk: true })).json.code, 'already_published');
  const published = (await h.call('GET /api/reports/recipient')).json;
  assert.equal(published.kem_pub, desk.kemPubHex);

  // A reporter seals for the desk and keeps it here.
  const d = h.device(), mine = '10'.repeat(32);
  const sealed = await client.sealForRecipient(mine, published.kem_pub, SCOPE, { text: 'report one', category: 'grievance' });
  const ts = now();
  const commitment = sv.commitmentOfSealed(sealed);
  const seal = await h.call('POST /api/reports/seal', { sealed, device_pub_key: d.pub, identity_hash: d.identity_hash, idv_attestation_sig: d.idv_attestation_sig,
    timestamp: ts, signature: d.sign(sv.sealMessage('informant', TENANT, BUCKET, ts, commitment)) });
  assert.equal(seal.status, 201);
  h.setEntries([{ submission_id: 's1', owner_hash: sv.ownerHash(d.pub, SCOPE), payload: { content_commitment: commitment } }]);

  assert.equal((await h.call('POST /api/reports/inbox', {})).json.code, 'not_recipient', 'no one else lists the inbox');
  const inbox = (await h.call('POST /api/reports/inbox', {}, { desk: true })).json.entries;
  assert.equal(inbox.length, 1);
  const opened = await openMail(desk, SCOPE, JSON.parse(Buffer.from(inbox[0].sealed, 'base64').toString()).to);
  assert.equal(opened.text, 'report one');

  // The desk answers under the reply key's tag; the reporter fetches by tag.
  const tag = (await client.replyKeys(mine)).tag;
  assert.equal((await h.call('POST /api/reports/reply', { tag, sealed: 'x'.repeat(40) })).json.code, 'not_recipient');
  assert.equal((await h.call('POST /api/reports/reply', { tag, sealed: 'x'.repeat(40) }, { desk: true })).status, 201);
  assert.equal((await h.call('GET /api/reports/replies/:tag', null, { params: { tag } })).json.replies.length, 1);

  // Erase names the tag: the vault and the answers go.
  const ets = now();
  const erased = await h.call('POST /api/reports/erase', { device_pub_key: d.pub, timestamp: ets, tag, signature: d.sign(sv.keyMessage('informant', `erase:${tag}`, TENANT, BUCKET, ets)) });
  assert.equal(erased.json.erased, true);
  assert.equal(h.kept.size, 0);
  assert.equal(h.replies.length, 0);
});

test('an erase signed without its tag cannot drop the answers', async () => {
  const h = harness();
  const d = h.device();
  h.setEntries([{ submission_id: 's1', owner_hash: sv.ownerHash(d.pub, SCOPE), payload: { content_commitment: 'a'.repeat(64) } }]);
  const tag = 'b'.repeat(64), ts = now();
  const out = await h.call('POST /api/reports/erase', { device_pub_key: d.pub, timestamp: ts, tag, signature: d.sign(sv.keyMessage('informant', 'erase', TENANT, BUCKET, ts)) });
  assert.equal(out.json.code, 'bad_signature');
});

test('a config without a recipient mounts no recipient routes', () => {
  const routes = {};
  const app = { get: (p) => { routes['GET ' + p] = 1; }, post: (p) => { routes['POST ' + p] = 1; }, use() {} };
  sv.mountSealedVault(app, { db: { query: async () => ({ rows: [] }) }, shyconfig: { app: { id: TENANT }, identity: { issuer_pubkey_hex: '0'.repeat(3904) } }, domain: 'x', bucket: BUCKET, table: 't', raSeed: null });
  assert.ok(!routes['GET /api/vault/recipient'] && !routes['POST /api/vault/inbox']);
  assert.throws(() => sv.mountSealedVault(app, { db: {}, shyconfig: { app: { id: TENANT }, identity: { issuer_pubkey_hex: '0'.repeat(3904) } }, domain: 'x', bucket: BUCKET, table: 't', raSeed: null,
    recipient: { mail: { premium: false }, address: 'desk@x.y', uidOf: () => null } }), /ledger tier/);
});
