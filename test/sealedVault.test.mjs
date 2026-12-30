import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const sv = require('../adapters/server/sealedVault.cjs');
const mldsa = require('../adapters/server/mldsaKey.cjs');
const client = await import('../clients/utilities/sealedVaultClient.js');

const TENANT = 'shybrowser-demo', BUCKET = 'vault-1', SCOPE = `${TENANT}/store/${BUCKET}`;

function harness() {
  const enclave = crypto.generateKeyPairSync('ml-dsa-65');
  const shyconfig = { app: { id: TENANT, chain_id: 'c' }, identity: { issuer_pubkey_hex: mldsa.rawPublicHex(enclave.publicKey) } };
  const kept = new Map();
  const db = { query: async (sql, args = []) => {
    if (/^UPSERT INTO browser_vaults/.test(sql)) { kept.set(args[0], args[1]); return { rows: [] }; }
    if (/^SELECT sealed FROM browser_vaults/.test(sql)) return { rows: kept.has(args[0]) ? [{ sealed: kept.get(args[0]) }] : [] };
    if (/^DELETE FROM browser_vaults/.test(sql)) { kept.delete(args[0]); return { rows: [] }; }
    return { rows: [] };
  } };
  let entries = [];
  const fetchImpl = async (url) => {
    if (String(url).includes(`/v1/${TENANT}/store/query/records/${BUCKET}`)) return new Response(JSON.stringify({ records: JSON.stringify({ submissions: entries }) }), { status: 200 });
    return new Response('{}', { status: 404 });
  };
  const routes = {};
  const app = { get: (p, ...h) => { routes['GET ' + p] = h.at(-1); }, post: (p, ...h) => { routes['POST ' + p] = h.at(-1); }, use() {} };
  const v = sv.mountSealedVault(app, { db, shyconfig, domain: 'browser', bucket: BUCKET, table: 'browser_vaults', raSeed: mldsa.generateSeedHex(), fetchImpl, maxBytes: 4096 });
  const call = async (route, body) => { let out; const res = { status(s) { out = { status: s }; return this; }, json(j) { out.json = j; } }; await routes[route]({ body, params: {} }, res); return out; };
  const device = () => {
    const k = crypto.generateKeyPairSync('ml-dsa-65');
    const pub = mldsa.rawPublicHex(k.publicKey);
    const identity_hash = crypto.randomBytes(32).toString('hex');
    const idv_attestation_sig = mldsa.sign(enclave.privateKey, crypto.createHash('sha256').update(pub + SCOPE + identity_hash).digest()).toString('base64');
    const sign = (m) => mldsa.sign(k.privateKey, m).toString('base64');
    return { pub, identity_hash, idv_attestation_sig, sign };
  };
  return { v, call, kept, device, setEntries: (e) => { entries = e; } };
}

const now = () => Math.floor(Date.now() / 1000);

test('the web client signs the same seal and key messages the server checks', async () => {
  const vault = { history: [{ url: 'https://example.org', at: 1 }], b: 'x' };
  const server = sv.sealMessage('browser', TENANT, BUCKET, 7, vault, 'a'.repeat(64));
  const web = await client.sealMessage('browser', TENANT, BUCKET, 7, { b: 'x', history: [{ at: 1, url: 'https://example.org' }] }, 'a'.repeat(64));
  assert.ok(server.equals(Buffer.from(web)), 'key order does not matter; both sides agree');
  assert.equal(client.keyMessage('browser', 'open', TENANT, BUCKET, 7), sv.keyMessage('browser', 'open', TENANT, BUCKET, 7));
});

test('seals for an enrolled key, opens only for the key that owns the live entry, erases', async () => {
  const h = harness();
  const d = h.device();
  const vault = { history: [{ url: 'https://example.org', at: 1 }] };
  const ts = now();
  const sealBody = (vault, extra = {}) => ({ vault, device_pub_key: d.pub, identity_hash: d.identity_hash, idv_attestation_sig: d.idv_attestation_sig,
    timestamp: ts, signature: d.sign(sv.sealMessage('browser', TENANT, BUCKET, ts, vault, extra.replaces)), ...extra });
  let r = await h.call('POST /api/vault/seal', sealBody(vault));
  assert.equal(r.status, 201, JSON.stringify(r.json));
  const c1 = r.json.content_commitment;
  assert.match(c1, /^[0-9a-f]{64}$/);
  assert.equal(c1, crypto.createHash('sha256').update(h.kept.get(c1)).digest('hex'), 'the commitment is the sealed bytes\' hash');
  assert.ok(!h.kept.get(c1).includes('example.org'), 'kept sealed');

  // Not yet on the ledger: nothing to open.
  const keyBody = (op, who = d) => ({ device_pub_key: who.pub, timestamp: ts, signature: who.sign(sv.keyMessage('browser', op, TENANT, BUCKET, ts)) });
  r = await h.call('POST /api/vault/open', keyBody('open'));
  assert.equal(r.status, 404);
  assert.equal(r.json.code, 'no_entry');

  h.setEntries([{ submission_id: 'e'.repeat(64), owner_hash: sv.ownerHash(d.pub, SCOPE), payload: { content_commitment: c1 } }]);
  r = await h.call('POST /api/vault/open', keyBody('open'));
  assert.equal(r.status, 200, JSON.stringify(r.json));
  assert.deepEqual(r.json.vault, vault);

  // Another account's key reads nothing.
  const other = h.device();
  r = await h.call('POST /api/vault/open', keyBody('open', other));
  assert.equal(r.status, 404);

  // A wrong signature, an unenrolled key, an oversize vault are refused.
  r = await h.call('POST /api/vault/open', { ...keyBody('open'), signature: other.sign('x') });
  assert.equal(r.status, 403);
  r = await h.call('POST /api/vault/seal', { ...sealBody(vault), idv_attestation_sig: other.idv_attestation_sig });
  assert.equal(r.status, 403);
  assert.equal(r.json.code, 'not_enrolled');
  r = await h.call('POST /api/vault/seal', sealBody({ big: 'x'.repeat(5000) }));
  assert.equal(r.status, 413);

  // A save that replaces the live vault drops the older one.
  const v2 = { history: [] };
  r = await h.call('POST /api/vault/seal', sealBody(v2, { replaces: c1 }));
  assert.equal(r.status, 201);
  assert.ok(!h.kept.has(c1), 'older vault dropped');
  const c2 = r.json.content_commitment;
  h.setEntries([{ submission_id: 'f'.repeat(64), owner_hash: sv.ownerHash(d.pub, SCOPE), payload: { content_commitment: c2 } }]);

  r = await h.call('POST /api/vault/erase', keyBody('erase'));
  assert.equal(r.status, 200);
  assert.equal(r.json.erased, true);
  assert.ok(!h.kept.has(c2));
});

test('refuses a mount without identifiers, and is off without the RA seed', async () => {
  const app = { get() {}, post() {}, use() {} };
  const shyconfig = { app: { id: TENANT }, identity: { issuer_pubkey_hex: 'ab'.repeat(1952) } };
  assert.throws(() => sv.mountSealedVault(app, { db: {}, shyconfig, domain: 'browser', bucket: BUCKET, table: 'a b' }));
  const routes = {};
  const app2 = { get() {}, post: (p, ...h) => { routes[p] = h.at(-1); }, use() {} };
  sv.mountSealedVault(app2, { db: { query: async () => ({ rows: [] }) }, shyconfig, domain: 'browser', bucket: BUCKET, table: 'browser_vaults', raSeed: null });
  let out; const res = { status(s) { out = { status: s }; return this; }, json(j) { out.json = j; } };
  await routes['/api/vault/open']({ body: {} }, res);
  assert.equal(out.status, 503);
});
