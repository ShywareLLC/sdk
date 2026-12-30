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
  const kept = new Map(), halves = new Map();
  const db = { query: async (sql, args = []) => {
    if (/^UPSERT INTO browser_vaults/.test(sql)) { kept.set(args[0], args[1]); return { rows: [] }; }
    if (/^SELECT sealed FROM browser_vaults/.test(sql)) return { rows: kept.has(args[0]) ? [{ sealed: kept.get(args[0]) }] : [] };
    if (/^DELETE FROM browser_vaults/.test(sql)) { kept.delete(args[0]); return { rows: [] }; }
    if (/INSERT INTO \w+_wire/.test(sql)) { const k = args[0] + '|' + args[1]; if (!halves.has(k)) halves.set(k, args[2]); return { rows: [] }; }
    if (/SELECT half FROM \w+_wire/.test(sql)) { const h = halves.get(args[0] + '|' + args[1]); return { rows: h ? [{ half: h }] : [] }; }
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
  return { v, call, kept, halves, device, enclave, routes, setEntries: (e) => { entries = e; } };
}

const now = () => Math.floor(Date.now() / 1000);

test('the web client signs the same seal and key messages the server checks', async () => {
  const c = 'c'.repeat(64);
  const server = sv.sealMessage('browser', TENANT, BUCKET, 7, c, 'a'.repeat(64));
  const web = await client.sealMessage('browser', TENANT, BUCKET, 7, c, 'a'.repeat(64));
  assert.ok(server.equals(Buffer.from(web)), 'both sides agree');
  assert.equal(await client.commitmentOfSealed('AAAA'), sv.commitmentOfSealed('AAAA'));
  assert.equal(client.keyMessage('browser', 'open', TENANT, BUCKET, 7), sv.keyMessage('browser', 'open', TENANT, BUCKET, 7));
});

test('keeps a device-sealed vault for an enrolled key, gives it only to the key that owns the live entry, erases', async () => {
  const h = harness();
  const d = h.device();
  const KEY = crypto.randomBytes(32).toString('hex');
  const vault = { history: [{ url: 'https://example.org', at: 1 }] };
  const ts = now();
  const sealBody = async (vault, extra = {}) => {
    const sealed = await client.sealVault(KEY, SCOPE, vault);
    return { sealed, device_pub_key: d.pub, identity_hash: d.identity_hash, idv_attestation_sig: d.idv_attestation_sig,
      timestamp: ts, signature: d.sign(sv.sealMessage('browser', TENANT, BUCKET, ts, sv.commitmentOfSealed(sealed), extra.replaces)), ...extra };
  };
  let r = await h.call('POST /api/vault/seal', await sealBody(vault));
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
  assert.deepEqual(await client.openVault(KEY, SCOPE, r.json.sealed), vault, 'opens on the device');
  await assert.rejects(client.openVault(crypto.randomBytes(32).toString('hex'), SCOPE, r.json.sealed), { code: 'not_openable' });
  await assert.rejects(client.openVault(KEY, `${TENANT}/store/other`, r.json.sealed), { code: 'not_openable' }, 'bound to its scope');

  // Another account's key reads nothing.
  const other = h.device();
  r = await h.call('POST /api/vault/open', keyBody('open', other));
  assert.equal(r.status, 404);

  // A wrong signature, an unenrolled key, an oversize vault are refused.
  r = await h.call('POST /api/vault/open', { ...keyBody('open'), signature: other.sign('x') });
  assert.equal(r.status, 403);
  r = await h.call('POST /api/vault/seal', { ...(await sealBody(vault)), idv_attestation_sig: other.idv_attestation_sig });
  assert.equal(r.status, 403);
  assert.equal(r.json.code, 'not_enrolled');
  r = await h.call('POST /api/vault/seal', await sealBody({ big: 'x'.repeat(5000) }));
  assert.equal(r.status, 413);
  r = await h.call('POST /api/vault/seal', { ...(await sealBody(vault)), sealed: 'not base64!' });
  assert.equal(r.status, 400);
  const tampered = await sealBody(vault);
  r = await h.call('POST /api/vault/seal', { ...tampered, sealed: await client.sealVault(KEY, SCOPE, { other: 1 }) });
  assert.equal(r.status, 403, 'the signature names the sealed bytes');

  // A save that replaces the live vault drops the older one.
  const v2 = { history: [] };
  r = await h.call('POST /api/vault/seal', await sealBody(v2, { replaces: c1 }));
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

test('the seal key comes from the enclave half and the RA half (the server only relays its RA half, sealed)', async () => {
  const h = harness();
  const { wireTicketMessage } = require('../adapters/server/reconcilingAuthority.cjs');
  const { fetchKeyHalves, keyFromHalves, storeSealScope, STORE_SEAL_LABEL } = await import('../clients/utilities/splitKey.js');
  const seed = crypto.randomBytes(32);
  const seen = [];
  // The enclave's /split-key (notesPublication.cjs wireHalf + wireTicket), keyed per person and scope.
  const enclaveFor = (person) => async (path, body) => {
    seen.push({ path, body });
    const half = crypto.createHmac('sha256', seed).update(`${body.tenant}\0${person}`).digest('hex');
    const t = { contract: 'shynotes-wire-ticket-v1', tenant: body.tenant, person: crypto.createHmac('sha256', seed).update(`t\0${body.tenant}\0${person}`).digest('hex'),
      kem_pub: body.kem_pub, expires_at: now() + 300 };
    return new Response(JSON.stringify({ half, ticket: { ...t, sig: mldsa.sign(h.enclave.privateKey, wireTicketMessage(t)).toString('base64') } }), { status: 200 });
  };
  const raHalf = async (ticket) => {
    let out; const res = { status(s) { out = { status: s }; return this; }, json(j) { out = { ...(out || { status: 200 }), json: j }; }, set() {} };
    await h.routes['POST /api/ledger/wire-half']({ body: { ticket } }, res);
    assert.equal(out.status, 200, JSON.stringify(out.json));
    return out.json;
  };
  const scope = storeSealScope(TENANT, BUCKET);
  assert.equal(scope, `${TENANT}/store/${BUCKET}/seal`);
  const key = async (p) => { const x = await fetchKeyHalves({ enclave: enclaveFor(p), raHalf, ledger: 'community', tenant: TENANT, scope, proof: { id_token: 't' } });
    return { ...x, key: await keyFromHalves(STORE_SEAL_LABEL, x.enclaveHalfHex, x.raHalfHex) }; };
  const a1 = await key('alice'), a2 = await key('alice'), b = await key('bob');
  assert.equal(seen[0].path, '/split-key');
  assert.equal(seen[0].body.scope, scope);
  assert.equal(a1.key, a2.key, 'the same account gets the same key on another page');
  assert.notEqual(a1.key, b.key);
  assert.notEqual(a1.key, a1.enclaveHalfHex);
  assert.ok([...h.halves.values()].includes(a1.raHalfHex), 'the RA keeps only its half');
  assert.ok(![...h.halves.values()].includes(a1.key), 'never the key');
  const sealed = await client.sealVault(a1.key, SCOPE, { x: 1 });
  await assert.rejects(client.openVault(a1.raHalfHex, SCOPE, sealed), { code: 'not_openable' }, 'the RA half alone opens nothing');
  await assert.rejects(client.openVault(a1.enclaveHalfHex, SCOPE, sealed), { code: 'not_openable' }, 'the enclave half alone opens nothing');
  assert.deepEqual(await client.openVault(a2.key, SCOPE, sealed), { x: 1 });
});
