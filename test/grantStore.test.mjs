import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const { mountGrantStore, itemOf } = require('../adapters/server/grants.cjs');
const grants = await import('../clients/utilities/grants.js');
const { recipientKeys } = await import('../clients/utilities/sealedVaultClient.js');

const SCOPE = 'thumbprint/solicitations';

// An in-memory stand-in for the four tables, answering exactly the store's queries.
function memoryDb() {
  const keys = new Map(), items = new Map(), grantRows = new Map(), reads = [];
  const t = () => new Date().toISOString();
  const q = async (sql, a = []) => {
    const s = sql.replace(/\s+/g, ' ').trim();
    if (/^CREATE /.test(s)) return { rows: [] };
    if (/^SELECT uid, address, kem_pub, owner_pub FROM \w+_keys WHERE (\w+) = \$1/.test(s)) {
      const col = s.match(/WHERE (\w+) =/)[1];
      return { rows: [...keys.values()].filter((k) => k[col] === a[0]) };
    }
    if (/^INSERT INTO \w+_keys/.test(s)) { keys.set(a[0], { uid: a[0], address: a[1], kem_pub: a[2], owner_pub: a[3] }); return { rows: [] }; }
    if (/^SELECT owner_uid, item_id, signer, sealed, updated_at FROM \w+_items WHERE owner_uid = \$1/.test(s)) return { rows: items.has(a[0]) ? [items.get(a[0])] : [] };
    if (/^SELECT owner_uid FROM \w+_items WHERE item_id = \$1/.test(s)) return { rows: [...items.values()].filter((i) => i.item_id === a[0]) };
    if (/^INSERT INTO \w+_items/.test(s)) { items.set(a[0], { owner_uid: a[0], item_id: a[1], signer: a[2], sealed: a[3], updated_at: t() }); return { rows: [] }; }
    if (/^DELETE FROM \w+_items WHERE owner_uid = \$1/.test(s)) { items.delete(a[0]); return { rows: [] }; }
    if (/^DELETE FROM \w+_reads WHERE grant_id IN/.test(s)) {
      const ids = new Set([...grantRows.values()].filter((g) => g.item_id === a[0]).map((g) => g.grant_id));
      for (let i = reads.length - 1; i >= 0; i--) if (ids.has(reads[i].grant_id)) reads.splice(i, 1);
      return { rows: [] };
    }
    if (/^DELETE FROM \w+_grants WHERE item_id = \$1/.test(s)) { for (const [k, g] of grantRows) if (g.item_id === a[0]) grantRows.delete(k); return { rows: [] }; }
    if (/^DELETE FROM \w+_keys WHERE uid = \$1/.test(s)) { keys.delete(a[0]); return { rows: [] }; }
    if (/^SELECT grant_id FROM \w+_grants WHERE item_id = \$1 AND grantee = \$2 AND revoked_at IS NULL/.test(s)) {
      return { rows: [...grantRows.values()].filter((g) => g.item_id === a[0] && g.grantee === a[1] && !g.revoked_at) };
    }
    if (/^INSERT INTO \w+_grants/.test(s)) {
      grantRows.set(a[0], { grant_id: a[0], item_id: a[1], owner_uid: a[2], grantee: a[3], grantee_uid: a[4], purpose: a[5], grant_json: a[6], created_at: t(), revoked_at: null });
      return { rows: [] };
    }
    if (/^SELECT g.grant_id, g.grantee, g.grantee_uid/.test(s)) {
      return { rows: [...grantRows.values()].filter((g) => g.owner_uid === a[0] && !g.revoked_at).map((g) => ({ ...g, reads: reads.filter((r) => r.grant_id === g.grant_id).length })) };
    }
    if (/^SELECT grant_json, owner_uid FROM \w+_grants WHERE grant_id = \$1 AND revoked_at IS NULL/.test(s)) {
      const g = grantRows.get(a[0]);
      return { rows: g && !g.revoked_at ? [g] : [] };
    }
    if (/^UPDATE \w+_grants SET revoked_at = now\(\) WHERE grant_id = \$1/.test(s)) { grantRows.get(a[0]).revoked_at = t(); return { rows: [] }; }
    if (/^UPDATE \w+_grants SET revoked_at = now\(\) WHERE grantee_uid = \$1/.test(s)) { for (const g of grantRows.values()) if (g.grantee_uid === a[0]) g.revoked_at = t(); return { rows: [] }; }
    if (/^SELECT g.grant_id, g.owner_uid, g.grant_json, i.sealed/.test(s)) {
      return { rows: [...grantRows.values()].filter((g) => g.grantee === a[0] && !g.revoked_at).map((g) => {
        const i = [...items.values()].find((x) => x.item_id === g.item_id);
        return i ? { ...g, sealed: i.sealed } : null;
      }).filter(Boolean) };
    }
    if (/^INSERT INTO \w+_reads/.test(s)) { reads.push({ id: a[0], grant_id: a[1] }); return { rows: [] }; }
    throw new Error('unexpected query: ' + s.slice(0, 120));
  };
  return { query: q, keys, items, grantRows, reads };
}

// A minimal app: routes keyed "METHOD path", called with {body, uid}.
function harness({ released = async () => true } = {}) {
  const routes = new Map();
  const app = {};
  for (const m of ['get', 'post', 'put', 'delete']) app[m] = (path, h) => routes.set(`${m.toUpperCase()} ${path}`, h);
  const db = memoryDb();
  const campaigns = [{ uid: 'campaign-a', label: 'Campaign A' }, { uid: 'campaign-b', label: 'Campaign B' }];
  const store = mountGrantStore(app, { db, table: 'sol', scope: SCOPE, base: '/api/sol', uidOf: async (req) => req.uid,
    mayPublishKey: async (uid) => uid.startsWith('campaign-'), granteesFor: async () => campaigns, released });
  const fetchAs = (uid) => async (url, init = {}) => {
    const h = routes.get(`${init.method || 'GET'} ${url}`);
    if (!h) return { ok: false, status: 404, json: async () => ({ error: 'no route' }) };
    let status = 200, body;
    await h({ uid, body: init.body ? JSON.parse(init.body) : {} }, { set() {}, status(c) { status = c; return this; }, json(v) { body = v; } });
    return { ok: status < 400, status, json: async () => body };
  };
  const client = (uid) => grants.createGrantStore({ base: '/api/sol', scope: SCOPE, fetchImpl: fetchAs(uid) });
  return { db, store, client, fetchAs };
}

test('a contact card: sealed once, granted to campaigns, read only when released, revoked, erased', async () => {
  const released = new Set();
  const { db, client } = harness({ released: async ({ granteeUid }) => released.has(granteeUid) });
  const seller = client('seller-1'), owner = '07'.repeat(32);
  const aKeys = await recipientKeys('0a'.repeat(32)), bKeys = await recipientKeys('0b'.repeat(32));
  await client('campaign-a').register(aKeys);
  await client('campaign-b').register(bKeys);
  await assert.rejects(client('seller-1').register(await recipientKeys('0c'.repeat(32))), { code: 'not_allowed' });

  const card = { email: 'seller@example.org', phone: '+15555550100' };
  const it = await seller.publish(owner, card);
  assert.equal(db.items.size, 1);
  const stored = itemOf(db.items.get('seller-1').sealed);
  assert.deepEqual(Object.keys(stored).sort(), ['ct', 'item_id', 'key', 'signer', 'v'], 'one sealed copy, no per-reader copies');
  assert.ok(!db.items.get('seller-1').sealed.includes('example.org'));

  const granted = await seller.grantAll(owner, 'solicitation');
  assert.equal(granted.length, 2);
  assert.equal((await seller.grantAll(owner, 'solicitation')).every((g) => g.already), true, 'one live grant per campaign');

  // Nothing released yet (no settled purchase): the campaign sees only a count.
  assert.deepEqual(await client('campaign-a').access(aKeys), { items: [], held: 1 });
  released.add('campaign-a');
  const a = await client('campaign-a').access(aKeys);
  assert.equal(a.items.length, 1);
  assert.deepEqual(a.items[0].entry, card);
  assert.equal(db.reads.length, 1, 'every read is logged');
  await assert.rejects(client('campaign-b').access(aKeys), { code: 'not_yours' });

  // A new card under the same item keeps the grants; the campaign reads the update.
  await seller.publish(owner, { ...card, phone: '+15555550199' });
  assert.equal((await client('campaign-a').access(aKeys)).items[0].entry.phone, '+15555550199');
  assert.equal(stored.item_id, it.itemId);

  const live = await seller.grants();
  assert.equal(live.length, 2);
  assert.equal(live.find((g) => g.label === 'Campaign A').reads, 2);
  await seller.revoke(owner, live.find((g) => g.label === 'Campaign A').grant_id);
  assert.deepEqual(await client('campaign-a').access(aKeys), { items: [], held: 0 });

  await seller.erase();
  assert.equal(db.items.size, 0);
  assert.equal(db.grantRows.size, 0);
  assert.equal(db.reads.length, 0);
});

test('only the item owner grants it, only to a listed key, and only under its own signer', async () => {
  const { client, fetchAs } = harness();
  const aKeys = await recipientKeys('0a'.repeat(32));
  await client('campaign-a').register(aKeys);
  const owner = '07'.repeat(32), other = '08'.repeat(32);
  const seller = client('seller-1');
  await seller.publish(owner, { email: 'x@example.org' });
  const [a] = await seller.grantees();
  // A grant signed by another key for this item is refused.
  const it = await seller.item(owner);
  const forged = await grants.makeGrant(other, SCOPE, it, a.kem_pub, 'solicitation');
  await assert.rejects(client('seller-1').grantTo(other, a, 'solicitation'), { code: 'no_item' });
  assert.equal((await postGrant(fetchAs, 'seller-1', forged)).code, 'not_owner');
  // Someone else can't grant the seller's item.
  await assert.rejects(client('seller-2').grantTo(owner, a, 'solicitation'), { code: 'no_item' });
  // A stale grant is refused.
  const stale = await grants.makeGrant(owner, SCOPE, it, a.kem_pub, 'solicitation', Math.floor(Date.now() / 1000) - 3600);
  assert.equal((await postGrant(fetchAs, 'seller-1', stale)).code, 'stale');
  // An address not in this store's directory is refused.
  const stranger = await recipientKeys('0e'.repeat(32));
  const toStranger = await grants.makeGrant(owner, SCOPE, it, stranger.kemPubHex, 'solicitation');
  assert.equal((await postGrant(fetchAs, 'seller-1', toStranger)).code, 'no_grantee');
});

async function postGrant(fetchAs, uid, grant) {
  const r = await fetchAs(uid)('/api/sol/grants', { method: 'POST', body: JSON.stringify({ grant }) });
  return r.json();
}
