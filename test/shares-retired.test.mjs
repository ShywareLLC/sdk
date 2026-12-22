import test from 'node:test';
import assert from 'node:assert/strict';
import { createSharesClient, initializeFromShyConfig } from '../clients/embodiments/sharesClient.js';

test('the retired shares REST client refuses with a pointer to the tenant flow', () => {
  assert.throws(() => createSharesClient({ defaultBase: '/api' }), (e) => e.code === 'shares_client_retired' && /createOrgClient/.test(e.message));
});

test('initializeFromShyConfig still rejects a wrong manifest before refusing', () => {
  assert.throws(() => initializeFromShyConfig({ contract_version: 'shyvoting-v1' }), /contract_version=shyshares-v1/);
});
