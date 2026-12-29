import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as store from '../clients/embodiments/storeClient.js';
import * as stream from '../clients/utilities/streamClient.js';
import * as cam from '../clients/utilities/camClient.js';
import * as rest from '../clients/composites/restClient.js';

// Each retired client throws a pointer to what replaces it; its manifest check still runs first.
for (const [name, mod, create, code, points, wrong] of [
  ['shystore', store, 'createStoreClient', 'store_client_retired', /createTwoListClient/, /contract_version=shystore-v1/],
  ['shystream', stream, 'createStreamClient', 'stream_client_retired', /clients\/shycam/, /shystream/],
  ['legacy shycam', cam, 'createCamClient', 'cam_client_retired', /clients\/shycam/, /./],
  ['shyrest', rest, 'createRestClient', 'rest_client_retired', /createMessenger/, /contract_version=shyrest-v1/],
]) {
  test(`${name}: the client is retired with a pointer, and the manifest check still runs`, () => {
    assert.throws(() => mod[create]({ baseUrl: 'https://x.test' }), (e) => e.code === code && points.test(e.message));
    assert.throws(() => mod.initializeFromShyConfig({ contract_version: 'shyvoting-v1' }), wrong);
  });
}
