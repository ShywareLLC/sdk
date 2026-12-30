import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as store from '../clients/embodiments/storeClient.js';
import * as stream from '../clients/utilities/streamClient.js';
import * as cam from '../clients/utilities/camClient.js';
import * as rest from '../clients/composites/restClient.js';
import * as chat from '../clients/embodiments/chatClient.js';
import * as custody from '../clients/embodiments/custodyClient.js';
import * as contracts from '../clients/embodiments/contractsClient.js';
import * as financing from '../clients/composites/financingClient.js';
import * as browser from '../clients/embodiments/browserClient.js';
import * as bets from '../clients/composites/betsClient.js';
import * as lots from '../clients/composites/lotsClient.js';
import * as hop from '../clients/utilities/hopClient.js';
import * as iot from '../clients/utilities/IoTClient.js';
import * as wire from '../clients/embodiments/wireClient.js';

// Each retired client throws a pointer to what replaces it; its manifest check still runs first.
for (const [name, mod, create, code, points, wrong] of [
  ['shystore', store, 'createStoreClient', 'store_client_retired', /createTwoListClient/, /contract_version=shystore-v1/],
  ['shystream', stream, 'createStreamClient', 'stream_client_retired', /clients\/shycam/, /shystream/],
  ['legacy shycam', cam, 'createCamClient', 'cam_client_retired', /clients\/shycam/, /./],
  ['shyrest', rest, 'createRestClient', 'rest_client_retired', /createMessenger/, /contract_version=shyrest-v1/],
  ['shychat', chat, 'createChatClient', 'chat_client_retired', /createMessenger/, /./],
  ['shycustody', custody, 'createCustodyClient', 'custody_client_retired', /createNotesClient/, /./],
  ['shycontracts', contracts, 'createContractsClient', 'contracts_client_retired', /sealedProgram/, /contract_version=shycontracts-v1/],
  ['financing', financing, 'createFinancingClient', 'contracts_client_retired', /sealedProgram/, /contract_version=shycontracts-v1/],
  ['shybrowser', browser, 'createBrowserClient', 'browser_client_retired', /createSealedVault/, /./],
  ['shybets', bets, 'createBetsClient', 'bets_client_retired', /sealedProgram/, /./],
  ['shylots', lots, 'createLotsClient', 'lots_client_retired', /sealedProgram/, /./],
  ['shyhop', hop, 'createHopClient', 'hop_client_retired', /createTwoListClient/, /./],
  ['shyIoT', iot, 'createIotClient', 'iot_client_retired', /createTwoListClient/, /./],
]) {
  test(`${name}: the client is retired with a pointer, and the manifest check still runs`, () => {
    assert.throws(() => mod[create]({ baseUrl: 'https://x.test' }), (e) => e.code === code && points.test(e.message));
    assert.throws(() => mod.initializeFromShyConfig({ contract_version: 'shyvoting-v1' }), wrong);
  });
}

test('shywire: the paired ledger calls are retired, the settlement intents stay', async () => {
  const client = wire.createWireClient({ fetchImpl: async () => ({ ok: true, json: async () => ({}) }), manifest: {
    wire: { provider_config: { mode: 'sandbox', supported_networks: ['ETH'], supported_rails: ['blockchain'] } } }, operatorMode: true });
  for (const name of ['getAsset', 'getSupply', 'getBalance', 'registerAsset', 'registerAccount', 'issueWire', 'wireSubmission', 'redeemWire']) {
    assert.throws(() => client[name]({}), (e) => e.code === 'wire_ledger_retired' && /createNotesClient/.test(e.message), name);
  }
  assert.equal(typeof client.buildIssueIntent, 'function');
  assert.equal(typeof client.createRedeemIntent, 'function');
  assert.equal(client.initialize().operatorAuthority.operatorMode, true);
});
