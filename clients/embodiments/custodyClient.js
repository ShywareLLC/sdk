/**
 * shycustody manifest checks, and the retired custody REST client (see RETIRED below).
 */

import {
  applyStoreAnonLayerDefaults,
  assertStoreBackedAnonLayer
} from "../../protocol/anonLayer.js";

export const CUSTODY_MANIFEST_CONTRACT_VERSION = "shycustody-v1";

const REQUIRED_CUSTODY_FLOWS = [
  "policy_read",
  "lot_record",
  "silo_transfer",
  "redemption_request",
  "redemption_settlement",
  "demurrage_apply"
];

const REQUIRED_CAM_FLOWS = ["cam_attest_store", "cam_attest_reveal"];

const REQUIRED_STREAM_FLOWS = ["stream_event", "stream_clip", "stream_read"];

export function assertCustodyManifest(shyconfig) {
  applyStoreAnonLayerDefaults(shyconfig);

  if (shyconfig?.contract_version !== CUSTODY_MANIFEST_CONTRACT_VERSION) {
    throw new Error(
      `shyconfig must declare contract_version=${CUSTODY_MANIFEST_CONTRACT_VERSION} for shycustody apps.`
    );
  }

  if (shyconfig?.app?.product_type !== "shycustody") {
    throw new Error(
      "shyconfig product_type must be shycustody for shycustody apps."
    );
  }

  if (!shyconfig?.anon_layer?.black_box_required) {
    throw new Error(
      "shyconfig must require the anonymous layer as a black box."
    );
  }

  if (!shyconfig.custody) {
    throw new Error(
      "shyconfig must declare custody settings for shycustody apps."
    );
  }

  if (shyconfig.custody.transfer_layer && shyconfig.custody.transfer_layer !== "shywire") {
    throw new Error(
      'shyconfig custody.transfer_layer must be "shywire" when declared. Omit it to use your own transfer rail.'
    );
  }

  if (!shyconfig?.store) {
    throw new Error(
      "shycustody requires a store block for shycam/shystream sealed evidence handling."
    );
  }

  if (!shyconfig?.stream) {
    throw new Error(
      "shycustody requires a stream block for shystream media/event handling."
    );
  }

  assertStoreBackedAnonLayer(shyconfig, "shycustody");

  const requiredFlows = new Set(shyconfig.anon_layer.required_flows ?? []);
  for (const flow of REQUIRED_CUSTODY_FLOWS) {
    if (!requiredFlows.has(flow)) {
      throw new Error(`shyconfig is missing required shycustody flow: ${flow}`);
    }
  }

  for (const flow of REQUIRED_CAM_FLOWS) {
    if (!requiredFlows.has(flow)) {
      throw new Error(
        `shyconfig is missing required shycustody shycam flow: ${flow}`
      );
    }
  }

  for (const flow of REQUIRED_STREAM_FLOWS) {
    if (!requiredFlows.has(flow)) {
      throw new Error(
        `shyconfig is missing required shycustody shystream flow: ${flow}`
      );
    }
  }
}

const RETIRED =
  "The shycustody client is retired: custody runs on the community ledger as notes. Use createNotesClient (clients/notes) with the server's notesTenant adapter (docs.shyware.fyi/sdk/web/two-list).";

/** Retired. Throws; the message names the client that replaces it. */
export function createCustodyClient() {
  throw Object.assign(new Error(RETIRED), { code: "custody_client_retired" });
}

/** Retired. Checks the manifest, then throws like createCustodyClient. */
export function initializeFromShyConfig(shyconfig) {
  applyStoreAnonLayerDefaults(shyconfig);
  assertCustodyManifest(shyconfig);
  return createCustodyClient();
}
