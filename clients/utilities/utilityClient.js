/**
 * Shared utility client primitives for shyware utility modules.
 *
 * Utilities (shyhop, shycam, shyIoT) reuse shystore semantics through storeClient
 * and stay independent from any single domain surface such as shystream.
 */

import { formatStoreError } from "../embodiments/storeClient.js";
import {
  applyStoreAnonLayerDefaults,
  assertStoreBackedAnonLayer
} from "../../protocol/anonLayer.js";

export function assertUtilityManifest(shyconfig, utilityName = "utility") {
  applyStoreAnonLayerDefaults(shyconfig);

  if (!shyconfig?.app?.id) {
    throw new Error(`${utilityName} requires app.id in shyconfig.`);
  }

  if (!shyconfig?.anon_layer?.black_box_required) {
    throw new Error(
      `${utilityName} requires anon_layer.black_box_required=true.`
    );
  }


  if (!shyconfig?.store) {
    throw new Error(`${utilityName} requires a store block.`);
  }

  assertStoreBackedAnonLayer(shyconfig, utilityName);
}

const RETIRED =
  "The shared utility client is retired (it wrote through the retired shystore client). Store records go through createTwoListClient (clients/twoList) with the server's twoListRoutes (docs.shyware.fyi/sdk/web/two-list).";

/** Retired. Throws; the message names the client that replaces it. */
export function createUtilityClient() {
  throw Object.assign(new Error(RETIRED), { code: "utility_client_retired" });
}

/** Retired. Checks the manifest, then throws like createUtilityClient. */
export function initializeUtilityFromShyConfig(shyconfig, { utilityName = "utility" } = {}) {
  applyStoreAnonLayerDefaults(shyconfig);
  assertUtilityManifest(shyconfig, utilityName);
  return createUtilityClient();
}

export function formatUtilityError(error) {
  return formatStoreError(error) || "Utility operation failed.";
}
