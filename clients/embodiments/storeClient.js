/**
 * shystore manifest checks, and the retired shystore REST client.
 *
 * The REST client (bucket open, secret store/reveal/rotate, bucket close)
 * wrote straight to a dedicated store chain. Store writes now go through the
 * admission gate on the community ledger, like every core:
 *
 *   createTwoListClient + buildEnvelope (clients/twoList) on the device, the
 *   server's mountTwoListRoutes (adapters/server/twoListRoutes), and
 *   recoverAndReplace when a new key takes over an entry.
 */
import {
  applyStoreAnonLayerDefaults,
  assertStoreBackedAnonLayer
} from "../../protocol/anonLayer.js";

export const STORE_MANIFEST_CONTRACT_VERSION = "shystore-v1";

export function assertStoreManifest(shyconfig) {
  applyStoreAnonLayerDefaults(shyconfig);

  if (shyconfig?.contract_version !== STORE_MANIFEST_CONTRACT_VERSION) {
    throw new Error(
      `shyconfig must declare contract_version=${STORE_MANIFEST_CONTRACT_VERSION} for shystore apps.`
    );
  }
  if (shyconfig?.app?.product_type !== "shystore") {
    throw new Error(
      "shyconfig product_type must be shystore for shystore apps."
    );
  }
  if (!shyconfig?.store) {
    throw new Error(
      "shyconfig must include a store block for contract_version=shystore-v1."
    );
  }
  if (!shyconfig?.domains?.private?.console) {
    throw new Error(
      "shyconfig must declare a private console domain for shystore apps."
    );
  }

  assertStoreBackedAnonLayer(shyconfig, "shystore");
}

const RETIRED =
  "The shystore REST client is retired: store writes go through the admission gate on the community ledger. Use createTwoListClient + buildEnvelope (clients/twoList) with the server's mountTwoListRoutes (adapters/server/twoListRoutes), and recoverAndReplace for a new key (docs.shyware.fyi/sdk/web/two-list).";

/** Retired. Throws; the message names the client that replaces it. */
export function createStoreClient() {
  throw Object.assign(new Error(RETIRED), { code: "store_client_retired" });
}

/** Retired. Checks the manifest, then throws like createStoreClient. */
export function initializeFromShyConfig(shyconfig) {
  assertStoreManifest(shyconfig);
  return createStoreClient();
}

export function formatStoreError(error) {
  return error?.message || "Store operation failed.";
}
