// shyrest manifest checks, and the retired shyrest composite client (see RETIRED below).

import { formatChatError } from "../embodiments/chatClient.js";
import { formatStoreError } from "../embodiments/storeClient.js";

export const REST_MANIFEST_CONTRACT_VERSION = "shyrest-v1";

export function assertRestManifest(shyconfig) {
  if (shyconfig?.contract_version !== REST_MANIFEST_CONTRACT_VERSION) {
    throw new Error(
      `shyconfig must declare contract_version=${REST_MANIFEST_CONTRACT_VERSION} for shyrest apps.`
    );
  }
  if (shyconfig?.app?.product_type !== "shyrest") {
    throw new Error("shyconfig product_type must be shyrest for shyrest apps.");
  }
  if (!shyconfig?.store || !shyconfig?.messaging) {
    throw new Error(
      "shyrest requires both store and messaging blocks in shyconfig."
    );
  }
  if (!shyconfig?.domains?.private?.console) {
    throw new Error(
      "shyrest requires domains.private.console for its regulated private surface."
    );
  }
  if (!shyconfig?.anon_layer?.black_box_required) {
    throw new Error("shyrest requires anon_layer.black_box_required=true.");
  }
}

const RETIRED =
  "The shyrest composite client is retired. Messages: createMessenger (clients/messenger) or createMail (clients/mail); records: createTwoListClient (clients/twoList), each with its server adapter (docs.shyware.fyi/sdk/web/two-list).";

/** Retired. Throws; the message names the client that replaces it. */
export function createRestClient() {
  throw Object.assign(new Error(RETIRED), { code: "rest_client_retired" });
}

/** Retired. Checks the manifest, then throws like createRestClient. */
export function initializeFromShyConfig(shyconfig) {
  assertRestManifest(shyconfig);
  return createRestClient();
}

export function formatRestError(error) {
  return (
    formatStoreError(error) ||
    formatChatError(error) ||
    "Shyrest operation failed."
  );
}
