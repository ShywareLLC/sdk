/**
 * App-facing web SDK for shyIoT utility flows.
 *
 * shyIoT seals telemetry and device event records as utility payloads over
 * shyware store semantics.
 */

import {
  formatUtilityError} from "./utilityClient.js";

const REQUIRED_FLOWS = [
  "iot_event_store",
  "iot_event_reveal",
  "biometric_rederive"
];

export function assertIotManifest(shyconfig) {
  const productType = shyconfig?.app?.product_type;
  const validProductTypes = new Set(["shyiot", "shycam"]);
  if (!validProductTypes.has(productType)) {
    throw new Error(
      "shyIoT utility requires app.product_type to be one of: shyiot, shycam."
    );
  }

  if (!shyconfig?.store) {
    throw new Error("shyIoT utility requires a store block.");
  }

  const activeFlows = new Set(shyconfig?.anon_layer?.required_flows ?? []);
  for (const flow of REQUIRED_FLOWS) {
    if (!activeFlows.has(flow)) {
      throw new Error(`shyIoT manifest missing required flow: ${flow}`);
    }
  }
}

const RETIRED =
  "The shyIoT client is retired (it wrote through the retired shystore client). Store records go through createTwoListClient (clients/twoList) with the server's twoListRoutes (docs.shyware.fyi/sdk/web/two-list).";

/** Retired. Throws; the message names the client that replaces it. */
export function createIotClient() {
  throw Object.assign(new Error(RETIRED), { code: "iot_client_retired" });
}

/** Retired. Checks the manifest, then throws like createIotClient. */
export function initializeFromShyConfig(shyconfig) {
  assertIotManifest(shyconfig);
  return createIotClient();
}

export function formatIotError(error) {
  return formatUtilityError(error) || "IoT operation failed.";
}

export const createIotUtility = createIotClient;
