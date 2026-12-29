/**
 * Legacy shycam manifest checks, and the retired warehouse-cam client.
 *
 * shycam is now a ledger core: createCamClient from clients/shycam (creator
 * or provider channels) with the server's tenantCam adapter.
 */

import { formatUtilityError } from "./utilityClient.js";

const REQUIRED_FLOWS = [
  "cam_attest_store",
  "cam_attest_reveal",
  "biometric_rederive"
];

export function assertCamManifest(shyconfig) {
  const productType = shyconfig?.app?.product_type;
  const validProductTypes = new Set([
    "shycam",
    "shycustody",
    "shystream",
    "shyhop"
  ]);
  if (!validProductTypes.has(productType)) {
    throw new Error(
      "shycam utility requires app.product_type to be one of: shycam, shycustody, shystream, shyhop."
    );
  }

  if (!shyconfig?.store) {
    throw new Error("shycam utility requires a store block.");
  }

  const activeFlows = new Set(shyconfig?.anon_layer?.required_flows ?? []);
  for (const flow of REQUIRED_FLOWS) {
    if (!activeFlows.has(flow)) {
      throw new Error(`shycam manifest missing required flow: ${flow}`);
    }
  }
}

const RETIRED =
  "The legacy warehouse-cam client is retired. Use createCamClient from clients/shycam (creator or provider channels on the community ledger) with the server's tenantCam adapter (docs.shyware.fyi/sdk/web/two-list).";

/** Retired. Throws; the message names the client that replaces it. */
export function createCamClient() {
  throw Object.assign(new Error(RETIRED), { code: "cam_client_retired" });
}

/** Retired. Checks the manifest, then throws like createCamClient. */
export function initializeFromShyConfig(shyconfig) {
  assertCamManifest(shyconfig);
  return createCamClient();
}

export function formatCamError(error) {
  return formatUtilityError(error) || "Cam operation failed.";
}

export const createCamUtility = createCamClient;
