/**
 * App-facing web SDK for shyhop (shyware utility).
 *
 * shyhop seals follow-up destination metadata (for example next-hop IP and route hints)
 * as utility records over shyware store semantics. This does not hide first-hop
 * network metadata from local/ISP observers; it prevents destination disclosure in
 * canonical state and app logs.
 */

import {
  formatUtilityError} from "./utilityClient.js";

const REQUIRED_FLOWS = [
  "hop_route_store",
  "hop_route_reveal",
  "biometric_rederive"
];

export function assertHopManifest(shyconfig) {
  const productType = shyconfig?.app?.product_type;
  const validProductTypes = new Set([
    "shyhop",
    "shystream",
    "shycam",
    "shyiot"
  ]);
  if (!validProductTypes.has(productType)) {
    throw new Error(
      "shyhop requires app.product_type to be one of: shyhop, shystream, shycam, shyiot."
    );
  }

  if (!shyconfig?.anon_layer?.black_box_required) {
    throw new Error("shyhop requires anon_layer.black_box_required=true.");
  }

  if (!shyconfig?.store) {
    throw new Error("shyhop requires a store block.");
  }

  const activeFlows = new Set(shyconfig?.anon_layer?.required_flows ?? []);
  for (const flow of REQUIRED_FLOWS) {
    if (!activeFlows.has(flow)) {
      throw new Error(`shyhop manifest missing required flow: ${flow}`);
    }
  }
}

const RETIRED =
  "The shyhop client is retired (it wrote through the retired shystore client). Store records go through createTwoListClient (clients/twoList) with the server's twoListRoutes (docs.shyware.fyi/sdk/web/two-list).";

/** Retired. Throws; the message names the client that replaces it. */
export function createHopClient() {
  throw Object.assign(new Error(RETIRED), { code: "hop_client_retired" });
}

/** Retired. Checks the manifest, then throws like createHopClient. */
export function initializeFromShyConfig(shyconfig) {
  assertHopManifest(shyconfig);
  return createHopClient();
}

export function formatHopError(error) {
  return formatUtilityError(error) || "Hop operation failed.";
}

export const createHopUtility = createHopClient;
export const initializeFromShywareConfig = initializeFromShyConfig;
