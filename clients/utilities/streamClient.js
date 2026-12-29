/**
 * shystream manifest checks, and the retired shystream segment client.
 *
 * Streams and uploads are shycam channels on the community ledger:
 * createCamClient from clients/shycam on the device, the server's tenantCam
 * adapter, and the shared admission gate.
 */

import { formatStoreError } from "../embodiments/storeClient.js";
import {
  applyStoreAnonLayerDefaults,
  assertStoreBackedAnonLayer
} from "../../protocol/anonLayer.js";

export const STREAM_MANIFEST_CONTRACT_VERSION = "shystream-v1";

const REQUIRED_FLOWS = [
  "stream_event",
  "stream_clip",
  "stream_read",
  "biometric_rederive"
];

const REQUIRED_HOP_FLOWS = ["hop_route_store", "hop_route_reveal"];

function applyShystreamHopDefaults(shyconfig) {
  if (shyconfig?.contract_version !== STREAM_MANIFEST_CONTRACT_VERSION) {
    return;
  }

  if (!shyconfig.anon_layer || typeof shyconfig.anon_layer !== "object") {
    shyconfig.anon_layer = {};
  }

  const requiredFlows = new Set(shyconfig.anon_layer.required_flows ?? []);
  for (const flow of REQUIRED_HOP_FLOWS) {
    requiredFlows.add(flow);
  }
  shyconfig.anon_layer.required_flows = Array.from(requiredFlows);
}

export function assertStreamManifest(shyconfig) {
  applyStoreAnonLayerDefaults(shyconfig);
  applyShystreamHopDefaults(shyconfig);

  if (shyconfig?.contract_version !== STREAM_MANIFEST_CONTRACT_VERSION) {
    throw new Error(
      `shyconfig must declare contract_version=${STREAM_MANIFEST_CONTRACT_VERSION} for shystream apps.`
    );
  }

  if (shyconfig?.app?.product_type !== "shystream") {
    throw new Error(
      "shyconfig product_type must be shystream for shystream apps."
    );
  }

  if (!shyconfig?.anon_layer?.black_box_required) {
    throw new Error(
      "shyconfig must require the anonymous layer as a black box."
    );
  }


  if (!shyconfig?.store) {
    throw new Error(
      "shystream requires a store block because it reuses shystore sealed payload semantics."
    );
  }

  assertStoreBackedAnonLayer(shyconfig, "shystream");

  if (!shyconfig?.stream) {
    throw new Error(
      "shystream requires a stream block with provider and ingestion settings."
    );
  }

  if (!shyconfig?.stream?.provider) {
    throw new Error("shystream requires stream.provider in the stream block.");
  }

  if (!shyconfig?.domains?.private?.console) {
    throw new Error(
      "shystream requires domains.private.console for private operator routing."
    );
  }

  const activeFlows = new Set(shyconfig?.anon_layer?.required_flows ?? []);
  for (const flow of [...REQUIRED_FLOWS, ...REQUIRED_HOP_FLOWS]) {
    if (!activeFlows.has(flow)) {
      throw new Error(`shyconfig is missing required shystream flow: ${flow}`);
    }
  }
}

const RETIRED =
  "The shystream segment client is retired: streams and uploads are shycam channels on the community ledger. Use createCamClient from clients/shycam with the server's tenantCam adapter (docs.shyware.fyi/sdk/web/two-list).";

/** Retired. Throws; the message names the client that replaces it. */
export function createStreamClient() {
  throw Object.assign(new Error(RETIRED), { code: "stream_client_retired" });
}

/** Retired. Checks the manifest, then throws like createStreamClient. */
export function initializeFromShyConfig(shyconfig) {
  assertStreamManifest(shyconfig);
  return createStreamClient();
}

export function formatStreamError(error) {
  return formatStoreError(error) || "Stream operation failed.";
}
