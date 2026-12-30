/**
 * shylots manifest checks, and the retired lots REST client (see RETIRED below).
 */


export const LOTS_MANIFEST_CONTRACT_VERSION = "shylots-v1";

const REQUIRED_CUSTODY_FLOWS = [
  "policy_read",
  "lot_record",
  "silo_transfer",
  "redemption_request",
  "redemption_settlement",
  "demurrage_apply"
];

const REQUIRED_WIRE_FLOWS = ["wire_issue", "wire_transfer", "wire_redeem"];

function requiredFlowSet(shyconfig) {
  return new Set(shyconfig?.anon_layer?.required_flows ?? []);
}

function assertFlows(shyconfig, flows, label) {
  const activeFlows = requiredFlowSet(shyconfig);
  for (const flow of flows) {
    if (!activeFlows.has(flow)) {
      throw new Error(`shyconfig is missing required ${label} flow: ${flow}`);
    }
  }
}

export function assertLotsManifest(shyconfig) {
  if (shyconfig?.contract_version !== LOTS_MANIFEST_CONTRACT_VERSION) {
    throw new Error(
      `shyconfig must declare contract_version=${LOTS_MANIFEST_CONTRACT_VERSION} for shylots apps.`
    );
  }

  if (shyconfig?.app?.product_type !== "shylots") {
    throw new Error("shyconfig product_type must be shylots for shylots apps.");
  }

  if (!shyconfig?.domains?.private?.console) {
    throw new Error(
      "shyconfig must declare a private console domain for shylots apps."
    );
  }

  if (!shyconfig?.anon_layer?.black_box_required) {
    throw new Error(
      "shyconfig must require the anonymous layer as a black box."
    );
  }

  if (!shyconfig?.custody) {
    throw new Error(
      "shyconfig must declare custody settings for shylots apps."
    );
  }

  if (!shyconfig?.wire) {
    throw new Error("shyconfig must declare wire settings for shylots apps.");
  }

  if (!shyconfig?.lots) {
    throw new Error("shyconfig must declare lots settings for shylots apps.");
  }

  if (shyconfig.custody.transfer_layer && shyconfig.custody.transfer_layer !== "shywire") {
    throw new Error('shylots custody.transfer_layer must be "shywire" when declared. Omit it to use your own settlement rail.');
  }

  assertFlows(shyconfig, REQUIRED_CUSTODY_FLOWS, "shylots custody");
  assertFlows(shyconfig, REQUIRED_WIRE_FLOWS, "shylots settlement");
}

const RETIRED =
  "The shylots client is retired: lots run as sealed-bid programs on the community ledger. Use the server's sealedProgram adapter (adapters/server/sealedProgram) with createTenantBallot (clients/tenantBallot) on the device (docs.shyware.fyi/sdk/web/two-list).";

/** Retired. Throws; the message names the client that replaces it. */
export function createLotsClient() {
  throw Object.assign(new Error(RETIRED), { code: "lots_client_retired" });
}

/** Retired. Checks the manifest, then throws like createLotsClient. */
export function initializeFromShyConfig(shyconfig) {
  assertLotsManifest(shyconfig);
  return createLotsClient();
}
