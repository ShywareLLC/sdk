/**
 * shybets manifest checks, and the retired bets REST client (see RETIRED below).
 */

export const BETS_MANIFEST_CONTRACT_VERSION = "shybets-v1";

const REQUIRED_FLOWS = [
  "event_create",
  "order_place",
  "order_book_read",
  "settlement_read",
  "settlement_finalize",
  "reconcile_request"
];

export function assertBetsManifest(shyconfig) {
  if (shyconfig?.contract_version !== BETS_MANIFEST_CONTRACT_VERSION) {
    throw new Error(
      `shyconfig must declare contract_version=${BETS_MANIFEST_CONTRACT_VERSION} for shybets apps.`
    );
  }

  if (shyconfig?.app?.product_type !== "shybets") {
    throw new Error("shyconfig product_type must be shybets for shybets apps.");
  }

  if (!shyconfig?.anon_layer?.black_box_required) {
    throw new Error(
      "shyconfig must require the anonymous layer as a black box."
    );
  }

  if (!shyconfig?.wire) {
    throw new Error(
      "shyconfig must declare wire settings for shybets apps (stake/funding settlement rail)."
    );
  }

  const activeFlows = new Set(shyconfig.anon_layer.required_flows ?? []);
  for (const flow of REQUIRED_FLOWS) {
    if (!activeFlows.has(flow)) {
      throw new Error(`shyconfig is missing required shybets flow: ${flow}`);
    }
  }
}

const RETIRED =
  "The shybets client is retired: an event's orders run as a public-mode sealed program on the community ledger. Use the server's sealedProgram adapter (adapters/server/sealedProgram) with createTenantBallot (clients/tenantBallot) on the device (docs.shyware.fyi/sdk/web/two-list).";

/** Retired. Throws; the message names the client that replaces it. */
export function createBetsClient() {
  throw Object.assign(new Error(RETIRED), { code: "bets_client_retired" });
}

/** Retired. Checks the manifest, then throws like createBetsClient. */
export function initializeFromShyConfig(shyconfig) {
  assertBetsManifest(shyconfig);
  return createBetsClient();
}

export function formatBetsError(error) {
  return error?.message || "Bets operation failed.";
}
