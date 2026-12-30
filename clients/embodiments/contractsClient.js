/**
 * shycontracts manifest checks, and the retired contracts REST client (see RETIRED below).
 */

export const CONTRACTS_MANIFEST_CONTRACT_VERSION = "shycontracts-v1";

function getContractsBlock(shyconfig) {
  return shyconfig?.contracts ?? shyconfig?.financing ?? null;
}

export function assertContractsManifest(shyconfig) {
  if (shyconfig?.contract_version !== CONTRACTS_MANIFEST_CONTRACT_VERSION) {
    throw new Error(`shyconfig must declare contract_version=${CONTRACTS_MANIFEST_CONTRACT_VERSION} for shycontracts apps.`);
  }
  if (shyconfig?.app?.product_type !== "shycontracts") {
    throw new Error("shyconfig product_type must be shycontracts for shycontracts apps.");
  }
  if (!shyconfig?.anon_layer?.black_box_required) {
    throw new Error("shyconfig must require the anonymous layer as a black box.");
  }
  const requiredFlows = new Set(shyconfig.anon_layer.required_flows ?? []);
  for (const flow of ["contract_register", "contract_activate", "contract_execute"]) {
    if (!requiredFlows.has(flow)) {
      throw new Error(`shyconfig is missing required shycontracts flow: ${flow}`);
    }
  }
  const block = getContractsBlock(shyconfig);
  if (!block) {
    throw new Error("shyconfig must declare a `contracts` (or `financing`) block for shycontracts apps.");
  }
  if (block.transfer_layer && block.transfer_layer !== "shywire") {
    throw new Error('shyconfig contracts.transfer_layer must be "shywire" when declared.');
  }
}

const RETIRED =
  "The shycontracts client is retired: contracts run as sealed programs on the community ledger. Use the server's sealedProgram adapter (adapters/server/sealedProgram) with createTenantBallot (clients/tenantBallot) on the device (docs.shyware.fyi/sdk/web/two-list).";

/** Retired. Throws; the message names the client that replaces it. */
export function createContractsClient() {
  throw Object.assign(new Error(RETIRED), { code: "contracts_client_retired" });
}

/** Retired. Checks the manifest, then throws like createContractsClient. */
export function initializeFromShyConfig(shyconfig) {
  assertContractsManifest(shyconfig);
  return createContractsClient();
}
