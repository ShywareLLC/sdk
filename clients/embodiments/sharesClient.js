/**
 * shyshares manifest checks, and the retired shares REST client.
 *
 * The shares REST API (/organizations, /proposals, /ballots, /tallies) was
 * served only by the in-memory core binary archived on 2026-12-22; no deployed
 * server answers it. Organizations, roles, weights and weighted proposals now
 * run on the tenant flow every embodiment uses:
 *
 *   createOrgClient (clients/utilities/tenantBallot.js) for orgs, invites,
 *   members and proposals; enrollWithIdentus / enrollWithWallet with a grant
 *   for the per-poll enrollment; buildBallot + the gate for the separated
 *   release; recoverAndChangeVote after an erase.
 *
 * Server side: adapters/server/orgRoles.cjs and tenantGovernance.cjs.
 * See docs.shyware.fyi/docs/sdk/web/governance.
 */

export const SHARES_MANIFEST_CONTRACT_VERSION = "shyshares-v1";

export function assertSharesManifest(shyconfig) {
  if (shyconfig?.contract_version !== SHARES_MANIFEST_CONTRACT_VERSION) {
    throw new Error(
      `shyconfig must declare contract_version=${SHARES_MANIFEST_CONTRACT_VERSION} for shyshares apps.`
    );
  }

  if (shyconfig?.app?.product_type !== "shyshares") {
    throw new Error(
      "shyconfig product_type must be shyshares for shyshares apps."
    );
  }

  if (!shyconfig?.anon_layer?.black_box_required) {
    throw new Error(
      "shyconfig must require the anonymous layer as a black box."
    );
  }


  if (!shyconfig.governance || !shyconfig.execution) {
    throw new Error(
      "shyconfig must declare governance and execution settings for shyshares apps."
    );
  }

  if (shyconfig.governance.transfer_layer && shyconfig.governance.transfer_layer !== "shywire") {
    throw new Error(
      'shyconfig governance.transfer_layer must be "shywire" when declared. Omit it to use your own transfer rail.'
    );
  }

  const requiredFlows = new Set(shyconfig.anon_layer.required_flows ?? []);
  for (const flow of [
    "organization_read",
    "membership_snapshot_read",
    "proposal_create",
    "weighted_ballot_submit",
    "tally_read",
    "action_queue_read",
    "action_dispatch"
  ]) {
    if (!requiredFlows.has(flow)) {
      throw new Error(`shyconfig is missing required shyshares flow: ${flow}`);
    }
  }
}

const RETIRED =
  "The shyshares REST client is retired: no server serves /organizations, /proposals or /ballots. " +
  "Use createOrgClient with the tenant governance adapters (docs.shyware.fyi/docs/sdk/web/governance).";

/** Retired. Throws; see the file header for the tenant flow that replaces it. */
export function createSharesClient() {
  throw Object.assign(new Error(RETIRED), { code: "shares_client_retired" });
}

/** Retired. Checks the manifest, then throws like createSharesClient. */
export function initializeFromShyConfig(shyconfig) {
  assertSharesManifest(shyconfig);
  return createSharesClient();
}
