/**
 * shychat manifest checks, and the retired shychat REST client (see RETIRED below).
 */

// shychat-v1 is the canonical contract version for all messaging surfaces.
export const CHAT_MANIFEST_CONTRACT_VERSION = "shychat-v1";

export function assertChatManifest(shyconfig) {
  const cv = shyconfig?.contract_version;
  if (cv !== CHAT_MANIFEST_CONTRACT_VERSION) {
    throw new Error(
      `shyconfig must declare contract_version=shychat-v1 for shychat apps (got: ${cv}).`
    );
  }

  const surfaceModel =
    shyconfig?.identity?.surface_model ?? shyconfig?.messaging?.surface_model;
  if (!["mail", "chat"].includes(surfaceModel)) {
    throw new Error(
      'shyconfig identity.surface_model must be "mail" or "chat" for shychat apps.'
    );
  }

  if (shyconfig?.app?.product_type !== "shychat") {
    throw new Error("shyconfig product_type must be shychat for shychat apps.");
  }

  if (!shyconfig?.domains?.private?.console) {
    throw new Error(
      "shyconfig must declare a private console domain for shychat apps."
    );
  }

  if (!shyconfig?.messaging) {
    throw new Error(
      "shyconfig must include a messaging block for contract_version=shychat-v1."
    );
  }
}

const RETIRED =
  "The shychat REST client is retired: conversations run on the community ledger. Use createMessenger (clients/messenger) with the server's tenantChat adapter, or createMail (clients/mail) with tenantMail (docs.shyware.fyi/sdk/web/two-list).";

/** Retired. Throws; the message names the client that replaces it. */
export function createChatClient() {
  throw Object.assign(new Error(RETIRED), { code: "chat_client_retired" });
}

/** Retired. Checks the manifest, then throws like createChatClient. */
export function initializeFromShyConfig(shyconfig) {
  assertChatManifest(shyconfig);
  return createChatClient();
}

export function formatChatError(error) {
  return error?.message || "Messaging request failed.";
}
