/**
 * shybrowser manifest checks, and the retired browser REST client (see RETIRED below).
 */

export const BROWSER_MANIFEST_CONTRACT_VERSION = "shybrowser-v1";

export function assertBrowserManifest(manifest) {
  if (!manifest) {
    throw new Error("shybrowser requires a manifest/config.");
  }
  if (manifest.contract_version !== BROWSER_MANIFEST_CONTRACT_VERSION) {
    throw new Error(
      `shybrowser manifest must declare contract_version=${BROWSER_MANIFEST_CONTRACT_VERSION}`
    );
  }
  if (manifest?.app?.product_type && manifest.app.product_type !== "shybrowser") {
    throw new Error(
      "shybrowser manifest must declare app.product_type=shybrowser when product_type is present."
    );
  }
  if (!manifest.sealer || manifest.sealer.mode !== "sealed_storage") {
    throw new Error("shybrowser manifest must set sealer.mode=sealed_storage");
  }
}

const RETIRED =
  "The shybrowser client is retired: a signed-in browser vault is sealed through createSealedVault (clients/sealedVault) with the server's sealedVault adapter (docs.shyware.fyi/sdk/web/two-list).";

/** Retired. Throws; the message names the client that replaces it. */
export function createBrowserClient() {
  throw Object.assign(new Error(RETIRED), { code: "browser_client_retired" });
}

/** Retired. Checks the manifest, then throws like createBrowserClient. */
export function initializeFromShyConfig(shyconfig) {
  assertBrowserManifest(shyconfig);
  return createBrowserClient();
}

export function formatBrowserError(error) {
  return error?.message || "Browser operation failed.";
}
