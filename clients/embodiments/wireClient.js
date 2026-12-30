// Sealer stub: This embodiment does not currently require PII/high-risk payload sealing.
// To enable, gate all PII/high-risk payloads with manifest.sealer and use shared sealer logic from shywareSealer.js.
/**
 * shywire manifest checks and the settlement-rail intents (issue / redeem
 * through the manifest's provider, operator only).
 *
 * The paired wire ledger client (accounts, mint, transfer, burn, balances) is
 * retired: the community chain refuses paired transfers. Holdings are notes,
 * written with createNotesClient (clients/notes) and the server's
 * notesTenant / twoListRoutes adapters.
 */

import { createIdentityResolver } from "../../protocol/identity/identityClient.js";
import { warnFoldedAuthority } from "../shywareConfig.js";

export const WIRE_MANIFEST_CONTRACT_VERSION = "shywire-v1";

const RETIRED_LEDGER =
  "The paired wire ledger client is retired: the community chain refuses paired transfers. Holdings are notes: use createNotesClient (clients/notes) with the server's notesTenant adapter (docs.shyware.fyi/sdk/web/two-list). Settlement intents stay on this client.";

function retiredLedger() {
  throw Object.assign(new Error(RETIRED_LEDGER), { code: "wire_ledger_retired" });
}

function requiredWebCrypto() {
  if (!globalThis.crypto?.subtle) {
    throw new Error("Web Crypto API is required by the shywire client.");
  }
  return globalThis.crypto;
}

function normalizeBase(base) {
  if (base == null || base === "") return "";
  return String(base).endsWith("/") ? String(base).slice(0, -1) : String(base);
}

function joinBaseAndPath(base, path) {
  return `${normalizeBase(base)}${path}`;
}

function randomHex(bytes = 32) {
  const arr = requiredWebCrypto().getRandomValues(new Uint8Array(bytes));
  return Array.from(arr)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function sha256hex(value) {
  const payload = typeof value === "string" ? value : JSON.stringify(value);
  const bytes = new TextEncoder().encode(payload);
  const digest = await requiredWebCrypto().subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function assertOperatorMode(operatorMode, action) {
  if (!operatorMode) {
    throw new Error(`${action} requires operator authority.`);
  }
}

function buildProviderProfile(manifest) {
  const wire = manifest?.wire ?? {};
  const providerConfig = wire.provider_config ?? {};
  return {
    provider: wire.provider ?? null,
    mode: providerConfig.mode ?? "sandbox",
    intentPath: providerConfig.intent_path ?? null,
    settlementAsset:
      providerConfig.settlement_asset ?? wire.backing_asset ?? null,
    supportedRails: providerConfig.supported_rails ?? ["blockchain"],
    requiresOperatorReview: providerConfig.requires_operator_review ?? true,
    supportedNetworks: wire.supported_networks ?? [],
    backingAsset: wire.backing_asset ?? null,
    issuerName: wire.issuer_name ?? null
  };
}

function assertSupportedNetwork(profile, network, action) {
  if (!network) return;
  if (!profile.supportedNetworks.includes(network)) {
    throw new Error(
      `${action} is not available on unsupported network: ${network}`
    );
  }
}

function assertSupportedRail(profile, rail, action) {
  if (!profile.supportedRails.includes(rail)) {
    throw new Error(
      `${action} is not available on unsupported payout rail: ${rail}`
    );
  }
}

export function assertWireManifest(shyconfig) {
  if (shyconfig?.contract_version !== WIRE_MANIFEST_CONTRACT_VERSION) {
    throw new Error(
      `shyconfig must declare contract_version=${WIRE_MANIFEST_CONTRACT_VERSION} for shywire apps.`
    );
  }

  if (shyconfig?.app?.product_type !== "shywire") {
    throw new Error("shyconfig product_type must be shywire for shywire apps.");
  }

  if (!shyconfig?.anon_layer?.black_box_required) {
    throw new Error(
      "shyconfig must require the anonymous layer as a black box."
    );
  }

  const requiredFlows = new Set(shyconfig.anon_layer.required_flows ?? []);
  for (const flow of ["wire_issue", "wire_transfer", "wire_redeem"]) {
    if (!requiredFlows.has(flow)) {
      throw new Error(`shyconfig is missing required shywire flow: ${flow}`);
    }
  }


  if (!shyconfig.wire) {
    throw new Error("shyconfig must declare wire settings for shywire apps.");
  }
}

export function createWireClient({
  defaultBase = "/api",
  defaultSubmitBase = null,
  storageKey = "shyware_wire_api_base",
  fetchImpl = globalThis.fetch?.bind(globalThis),
  getAuthHeaders = null,
  manifest = null,
  operatorMode = false
} = {}) {
  if (!fetchImpl) {
    throw new Error("fetch is required by the shywire client.");
  }

  const identityResolver = createIdentityResolver(manifest);
  const providerProfile = buildProviderProfile(manifest);

  function getBase() {
    if (typeof localStorage === "undefined") return defaultBase;
    return localStorage.getItem(storageKey) || defaultBase;
  }

  function setBase(url) {
    if (typeof localStorage === "undefined") return;
    if (!url) {
      localStorage.removeItem(storageKey);
      return;
    }
    localStorage.setItem(storageKey, url);
  }

  function getSubmitBase() {
    return defaultSubmitBase == null ? getBase() : defaultSubmitBase;
  }

  async function resolveHeaders(extraHeaders = {}) {
    if (!getAuthHeaders) return extraHeaders;
    const authHeaders = await getAuthHeaders();
    return {
      ...authHeaders,
      ...extraHeaders
    };
  }

  async function post(path, body) {
    let res;
    try {
      res = await fetchImpl(joinBaseAndPath(getSubmitBase(), path), {
        method: "POST",
        headers: await resolveHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(body)
      });
    } catch {
      throw new Error(
        "API not reachable - check Settings or your network connection."
      );
    }
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.error ?? `HTTP ${res.status}`);
    }
    return res.json();
  }

  return {
    initialize() {
      return {
        contractVersion: manifest?.contract_version ?? null,
        appId: manifest?.app?.id ?? null,
        chainId: manifest?.app?.chain_id ?? null,
        apiBase: getBase(),
        submitBase: getSubmitBase(),
        identity: manifest?.identity ?? null,
        identityProfile: identityResolver.profile,
        signing: manifest?.signing ?? null,
        deployment: manifest?.deployment ?? null,
        wire: manifest?.wire ?? null,
        providerProfile,
        operatorAuthority: {
          operatorMode,
          operatorMintBurn: manifest?.wire?.operator_mint_burn ?? false
        },
        requiredFlows: manifest?.anon_layer?.required_flows ?? []
      };
    },
    getBase,
    setBase,
    getSubmitBase,
    getManifest: () => manifest,
    isOperatorMode: () => operatorMode,
    getProviderProfile: () => providerProfile,
    listSupportedNetworks: () => providerProfile.supportedNetworks.slice(),
    listSupportedRails: () => providerProfile.supportedRails.slice(),
    // The paired wire ledger transactions are retired (the community chain refuses them):
    // holdings are notes, written through createNotesClient (clients/notes).
    getAsset: retiredLedger,
    getSupply: retiredLedger,
    getBalance: retiredLedger,
    registerAsset: retiredLedger,
    registerAccount: retiredLedger,
    issueWire: retiredLedger,
    wireSubmission: retiredLedger,
    redeemWire: retiredLedger,
    async buildIssueIntent({
      amount,
      destinationNetwork,
      destinationAddress,
      externalReference = ""
    }) {
      assertOperatorMode(operatorMode, "buildIssueIntent");
      assertSupportedNetwork(
        providerProfile,
        destinationNetwork,
        "Issue intent"
      );
      const payload = {
        kind: "issue",
        intent_id: await sha256hex(
          JSON.stringify({
            amount: Number(amount),
            destinationNetwork,
            destinationAddress,
            externalReference,
            nonce: randomHex(16)
          })
        ),
        provider: providerProfile.provider,
        provider_mode: providerProfile.mode,
        backing_asset: providerProfile.backingAsset,
        settlement_asset: providerProfile.settlementAsset,
        issuer_name: providerProfile.issuerName,
        supported_rails: providerProfile.supportedRails,
        requires_operator_review: providerProfile.requiresOperatorReview,
        amount: Number(amount),
        destination_network: destinationNetwork,
        destination_address: destinationAddress,
        external_reference: externalReference
      };
      return payload;
    },
    submitIssueIntent: (payload) => {
      if (!providerProfile.intentPath) {
        throw new Error(
          "shyconfig does not declare a wire provider intent path."
        );
      }
      return post(`${providerProfile.intentPath}/issue-intents`, payload);
    },
    async createIssueIntent(args, { dispatch = false } = {}) {
      const payload = await this.buildIssueIntent(args);
      const body = dispatch ? { ...payload, dispatch: true } : payload;
      if (!providerProfile.intentPath) {
        return {
          persisted: false,
          payload: body
        };
      }
      const result = await this.submitIssueIntent(body);
      return {
        persisted: true,
        payload: body,
        result
      };
    },
    async buildRedeemIntent({
      amount,
      accountCommitment,
      payoutRail = "blockchain",
      payoutNetwork = null,
      payoutDestination,
      externalReference = ""
    }) {
      assertOperatorMode(operatorMode, "buildRedeemIntent");
      assertSupportedRail(providerProfile, payoutRail, "Redeem intent");
      if (payoutRail === "blockchain") {
        assertSupportedNetwork(providerProfile, payoutNetwork, "Redeem intent");
      }
      return {
        kind: "redeem",
        intent_id: await sha256hex(
          JSON.stringify({
            amount: Number(amount),
            accountCommitment,
            payoutRail,
            payoutNetwork,
            payoutDestination,
            externalReference,
            nonce: randomHex(16)
          })
        ),
        provider: providerProfile.provider,
        provider_mode: providerProfile.mode,
        backing_asset: providerProfile.backingAsset,
        settlement_asset: providerProfile.settlementAsset,
        issuer_name: providerProfile.issuerName,
        supported_rails: providerProfile.supportedRails,
        requires_operator_review: providerProfile.requiresOperatorReview,
        amount: Number(amount),
        account_commitment: accountCommitment,
        payout_rail: payoutRail,
        payout_network: payoutNetwork,
        payout_destination: payoutDestination,
        external_reference: externalReference
      };
    },
    submitRedeemIntent: (payload) => {
      if (!providerProfile.intentPath) {
        throw new Error(
          "shyconfig does not declare a wire provider intent path."
        );
      }
      return post(`${providerProfile.intentPath}/redeem-intents`, payload);
    },
    async createRedeemIntent(args, { dispatch = false } = {}) {
      const payload = await this.buildRedeemIntent(args);
      const body = dispatch ? { ...payload, dispatch: true } : payload;
      if (!providerProfile.intentPath) {
        return {
          persisted: false,
          payload: body
        };
      }
      const result = await this.submitRedeemIntent(body);
      return {
        persisted: true,
        payload: body,
        result
      };
    }
  };
}

export function initializeFromShyConfig(shyconfig, options = {}) {
  assertWireManifest(shyconfig);
  warnFoldedAuthority(shyconfig);

  if (
    shyconfig.api?.requires_auth &&
    typeof options.getAuthHeaders !== "function"
  ) {
    throw new Error(
      "shyconfig requires authenticated wire API access, but no auth header provider was supplied."
    );
  }

  return createWireClient({
    defaultBase: shyconfig.api?.base_url ?? "/api",
    defaultSubmitBase: shyconfig.api?.submit_base_url ?? null,
    storageKey:
      shyconfig.api?.storage_key ??
      options.storageKey ??
      "shyware_wire_api_base",
    fetchImpl: options.fetchImpl,
    getAuthHeaders: options.getAuthHeaders,
    manifest: shyconfig,
    operatorMode: options.operatorMode ?? false
  });
}
