"use strict";

// diditSession.cjs -- the consumer server's one Didit call, as Thumbprint
// makes it: create a verification session whose vendor_data names the
// account and carries the device's enrollment commitment
// (clients/enrollment createEnrollmentCommitment). The enclave later enrolls
// the device only against the commitment's preimage, which only the device
// holds, so this server -- which sees just the hash -- can't enroll anyone.
//
// The account id is namespaced by tenant ("<tenant>:<uid>") so accounts from
// different consumers never collide at the enclave.

const HEX32 = /^[0-9a-f]{64}$/;
const UID = /^[A-Za-z0-9:._-]{1,128}$/;

async function createDiditSession({ apiKey, workflowId, callbackUrl, userId, deviceCommitment, platform = "web", metadata, fetchImpl = globalThis.fetch }) {
  if (!apiKey || !workflowId) throw new Error("Didit apiKey and workflowId are required");
  if (!/^https:\/\//.test(callbackUrl || "")) throw new Error("callbackUrl must be https (Didit only redirects to https)");
  if (!UID.test(userId || "")) throw new Error("userId is invalid");
  if (!HEX32.test(deviceCommitment || "")) throw new Error("deviceCommitment (64 lowercase hex) is required");
  const res = await fetchImpl("https://verification.didit.me/v3/session/", {
    method: "POST",
    headers: { "x-api-key": apiKey, "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify({
      workflow_id: workflowId,
      callback: callbackUrl,
      // Server fields last: client metadata never overrides the account.
      vendor_data: JSON.stringify({ ...(metadata && typeof metadata === "object" ? metadata : {}), userId, platform, device_commitment: deviceCommitment }),
    }),
    signal: AbortSignal.timeout(15000),
  });
  if (!res.ok) throw new Error(`Didit session creation failed (HTTP ${res.status})`);
  const data = await res.json();
  const sessionId = data.session_id, url = data.url || data.session_url;
  if (typeof sessionId !== "string" || !/^https:\/\//.test(url || "")) throw new Error("Invalid Didit session response");
  return { sessionId, url };
}

/**
 * POST <path> {deviceCommitment, platform?} -> {sessionId, url, userId}
 * getUid(req): the signed-in account's id (after the consumer's auth middleware).
 */
function mountDiditSessionRoute(app, { tenant, path = "/api/identity/didit-session", middleware = [], getUid, apiKey, workflowId, callbackUrl, fetchImpl }) {
  if (!/^[a-z0-9][a-z0-9_-]{0,62}$/.test(tenant || "")) throw new Error("mountDiditSessionRoute: tenant is required");
  if (typeof getUid !== "function") throw new Error("mountDiditSessionRoute: getUid(req) is required");
  app.post(path, ...middleware, async (req, res) => {
    const uid = getUid(req);
    if (!uid) return res.status(401).json({ error: "Authorization required" });
    const userId = `${tenant}:${uid}`;
    try {
      const { sessionId, url } = await createDiditSession({ apiKey, workflowId, callbackUrl, userId,
        deviceCommitment: req.body?.deviceCommitment, platform: req.body?.platform === "ios" || req.body?.platform === "android" ? req.body.platform : "web", fetchImpl });
      res.json({ sessionId, url, userId });
    } catch (e) {
      res.status(/required|invalid/i.test(e.message) ? 400 : 502).json({ error: e.message });
    }
  });
}

module.exports = { createDiditSession, mountDiditSessionRoute };
