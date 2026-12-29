// The ledger API's /v1/<tenant>/dispatch for a fake ledger: unpads the
// dispatch, runs the core's /submit on its body (a dummy is discarded) and
// answers a padded frame {status, body}, as shyware-api does.
import { DISPATCH_BYTES } from "../adapters/ledger/coverTraffic.js";

export function withDispatch(fetchImpl, tenant, core) {
  return async (url, init = {}) => {
    const u = new URL(url);
    if (u.pathname !== `/v1/${tenant}/dispatch`) return fetchImpl(url, init);
    const d = JSON.parse(Buffer.from(init.body).toString("utf8"));
    let status = 202, body = {};
    if (d.kind !== "dummy") {
      const r = await fetchImpl(`${u.origin}/v1/${tenant}/${core}/submit`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(d.body) });
      status = r.status; body = await r.json();
    }
    const json = JSON.stringify({ status, body });
    const bytes = Buffer.concat([Buffer.from(json), Buffer.alloc(DISPATCH_BYTES - Buffer.byteLength(json), " ")]);
    return { status: 200, ok: true, arrayBuffer: async () => bytes, json: async () => JSON.parse(json) };
  };
}
