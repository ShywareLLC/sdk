'use strict';
// Owner tags from the enclave (POST /owner/tag): an opaque tag for "this
// signed-in account owns this", for a consumer's server to put wherever its
// provider keeps metadata and to compare on later requests. The server keeps
// no key and no account-to-thing table: only the enclave computes a tag, and
// only for an account presenting its own ID token (auth.oidc).
//
//   const tags = createOwnerTags({ gateBase, ledger: "community", tenant, purpose: "media" });
//   const tag = await tags.tagFor(idToken);   // 64 hex
//   tags.matches(tag, stored)                 // constant-time compare
const crypto = require('node:crypto');

function createOwnerTags({ gateBase, ledger, tenant, purpose, fetchImpl = globalThis.fetch, timeoutMs = 10000 } = {}) {
  if (!gateBase || !ledger || !tenant || !/^[a-z0-9][a-z0-9._-]{0,63}$/.test(purpose || '')) throw new Error('createOwnerTags: gateBase, ledger, tenant and purpose are required');
  const url = gateBase.replace(/\/$/, '') + '/owner/tag';
  return {
    async tagFor(idToken) {
      if (typeof idToken !== 'string' || !idToken) throw Object.assign(new Error('An ID token is required'), { status: 401 });
      const res = await fetchImpl(url, { method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ ledger, tenant, purpose, id_token: idToken }), signal: AbortSignal.timeout(timeoutMs) });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !/^[0-9a-f]{64}$/.test(body.tag || '')) throw Object.assign(new Error(body.error || `HTTP ${res.status}`), { status: res.status === 403 ? 401 : 503 });
      return body.tag;
    },
    matches(tag, stored) {
      return typeof tag === 'string' && typeof stored === 'string' && tag.length === stored.length && crypto.timingSafeEqual(Buffer.from(tag), Buffer.from(stored));
    },
  };
}

module.exports = { createOwnerTags };
