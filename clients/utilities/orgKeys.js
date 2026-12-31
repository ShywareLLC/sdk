// orgKeys.js -- an org's recipient key on a member's device (adapters/server/orgKeys.cjs).
//
// The org key D (32 bytes) is made here, on a member's device, and reaches
// every other member only as a wrap sealed to that member's personal ML-KEM key
// and signed by the org key itself. The member's personal key is
// recipientKeys(memberKeyHex), where memberKeyHex is the member's own owner key
// (the account's split key, with its passkey factor where the app has one):
// nothing is stored, the platform holds no key that opens a wrap.
//
//   const org = createOrgKeys({ base: "/api/orgs", headers })
//   const k = await org.open(orgId, memberKeyHex)   // registers, sets up, rekeys and wraps for waiting members as needed
//   k.current  -> {version, address, keys}          keys = recipientKeys(D): grantees open grants with it
//   k.versions -> Map(version -> keys)              older versions still open older items
//   await org.address(orgId)                         public: {version, address, kem_pub} to grant to
//
// Wire format (shared byte for byte with sdk-android and sdk-ios):
//   wrap = base64(JSON(sealMail(member kem_pub, "<scope>/org-key/<version>", {text: D hex})))
//   sig  = ML-DSA-65 by recipientKeys(D).owner over wrapMessage(scope, version, member address, wrap)

import { sha256, sha256Hex, toBase64, fromBase64 } from "./encoding.js";
import { sealMail, openMail } from "./mailClient.js";
import { recipientKeys } from "./sealedVaultClient.js";

const encoder = new TextEncoder();
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

export const orgScope = (tenant, orgId) => `${tenant}/orgs/${orgId}`;
export const wrapScope = (scope, version) => `${scope}/org-key/${version}`;
export const versionMessage = (scope, version, kemPub, ownerPub, ts) => sha256(`shyware-org-key-version-v1\0${scope}\0${version}\0${kemPub}\0${ownerPub}\0${ts}`);
export const wrapMessage = async (scope, version, memberAddress, wrap) =>
  sha256(`shyware-org-key-wrap-v1\0${scope}\0${version}\0${memberAddress}\0${await sha256Hex(encoder.encode(wrap))}`);
export const memberKeyMessage = (scope, memberId, kemPub, ownerPub, ts) => sha256(`shyware-org-member-key-v1\0${scope}\0${memberId}\0${kemPub}\0${ownerPub}\0${ts}`);

/** The org's directory keys for one version's seed. */
export const orgKeysFromSeed = (seedHex) => recipientKeys(seedHex);

/** D wrapped for one member, signed by the version's owner key. */
export async function wrapFor(orgKeys, scope, version, seedHex, member) {
  const wrap = toBase64(encoder.encode(JSON.stringify(await sealMail(member.kem_pub, wrapScope(scope, version), { text: seedHex }))));
  return { member_id: member.member_id, wrap, sig: toBase64(await orgKeys.owner.sign(await wrapMessage(scope, version, member.address, wrap))) };
}
/** A member opens its wrap with its personal keys: D hex. */
export async function openWrap(memberKeys, scope, version, wrap) {
  let payload = null;
  try { payload = JSON.parse(new TextDecoder().decode(fromBase64(wrap))); } catch { /* not a wrap */ }
  const m = payload && (await openMail(memberKeys, wrapScope(scope, version), payload));
  if (!m || !/^[0-9a-f]{64}$/.test(m.text)) throw Object.assign(new Error("This wrap was not sealed to this member's key"), { code: "not_openable" });
  return m.text;
}

export function createOrgKeys({ base = "/api/orgs", headers = async () => ({}), fetchImpl = globalThis.fetch } = {}) {
  const call = async (method, path, body) => {
    const res = await fetchImpl(`${base}${path}`, { method, headers: { ...(body ? { "Content-Type": "application/json" } : {}), ...(await headers()) },
      ...(body ? { body: JSON.stringify(body) } : {}) });
    const out = await res.json().catch(() => ({}));
    if (!res.ok) throw Object.assign(new Error(out.error || `HTTP ${res.status}`), { status: res.status, code: out.code });
    return out;
  };
  const now = () => Math.floor(Date.now() / 1000);

  async function newVersion(orgId, scope, version, holders) {
    const seed = hex(crypto.getRandomValues(new Uint8Array(32)));
    const keys = await orgKeysFromSeed(seed);
    const ts = now();
    const wraps = [];
    for (const m of holders) wraps.push(await wrapFor(keys, scope, version, seed, m));
    await call("POST", `/${orgId}/keys`, { version, kem_pub: keys.kemPubHex, owner_pub: keys.ownerPubHex, timestamp: ts,
      signature: toBase64(await keys.owner.sign(await versionMessage(scope, version, keys.kemPubHex, keys.ownerPubHex, ts))), wraps });
    return { seed, keys };
  }

  return {
    async address(orgId) { return call("GET", `/${orgId}/address`); },
    /**
     * Opens the org's keys for this member. Registers the member's personal key,
     * makes the first version (or a rekey) when this member may, and wraps the
     * current version for members still waiting. Returns {current, versions, holds, state}.
     */
    async open(orgId, memberKeyHex, { manage = true } = {}) {
      const me = await recipientKeys(memberKeyHex);
      let s = await call("GET", `/${orgId}/keys`);
      if (s.your_address !== me.address) {
        const ts = now();
        await call("POST", `/${orgId}/member-key`, { kem_pub: me.kemPubHex, owner_pub: me.ownerPubHex, timestamp: ts,
          signature: toBase64(await me.owner.sign(await memberKeyMessage(s.scope, s.you, me.kemPubHex, me.ownerPubHex, ts))) });
        s = await call("GET", `/${orgId}/keys`);
      }
      const versions = new Map();
      const seeds = new Map();
      for (const w of s.wraps) {
        try { const seed = await openWrap(me, s.scope, w.version, w.wrap); seeds.set(w.version, seed); versions.set(w.version, await orgKeysFromSeed(seed)); } catch { /* sealed to an older personal key */ }
      }
      const cur = s.versions[s.versions.length - 1] || null;
      const self = { member_id: s.you, kem_pub: me.kemPubHex, address: me.address };
      if (manage && s.can_manage && s.holds && (!cur || s.rekey_due)) {
        const version = cur ? cur.version + 1 : 1;
        // Every member who holds the key now and has a personal key (this member among them).
        const holders = [self, ...(s.holders_with_keys || []).filter((m) => m.member_id !== s.you)];
        const made = await newVersion(orgId, s.scope, version, holders);
        seeds.set(version, made.seed);
        versions.set(version, made.keys);
        s = await call("GET", `/${orgId}/keys`);
      } else if (cur && seeds.has(cur.version) && s.waiting.length) {
        const keys = versions.get(cur.version);
        const wraps = [];
        for (const m of s.waiting) wraps.push(await wrapFor(keys, s.scope, cur.version, seeds.get(cur.version), m));
        await call("POST", `/${orgId}/keys/wraps`, { version: cur.version, wraps });
        s = await call("GET", `/${orgId}/keys`);
      }
      const last = s.versions[s.versions.length - 1] || null;
      const current = last && versions.has(last.version) ? { version: last.version, address: last.address, keys: versions.get(last.version) } : null;
      return { current, versions, holds: s.holds, state: s };
    },
  };
}
