// shycam.js -- video integrity on the shycam core (ShywareLLC/core
// domain/state/shycam): a stream or upload is a chain of records on the
// ledger, each holding one batch of segment hashes as a Merkle root. The
// video stays with whoever hosts it; anyone holding it can check it against
// the ledger (verifyRecords, verifySegments).
//
// Where a channel's hashes come from is fixed when the channel opens:
//   creator  -- the creator's device hashes its original segments before
//               upload. registerStream makes a fresh ML-DSA-65 stream key,
//               has the enclave enroll it for this one stream (an identity
//               hash over a fresh stream nonce, so a creator's streams are not
//               linkable to each other) and queues the registration for the
//               admission gate. The stream key then signs every record.
//   provider -- a named service hashes what it delivers (a streaming provider
//               such as Mux, a warehouse camera's signer); its key, named in
//               the channel, signs (adapters/server/tenantCam.cjs).
//
// Records go straight to the chain (protocol shycam, type 3), never through
// the gate. Keep the stream key's seed for as long as the stream runs; drop
// it when the stream ends.

import { buildEnvelope, createTwoListClient, deviceKeyFromSeed } from "./twoListClient.js";
import { preferredConfig, sealedFetch } from "./ohttp.js";

export const SOURCES = Object.freeze(["creator", "provider"]);
export const KINDS = Object.freeze(["live", "upload"]);
export const MAX_BATCH = 4096;

const encoder = new TextEncoder();
const HEX32 = /^[0-9a-f]{64}$/;
const CHANNEL = /^[a-z0-9][a-z0-9._-]{0,63}$/;

const subtle = () => {
  const c = globalThis.crypto;
  if (!c?.subtle) throw new Error("WebCrypto is required");
  return c.subtle;
};
const toHex = (bytes) => Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, "0")).join("");
const fromHex = (hex) => Uint8Array.from(String(hex).match(/../g) || [], (h) => parseInt(h, 16));
const toBase64 = (bytes) => {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s);
};
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let i = 0;
  for (const p of parts) { out.set(p, i); i += p.length; }
  return out;
};
const sha256 = async (bytes) => new Uint8Array(await subtle().digest("SHA-256", bytes));

/** SHA-256 of one segment's bytes (hex): what a batch's root is built from. */
export async function segmentHash(bytes) {
  return toHex(await sha256(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)));
}

/**
 * The Merkle root of a batch's segment hashes (hex, in order), as the core's
 * SegmentRoot: domain-separated leaves and nodes, split at the largest power
 * of two below n (an odd node carried up).
 */
export async function segmentRoot(hashesHex) {
  if (!Array.isArray(hashesHex) || !hashesHex.length) throw new Error("a batch has at least one segment");
  if (hashesHex.some((h) => !HEX32.test(h))) throw new Error("segment hashes are 32 bytes of lowercase hex");
  const leaf = encoder.encode("shycam-leaf-v1\0"), node = encoder.encode("shycam-node-v1\0");
  async function root(list) {
    if (list.length === 1) return sha256(concat(leaf, fromHex(list[0])));
    let k = 1;
    while (k * 2 < list.length) k *= 2;
    return sha256(concat(node, await root(list.slice(0, k)), await root(list.slice(k))));
  }
  return toHex(await root(hashesHex));
}

/**
 * A record's hash (the next record's prev), as the core's RecordHash: the
 * record's JSON in the core's field order, without when it was recorded.
 */
export async function recordHash(r) {
  const json = JSON.stringify({
    channel_id: r.channel_id, stream_id: r.stream_id, seq: r.seq, ...(r.prev ? { prev: r.prev } : {}),
    root: r.root, first: r.first, count: r.count, start_ms: r.start_ms, end_ms: r.end_ms, ...(r.final ? { final: true } : {}),
    recorded_at: 0, hash: "",
  });
  return toHex(await sha256(concat(encoder.encode("shycam-record-v1\0"), encoder.encode(json))));
}

/** What a stream's key (or the provider) signs for a record, bound to the chain and the tenant. */
export async function appendMessage(chainId, tenant, dataJSON) {
  const digest = toHex(await sha256(encoder.encode(JSON.stringify(JSON.parse(dataJSON)))));
  return encoder.encode(`shycam-append-v1:${chainId}:${tenant}:${digest}`);
}

/**
 * Builds and signs records for one stream, keeping its chain (seq, prev,
 * first segment) as it goes. key: {publicKeyHex, sign(bytes)} (the stream's
 * key, or a provider's). source "creator" puts the key in the first record;
 * "provider" names the stream's kind there. head: the stream's head from the
 * ledger (/stream) to resume a stream already started.
 */
export function createRecordSigner({ chainId, tenant, channelId, streamId, key, source = "creator", kind = "live", head } = {}) {
  if (!chainId || !/^[a-z0-9][a-z0-9_-]{0,62}$/.test(tenant || "") || !CHANNEL.test(channelId || "") || !HEX32.test(streamId || "")) {
    throw new Error("createRecordSigner: chainId, tenant, channelId and streamId are required");
  }
  if (!SOURCES.includes(source) || !KINDS.includes(kind) || typeof key?.sign !== "function") throw new Error("createRecordSigner: a key, a source and a kind are required");
  let seq = head?.records ?? 0, prev = head?.head || "", first = head?.segments ?? 0, lastEnd = head?.end_ms ?? 0, ended = Boolean(head?.final);
  return {
    get seq() { return seq; },
    get head() { return prev; },
    /**
     * The next record's tx ({type: 3, signature, data}) for a batch:
     * segmentHashes (hex, in order), startMs and endMs (unix ms), final on the
     * stream's last (an upload's only) record.
     */
    async next({ segmentHashes, startMs, endMs, final = false }) {
      if (ended) throw new Error("the stream has ended");
      if (!Array.isArray(segmentHashes) || !segmentHashes.length || segmentHashes.length > MAX_BATCH) throw new Error(`a record covers 1 to ${MAX_BATCH} segments`);
      if (!Number.isSafeInteger(startMs) || !Number.isSafeInteger(endMs) || endMs < startMs || (seq > 0 && startMs < lastEnd)) throw new Error("a record starts no earlier than the last ended, and ends no earlier than it starts");
      if (kind === "upload" && !final) throw new Error("an upload is one final record");
      const root = await segmentRoot(segmentHashes);
      const data = { channel_id: channelId, stream_id: streamId, seq, ...(prev ? { prev } : {}), root, count: segmentHashes.length,
        start_ms: startMs, end_ms: endMs, ...(final ? { final: true } : {}),
        ...(seq === 0 && source === "provider" ? { kind } : {}), ...(seq === 0 && source === "creator" ? { key: key.publicKeyHex } : {}) };
      const dataJSON = JSON.stringify(data);
      const signature = toBase64(await key.sign(await appendMessage(chainId, tenant, dataJSON)));
      const hash = await recordHash({ ...data, first });
      seq += 1; prev = hash; first += segmentHashes.length; lastEnd = endMs; ended = final;
      return { tx: { type: 3, signature, data }, hash };
    },
  };
}

/**
 * Checks a stream's records from the ledger (/segments, in order from seq 0
 * or from a trusted earlier record): every hash is the record's, each prev the
 * one before, seq and first run on. Returns {ok, records, segments, endMs,
 * final, gaps}; gaps lists [endMs, nextStartMs] where a live stream went quiet
 * longer than gapMs.
 */
export async function verifyRecords(records, { gapMs = 30_000, after } = {}) {
  if (!Array.isArray(records) || !records.length) return { ok: false, reason: "no records" };
  let prev = after?.hash || "", seq = after ? after.seq + 1 : records[0].seq, first = after ? after.first + after.count : records[0].first, endMs = after?.end_ms ?? null;
  if (!after && seq !== 0) return { ok: false, reason: "records must start at seq 0 or follow a trusted record" };
  const gaps = [];
  for (const r of records) {
    if (r.seq !== seq || (r.prev || "") !== prev || r.first !== first) return { ok: false, reason: `the chain breaks at seq ${r.seq}` };
    if (await recordHash(r) !== r.hash) return { ok: false, reason: `record ${r.seq}'s hash is not its own` };
    if (endMs !== null && r.start_ms - endMs > gapMs) gaps.push([endMs, r.start_ms]);
    prev = r.hash; seq += 1; first += r.count; endMs = r.end_ms;
  }
  const last = records[records.length - 1];
  return { ok: true, records: records.length, segments: first, endMs, final: Boolean(last.final), gaps };
}

/**
 * Checks video against the ledger: segmentHashes (hex) for segments starting
 * at index `from` of the stream. Each record the hashes fully cover must have
 * the same root. Returns {ok, checked, mismatch?} (mismatch: the first record
 * whose root differs: a cut, a swap or an insertion in those segments).
 */
export async function verifySegments(records, segmentHashes, { from = 0 } = {}) {
  let checked = 0;
  for (const r of records) {
    const start = r.first - from, end = start + r.count;
    if (start < 0 || end > segmentHashes.length) continue;
    if (await segmentRoot(segmentHashes.slice(start, end)) !== r.root) return { ok: false, checked, mismatch: r.seq };
    checked += 1;
  }
  return { ok: checked > 0, checked };
}

/**
 * The device's side of a creator channel, through the consumer's server
 * (twoListRoutes.cjs with core "cam"): register a stream, append its records,
 * read the ledger. enroll({scope, devicePubHex, streamNonce}) returns the
 * enclave's enrollment for one stream: attestScope (Didit) or
 * enrollWithAccount (sign-in) with that nonce.
 *
 * streamKey({channelId, streamNonce}) returns the stream key's seed (hex),
 * re-derived by the enclave from the sign-in (enclaveStreamKeys): no key is
 * made or kept on the device. Keep only the stream's nonce until its records
 * are written; any signed-in device re-derives the key from it.
 */
export function createCamClient({ tenant, chainId, base = "/api/cam", enroll, streamKey, fetchImpl = globalThis.fetch } = {}) {
  if (!/^[a-z0-9][a-z0-9_-]{0,62}$/.test(tenant || "") || !chainId) throw new Error("createCamClient: tenant and chainId are required");
  const root = base.replace(/\/$/, "");
  const ledger = createTwoListClient({ base: root, fetchImpl });
  async function call(path, init = {}) {
    const res = await fetchImpl(root + path, { ...init, headers: init.body ? { "Content-Type": "application/json" } : {} });
    const body = await res.json().catch(() => ({}));
    if (!res.ok || body.ok === false) throw Object.assign(new Error(body.error || `HTTP ${res.status}`), { status: res.status });
    return body;
  }
  const q = (path) => call(path); // the core's own JSON

  return {
    channel: (channelId) => q(`/channel/${encodeURIComponent(channelId)}`),
    stream: (channelId, streamId) => q(`/stream/${encodeURIComponent(channelId)}/${streamId}`),
    /** At most 500 records from seq `from`. */
    records: (channelId, streamId, from = 0) => q(`/segments/${encodeURIComponent(channelId)}/${streamId}/${from}`),

    /**
     * Registers a new stream in a creator channel: its key re-derived by the
     * enclave for this stream alone, enrolled, queued for the gate. Returns
     * {streamId, streamNonce, kind}: keep streamNonce until the records are written.
     */
    async register({ channelId, kind = "live" }) {
      if (!CHANNEL.test(channelId || "") || !KINDS.includes(kind)) throw new Error("register: a channel id and a kind are required");
      if (typeof enroll !== "function" || typeof streamKey !== "function") throw new Error("createCamClient: enroll and streamKey are required to register streams");
      const streamNonce = toHex(globalThis.crypto.getRandomValues(new Uint8Array(32)));
      const device = await deviceKeyFromSeed(await streamKey({ channelId, streamNonce }));
      const scope = { tenant, core: "cam", scopingId: channelId };
      const enrollment = await enroll({ scope: `${tenant}/cam/${channelId}`, devicePubHex: device.devicePubHex, streamNonce });
      const payload = { stream_key: toHex(await sha256(fromHex(device.devicePubHex))), kind };
      const { envelope, submissionId } = await buildEnvelope({ op: "submit", scope, keypair: device.keypair, devicePubHex: device.devicePubHex,
        enrollment, beacon: await ledger.beacon(), payload });
      await ledger.submit(envelope);
      return { streamId: submissionId, streamNonce, kind };
    },

    /** A record signer for a registered stream, its key re-derived from the nonce (resumes from the ledger's head if it has one). */
    async writer({ channelId, streamId, streamNonce, kind = "live" }) {
      if (typeof streamKey !== "function") throw new Error("createCamClient: streamKey is required to write records");
      const { keypair } = await deviceKeyFromSeed(await streamKey({ channelId, streamNonce }));
      const head = await this.stream(channelId, streamId).catch(() => null);
      return createRecordSigner({ chainId, tenant, channelId, streamId, key: keypair, source: "creator", kind: head?.kind || kind, head });
    },

    /** Sends one record tx (writer().next(...).tx) to the chain. */
    append: (tx) => call("/append", { method: "POST", body: JSON.stringify(tx) }),
  };
}

/**
 * A streamKey source for createCamClient: the enclave re-derives each creator
 * stream's key seed from the sign-in (POST /cam/stream-key), sealed with
 * Oblivious HTTP so the edge sees neither the ID token nor the key.
 *   tenant, ledger ("community"), gateBase (the enclave's URL),
 *   ohttpConfigs   the enclave's pinned key configurations (hex; shyconfig
 *                  identity.attestation_service_ohttp_key_configs_hex),
 *   getIdToken     async () => the signed-in account's ID token (auth.oidc).
 */
export function enclaveStreamKeys({ tenant, ledger, gateBase, ohttpConfigs, getIdToken, fetchImpl = globalThis.fetch } = {}) {
  if (!tenant || !ledger || !gateBase || typeof getIdToken !== "function") throw new Error("enclaveStreamKeys: tenant, ledger, gateBase and getIdToken are required");
  const config = preferredConfig(ohttpConfigs || []);
  if (!config) throw new Error("enclaveStreamKeys: ohttpConfigs (the enclave's pinned key configurations) are required");
  const gateway = gateBase.replace(/\/$/, "");
  return async ({ channelId, streamNonce }) => {
    const res = await sealedFetch("/cam/stream-key", { method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ ledger, tenant, channel_id: channelId, stream_nonce: streamNonce, id_token: await getIdToken() }) },
      { gateway, fetchImpl, config, authority: new URL(gateBase).host });
    const body = await res.json().catch(() => ({}));
    if (!res.ok || !/^[0-9a-f]{64}$/.test(body.seed || "")) throw Object.assign(new Error(body.error || `HTTP ${res.status}`), { status: res.status, code: body.code });
    return body.seed;
  };
}
