import test from "node:test";
import assert from "node:assert/strict";

import { browserMayKeepReceipt, resolveEffectivePosture, BROWSER_PRESENCE_TTL_MS } from "../clients/embodiments/votingClient.js";

const manifest = (posture = "recoverable") => ({
  deployment: {
    default_posture: posture,
    runtime_fallbacks: { write_only_on_hostile_network: true, write_only_on_untrusted_device_attestation: true },
  },
});
const now = 1_800_000_000_000;
const clear = { locationKnown: true, inRestrictedRegion: false, assessedAt: now - 1000 };

test("a fresh, clear browser location verdict keeps the receipt", () => {
  const posture = resolveEffectivePosture(manifest(), {});
  assert.equal(posture.writeOnly, true);
  assert.equal(browserMayKeepReceipt(posture, clear, now), true);
});

test("no verdict, a stale one, an unknown or restricted location: write-only", () => {
  const posture = resolveEffectivePosture(manifest(), {});
  assert.equal(browserMayKeepReceipt(posture, null, now), false);
  assert.equal(browserMayKeepReceipt(posture, { ...clear, assessedAt: now - BROWSER_PRESENCE_TTL_MS - 1 }, now), false);
  assert.equal(browserMayKeepReceipt(posture, { ...clear, assessedAt: now + 60_000 }, now), false);
  assert.equal(browserMayKeepReceipt(posture, { ...clear, locationKnown: false }, now), false);
  assert.equal(browserMayKeepReceipt(posture, { ...clear, inRestrictedRegion: true }, now), false);
  assert.equal(browserMayKeepReceipt(posture, { locationKnown: true, assessedAt: now }, now), false);
});

test("a hostile network, an operator's write-only country or a coercion-resistant default still win", () => {
  assert.equal(browserMayKeepReceipt(resolveEffectivePosture(manifest(), { network: { hostile: true } }), clear, now), false);
  assert.equal(browserMayKeepReceipt(resolveEffectivePosture(manifest(), { serverPosture: "write_only" }), clear, now), false);
  assert.equal(browserMayKeepReceipt(resolveEffectivePosture(manifest("coercion_resistant"), {}), clear, now), false);
});
