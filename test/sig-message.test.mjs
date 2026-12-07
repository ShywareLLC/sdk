import { test } from "node:test";
import assert from "node:assert/strict";
import { encodeChoices, castSigMessage, updateSigMessage } from "../clients/embodiments/votingClient.js";

// Same vectors as ballotrules.TestEncodeChoicesIsUnambiguous in ShywareLLC/core.
test("choices encode exactly as the chain does", () => {
  assert.equal(encodeChoices(null), "0");
  assert.equal(encodeChoices([]), "0");
  assert.equal(encodeChoices(["yes"]), "1|3:yes");
  assert.equal(encodeChoices(["a|1:b"]), "1|5:a|1:b");
  assert.equal(encodeChoices(["a", "1:b"]), "2|1:a|3:1:b");
  assert.equal(encodeChoices(["é"]), "1|2:é");
});

test("signed messages carry the direction", () => {
  const dec = new TextDecoder();
  assert.equal(dec.decode(castSigMessage("n1", "poll", ["yes"])), "n1:poll:1|3:yes");
  assert.equal(dec.decode(updateSigMessage("n2", "poll", [])), "update:n2:poll:0");
});
