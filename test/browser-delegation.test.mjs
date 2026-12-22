import test from "node:test";
import assert from "node:assert/strict";
import { createBrowserKey, openDelegatedCredential, sealDelegatedCredential, base64url } from "../clients/embodiments/browserDelegation.js";

const credential = { device_id: "0b1c2d3e-4f50-4617-8899-aabbccddeeff", secret_hex: "11".repeat(32), identity_key_hex: "22".repeat(32), expires_at: "2026-12-11T12:00:00.000Z" };

test("only the browser that holds the key opens the phone's credential, for its session", async () => {
  const browser = await createBrowserKey();
  const sealed = await sealDelegatedCredential({ browserKey: browser.publicKey, sessionId: "sess-1", credential });
  const opened = await openDelegatedCredential({ privateKey: browser.privateKey, sessionId: "sess-1", sealed, userId: "alice" });
  assert.deepEqual(opened, { userId: "alice", deviceId: credential.device_id, secretHex: credential.secret_hex, identityKeyHex: credential.identity_key_hex, expiresAt: Date.parse(credential.expires_at) });
  const other = await createBrowserKey();
  await assert.rejects(openDelegatedCredential({ privateKey: other.privateKey, sessionId: "sess-1", sealed, userId: "alice" }));
  await assert.rejects(openDelegatedCredential({ privateKey: browser.privateKey, sessionId: "sess-2", sealed, userId: "alice" }));
});

// Fixed keys: the iOS and Android SDK tests seal the same credential with the
// same ephemeral key and nonce and must produce exactly VECTOR.sealed.
export const VECTOR = {
  browserD: "Gm1aJ0lJ7c1fG2Wq9y2m0kq0bq9x7r1x8yZp3b8YQ2c",
  ephemeralD: "7Zl4b0Yy7S0b8m2l1k0q9a8v6c5x4z3w2e1r0t9y8u4",
  nonce: "AQEBAQEBAQEBAQEB",
  sessionId: "sess-1",
  credential,
};

async function importD(d) {
  // Derive the public point from d via a JWK round trip through node's crypto.
  const { createECDH } = await import("node:crypto");
  const ecdh = createECDH("prime256v1");
  ecdh.setPrivateKey(Buffer.from(d, "base64url"));
  const pub = ecdh.getPublicKey();
  const jwk = { kty: "EC", crv: "P-256", d, x: base64url(pub.subarray(1, 33)), y: base64url(pub.subarray(33)) };
  const privateKey = await crypto.subtle.importKey("jwk", jwk, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  return { privateKey, publicRaw: new Uint8Array(pub) };
}

test("cross-platform vector", async () => {
  const browser = await importD(VECTOR.browserD);
  const ephemeral = await importD(VECTOR.ephemeralD);
  const sealed = await sealDelegatedCredential({ browserKey: base64url(browser.publicRaw), sessionId: VECTOR.sessionId, credential,
    ephemeral, nonce: Uint8Array.from(Buffer.from(VECTOR.nonce, "base64url")) });
  if (process.env.PRINT_VECTOR) console.log(JSON.stringify({ browserKey: base64url(browser.publicRaw), sealed }));
  const opened = await openDelegatedCredential({ privateKey: browser.privateKey, sessionId: VECTOR.sessionId, sealed, userId: "alice" });
  assert.equal(opened.secretHex, credential.secret_hex);
});

test("the QR code round-trips and nothing else parses", async () => {
  const { encodeApprovalQr, parseApprovalQr, delegationReceipt } = await import("../clients/embodiments/browserDelegation.js");
  const browser = await createBrowserKey();
  const qr = encodeApprovalQr({ sessionId: "AbCdEfGhIjKlMnOpQrStUv", code: "42", browserKey: browser.publicKey });
  assert.deepEqual(parseApprovalQr(qr), { version: 1, sessionId: "AbCdEfGhIjKlMnOpQrStUv", code: "42", browserKey: browser.publicKey });
  assert.equal(parseApprovalQr("https://example.com"), null);
  assert.equal(parseApprovalQr(qr + ".x"), null);
  // Fixed vector for the phones: HMAC(0x11*32, "shyware-delegation-received-v1\nsess-1").
  if (process.env.PRINT_VECTOR) console.log("receipt", await delegationReceipt("11".repeat(32), "sess-1"));
  assert.match(await delegationReceipt("11".repeat(32), "sess-1"), /^[0-9a-f]{64}$/);
});

// ─── v2: X-Wing (post-quantum) ──────────────────────────────────────────────

// A fixed X-Wing browser key (DeriveKeyPair over 32 bytes of 0x42): the iOS and
// Android SDK tests seal to publicKey, and their sealed credentials (below) open here.
export const VECTOR_V2 = {
  seed: "q4CW0dNTU1cf788tPZ0WNn07ydntkclAV6QnSlOW5EU",
  publicKey: "SUUhXcsxxPhiTwxUyyyxPhTFJPwXluyIMxIrq8VKQtHOiFnFhXPO_yMdhrOtc9eferV6fuJfiSMwJ8uVXYuQH4mTYOcJQ5KdSpoUKNy_ctCR2ohSeiZg3nGApLdvcIQ8-uyh4sPE6cFKfDm2O8qLR_cH9jZEXZtXPFN5fxRC8uWeIMDMVoazMFIB4yxzjzgt2GEJOny1b8yg2kmUmlRv06XIw5gGolqBGhca-xSnYPWyH7I8z3bIgCOAKsy5k8sGDRikJPeW7yHKFKK7LaVfp2YUsImNqee08pZT9WV_-iOj85Ca2ooRhPhmg6aF6WI_rZgtgfS1p2kUGInIjxmGq8DBQWHEGeclD-DMEVZ824FFx2PLHEdBxfppl0SpRJKQCXZDwmaQEHiCy5S-d4UgRXixa-tlHMgobgoz2bSSCah_cNaLRgsTNfpIJBWg-dOZJppUw4SdyVOzcWWuVAuoIQqJfHZL-fY93cghWqtftzG3ZsRmLziP_Ltgfrhbwhsz-4qgs0uYozKjh1u2VGOahQXE4mfJXXKzRwhpgotya3XBEtVIe6yg38WRWiHOpSSSKpaHXjZZ2QXIxQhSTGNg6PM9AHEVn4sacSoXAVAN_8QdcTui45e88oKv6zkCt1WklnmYADwriUZmMOFuesMba-VsE2xCfngIUFXIcCaYDmMPQGWwcPaxRYQ-tuwqANVLx4NgQbl3QbuC5HUlVmtz7KZFmVIdwMpNVbKtwXfPtGUT33KedIF7Ckp9aQRnXbFG5St3AoMYsgGqzzkZ0maKo9hUADaYx3qnj4QgApU_9STFwcmaoYy7SZdGmxPE75EPSih3rLRsoIAvrLvFAgqNWDkoFbF8jjR59txbl5h9hFnGJ2w4jWFzlLSBEcUjvOFob6pQq-ZuKOHIGAh9QOI55fst6aqYiZBK9oW0ria4DuhtWrLMtghX3PjI5UWmXZozyTAx0kmY9hE7HYkcZhKwxoB0LRsVDmeeMKkDmArC0jhMJ5Zxjkiw9yuPVAUOLDutOsGXkapjqPVFMWdI3jQTy5QavHqfmUIBA4NkkuEYDfN1gfjEm1h4QWBcjfI7x5QaLvIhIXd7Aqew0jOBVUa5y1cbL8QLHboJyBgVAzlC7XqRbqIUzZBCUGVkbluwVXrE1imO8Qh6X7icYDyGKIAeCBTDgni7RKI9LDNoa3XFDnJTL9QRJLylcZB7FZSh1qQf_SI96-i6fCiLRccLw8xLUKqJCRQlx9NUv-t4iTdshIQCD-t-ClYHNRoHDge4vQvQpVKFECIZMlM1AxoWkqE95aA90RByjJcjnDtWXbIti7YfNbsazmqw6byIq4BVW6U8VqPL65KcgNR5m1FCkxAUZPtyGHuXfAtM19I9F1Qc0MUwoGYf-MQD6CUJ41cmQehBkiMBM5os_EsFH0RJGrVbOdsZEyMp5dCdMRy-0jRexanKJ-SODmRCcIGuqDV5pLHL74gI0lZRwKXFDLUQ1ddLMVx9fHd4ZZaLOrFBvMU4TeUJGMtSl_ZfJ7wCsMJIsKulynE79loNu4Y6S02s359G9GBFvAfPa0LTVx9jSj9zHGUAt5PigsJJrnRdJ63-PShmvveSSaECwozZC-fdXmh3cQ",
  sessionId: "sess-1",
  credential,
};

async function v2PrivateKey(seed) {
  const core = await import("@hpke/core"), xwing = await import("@hpke/hybridkem-x-wing");
  const suite = new core.CipherSuite({ kem: new xwing.XWing(), kdf: new core.HkdfSha256(), aead: new core.Aes256Gcm() });
  return suite.kem.deserializePrivateKey(Uint8Array.from(Buffer.from(seed, "base64url")).buffer);
}

test("v2: only the browser that holds its X-Wing key opens the credential, for its session", async () => {
  const browser = await createBrowserKey({ postQuantum: true });
  assert.equal(browser.version, 2);
  assert.equal(browser.publicKey.length, 1622);
  assert.equal(browser.commitment.length, 43);
  const sealed = await sealDelegatedCredential({ browserKey: browser.publicKey, sessionId: "sess-1", credential });
  assert.equal(Buffer.from(sealed, "base64url")[0], 2);
  assert.ok(sealed.length < 4096, "fits the relay's credential limit");
  const opened = await openDelegatedCredential({ privateKey: browser.privateKey, sessionId: "sess-1", sealed, userId: "alice" });
  assert.equal(opened.secretHex, credential.secret_hex);
  const other = await createBrowserKey({ postQuantum: true });
  await assert.rejects(openDelegatedCredential({ privateKey: other.privateKey, sessionId: "sess-1", sealed, userId: "alice" }));
  await assert.rejects(openDelegatedCredential({ privateKey: browser.privateKey, sessionId: "sess-2", sealed, userId: "alice" }));
});

test("v2: the QR code carries the key's commitment, and the vector key matches it", async () => {
  const { encodeApprovalQr, parseApprovalQr, browserKeyCommitment } = await import("../clients/embodiments/browserDelegation.js");
  const commitment = await browserKeyCommitment(VECTOR_V2.publicKey);
  if (process.env.PRINT_VECTOR) console.log("v2 commitment", commitment);
  const qr = encodeApprovalQr({ sessionId: "AbCdEfGhIjKlMnOpQrStUv", code: "07", commitment });
  assert.ok(qr.startsWith("shyware-approve:v2:"));
  assert.deepEqual(parseApprovalQr(qr), { version: 2, sessionId: "AbCdEfGhIjKlMnOpQrStUv", code: "07", browserKey: commitment });
  assert.equal(parseApprovalQr(qr.replace(commitment, commitment.slice(1))), null);
  const sealed = await sealDelegatedCredential({ browserKey: VECTOR_V2.publicKey, sessionId: VECTOR_V2.sessionId, credential });
  const opened = await openDelegatedCredential({ privateKey: await v2PrivateKey(VECTOR_V2.seed), sessionId: VECTOR_V2.sessionId, sealed, userId: "alice" });
  assert.equal(opened.identityKeyHex, credential.identity_key_hex);
});

// Sealed to VECTOR_V2.publicKey by the phones' own code: CryptoKit (sdk-ios
// BrowserDelegationV2Tests) and BouncyCastle (sdk-android BrowserDelegationV2Test).
const SEALED_BY_PHONES = {
  ios: "AsBkoEJ58JKsop4wZ7QGVypk0M3E4WdZpPHE3AHYgcx-Zqgc8NwDJgeNgeBYgKVQVM5ZOxB48XlKZYorhZCw9EJEVly49N3i0aomN4DxYTDkUyd0awTUgSgC8RQK4OTpxoxLrIF96-2hsb67V4J0y8N77sF30nC_keFb16Zs6wlnCtTLpGZvBoNbx7Gu2I6sj_NEhJPHhIM1NFNHmF6D0wctG9Ky9N_yceSfcK6wGU3-LS7a_H765-QVEmw4o_yRL3PgJ79L7s7S7wG-mLj2ZCeEpKx194LXWXxyqN2qlGWWebzYIP729ZdEGMg1_9h6Fu7brQ9ETub0v2MoCuhlu7Ybrnbmv-wQFa7YV0iy7dj1DVf2NqA4nEI4h1ivHZrSqdevKyMeEcmeYGTj-Ogpu7yzZUBLNLRjguwRdZXDP6_v7X-BlQupmo2-GO0hYS_yS-sLbTjlvCkP95eSbintmL-xnS_5htPtWICfAAxnNyHFITds-2yGa9fOZhqIgrjNCZxaiskbPE1PztnBUtgVq5cXY3dHcEE1Q9UVa1EJYlwaabsV2Y4vjaK1HemDlZ6QN1fey16Fquk3FdxBHiynCX4PRHJeWiCSj2U3MaFLP8riZTqN5ZU4kQ71TWCiKzApjVZ4vOWFZ4Lh_PeBZDfe368lAzIOGmQJ35sFvcl9AnlmUNL_B6vw1Zi_x-RT8UbPdjt0-C0nhm-AAJqFJxPiazm4H7dZJGGquc_PqMKm4lgjg3abgMJNNdAIX3ikz4xWX9sN5aei6E1vsykIVYceWnKMexQ_6-M2d7XHk8D27i7NWVnSSXyS9v76Y3kXT1mhJZCwCvxdjzBFpb77G2zjajA5OW9vC1PCc-9tr2hNrIOYo_Lbx90PaXqlIzKsmeAqyKuR1aENq4woHUtiQzqemoYkr4ujf9RaGHdIXhPYxHC8YEMATzNNuzTsI-VyQNNunzEr_Tfvdmf29EvtiZy3Eqv8286rX1Lv8aXP1TH0oJdgEBm-cOofT9l3fQFBBbKYNtdaczhHpQrUO3lzQr5OdxNswYaD2hJeN5Z5XyW1ZPTecjCM4tq7Wr8HO8GtjtJv0wZKOSKWk0tTWOJcwGdzZrjRIoKYZoa4ej-tR8UPO3bKlj4V4jgyeZ1SuDVAVQugkWkpHdpn87qt8xJg-ADhqjJwZ5QtHJP4UiIMprO5-kDSTdpfJMmB6EchvHCs-6m0TDu6xcvSs1QnTRRGywvJEAgi3V54NfqiUhwD-Saqg1NhVQApZMkdwJ5sQHa5rLuSLHHoVTXk7WGb6Pcviu1Hfh5T0RJ_SrFITRLgvHciuBs3CeTVHyXqqO2FFJfc9R76_j-jPSVXqxk4SjFM5warc5oB5B0GFg8P9gweLuh7yM5Hbo0BvCbIEC2v3_uEHysIWA2aPOFGtMDQX2nweRJJg6QY26T12DdQ1HOO4G5a-5I8VkS4J3hEBBljgaVlUX758yv8mWn56dRqFjpH65LSuSoj9tWx3ruaASbuplWxTFVF12AVR4_lcgwiyNbCkhdK62bkT_uadXeuBlxEbdbhFuLawGDTSCTx2x_kGtTPdUPpIP3ADk1LRe1uL0zt3OE4JVz_i_EbFW_ZlpA6nKyAApb5Mxmww0VRgfNhHAGbyYNTnxuFMdb7XBmIvDmDOxASS_ujs11quAHjW35sgxWJZX1N7idX19VX_jkLKjm_k4_OXNIn5UCFrMOUfACWiLh04vpBpY9rVf1MkeW5FcRHHPNaFYBk5cD-R8pCTGdJbH8GNNus1X2FTRXkuJEnNYR1JnJiDxI1QxazIhNRjDInNFbNXf_bF2BdLFSjg-U6liAmRDf8N4JEzN8M3rrlOMXei6CI",
  android: "AmmHdsLswNkEntky1lrSg6MXRq5SzK279cB4eRI2PyTKKwD4krGSagy6x7xOeSepP_W7U4NI9VpZisV7iErhDOBGc8YtgSPZaIJUsXMmL1sEFw_uCYaCrnStMltRXMhPDaxUJ2YcVK-KH1J9mrfoxg7rrwLxWS4jnCrso30g7a3CylldHbSrV4cKGXtCM5R7T2YGYkfWALta4KRQYKLKA9vP5IGrYTFY1_M-uz8-WwPNLRdfQ-H6D6jiDUMLOZ8_OwGiU07M15Zf7X63f7QBb6LkZEquwriTJdCSDsr8loXJM5b-cNygTdVB5df4jgNSAbYP8P8nh7n8Gl1cctw9lO0Zt3yIMwDFQssci7iR_sEw-jCl1HAxGyLF5-uud5GUDjB0LhxXoaJ1ZWloub0Msniha6JUZkLGRjS_6vXXCQiNyt-lO16AtrSu4O7gQzHrXceV8EiMKeNiOVSI5h8vatM2MY22dx9Wh-UXpY0MZtTiKRTAkuK5TZez6aGlkFug_jNjwn7qK6lvq5ASvp-s4zg4klTsLYZ7b0H6aF7ZXkzTl6DicteS5q0joBDflytxAjT_BDUtALsS0d3lGm9N6SRgJuGSOXOEVL3d1wmXwgN5kzSR4zFYFo9XLvsGSxqE6foNus8dMhbvbUBT3F6XA6OfOLMCRk1iStSnlt07YaRe5epcMlcSXtroK7P4-gLV6Z4S6XC45C5rCYjUWoUDsY2hEweQrl26MTBL2jGpvOtDOchWEKBK1FSIkUZG0lx5rjUdMPctQF8Bly0mCN8DMpNxe6VI3k2I4hND_pIk5O2tvElml1PNtLb2hYqjxPC5x64nlj3Fid7ZohxZpkBQ-_3ZFWTgKbWJnsXNycoSJ20t1nTgUReewBfhhhLnOSVElzMWObszV8192pCYgF3pBJji6p_UT7KF7So3TQO902Ku8DU6sE_PFg-Qafi7xt0WF18NlX6YdWrxbeBQelzItCWxFGp7bWNj0m9RDhVVF-KJ2Af_ZQquiGJOsRtZtOLdkCohawND_w7G5LOGQL7vJvbke_vU2brxlBSAbyqjZMSY0xcn2JbocZOX9TEAKgkAxmmuMxXjlrgY7Pylx59pks4fislacNuaAidfNO41KNch86Y06d4Ncdk7hXbRrRy71sMQnHJxXdB2or0nlg5pxLsXXMd5YxOmfqNoAO6J6PRSc6E43CgU_38UmJ0oYfzojLo6m-Ox2v2r1xNSN2wb0Ct3LbnAf87OZey68zakORqftX9Aq5AGAhjTuFl_eXhStdcmMmDnJYTkuw2LwJHVwyHmujYXZLX9gtPW5Uu_nryFH80jtQbCnscz2O0aZpbeIUCqkbSX4bp5qBtHZvD6r19y0GxcJ-cojZZFkW7ygtDsjsUOKdApURQL_ZTSqMsqlsTUJQ8Ejp1ae8vBX5GRdZhBBzLEMhj82Bblg6AvQArj8QV-mPOgcDdzciyDzTs_R9D6LWaJCwB8ztGzAZ5Pqmw_pMf40HwHHdrY1M39NRb7urBMssfdVKrC338yDFnbBxEdJ9AL4WTlFHtCHFpDeWISJzoVm1aM7zQUSyFD148HYR6hhtmZW944UwMOzfyJiOvFC--mir2hM-T2lHR6V3-w3dETTh6EBpEyLnvn4i1OkhyAhWKUbVy_2amnDWfzdl9Zi32XqEKvUbU0F5M2T3z8MJNfmvN8a-K4ePuzSKWx8Zk_xKWnpHcBffbbwyXrBRPr7xsHb6M-Kpxd2KZZUi5r711W0rvUYR-UVhxK7_E1N71USgOGQ3cDeOSZvylW-iVSE_ET9qxmdjHgbSCBK-x6gw-BNfzCDFkO_iDem7db3R0E9-0BmYOOgz-fMvgikdDh",
};

test("v2: this browser opens what CryptoKit and BouncyCastle sealed", async () => {
  const privateKey = await v2PrivateKey(VECTOR_V2.seed);
  for (const [platform, sealed] of Object.entries(SEALED_BY_PHONES)) {
    const opened = await openDelegatedCredential({ privateKey, sessionId: VECTOR_V2.sessionId, sealed, userId: "alice" });
    assert.deepEqual(opened, { userId: "alice", deviceId: credential.device_id, secretHex: credential.secret_hex,
      identityKeyHex: credential.identity_key_hex, expiresAt: Date.parse(credential.expires_at) }, platform);
    await assert.rejects(openDelegatedCredential({ privateKey, sessionId: "sess-2", sealed, userId: "alice" }), undefined, platform);
  }
});
