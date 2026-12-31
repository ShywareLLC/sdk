import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { createRequire } from "node:module";
import { mldsaKey } from "./_mldsa.mjs";

const require = createRequire(import.meta.url);
const { createReconcilingAuthority, mountLinkageRoutes } = require("../adapters/server/reconcilingAuthority.cjs");
const { GENESIS, journalHead, checkpointMessage, replay, memoryArchive, archiveKeyFromSeed } = require("../adapters/server/linkageJournal.cjs");

function sqlite() {
  const d = new DatabaseSync(":memory:");
  return { raw: d, query: async (text, params = []) => {
    const st = d.prepare(text.replace(/\$(\d+)/g, "?$1"));
    return /^\s*SELECT|RETURNING/is.test(text) ? { rows: st.all(...params) } : (st.run(...params), { rows: [] });
  } };
}
const ids = (n) => n.repeat(64).slice(0, 64);

test("journal format is Thumbprint's (core services/reconcile journal vector)", () => {
  const e1 = { seq: 1, kind: "add", scope: "poll-1", submission_id: "ab".repeat(32), at: 1800000000 };
  const h1 = journalHead(GENESIS, e1);
  const e2 = { seq: 2, kind: "erase", scope: "poll-1", submission_id: "ab".repeat(32), reason: "withdrawn", at: 1800000001 };
  const h2 = journalHead(h1, e2);
  assert.equal(h1, "163b0804179fe9d734d6069c63b94c4e1a4b42796897424c58dc2dbb1e46e016");
  assert.equal(h2, "aec43203dbb3b57f78fc18aab8adcb5141c4cc3ecf71146603ad75a1abe3bf92");
  const msg = checkpointMessage({ tenant: "t", seq: 2, head: h2, at: 1800000002, scopes: { "poll-1": { journal: 0, store: 0 } }, mismatches: [] });
  assert.equal(msg.toString("hex"), "bd57da4e230a96e0ec482d9d382c30eb6c8f3a24f872d9bdf866aa66dce5d61f");
  assert.throws(() => replay([{ ...e1, head: h1 }, { ...e2, head: h1 }]), /doesn't chain/);
});

test("RA tamper drills: purge, forged row, scope purge and a rewritten journal all show; lawful erasure doesn't", async () => {
  const db = sqlite();
  const enclave = crypto.generateKeyPairSync("ml-dsa-65");
  const raKey = crypto.generateKeyPairSync("ml-dsa-65");
  let t = 1800000000;
  const ra = createReconcilingAuthority({ db, tenant: "keybox", core: "store", reconcileKey: raKey.privateKey, enclavePubKeyHex: mldsaKey.rawPublicHex(enclave.publicKey), now: () => ++t });
  const q = (op, sid, ih = "e".repeat(64), scope = "vault") => ra.onQueued({ op, scoping_id: scope, identity_hash: ih, submission_id: sid });
  await q("replace", ids("a"));
  await q("replace", ids("b"), "f".repeat(64));
  await q("replace", ids("a")); // a retry: no second add
  await q("replace", ids("c"), "1".repeat(64), "vault-2");

  let c = await ra.checkpoint();
  assert.equal(c.seq, 3);
  assert.deepEqual(c.mismatches, []);
  assert.deepEqual(c.scopes.vault, { journal: 2, store: 2 });
  assert.ok(crypto.verify(null, checkpointMessage(c), mldsaKey.publicKeyFromHex(c.ra_pub_key), Buffer.from(c.sig, "hex")), "checkpoint signed by the RA key");
  const events = await ra.journalSince(0);
  assert.ok(!JSON.stringify(events).includes("e".repeat(64)), "the journal names no identity hash");

  // Lawful erasure: journaled with its reason, not a mismatch.
  assert.equal(await ra.forget("vault", "f".repeat(64)), 1);
  c = await ra.checkpoint();
  assert.deepEqual(c.mismatches, []);
  assert.equal((await ra.journalSince(3))[0].reason, "erasure_request");

  // Purge behind the RA's back.
  db.raw.prepare("DELETE FROM shyware_ra_linkage WHERE submission_id = ?").run(ids("a"));
  c = await ra.checkpoint();
  assert.deepEqual(c.mismatches, [{ scope: "vault", missing: [ids("a")] }]);

  // A forged row.
  db.raw.prepare("INSERT INTO shyware_ra_linkage VALUES ('keybox','store','vault-2',?,?,1)").run("9".repeat(64), ids("d"));
  c = await ra.checkpoint();
  assert.deepEqual(c.mismatches.find((m) => m.scope === "vault-2"), { scope: "vault-2", unjournaled: [ids("d")] });

  // A rewritten journal: reload fails instead of covering it up.
  db.raw.prepare("UPDATE shyware_ra_linkage_journal SET submission_id = ? WHERE seq = 1").run(ids("z"));
  await assert.rejects(ra.checkpoint(), /doesn't chain/);
});

test("a table that predates the journal is adopted once; the routes serve journal and checkpoint", async () => {
  const db = sqlite();
  await db.query(`CREATE TABLE shyware_ra_linkage (tenant TEXT NOT NULL, core TEXT NOT NULL, scoping_id TEXT NOT NULL, identity_hash TEXT NOT NULL, submission_id TEXT NOT NULL,
      queued_at INT8 NOT NULL, PRIMARY KEY (tenant, core, scoping_id, identity_hash, submission_id))`);
  db.raw.prepare("INSERT INTO shyware_ra_linkage VALUES ('scytale','chat','m1',?,?,1)").run("e".repeat(64), ids("a"));
  const ra = createReconcilingAuthority({ db, tenant: "scytale", core: "chat" });
  const c = await ra.checkpoint();
  assert.equal(c.seq, 1);
  assert.equal((await ra.journalSince(0))[0].reason, "adopted");
  assert.equal(c.sig, undefined, "a linkage-only RA has no key to sign with");
  const routes = {};
  mountLinkageRoutes({ get: (p, h) => { routes[p] = h; } }, { ra, prefix: "/api/chat" });
  const call = async (p, query = {}) => { let out; await routes[p]({ query }, { set() {}, json: (b) => { out = b; }, status() { return this; } }); return out; };
  assert.equal((await call("/api/chat/ra/journal", { after: "0" })).events.length, 1);
  assert.equal((await call("/api/chat/ra/checkpoint")).seq, 1);
});

test("locked archive drill: the operator wipes the RA's tables; the archive rebuilds them, erasures kept", async () => {
  const seed = crypto.randomBytes(32).toString("hex");
  const enclave = crypto.generateKeyPairSync("ml-dsa-65");
  const archive = memoryArchive();
  let t = 1800000000;
  const opts = { tenant: "keybox", core: "store", reconcileKey: seed, enclavePubKeyHex: mldsaKey.rawPublicHex(enclave.publicKey), archive, now: () => ++t };
  const db = sqlite();
  const ra = createReconcilingAuthority({ db, ...opts });
  const q = (sid, ih, scope = "vault") => ra.onQueued({ op: "replace", scoping_id: scope, identity_hash: ih, submission_id: sid });
  const q2 = (r, sid, ih, scope = "vault") => r.onQueued({ op: "replace", scoping_id: scope, identity_hash: ih, submission_id: sid });
  await q(ids("a"), "1".repeat(64));
  await q(ids("b"), "2".repeat(64));
  await ra.journal.snapshot();
  await q(ids("c"), "3".repeat(64), "vault-2");
  await ra.forget("vault", "2".repeat(64));
  const before = await ra.checkpoint();
  assert.equal(before.archived_seq, before.seq, "every event is locked as it is journaled");
  for (const [name, body] of archive.objs) assert.ok(!String(body).includes("1".repeat(64)), `${name} holds an identity hash in the clear`);
  await assert.rejects(archive.put([...archive.objs.keys()][0], "{}"), /exists/);
  assert.ok(!JSON.stringify(await ra.journalSince(0)).includes("sealed"), "the public journal has no sealed copies");

  // The wipe: a new database; only the archive is left.
  const ra2 = createReconcilingAuthority({ db: sqlite(), ...opts });
  const out = await ra2.restoreFromArchive();
  assert.equal(out.head, before.head);
  assert.equal(out.rows, 2);
  assert.deepEqual([...(await ra2.linked("vault", "1".repeat(64)))], [ids("a")]);
  assert.deepEqual([...(await ra2.linked("vault-2", "3".repeat(64)))], [ids("c")]);
  assert.equal((await ra2.linked("vault", "2".repeat(64))).size, 0, "the erased row stays erased");
  // The journal is re-based: it continues the archived head, no rollback, no unjournaled rows.
  const after = await ra2.checkpoint();
  assert.equal(after.seq, before.seq);
  assert.equal(after.head, before.head);
  assert.deepEqual(after.mismatches, []);
  await q2(ra2, ids("d"), "4".repeat(64));
  assert.equal((await ra2.checkpoint()).seq, before.seq + 1, "it journals on from the archived head");
  await assert.rejects(ra2.restoreFromArchive(), /empty journal/, "a journal that has events is never overwritten");
  // Public events are small and hold no sealed copy; sealed copies are over 1 KiB (the lifecycle expires those).
  for (const [name, body] of archive.objs) {
    if (name.includes("/events/")) assert.ok(body.length <= 1024 && !String(body).includes("sealed"), `${name} is public but holds a sealed copy`);
    if (name.includes("/sealed/") || name.includes("/snapshot/")) assert.ok(body.length > 1024, `${name} would not expire`);
  }

  // Another RA's seed can't open it.
  const other = await archiveKeyFromSeed(crypto.randomBytes(32).toString("hex"));
  const sealedEvent = JSON.parse(String(archive.objs.get("keybox/store/sealed/0000000000000001.json")));
  assert.throws(() => other.open("keybox/store", "vault", ids("a"), sealedEvent.sealed));
  if (process.env.RA_ARCHIVE_DUMP) require("node:fs").writeFileSync(process.env.RA_ARCHIVE_DUMP, JSON.stringify({ seed, objs: Object.fromEntries([...archive.objs].map(([k, v]) => [k, String(v)])) }));
});

test("a host's archive bucket reaches only an RA that has a seed to seal with", () => {
  const prev = process.env.RA_LINKAGE_ARCHIVE_BUCKET;
  process.env.RA_LINKAGE_ARCHIVE_BUCKET = "never-contacted";
  try {
    const keyless = createReconcilingAuthority({ db: sqlite(), tenant: "scytale", core: "chat" });
    assert.equal(keyless.archived, false);
    const given = createReconcilingAuthority({ db: sqlite(), tenant: "scytale", core: "chat", archive: null });
    assert.equal(given.archived, false, "an explicit archive option wins over the host's bucket");
  } finally {
    if (prev === undefined) delete process.env.RA_LINKAGE_ARCHIVE_BUCKET; else process.env.RA_LINKAGE_ARCHIVE_BUCKET = prev;
  }
});

test("rows adopted before the archive existed are sealed by the next snapshot and survive a wipe", async () => {
  const seed = crypto.randomBytes(32).toString("hex");
  const enclave = crypto.generateKeyPairSync("ml-dsa-65");
  let t = 1800000000;
  const base = { tenant: "keybox", core: "store", reconcileKey: seed, enclavePubKeyHex: mldsaKey.rawPublicHex(enclave.publicKey), now: () => ++t };
  const db = sqlite();
  await db.query(`CREATE TABLE shyware_ra_linkage (tenant TEXT NOT NULL, core TEXT NOT NULL, scoping_id TEXT NOT NULL, identity_hash TEXT NOT NULL, submission_id TEXT NOT NULL,
      queued_at INT8 NOT NULL, PRIMARY KEY (tenant, core, scoping_id, identity_hash, submission_id))`);
  db.raw.prepare("INSERT INTO shyware_ra_linkage VALUES ('keybox','store','vault',?,?,1)").run("1".repeat(64), ids("a"));
  db.raw.prepare("INSERT INTO shyware_ra_linkage VALUES ('keybox','store','vault',?,?,1)").run("2".repeat(64), ids("b"));
  // The journal adopts the rows while there is no archive: no sealed copies (0.13.94's state).
  const before = createReconcilingAuthority({ db, ...base });
  assert.equal((await before.checkpoint()).seq, 2);

  const archive = memoryArchive();
  const ra = createReconcilingAuthority({ db, ...base, archive });
  const stop = ra.startArchive({ interval: 10 });
  for (let i = 0; i < 100 && ![...archive.objs.keys()].some((k) => k.includes("/snapshot/")); i++) await new Promise((r) => setTimeout(r, 10));
  stop();
  await ra.journal.snapshot({ identityOf: async () => null });
  const snaps = [...archive.objs.keys()].filter((k) => k.includes("/snapshot/"));
  assert.equal(snaps.length, 2, "a second snapshot at the same seq is a new object");
  assert.match(snaps[0], /\/snapshot\/0000000000000002\.r\d{16}\.json$/);

  const ra2 = createReconcilingAuthority({ db: sqlite(), ...base, archive });
  const out = await ra2.restoreFromArchive();
  assert.equal(out.rows, 2);
  assert.deepEqual([...(await ra2.linked("vault", "2".repeat(64)))], [ids("b")]);
});

test("a linkage-only RA given a seed signs its checkpoints and archives, without recovery", async () => {
  const seed = crypto.randomBytes(32).toString("hex");
  const archive = memoryArchive();
  const ra = createReconcilingAuthority({ db: sqlite(), tenant: "scytale", core: "chat", archiveSeedHex: seed, archive });
  assert.equal(ra.reconcilePubKeyHex, null, "no recovery key");
  await ra.onQueued({ op: "replace", scoping_id: "c-1", identity_hash: "5".repeat(64), submission_id: ids("e") });
  const c = await ra.checkpoint();
  assert.ok(c.sig && c.ra_pub_key === ra.journalPubKeyHex, "the checkpoint is signed by the journal key");
  assert.equal(c.archived_seq, 1);
  await assert.rejects(ra.recoveryTarget({}), /no reconciling authority/);
  const ra2 = createReconcilingAuthority({ db: sqlite(), tenant: "scytale", core: "chat", archiveSeedHex: seed, archive });
  assert.equal((await ra2.restoreFromArchive()).rows, 1);
});

test("an RA whose journal is still empty restores to genesis", async () => {
  const seed = crypto.randomBytes(32).toString("hex");
  const archive = memoryArchive();
  const ra = createReconcilingAuthority({ db: sqlite(), tenant: "keybox-mail", core: "mail", archiveSeedHex: seed, archive });
  await ra.journal.snapshot();
  const ra2 = createReconcilingAuthority({ db: sqlite(), tenant: "keybox-mail", core: "mail", archiveSeedHex: seed, archive });
  const out = await ra2.restoreFromArchive();
  assert.equal(out.seq, 0);
  assert.equal(out.rows, 0);
});
