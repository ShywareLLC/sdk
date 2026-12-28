"use strict";

// deviceLinkRoutes.cjs -- the relay for device links (clients/utilities/deviceLink.js):
// one of a person's devices seals keys to another of theirs through here.
// The relay holds the new device's public key and the sealed payload, which
// it can't open, and forgets both once the new device picks it up (or after
// ten minutes, unclaimed). It keeps nothing on disk.
//
//   POST <prefix>/link              {link_key} -> {link_id, pickup}   (the new device)
//   GET  <prefix>/link/:id          -> {link_key}                     (the device with the keys)
//   POST <prefix>/link/:id/sealed   {sealed} -> {ok}                  (once)
//   POST <prefix>/link/:id/pickup   {pickup} -> {sealed} | {pending}  (the new device; then forgotten)
//
// accountOf(req), if given, names the signed-in account (e.g. the ID token's
// sub, from the consumer's own middleware): a link is then only between two
// devices signed in to the same account.

const crypto = require("node:crypto");

const LINK_KEY_BYTES = 1184;
const MAX_SEALED = 64 * 1024;
const ID = /^[A-Za-z0-9_-]{22}$/;

function mountDeviceLinkRoutes(app, { prefix, middleware = [], accountOf, lifetimeMs = 10 * 60 * 1000, maxLinks = 1000, now = () => Date.now() } = {}) {
  if (typeof prefix !== "string") throw new Error("mountDeviceLinkRoutes: prefix is required");
  const links = new Map();
  const sweep = () => { for (const [id, l] of links) if (now() - l.at > lifetimeMs) links.delete(id); };
  const account = async (req) => (typeof accountOf === "function" ? String((await accountOf(req)) || "") : "");
  const b64url = (b) => b.toString("base64url");
  const find = async (req, res) => {
    sweep();
    const l = ID.test(req.params.id || "") ? links.get(req.params.id) : null;
    if (!l) { res.status(404).json({ error: "No such link (it may have been used)", code: "no_link" }); return null; }
    if (l.account !== await account(req)) { res.status(403).json({ error: "Sign in to the same account on both devices", code: "other_account" }); return null; }
    return l;
  };
  const noStore = (res) => res.set("Cache-Control", "no-store");

  app.post(`${prefix}/link`, ...middleware, async (req, res) => {
    noStore(res);
    sweep();
    const key = Buffer.from(String(req.body?.link_key || ""), "base64url");
    if (key.length !== LINK_KEY_BYTES) return res.status(400).json({ error: "A link key is an ML-KEM-768 public key", code: "invalid_key" });
    if (links.size >= maxLinks) return res.status(503).json({ error: "Too many open links; try again shortly", code: "busy" });
    const id = b64url(crypto.randomBytes(16));
    const pickup = b64url(crypto.randomBytes(32));
    links.set(id, { at: now(), key: b64url(key), pickup: crypto.createHash("sha256").update(pickup).digest("hex"), sealed: null, account: await account(req) });
    res.json({ link_id: id, pickup });
  });

  app.get(`${prefix}/link/:id`, ...middleware, async (req, res) => {
    noStore(res);
    const l = await find(req, res);
    if (l) res.json({ link_key: l.key });
  });

  app.post(`${prefix}/link/:id/sealed`, ...middleware, async (req, res) => {
    noStore(res);
    const l = await find(req, res);
    if (!l) return;
    const sealed = String(req.body?.sealed || "");
    if (l.sealed) return res.status(409).json({ error: "This link was already sent", code: "already_sent" });
    if (!/^[A-Za-z0-9_-]+$/.test(sealed) || sealed.length > MAX_SEALED) return res.status(400).json({ error: "Invalid sealed payload", code: "invalid_sealed" });
    l.sealed = sealed;
    res.json({ ok: true });
  });

  app.post(`${prefix}/link/:id/pickup`, ...middleware, async (req, res) => {
    noStore(res);
    const l = await find(req, res);
    if (!l) return;
    const given = crypto.createHash("sha256").update(String(req.body?.pickup || "")).digest("hex");
    if (!crypto.timingSafeEqual(Buffer.from(given), Buffer.from(l.pickup))) return res.status(403).json({ error: "Not this link's device", code: "not_yours" });
    if (!l.sealed) return res.json({ pending: true });
    links.delete(req.params.id);
    res.json({ sealed: l.sealed });
  });
}

module.exports = { mountDeviceLinkRoutes };
