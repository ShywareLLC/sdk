// wipe.js -- erase this browser's local state, with no UI and no opinions.
//
// The consumer decides when (a panic button, a duress PIN, a sign-out) and
// calls erase(). It runs the caller's `before` steps first (e.g. revoke a
// credential while the device keys still exist), then erases local storage,
// then runs the caller's `after` steps (e.g. its auth provider's sign-out).
// Every step is best-effort: a failure is reported, never stops the rest.
//
// By default the whole origin's storage goes: localStorage, sessionStorage,
// every IndexedDB database the browser lists, and the Cache API. A wipe that
// leaves something behind is the failure that matters. Pass
// `origin: false` to erase only what the SDK writes (keys starting with
// "shyware_") plus the keys, prefixes and databases you name. Cookies set
// HttpOnly by a server can't be erased from a page; sign out on the server
// in an `after` step.
//
// Same shape on iOS (ShywareWipe.erase) and Android (ShywareWipe.erase).

const SDK_PREFIXES = ["shyware_", "browser_sessions"];

async function step(report, name, fn) {
  try {
    await fn();
    report.push({ step: name, ok: true });
  } catch (error) {
    report.push({ step: name, ok: false, error: String(error?.message || error) });
  }
}

function eraseKeys(storage, { origin, keys, prefixes }) {
  if (!storage) return;
  if (origin) { storage.clear(); return; }
  const all = [];
  for (let i = 0; i < storage.length; i++) all.push(storage.key(i));
  const match = (k) => keys.includes(k) || [...SDK_PREFIXES, ...prefixes].some((p) => k.startsWith(p));
  for (const k of all) if (k != null && match(k)) storage.removeItem(k);
}

function deleteDatabase(idb, name) {
  return new Promise((resolve, reject) => {
    const req = idb.deleteDatabase(name);
    req.onsuccess = () => resolve();
    req.onerror = () => reject(req.error || new Error(`couldn't delete ${name}`));
    req.onblocked = () => resolve(); // deleted once open connections close
  });
}

/**
 * @param {object}   [o]
 * @param {Array<{name:string, run:() => any}>} [o.before]  caller steps, run first
 * @param {Array<{name:string, run:() => any}>} [o.after]   caller steps, run last
 * @param {boolean}  [o.origin=true]  erase all of this origin's storage
 * @param {string[]} [o.keys]         with origin:false, exact storage keys to erase
 * @param {string[]} [o.prefixes]     with origin:false, key prefixes to erase
 * @param {string[]} [o.databases]    with origin:false, IndexedDB names to delete
 * @param {object}   [o.env]          globals to use (tests): localStorage, sessionStorage, indexedDB, caches
 * @returns {Promise<{ok:boolean, steps:Array<{step:string, ok:boolean, error?:string}>}>}
 */
export async function erase({ before = [], after = [], origin = true, keys = [], prefixes = [], databases = [], env = globalThis } = {}) {
  const report = [];
  for (const s of before) await step(report, s.name, s.run);

  await step(report, "localStorage", () => eraseKeys(env.localStorage, { origin, keys, prefixes }));
  await step(report, "sessionStorage", () => eraseKeys(env.sessionStorage, { origin, keys, prefixes }));
  await step(report, "indexedDB", async () => {
    const idb = env.indexedDB;
    if (!idb) return;
    const names = origin && typeof idb.databases === "function"
      ? (await idb.databases()).map((d) => d.name).filter(Boolean)
      : databases;
    for (const name of names) await deleteDatabase(idb, name);
  });
  await step(report, "caches", async () => {
    if (!origin || !env.caches) return;
    for (const name of await env.caches.keys()) await env.caches.delete(name);
  });

  for (const s of after) await step(report, s.name, s.run);
  return { ok: report.every((r) => r.ok), steps: report };
}
