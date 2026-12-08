import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

// Every path in package.json "exports" must load. The root entry was broken
// from 2026-10-28 to 2026-12-07 by a re-export of names that no longer existed.
test('every package export loads', async () => {
  const pkg = JSON.parse(await readFile(new URL('../package.json', import.meta.url)));
  const failures = [];
  for (const [name, target] of Object.entries(pkg.exports)) {
    const file = typeof target === 'string' ? target : target.import ?? target.default;
    if (!file || !file.endsWith('.js')) continue;
    try { await import(new URL('../' + file.replace(/^\.\//, ''), import.meta.url)); }
    catch (error) { failures.push(`${name}: ${error.message}`); }
  }
  assert.deepEqual(failures, []);
});
