import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

// Every path in package.json "exports" must load from the published tarball
// with no dependencies installed, as a consumer gets it. The root entry was
// broken from 2026-10-28 to 2026-12-08: first by a re-export of names that no
// longer existed, then by the Fabric adapter loading fabric-network at import.
test('every package export loads from a clean install of the packed tarball', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'shyware-sdk-pack-'));
  const root = new URL('..', import.meta.url);
  execFileSync('npm', ['pack', '--silent', '--pack-destination', dir], { cwd: root, stdio: ['ignore', 'ignore', 'inherit'] });
  const tarball = readdirSync(dir).find(name => name.endsWith('.tgz'));
  execFileSync('tar', ['-xzf', join(dir, tarball), '-C', dir]);
  const pkgDir = join(dir, 'package');
  const pkg = JSON.parse(readFileSync(join(pkgDir, 'package.json'), 'utf8'));
  const failures = [];
  for (const [name, target] of Object.entries(pkg.exports)) {
    const file = typeof target === 'string' ? target : target.import ?? target.default;
    if (!file || !file.endsWith('.js')) continue;
    try { await import(pathToFileURL(join(pkgDir, file))); }
    catch (error) { failures.push(`${name}: ${error.message.split('\n')[0]}`); }
  }
  assert.deepEqual(failures, []);
});
