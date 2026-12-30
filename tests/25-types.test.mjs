import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';

const read = (path) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const pkg = JSON.parse(read('package.json'));

test('VERSION, package.json, the lockfile and the changelog agree', async () => {
  const { VERSION } = await import('../src/index.mjs');
  assert.equal(VERSION, pkg.version);
  assert.equal(JSON.parse(read('package-lock.json')).version, pkg.version);
  assert.match(read('CHANGELOG.md'), new RegExp(`^## ${VERSION.replaceAll('.', '\\.')}\\b`, 'm'));
});

test('import and require each get types in their own module format', () => {
  for (const [subpath, entry] of Object.entries(pkg.exports)) {
    assert.match(entry.import.types, /\.d\.ts$/, subpath);
    assert.match(entry.require.types, /\.d\.cts$/, subpath);
    for (const file of [...Object.values(entry.import), ...Object.values(entry.require)]) {
      assert.ok(existsSync(new URL(`../${file}`, import.meta.url)), file);
    }
    assert.ok(read(entry.require.types) === read(entry.import.types), `${subpath} types differ, run npm run build`);
  }
});

test('ScanFinding is a union member type, because an interface cannot extend a union', () => {
  const types = read('types/index.d.ts');
  assert.ok(!/interface \w+ extends ValidationResult\b/.test(types));
  assert.ok(/type ScanFinding = ValidationResult & \{/.test(types));
});

test('runtime node types expose the pinned fetch surface', () => {
  const types = read('types/runtime-node.d.ts');
  assert.ok(types.includes('export declare function createPinnedFetch('));
  assert.ok(types.includes('interface PinnedFetchOptions {'));
  assert.ok(types.includes('readonly timeoutMs?: number;'));
  assert.ok(types.includes('readonly maxBodyBytes?: number;'));
  assert.ok(types.includes('readonly pinnedIp: string;'));
  assert.ok(types.includes('readonly redirects: readonly string[];'));
});

test('transport error codes are stable public types', () => {
  const types = read('types/index.d.ts');
  for (const code of ['REQUEST_INVALID', 'REQUEST_TIMEOUT', 'REQUEST_FAILED', 'RESPONSE_INVALID', 'RESPONSE_TOO_LARGE', 'TLS_FAILED']) {
    assert.ok(types.includes(`'${code}'`), code);
  }
});
