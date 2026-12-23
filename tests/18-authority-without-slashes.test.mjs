import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import * as esm from '../src/index.mjs';

const cjs = createRequire(import.meta.url)('../cjs/index.cjs');
const code = (result) => (result.ok ? 'ok' : result.code);

for (const [format, u] of [['esm', esm], ['cjs', cjs]]) {
  test(`${format}: authority rules hold without both slashes`, () => {
    for (const url of ['https:b\u00fccher.example', 'https:/b\u00fccher.example', 'https:xn--bcher-kva.example']) {
      assert.equal(code(u.validateUrl(url)), 'UNSUPPORTED_IDNA', url);
    }
    assert.equal(code(u.validateUrl('https:exam%70le.com')), 'INVALID_URL');
    assert.equal(code(u.validateUrl('https:example.com')), 'ok');
    assert.equal(code(u.validateUrl('https:/example.com/a')), 'ok');
    assert.equal(code(u.validateUrl('https:b\u00fccher.example', { idna: 'allow-unicode' })), 'ok');
  });
}
