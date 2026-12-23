import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import * as esm from '../src/index.mjs';

const cjs = createRequire(import.meta.url)('../cjs/index.cjs');
const code = (result) => (result.ok ? 'ok' : result.code);

for (const [format, u] of [['esm', esm], ['cjs', cjs]]) {
  test(`${format}: isPublicHostname reads numeric hosts as the URL parser does`, () => {
    for (const host of ['127.0.257', '127.65535', '10.65535', '127.0.0.0x', '0x000000000000000000007f.0.0.1', '1.2.3.256']) {
      assert.equal(u.isPublicHostname(host), false, host);
    }
    for (const host of ['example.com', 'a_b.example.com', '8.8.8.8', '8.8.2056', '2606:4700:4700::1111', '[2606:4700:4700::1111]']) {
      assert.equal(u.isPublicHostname(host), true, host);
    }
    assert.equal(u.isPublicHostname('8.8.2056', { denyCidrs: ['8.8.8.0/24'] }), false);
  });

  test(`${format}: isPublicHostname never says yes where validateUrl says no`, () => {
    let state = 1222;
    const next = (n) => { state = (Math.imul(state, 1664525) + 1013904223) >>> 0; return Math.floor((state / 0x100000000) * n); };
    const base = ['127', '10', '0x7f', '0177', '169', '192', '8', '0x', '0', '254', '65535', '43518', '256', '09', '0x0000000000000000007f'];
    for (let i = 0; i < 5000; i += 1) {
      const host = Array.from({ length: 1 + next(4) }, () => base[next(base.length)]).join('.');
      if (u.isPublicHostname(host)) assert.equal(code(u.validateUrl(`https://${host}/`)), 'ok', host);
    }
  });
}
