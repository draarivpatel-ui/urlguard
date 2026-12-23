import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import * as esm from '../src/index.mjs';

const cjs = createRequire(import.meta.url)('../cjs/index.cjs');
const code = (result) => (result.ok ? 'ok' : result.code);

for (const [format, u] of [['esm', esm], ['cjs', cjs]]) {
  test(`${format}: reserved, site-local and ISATAP addresses are not public`, () => {
    for (const host of ['192.0.0.192', '[fec0::1]', '[2001:470::5efe:7f00:1]', '[2606:4700::200:5efe:10.0.0.1]']) {
      assert.equal(code(u.validateUrl(`https://${host}/`)), 'PRIVATE_IP', host);
    }
    for (const host of ['192.0.1.1', '[2606:4700::5efe:8.8.8.8]', '[2606:4700:4700::1111]']) {
      assert.equal(code(u.validateUrl(`https://${host}/`)), 'ok', host);
    }
    assert.equal(code(u.validateUrl('https://[2606:4700::5efe:8.8.8.8]/', { denyCidrs: ['8.8.8.0/24'] })), 'HOST_DENIED');
  });

  test(`${format}: home.arpa is denied like the names under it`, () => {
    for (const host of ['home.arpa', 'home.arpa.', 'nas.home.arpa']) {
      assert.equal(code(u.validateUrl(`https://${host}/`)), 'HOST_DENIED', host);
    }
  });
}
