import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import * as esm from '../src/index.mjs';

const cjs = createRequire(import.meta.url)('../cjs/index.cjs');
const code = (result) => (result.ok ? 'ok' : result.code);

for (const [format, u] of [['esm', esm], ['cjs', cjs]]) {
  test(`${format}: a denied host covers its other spellings`, () => {
    const check = (url, deny, extra) => code(u.validateUrl(url, { hostPolicy: { deny: [deny] }, ...extra }));
    const unicode = { idna: 'allow-unicode' };
    assert.equal(check('https://[::ffff:8.8.8.8]/', '8.8.8.8'), 'HOST_DENIED');
    assert.equal(check('https://[2606:4700:4700::1111]/', '[2606:4700:4700::1111]'), 'HOST_DENIED');
    assert.equal(check('https://[2606:4700:4700::1111]/', '2606:4700:4700:0:0:0:0:1111'), 'HOST_DENIED');
    assert.equal(check('https://b\u00fccher.example/', 'b\u00fccher.example', unicode), 'HOST_DENIED');
    assert.equal(check('https://shop.b\u00fccher.example/', '*.b\u00fccher.example', unicode), 'HOST_DENIED');
    assert.equal(check('https://xn--bcher-kva.example/', 'B\u00dcCHER.example', unicode), 'HOST_DENIED');
    assert.equal(check('https://8.8.4.4/', '8.8.8.8'), 'ok');
    assert.equal(check('https://other.example/', 'b\u00fccher.example'), 'ok');
  });

  test(`${format}: a unicode allow entry matches its host and keeps the public suffix rule`, () => {
    const check = (url, allow) => code(u.validateUrl(url, { idna: 'allow-unicode', hostPolicy: { allow: [allow] } }));
    assert.equal(check('https://b\u00fccher.example/', 'b\u00fccher.example'), 'ok');
    assert.equal(check('https://other.example/', 'b\u00fccher.example'), 'HOST_NOT_ALLOWED');
    assert.equal(check('https://any.co.uk/', 'co\u3002uk'), 'HOST_NOT_ALLOWED');
  });
}
