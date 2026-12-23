import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import * as esm from '../src/index.mjs';

const cjs = createRequire(import.meta.url)('../cjs/index.cjs');
const code = (result) => (result.ok ? 'ok' : result.code);

for (const [format, u] of [['esm', esm], ['cjs', cjs]]) {
  test(`${format}: an address without a prefix length means that one address`, () => {
    assert.equal(code(u.validateUrl('https://8.8.8.8/', { denyCidrs: ['8.8.8.8'] })), 'HOST_DENIED');
    assert.equal(code(u.validateUrl('https://8.8.8.9/', { denyCidrs: ['8.8.8.8'] })), 'ok');
    assert.equal(code(u.validateUrl('https://[2606:4700:4700::1111]/', { denyCidrs: ['2606:4700:4700::1111'] })), 'HOST_DENIED');
    assert.equal(u.parseCidr('8.8.8.8').bits, 32);
    assert.equal(u.parseCidr('fd00::1').bits, 128);
    for (const bad of ['', '/8', '8.8.8.8/', 'example.com']) assert.equal(u.parseCidr(bad), null, bad);
  });

  test(`${format}: a single string or a Set works as a list`, () => {
    const host = (hostPolicy, url = 'https://evil.example/') => code(u.validateUrl(url, { hostPolicy }));
    for (const allow of ['good.example', new Set(['good.example'])]) {
      assert.equal(host({ allow }), 'HOST_NOT_ALLOWED');
      assert.equal(host({ allow }, 'https://good.example/'), 'ok');
    }
    for (const deny of ['evil.example', new Set(['evil.example'])]) assert.equal(host({ deny }), 'HOST_DENIED');
    for (const list of ['8.8.8.0/24', new Set(['8.8.8.0/24'])]) {
      assert.equal(code(u.validateUrl('https://8.8.8.8/', { denyCidrs: list })), 'HOST_DENIED');
      assert.equal(code(u.validateUrl('https://1.1.1.1/', { allowCidrs: list })), 'HOST_NOT_ALLOWED');
    }
    assert.equal(code(u.createGuard({ hostPolicy: { allow: 'good.example' } }).validate('https://evil.example/')), 'HOST_NOT_ALLOWED');
  });

  test(`${format}: an allow list with only empty entries matches no host`, () => {
    for (const allow of ['', ' ', new Set([' ']), [' ']]) {
      assert.equal(code(u.validateUrl('https://a.example/', { hostPolicy: { allow } })), 'HOST_NOT_ALLOWED');
    }
    for (const allow of [undefined, [], new Set()]) {
      assert.equal(code(u.validateUrl('https://a.example/', { hostPolicy: { allow } })), 'ok');
    }
  });
}
