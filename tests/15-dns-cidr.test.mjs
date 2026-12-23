import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import * as esm from '../src/index.mjs';

const cjs = createRequire(import.meta.url)('../cjs/index.cjs');
const code = (result) => (result.ok ? 'ok' : result.code);

const dns = (...answers) => async () => answers;

for (const [format, u] of [['esm', esm], ['cjs', cjs]]) {
  async function fetched(options) {
    let calls = 0;
    const fetch = async () => { calls += 1; return new Response('x'); };
    try {
      await u.createSafeFetch({ fetch, ...options })('https://a.example/');
    } catch (error) {
      return [error.code, calls];
    }
    return ['fetched', calls];
  }

  test(`${format}: denyCidrs applies to DNS answers in every resolving API`, async () => {
    const deny = ['8.8.8.0/24'];
    assert.deepEqual(await fetched({ dns: dns('8.8.8.8'), denyCidrs: deny }), ['HOST_DENIED', 0]);
    assert.deepEqual(await fetched({ dns: dns('1.1.1.1', '::ffff:8.8.8.8'), denyCidrs: deny }), ['HOST_DENIED', 0]);
    assert.deepEqual(await fetched({ dns: dns({ address: '8.8.8.8', family: 4 }), denyCidrs: deny }), ['HOST_DENIED', 0]);
    assert.equal(code(await u.resolveSafe('a.example', { dns: dns('8.8.8.8'), denyCidrs: deny })), 'HOST_DENIED');
    assert.equal(code(await u.resolveSafe('a.example', {}, { dns: dns('8.8.8.8'), denyCidrs: deny })), 'HOST_DENIED');
    assert.equal(code(await u.validateRedirectChain(['https://a.example/'], { dns: dns('8.8.8.8'), denyCidrs: deny })), 'HOST_DENIED');
  });

  test(`${format}: allowCidrs applies to DNS answers in every resolving API`, async () => {
    const allow = ['1.1.1.0/24'];
    assert.deepEqual(await fetched({ dns: dns('8.8.8.8'), allowCidrs: allow }), ['HOST_NOT_ALLOWED', 0]);
    assert.deepEqual(await fetched({ dns: dns('1.1.1.1', '8.8.8.8'), allowCidrs: allow }), ['HOST_NOT_ALLOWED', 0]);
    assert.deepEqual(await fetched({ dns: dns('1.1.1.1'), allowCidrs: allow, denyCidrs: ['8.8.8.0/24'] }), ['fetched', 1]);
    assert.equal(code(await u.resolveSafe('a.example', { dns: dns('8.8.8.8'), allowCidrs: allow })), 'HOST_NOT_ALLOWED');
  });

  test(`${format}: the second lookup is checked against the CIDR lists too`, async () => {
    const answers = [['1.1.1.1'], ['8.8.8.8']];
    const options = { dns: async () => answers.shift(), checkRebinding: true, rebindDelayMs: 0, denyCidrs: ['8.8.8.0/24'] };
    assert.equal(code(await u.resolveSafe('a.example', options)), 'HOST_DENIED');
  });
}
