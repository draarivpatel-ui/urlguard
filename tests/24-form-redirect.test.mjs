import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import * as esm from '../src/index.mjs';

const cjs = createRequire(import.meta.url)('../cjs/index.cjs');
const code = (result) => (result.ok ? 'ok' : result.code);

const reply = (status, location) => ({ status, headers: new Headers(location ? { location } : {}) });

for (const [format, u] of [['esm', esm], ['cjs', cjs]]) {
  test(`${format}: a form post may redirect back to its own address`, async () => {
    const methods = [];
    const fetch = async (url, init) => { methods.push(init.method); return methods.length === 1 ? reply(303, '/form') : reply(200); };
    const response = await u.createSafeFetch({ fetch })('https://a.example/form', { method: 'POST', body: 'x' });
    assert.equal(response.status, 200);
    assert.deepEqual(methods, ['POST', 'GET']);
  });

  test(`${format}: a real loop is still stopped`, async () => {
    for (const init of [{}, { method: 'POST', body: 'x' }]) {
      let calls = 0;
      const fetch = async () => { calls += 1; return reply(303, '/form'); };
      await assert.rejects(() => u.createSafeFetch({ fetch })('https://a.example/form', init), (error) => error.code === 'REDIRECT_LOOP');
      assert.ok(calls <= 2);
    }
  });
}
