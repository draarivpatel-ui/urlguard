import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import * as esm from '../src/index.mjs';

const cjs = createRequire(import.meta.url)('../cjs/index.cjs');
const code = (result) => (result.ok ? 'ok' : result.code);

const reply = (status, location) => ({ status, headers: new Headers(location ? { location } : {}) });

for (const [format, u] of [['esm', esm], ['cjs', cjs]]) {
  function recorder(...replies) {
    const calls = [];
    const fetch = async (url, init) => { calls.push({ url, ...init }); return replies.shift() || reply(200); };
    return { calls, safeFetch: u.createSafeFetch({ fetch }) };
  }
  const text = (body) => (body === undefined ? undefined : new TextDecoder().decode(body));

  test(`${format}: a Request keeps its method, headers, signal and body`, async () => {
    const { calls, safeFetch } = recorder(reply(307, '/next'));
    const { signal } = new AbortController();
    await safeFetch(new Request('https://a.example/form', {
      method: 'POST', body: 'hello', signal, headers: { 'x-trace': '1', 'content-type': 'text/plain', authorization: 'Bearer x' },
    }));
    assert.deepEqual(calls.map((call) => call.url), ['https://a.example/form', 'https://a.example/next']);
    for (const call of calls) {
      assert.equal(call.method, 'POST');
      assert.equal(text(call.body), 'hello');
      assert.equal(call.headers.get('x-trace'), '1');
      assert.equal(call.headers.get('content-type'), 'text/plain');
      assert.equal(call.headers.get('authorization'), null);
      assert.ok(call.signal instanceof AbortSignal);
      assert.equal(call.redirect, 'manual');
    }
  });

  test(`${format}: init overrides the Request, and a refused Request is not read`, async () => {
    const { calls, safeFetch } = recorder();
    await safeFetch(new Request('https://a.example/', { method: 'POST', body: 'old' }), { method: 'PUT', body: 'new' });
    assert.deepEqual([calls[0].method, calls[0].body], ['PUT', 'new']);
    const refused = new Request('https://127.0.0.1/', { method: 'POST', body: 'hello' });
    await assert.rejects(() => safeFetch(refused), (error) => error.code === 'PRIVATE_IP');
    assert.equal(refused.bodyUsed, false);
    assert.equal(calls.length, 1);
  });

  test(`${format}: plain strings and url objects still work`, async () => {
    const { calls, safeFetch } = recorder();
    await safeFetch('https://a.example/');
    await safeFetch({ url: 'https://a.example/b' }, { method: 'DELETE' });
    assert.deepEqual(calls.map((call) => [call.url, call.method, call.body]),
      [['https://a.example/', undefined, undefined], ['https://a.example/b', 'DELETE', undefined]]);
  });
}
