import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import * as esm from '../src/index.mjs';

const cjs = createRequire(import.meta.url)('../cjs/index.cjs');
const code = (result) => (result.ok ? 'ok' : result.code);
const URL_8 = 'https://8.8.8.8/';

for (const [format, u] of [['esm', esm], ['cjs', cjs]]) {
  // Every entry point that takes the options, wrapped so that each one rejects.
  const entryPoints = {
    validateUrl: async (o) => u.validateUrl(URL_8, o),
    'validateUrl without a URL': async (o) => u.validateUrl(undefined, o),
    assertSafeUrl: async (o) => u.assertSafeUrl(URL_8, o),
    isPublicHostname: async (o) => u.isPublicHostname('8.8.8.8', o),
    'isPublicHostname without a name': async (o) => u.isPublicHostname('', o),
    createGuard: async (o) => u.createGuard(o),
    createSafeFetch: async (o) => u.createSafeFetch(o),
    scanToolArguments: async (o) => u.scanToolArguments({ url: URL_8 }, o),
    'scanToolArguments without a URL': async (o) => u.scanToolArguments({}, o),
    'scanToolArguments options key': async (o) => u.scanToolArguments({ url: URL_8 }, { options: o }),
    resolveSafe: (o) => u.resolveSafe('a.example', o),
    'resolveSafe base options': (o) => u.resolveSafe('a.example', {}, o),
    validateRedirectChain: (o) => u.validateRedirectChain([URL_8], o),
    'validateRedirectChain without URLs': (o) => u.validateRedirectChain([], o),
  };

  for (const option of ['denyCidrs', 'allowCidrs']) {
    test(`${format}: an unreadable ${option} entry is an options error in every entry point`, async () => {
      for (const [name, call] of Object.entries(entryPoints)) {
        await assert.rejects(call({ [option]: ['1.1.1.1', ' 8.8.8.0/33'] }), (error) => {
          assert.ok(error instanceof u.UrlGuardError, name);
          assert.equal(error.code, 'INVALID_OPTIONS', name);
          assert.equal(error.reason, `${option}[1] is not an IP address or CIDR block: " 8.8.8.0/33"`, name);
          return true;
        }, name);
      }
    });

    test(`${format}: an empty or missing ${option} list is allowed in every entry point`, async () => {
      for (const list of [[], new Set(), undefined, null]) {
        for (const [name, call] of Object.entries(entryPoints)) {
          await assert.doesNotReject(call({ [option]: list }), name);
        }
        assert.equal(code(u.validateUrl(URL_8, { [option]: list })), 'ok');
      }
    });
  }

  test(`${format}: a value that is no list is an options error in every entry point`, async () => {
    for (const bad of [42, 0, true, false, {}, { 0: '8.8.8.0/24', length: 1 }, new Map([['8.8.8.0/24', 1]]), () => ['8.8.8.0/24']]) {
      for (const option of ['denyCidrs', 'allowCidrs']) {
        for (const [name, call] of Object.entries(entryPoints)) {
          await assert.rejects(call({ [option]: bad }), {
            name: 'UrlGuardError', code: 'INVALID_OPTIONS', reason: `${option} must be an array, a Set or a string`,
          }, name);
        }
      }
    }
  });

  test(`${format}: every kind of unreadable entry is named by position and text`, () => {
    const reason = (denyCidrs) => {
      try { u.createGuard({ denyCidrs }); } catch (error) { return `${error.code} ${error.reason}`; }
      return 'no error';
    };
    const expected = (index, shown) => `INVALID_OPTIONS denyCidrs[${index}] is not an IP address or CIDR block: ${shown}`;
    for (const bad of ['', ' ', '/8', '8.8.8.0/', '8.8.8.0 /24', '8.8.8.0/-1', 'fd00::/129', 'example.com', '1.1.1.1,8.8.8.8']) {
      assert.equal(reason(['1.1.1.1', '1.0.0.1', bad]), expected(2, `"${bad}"`));
      assert.equal(reason(bad), expected(0, `"${bad}"`));
      assert.equal(reason(new Set(['1.1.1.1', bad])), expected(1, `"${bad}"`));
    }
    assert.equal(reason(['1.1.1.1', undefined]), expected(1, 'undefined'));
    assert.equal(reason([null]), expected(0, 'null'));
    assert.equal(reason([42]), expected(0, '42'));
    assert.equal(reason([, '1.1.1.1']), expected(0, 'undefined'));
    assert.equal(reason([{ toString() { throw new Error('evil'); } }]), expected(0, '<unprintable>'));
    assert.equal(reason(['https://user:sekret@h.example/']), expected(0, '"https://[redacted]@h.example/"'));
  });

  test(`${format}: spaces around an entry are ignored`, async () => {
    const list = '1.1.1.0/24, 8.8.8.0/24\n,\t2606:4700::/32 '.split(',');
    const dns = async () => ['8.8.8.8'];
    assert.deepEqual([...u.createGuard({ denyCidrs: list }).options.denyCidrs], ['1.1.1.0/24', '8.8.8.0/24', '2606:4700::/32']);
    assert.equal(code(u.validateUrl(URL_8, { denyCidrs: list })), 'HOST_DENIED');
    assert.equal(code(u.validateUrl('https://[2606:4700::1]/', { denyCidrs: list })), 'HOST_DENIED');
    assert.equal(code(u.validateUrl(URL_8, { allowCidrs: list })), 'ok');
    assert.equal(code(u.validateUrl(URL_8, { denyCidrs: ' 8.8.8.8 ' })), 'HOST_DENIED');
    assert.equal(u.isPublicHostname('8.8.8.8', { denyCidrs: list }), false);
    assert.equal(u.scanToolArguments({ url: URL_8 }, { denyCidrs: list }).ok, false);
    assert.equal(code(await u.resolveSafe('a.example', { dns, denyCidrs: list })), 'HOST_DENIED');
    assert.equal(code(await u.validateRedirectChain(['https://a.example/'], { dns, denyCidrs: list })), 'HOST_DENIED');
    let calls = 0;
    const safeFetch = u.createSafeFetch({ dns, denyCidrs: list, fetch: async () => { calls += 1; return new Response('x'); } });
    await assert.rejects(safeFetch('https://a.example/'), { code: 'HOST_DENIED' });
    assert.equal(calls, 0);
  });
}

test('short and zero-led IPv4 entries are refused in lists', () => {
  for (const entry of ['8/8', '52.94/16', '172.16/12', '8.8.8', '010.0.0.0/8', '0x8.8.8.8']) {
    for (const name of ['denyCidrs', 'allowCidrs']) {
      assert.throws(() => esm.createGuard({ [name]: [entry] }), { code: 'INVALID_OPTIONS' }, entry);
    }
  }
});
