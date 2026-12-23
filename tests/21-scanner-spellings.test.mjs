import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import * as esm from '../src/index.mjs';

const cjs = createRequire(import.meta.url)('../cjs/index.cjs');
const code = (result) => (result.ok ? 'ok' : result.code);

for (const [format, u] of [['esm', esm], ['cjs', cjs]]) {
  const scan = (value) => u.scanToolArguments(value);

  test(`${format}: the scanner finds URLs the URL parser would accept`, () => {
    for (const value of [' http://127.0.0.1/', 'ht\ttp://127.0.0.1/', '\nhttps://127.0.0.1/', '\u0001https://127.0.0.1/']) {
      assert.equal(scan({ url: value }).ok, false, JSON.stringify(value));
      assert.equal(scan({ text: value }).ok, false, JSON.stringify(value));
      assert.equal(scan([value]).ok, false, JSON.stringify(value));
    }
  });

  test(`${format}: the value of a URL-named key is read as a browser reads it`, () => {
    for (const value of ['java\nscript:alert(1)', '/\n/127.0.0.1/', '\\\\127.0.0.1/', '/\\127.0.0.1/', 'custom\tscheme:x']) {
      assert.equal(scan({ url: value }).ok, false, JSON.stringify(value));
    }
    for (const list of [['//127.0.0.1/'], [['//127.0.0.1/']]]) assert.equal(scan({ url: list }).ok, false);
  });

  test(`${format}: ordinary text is still accepted`, () => {
    assert.equal(scan({ text: 'See this:\nhttps://example.com/ is fine', url: 'https://example.com/' }).ok, true);
    assert.equal(scan({ url: ['/docs/page', 'https://example.com/'], note: ['//comment'] }).ok, true);
    assert.equal(scan({ text: 'a\nnote: b' }).ok, true);
  });
}
