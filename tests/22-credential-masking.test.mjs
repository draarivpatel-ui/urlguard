import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import * as esm from '../src/index.mjs';

const cjs = createRequire(import.meta.url)('../cjs/index.cjs');
const code = (result) => (result.ok ? 'ok' : result.code);

for (const [format, u] of [['esm', esm], ['cjs', cjs]]) {
  test(`${format}: the whole password is masked`, () => {
    for (const url of [
      'https://user:p@sekret@h.example/', 'https://user:a@b@sekret@h.example/x', 'https:user:sekret@h.example/',
      'https:/user:sekret@h.example/', 'https:///user:sekret@h.example/', 'https:\\\\user:sekret@h.example/',
    ]) {
      const result = u.validateUrl(url);
      assert.equal(result.ok, false, url);
      assert.doesNotMatch(JSON.stringify(result), /sekret/, url);
      assert.match(result.input, /\[redacted\]@h\.example/, url);
      assert.throws(() => u.assertSafeUrl(url), (error) => !JSON.stringify(error).includes('sekret'));
    }
  });
}
