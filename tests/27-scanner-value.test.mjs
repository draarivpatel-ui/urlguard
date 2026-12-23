import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import * as esm from '../src/index.mjs';
import { redactInput } from '../src/errors.mjs';

const require = createRequire(import.meta.url);
const cjs = require('../cjs/index.cjs');
const { redactInput: cjsRedactInput } = require('../cjs/errors.cjs');

const FORMS = [
  'https://user:sekret@h.example/', 'https:user:sekret@h.example/', ' https:user:sekret@h.example/',
  'ht\ttps:user:sekret@h.example/', 'https:\t//user:sekret@h.example/', 'https:/\n/user:sekret@h.example/',
  '//user:sekret@h.example/', '\\\\user:sekret@h.example/', '/\\user:sekret@h.example/',
  'https://user:my sekret@h.example/', 'https://user:p@my sekret@h.example/',
  'custom://user:sekret@h.example/', 'custom\t://user:sekret@h.example/',
];

for (const [format, u] of [['esm', esm], ['cjs', cjs]]) {
  test(`${format}: a scanner finding does not show the password of an address`, () => {
    for (const address of FORMS) {
      for (const args of [{ url: address }, { url: [address] }, { deep: [{ link: address }] }]) {
        const { findings } = u.scanToolArguments(args);
        assert.equal(findings.length, 1, JSON.stringify(address));
        assert.doesNotMatch(JSON.stringify(findings), /sekret/, JSON.stringify(address));
        assert.match(findings[0].value, /\[redacted\]@h\.example\/$/, JSON.stringify(address));
        assert.equal(findings[0].value, findings[0].input, JSON.stringify(address));
      }
    }
    const [plain] = u.scanToolArguments('https://user:sekret@h.example/').findings;
    assert.equal(plain.value, 'https://[redacted]@h.example/');
  });

  test(`${format}: an accepted address is masked in value too`, () => {
    const result = u.scanToolArguments({ url: 'https://user:sekret@h.example/' }, { allowUserinfo: true });
    assert.equal(result.ok, true);
    assert.equal(result.findings[0].value, 'https://[redacted]@h.example/');
    assert.equal(result.findings[0].url.password, 'sekret');
  });

  test(`${format}: value is unchanged for an address without credentials`, () => {
    for (const address of ['https://example.com/a?b=c#d', 'http://127.0.0.1/', '//example.com/@name', 'https://example.com/a@b']) {
      assert.equal(u.scanToolArguments({ url: address }).findings[0].value, address);
    }
  });
}

test('no password that the URL parser reads is left by the mask', () => {
  const parts = ['https:', 'HTTP:', 'wss:', 'ftp:', 'custom:', 'ht', 'tp:', '/', '/', '//', '\\', 'u', ':', ':', '@', '@', ' ', '\t', '\n', '\u0001', '\u00a0', '?', '#', 'h.example', '[::1]'];
  let state = 0x5eed;
  const next = (limit) => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return Math.floor((state / 0x100000000) * limit);
  };
  let withPassword = 0;
  for (let i = 0; i < 60000; i += 1) {
    const pieces = Array.from({ length: 2 + next(10) }, () => parts[next(parts.length)]);
    pieces.splice(next(pieces.length + 1), 0, 'sekret');
    // Most strings start like an address, so that enough of them parse.
    const text = (i % 8 ? ['https://u:', '//u:', 'custom://u:', 'http:u:'][next(4)] : '') + pieces.join('');
    const read = [undefined, 'http://b.example/', 'https://b.example/'].some((base) => {
      try { return new URL(text, base).password.includes('sekret'); } catch { return false; }
    });
    if (!read) continue;
    withPassword += 1;
    assert.doesNotMatch(redactInput(text), /sekret/, JSON.stringify(text));
    assert.equal(cjsRedactInput(text), redactInput(text));
  }
  assert.ok(withPassword > 500, `only ${withPassword} strings had a password`);
});

test('masking the start of an address takes linear time', () => {
  for (const piece of ['\t', '/', '\\', ' ', ':', '@', 'a\t', 'https:', 'a:']) {
    for (const start of ['', 'https:', '//', 'a']) {
      const text = start + piece.repeat(200_000);
      const started = performance.now();
      redactInput(text);
      const elapsed = performance.now() - started;
      assert.ok(elapsed < 1000, `${JSON.stringify(start + piece)} took ${elapsed}ms`);
    }
  }
});
