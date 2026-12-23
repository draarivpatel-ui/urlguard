import test from 'node:test';
import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import { createRequire } from 'node:module';
import { redactInput } from '../src/errors.mjs';

const require = createRequire(import.meta.url);
const { redactInput: cjsRedactInput } = require('../cjs/errors.cjs');

const CONTROL_RE = /[\u0000-\u001f\u007f-\u009f]/g;
const CREDENTIAL_RE = /([a-z][a-z\d+.-]*:\/\/)([^/\s]*@)/i;
const MAX_INPUT_DISPLAY = 240;

function referenceRedact(value) {
  let text = String(value).replace(CONTROL_RE, '?');
  text = text.replace(CREDENTIAL_RE, '$1[redacted]@');
  if (text.length > MAX_INPUT_DISPLAY) text = `${text.slice(0, MAX_INPUT_DISPLAY)}...[truncated]`;
  return text;
}

function assertParity(input) {
  const expected = referenceRedact(input);
  assert.equal(redactInput(input), expected, `src mismatch for ${JSON.stringify(input)}`);
  assert.equal(cjsRedactInput(input), expected, `cjs mismatch for ${JSON.stringify(input)}`);
  return expected;
}

test('credential redaction follows the authority rules', () => {
  assert.equal(assertParity('https://a@b@example.com/'), 'https://[redacted]@example.com/');
  assert.equal(assertParity('https://user secret@example.com/'), 'https://user secret@example.com/');
  assert.equal(assertParity('https://user?secret@example.com/'), 'https://[redacted]@example.com/');
  assert.equal(assertParity('https://user#secret@example.com/'), 'https://[redacted]@example.com/');
  assert.equal(assertParity('https://user\u0000secret@example.com/'), 'https://[redacted]@example.com/');
  assert.equal(assertParity('https://user\nsecret@example.com/'), 'https://[redacted]@example.com/');
  assert.equal(assertParity('https://user\u00a0secret@example.com/'), 'https://user\u00a0secret@example.com/');
  assert.equal(assertParity('https://example.com/@path'), 'https://example.com/@path');
  assert.equal(assertParity('https://@example.com/'), 'https://[redacted]@example.com/');
  assert.equal(
    assertParity('https://one@example.com/ https://two@example.com/'),
    'https://[redacted]@example.com/ https://two@example.com/'
  );
  assert.equal(assertParity('1https://u@h'), '1https://[redacted]@h');
});

function makeRng(seed) {
  let state = seed >>> 0;
  return () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state / 0x100000000;
  };
}

test('generated short strings exactly match the reference regex in both builds', () => {
  const rng = makeRng(0x5eed);
  const alphabet = [
    'a', 'z', 'A', 'Z', '0', '9', '+', '-', '.', ':', '/', '@', '?', '#', ' ',
    '\u0000', '\n', '\r', '\t', '\u007f', '\u0085', '\u00a0', 'x', 'p', 'u', 'secret',
  ];
  for (let i = 0; i < 4000; i += 1) {
    const length = Math.floor(rng() * 42);
    let input = '';
    for (let j = 0; j < length; j += 1) {
      input += alphabet[Math.floor(rng() * alphabet.length)];
    }
    // The reference describes an address inside a text. The leading mark keeps
    // the string from being an address itself, which file 27 covers.
    assertParity(`!${input}`);
  }
  for (const scheme of ['a', 'A', 'a+b-c.d', 'z9']) {
    for (const middle of ['', 'u', 'a@b', 'a?b', 'a#b', 'a b', 'a/b']) {
      for (const tail of ['', '@', '@host', '/@host', ' @host']) {
        assertParity(`${scheme}://${middle}${tail}`);
      }
    }
  }
});

test('overlapping scheme starts stay linear on an adversarial string', () => {
  const hostile = `${'a'.repeat(30000)}://${'b'.repeat(30000)}`;
  const started = performance.now();
  let output = '';
  for (let i = 0; i < 3; i += 1) output = redactInput(hostile);
  const elapsed = performance.now() - started;
  assert.ok(!output.includes('[redacted]'));
  assert.ok(output.includes('[truncated]'));
  assert.ok(elapsed < 500, `redaction took ${elapsed}ms`);
});
