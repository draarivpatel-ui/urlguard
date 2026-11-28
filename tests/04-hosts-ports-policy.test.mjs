import test from 'node:test';
import assert from 'node:assert/strict';
import { validateUrl, isPublicHostname, createGuard } from '../src/index.mjs';

const HTTP = { allowedSchemes: ['http:', 'https:'] };

test('rejects backslash separators', () => {
  for (const url of [
    'https://example.com\\@evil.com/', 'https://example.com\\evil/',
    'http:\\\\example.com/', 'https://user\\@example.com/',
  ]) {
    assert.equal(validateUrl(url, HTTP).code, 'INVALID_URL', url);
  }
});

test('rejects userinfo and credentials', () => {
  for (const url of [
    'https://user:pass@example.com/', 'https://user@example.com/',
    'https://good.com@evil.com/', 'https://a:b:c@example.com/',
  ]) {
    assert.equal(validateUrl(url, HTTP).code, 'USERINFO_FORBIDDEN', url);
  }
});

test('allowUserinfo opt-in works', () => {
  assert.equal(validateUrl('https://user:pass@example.com/', { ...HTTP, allowUserinfo: true }).ok, true);
});

test('rejects encoded host characters', () => {
  assert.equal(validateUrl('https://example%2ecom/', HTTP).code, 'INVALID_URL');
  assert.equal(validateUrl('https://example.com%2f.evil.com/', HTTP).code, 'INVALID_URL');
});

test('rejects unicode hostnames by default, allows opt-in', () => {
  assert.equal(validateUrl('https://例え.テスト/', HTTP).code, 'UNSUPPORTED_IDNA');
  assert.equal(validateUrl('https://例え.テスト/', { ...HTTP, idna: 'allow-unicode' }).ok, true);
});

test('trailing dot in hostname is accepted and normalized', () => {
  assert.equal(validateUrl('https://example.com./', HTTP).ok, true);
});

test('empty host is rejected', () => {
  assert.equal(validateUrl('https:///path', HTTP).ok, false);
});

test('oversized hostname and labels are rejected', () => {
  const longLabel = `https://${'a'.repeat(64)}.com/`;
  assert.equal(validateUrl(longLabel, HTTP).code, 'INVALID_URL');
  const longHost = `https://${'a.'.repeat(140)}com/`;
  assert.equal(validateUrl(longHost, HTTP).code, 'INVALID_URL');
});

test('localhost and metadata hostnames are denied', () => {
  for (const host of [
    'localhost', 'metadata', 'metadata.google.internal', 'metadata.goog',
    'metadata.azure.com', 'instance-data', 'foo.internal', 'foo.localhost',
    'foo.local', 'foo.home.arpa',
  ]) {
    assert.equal(validateUrl(`https://${host}/`, HTTP).code, 'HOST_DENIED', host);
  }
});

test('bare single-label hostnames are denied by default', () => {
  for (const host of ['intranet', 'router', 'nas', 'local', 'intranet.']) {
    assert.equal(validateUrl(`https://${host}/`, HTTP).code, 'HOST_DENIED', host);
    assert.equal(isPublicHostname(host, HTTP), false, host);
  }
});

test('single-label hostnames require explicit opt-in or an exact allowlist entry', () => {
  assert.equal(validateUrl('https://intranet/', { ...HTTP, allowSingleLabelHostnames: true }).ok, true);
  assert.equal(isPublicHostname('intranet', { ...HTTP, allowSingleLabelHostnames: true }), true);

  const exact = { ...HTTP, hostPolicy: { allow: ['intranet'] } };
  assert.equal(validateUrl('https://intranet/', exact).ok, true);
  assert.equal(isPublicHostname('intranet', exact), true);

  const wildcard = { ...HTTP, hostPolicy: { allow: ['*.intranet'] } };
  assert.equal(validateUrl('https://intranet/', wildcard).code, 'HOST_DENIED');
  assert.equal(isPublicHostname('intranet', wildcard), false);
});

test('single-label allowlist evaluation is order independent', () => {
  for (const allow of [['example.com', 'intranet'], ['intranet', 'example.com']]) {
    const opts = { ...HTTP, hostPolicy: { allow } };
    assert.equal(validateUrl('https://intranet/', opts).ok, true, allow.join(','));
    assert.equal(isPublicHostname('intranet', opts), true, allow.join(','));
  }
});

test('one exact internal allowlist entry never blocks other allowed hosts', () => {
  for (const allow of [['example.com', 'intranet'], ['intranet', 'example.com']]) {
    const opts = { ...HTTP, hostPolicy: { allow } };
    assert.equal(validateUrl('https://example.com/', opts).ok, true, allow.join(','));
    assert.equal(isPublicHostname('example.com', opts), true, allow.join(','));
    assert.equal(validateUrl('https://intranet/', opts).ok, true, allow.join(','));
    assert.equal(isPublicHostname('intranet', opts), true, allow.join(','));
  }
});

test('exact internal allowlist entries are exact only', () => {
  const opts = { ...HTTP, hostPolicy: { allow: ['intranet', 'example.com'] } };
  assert.equal(validateUrl('https://foo.intranet/', opts).code, 'HOST_NOT_ALLOWED');
  assert.equal(isPublicHostname('foo.intranet', opts), false);
  assert.equal(validateUrl('https://sub.example.com/', opts).ok, true);
});

test('public suffix patterns cannot bypass normalization', () => {
  const cases = [
    ['com..', 'https://example.com/'],
    ['co.uk..', 'https://example.co.uk/'],
    [' co.uk ', 'https://example.co.uk/'],
    ['\tCO.UK.', 'https://example.co.uk/'],
  ];
  for (const [pattern, url] of cases) {
    const opts = { ...HTTP, hostPolicy: { allow: [pattern] } };
    assert.equal(validateUrl(url, opts).code, 'HOST_NOT_ALLOWED', pattern);
    assert.equal(isPublicHostname(new URL(url).hostname, opts), false, pattern);
  }
  const permissive = { ...HTTP, hostPolicy: { allow: ['co.uk..'], allowPublicSuffix: true } };
  assert.equal(validateUrl('https://example.co.uk/', permissive).ok, true);
});

test('configured allowlists with no valid entries fail closed', () => {
  const malformedAllowlists = [
    ['   '],
    ['...'],
    ['*.'],
    [42, null],
    ['', ' . ', '*.', 0],
  ];
  for (const allow of malformedAllowlists) {
    const opts = { ...HTTP, hostPolicy: { allow } };
    assert.equal(validateUrl('https://example.com/', opts).code, 'HOST_NOT_ALLOWED', JSON.stringify(allow));
    assert.equal(isPublicHostname('example.com', opts), false, JSON.stringify(allow));
    const guard = createGuard(opts);
    assert.equal(guard.validate('https://example.com/').code, 'HOST_NOT_ALLOWED', JSON.stringify(allow));
    assert.equal(guard.isPublicHostname('example.com'), false, JSON.stringify(allow));
  }
});

test('malformed empty wildcards never become literal star allowlist entries', () => {
  for (const pattern of ['*.', '*..', '  *.  ']) {
    const opts = {
      ...HTTP,
      allowSingleLabelHostnames: true,
      hostPolicy: { allow: [pattern] },
    };
    assert.equal(validateUrl('https://*/', opts).code, 'HOST_NOT_ALLOWED', pattern);
    assert.equal(validateUrl('https://example.com/', opts).code, 'HOST_NOT_ALLOWED', pattern);
    assert.equal(isPublicHostname('*', opts), false, pattern);
    const guard = createGuard(opts);
    assert.equal(guard.validate('https://*/').code, 'HOST_NOT_ALLOWED', pattern);
    assert.equal(guard.isPublicHostname('*'), false, pattern);
  }

  const sibling = {
    ...HTTP,
    allowSingleLabelHostnames: true,
    hostPolicy: { allow: ['*.', 'example.com'] },
  };
  assert.equal(validateUrl('https://*/', sibling).code, 'HOST_NOT_ALLOWED');
  assert.equal(validateUrl('https://example.com/', sibling).ok, true);
});

test('interior whitespace before a trailing dot never becomes a bare star allowlist entry', () => {
  const dotSeparators = ['.', '\u3002', '\uFF0E', '\uFF61'];
  for (const dot of dotSeparators) {
    const pattern = `* ${dot}`;
    const opts = {
      ...HTTP,
      allowSingleLabelHostnames: true,
      hostPolicy: { allow: [pattern] },
    };
    assert.equal(validateUrl('https://*/', opts).code, 'HOST_NOT_ALLOWED', pattern);
    assert.equal(validateUrl('https://example.com/', opts).code, 'HOST_NOT_ALLOWED', pattern);
    assert.equal(isPublicHostname('*', opts), false, pattern);
    const guard = createGuard(opts);
    assert.deepEqual([...guard.options.hostPolicy.allow], [], pattern);
    assert.equal(guard.validate('https://*/').code, 'HOST_NOT_ALLOWED', pattern);

    const sibling = {
      ...HTTP,
      allowSingleLabelHostnames: true,
      hostPolicy: { allow: [pattern, 'example.com'] },
    };
    assert.equal(validateUrl('https://*/', sibling).code, 'HOST_NOT_ALLOWED', pattern);
    assert.equal(validateUrl('https://example.com/', sibling).ok, true, pattern);
  }
});

test('a bare star is never a valid exact hostname allowlist entry', () => {
  for (const pattern of ['*', ' * ', '\t*']) {
    const opts = {
      ...HTTP,
      allowSingleLabelHostnames: true,
      hostPolicy: { allow: [pattern] },
    };
    assert.equal(validateUrl('https://*/', opts).code, 'HOST_NOT_ALLOWED', pattern);
    assert.equal(validateUrl('https://example.com/', opts).code, 'HOST_NOT_ALLOWED', pattern);
    assert.equal(isPublicHostname('*', opts), false, pattern);
    const guard = createGuard(opts);
    assert.deepEqual([...guard.options.hostPolicy.allow], [], pattern);
    assert.equal(guard.validate('https://*/').code, 'HOST_NOT_ALLOWED', pattern);

    const sibling = {
      ...HTTP,
      allowSingleLabelHostnames: true,
      hostPolicy: { allow: [pattern, 'example.com'] },
    };
    assert.equal(validateUrl('https://*/', sibling).code, 'HOST_NOT_ALLOWED', pattern);
    assert.equal(validateUrl('https://example.com/', sibling).ok, true, pattern);
  }
});

test('unicode dot-only allowlist bases are invalid without blocking valid siblings', () => {
  const dotSeparators = ['\u3002', '\uFF0E', '\uFF61'];
  for (const dot of dotSeparators) {
    for (const prefix of ['*.', '.']) {
      const malformed = `${prefix}${dot}`;
      const alone = {
        ...HTTP,
        hostPolicy: { allow: [malformed] },
      };
      assert.equal(validateUrl('https://example.com/', alone).code, 'HOST_NOT_ALLOWED', malformed);
      const emptyGuard = createGuard(alone);
      assert.deepEqual([...emptyGuard.options.hostPolicy.allow], [], malformed);

      const sibling = {
        ...HTTP,
        hostPolicy: { allow: [malformed, 'example.com'] },
      };
      assert.equal(validateUrl('https://example.com/', sibling).ok, true, malformed);
      assert.equal(validateUrl('https://sub.example.com/', sibling).ok, true, malformed);
      assert.equal(validateUrl('https://evil.com/', sibling).code, 'HOST_NOT_ALLOWED', malformed);
      const guard = createGuard(sibling);
      assert.deepEqual([...guard.options.hostPolicy.allow], ['example.com'], malformed);
      assert.equal(guard.validate('https://example.com/').ok, true, malformed);
    }
  }
});

test('trailing IDNA dot separators are stripped from valid allowlist entries', () => {
  for (const dot of ['\u3002', '\uFF0E', '\uFF61']) {
    for (const pattern of [`example.com${dot}`, `*.example.com${dot}`]) {
      const opts = { ...HTTP, hostPolicy: { allow: [pattern] } };
      assert.equal(validateUrl('https://example.com/', opts).ok, true, pattern);
      assert.equal(validateUrl('https://sub.example.com/', opts).ok, true, pattern);
      const guard = createGuard(opts);
      assert.equal(guard.options.hostPolicy.allow[0].endsWith(dot), false, pattern);
    }
  }
});

test('invalid allowlist entries do not weaken a surviving valid entry', () => {
  const opts = { ...HTTP, hostPolicy: { allow: [' ', 'example.com', 42] } };
  assert.equal(validateUrl('https://example.com/', opts).ok, true);
  assert.equal(validateUrl('https://sub.example.com/', opts).ok, true);
  assert.equal(validateUrl('https://evil.com/', opts).code, 'HOST_NOT_ALLOWED');
  assert.equal(isPublicHostname('example.com', opts), true);
  assert.equal(isPublicHostname('evil.com', opts), false);
});

test('built-in and custom denies always beat single-label exceptions', () => {
  for (const host of ['localhost', 'metadata']) {
    assert.equal(validateUrl(`https://${host}/`, { ...HTTP, allowSingleLabelHostnames: true }).code, 'HOST_DENIED', host);
    assert.equal(validateUrl(`https://${host}/`, { ...HTTP, hostPolicy: { allow: [host] } }).code, 'HOST_DENIED', host);
  }
  const conflict = { ...HTTP, hostPolicy: { allow: ['intranet'], deny: ['intranet'] } };
  assert.equal(validateUrl('https://intranet/', conflict).code, 'HOST_DENIED');
  const denySubtree = { ...HTTP, hostPolicy: { deny: ['intranet'] } };
  assert.equal(validateUrl('https://foo.intranet/', denySubtree).code, 'HOST_DENIED');
});

test('default ports are accepted', () => {
  assert.equal(validateUrl('https://example.com:443/', HTTP).ok, true);
  assert.equal(validateUrl('http://example.com:80/', HTTP).ok, true);
  assert.equal(validateUrl('https://example.com:8443/', HTTP).code, 'PORT_FORBIDDEN');
});

test('port 0 and out-of-range ports are rejected', () => {
  assert.equal(validateUrl('http://example.com:0/', HTTP).code, 'PORT_FORBIDDEN');
  assert.equal(validateUrl('http://example.com:65536/', HTTP).ok, false);
});

test('allowedPorts array', () => {
  const opts = { ...HTTP, allowedPorts: [8443] };
  assert.equal(validateUrl('https://example.com:8443/', opts).ok, true);
  assert.equal(validateUrl('https://example.com/', opts).code, 'PORT_FORBIDDEN');
});

test('allowedPorts any', () => {
  const opts = { ...HTTP, allowedPorts: 'any' };
  assert.equal(validateUrl('https://example.com:8443/', opts).ok, true);
});

test('host allow list', () => {
  const opts = { ...HTTP, hostPolicy: { allow: ['example.com'] } };
  assert.equal(validateUrl('https://example.com/', opts).ok, true);
  assert.equal(validateUrl('https://sub.example.com/', opts).ok, true);
  assert.equal(validateUrl('https://evil.com/', opts).code, 'HOST_NOT_ALLOWED');
  assert.equal(validateUrl('https://evil-example.com/', opts).code, 'HOST_NOT_ALLOWED');
});

test('host deny takes precedence over allow', () => {
  const opts = { ...HTTP, hostPolicy: { allow: ['example.com'], deny: ['admin.example.com'] } };
  assert.equal(validateUrl('https://admin.example.com/', opts).code, 'HOST_DENIED');
});

test('wildcard host patterns', () => {
  const opts = { ...HTTP, hostPolicy: { allow: ['*.example.com'] } };
  assert.equal(validateUrl('https://api.example.com/', opts).ok, true);
  assert.equal(validateUrl('https://example.com/', opts).ok, true);
  assert.equal(validateUrl('https://notexample.com/', opts).code, 'HOST_NOT_ALLOWED');
});

test('public suffix allowlist requires explicit opt-in', () => {
  const opts = { ...HTTP, hostPolicy: { allow: ['com'] } };
  assert.equal(validateUrl('https://example.com/', opts).code, 'HOST_NOT_ALLOWED');
  assert.equal(validateUrl('https://com/', opts).code, 'HOST_NOT_ALLOWED');
  const permissive = { ...HTTP, hostPolicy: { allow: ['com'], allowPublicSuffix: true } };
  assert.equal(validateUrl('https://example.com/', permissive).ok, true);
});

test('isPublicHostname checks hostname policy', () => {
  assert.equal(isPublicHostname('example.com', HTTP), true);
  assert.equal(isPublicHostname('127.0.0.1', HTTP), false);
  assert.equal(isPublicHostname('localhost', HTTP), false);
  assert.equal(isPublicHostname('', HTTP), false);
});

test('custom CIDR allow and deny', () => {
  const deny = { ...HTTP, denyCidrs: ['8.8.8.0/24'] };
  assert.equal(validateUrl('https://8.8.8.8/', deny).code, 'HOST_DENIED');
  const allow = { ...HTTP, allowCidrs: ['1.1.1.0/24'] };
  assert.equal(validateUrl('https://1.1.1.1/', allow).ok, true);
  assert.equal(validateUrl('https://8.8.8.8/', allow).code, 'HOST_NOT_ALLOWED');
});

test('createGuard compiles a reusable policy', () => {
  const guard = createGuard({ ...HTTP, hostPolicy: { allow: ['example.com'] } });
  assert.equal(guard.validate('https://example.com/').ok, true);
  assert.throws(() => guard.assert('https://evil.com/'));
  assert.equal(guard.isPublicHostname('example.com'), true);
  assert.equal(Object.isFrozen(guard.options), true);
});
