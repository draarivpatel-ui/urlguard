// Strict URL parser, policy engine and synchronous validator.
// The WHATWG parser is used only AFTER hostile-input checks, because it
// normalizes many SSRF payloads (decimal IP, shorthand, backslashes) silently.

const { guardError, fail, redactInput } = require('./errors.cjs');
const { classifyIp, normalizeIp, cidrContains, parseCidr } = require('./ip.cjs');

const CONTROL_RE = /[\u0000-\u001f\u007f-\u009f]/;
const WHITESPACE_RE = /\s/;
const IDNA_DOT_SEPARATOR_RE = /[.\u3002\uFF0E\uFF61]/;
const IDNA_TRAILING_DOT_RE = /[.\u3002\uFF0E\uFF61]$/;
const IDNA_DOT_ONLY_RE = /^[.\u3002\uFF0E\uFF61]+$/;
const DEFAULT_MAX_INPUT_LENGTH = 8192;
const DEFAULT_SCHEMES = ['https:'];
const DEFAULT_PORTS = { 'http:': 80, 'https:': 443 };

const BLOCKED_HOSTNAMES = new Set([
  'localhost', 'metadata', 'metadata.google.internal', 'metadata.goog',
  'metadata.azure.com', 'instance-data', 'instance-data.ec2.internal',
  'kubernetes.default.svc', 'kubernetes.default', 'api.internal', 'home.arpa',
]);
const BLOCKED_HOST_SUFFIXES = [
  '.internal', '.localhost', '.local', '.localdomain', '.home.arpa',
  '.in-addr.arpa', '.ip6.arpa', '.onion',
];
const PUBLIC_SUFFIXES = new Set([
  'com', 'net', 'org', 'edu', 'gov', 'mil', 'int', 'io', 'co', 'ai', 'app', 'dev',
  'xyz', 'info', 'biz', 'me', 'tv', 'us', 'uk', 'de', 'fr', 'jp', 'cn', 'in', 'au',
  'ca', 'br', 'nl', 'se', 'no', 'fi', 'es', 'it', 'ru', 'ch', 'at', 'be', 'dk',
  'co.uk', 'org.uk', 'com.au', 'co.jp', 'co.nz', 'com.br', 'co.in',
]);

function normalizeSchemes(schemes) {
  const list = typeof schemes === 'string'
    ? [schemes]
    : (Array.isArray(schemes) ? schemes : DEFAULT_SCHEMES);
  const result = [];
  for (const raw of list) {
    if (typeof raw !== 'string') continue;
    let scheme = raw.trim().toLowerCase();
    if (!scheme) continue;
    if (!scheme.endsWith(':')) scheme += ':';
    if (!/^[a-z][a-z\d+.-]*:$/.test(scheme)) continue;
    result.push(scheme);
  }
  return Array.from(new Set(result));
}

/**
 * Read an option only when it is an own property. A polluted Object.prototype
 * must never be able to weaken a policy, inject a resolver or swap fetch.
 */
function ownOption(source, key) {
  if (source === null || typeof source !== 'object') return undefined;
  return Object.hasOwn(source, key) ? source[key] : undefined;
}

function copyStrings(value) {
  return listOf(value).filter((entry) => typeof entry === 'string');
}

/** A single string or a Set is read as a list instead of being ignored. */
function listOf(value) {
  if (typeof value === 'string') return [value];
  if (value instanceof Set) return [...value];
  return Array.isArray(value) ? value : [];
}

// Shorthand is read as another block (172.16/12 as 172.0.0.0/12), so IPv4
// entries in lists need four decimal parts without leading zeros.
const FULL_IPV4_RE = /^(?:(?:0|[1-9]\d{0,2})\.){3}(?:0|[1-9]\d{0,2})(?:\/|$)/;

/**
 * Copy an address range list with every entry trimmed. A value that is not a
 * list and an entry that cannot be read are errors, because skipping them would
 * silently weaken the policy.
 */
function copyCidrs(value, name) {
  if (value !== undefined && value !== null && typeof value !== 'string'
    && !Array.isArray(value) && !(value instanceof Set)) {
    throw guardError('INVALID_OPTIONS', `${name} must be an array, a Set or a string`, value);
  }
  return Array.from(listOf(value), (raw, index) => {
    const entry = typeof raw === 'string' ? raw.trim() : raw;
    if (parseCidr(entry) !== null && (entry.includes(':') || FULL_IPV4_RE.test(entry))) return entry;
    const shown = typeof raw === 'string' ? `"${redactInput(raw)}"` : redactInput(raw) || String(raw);
    throw guardError('INVALID_OPTIONS', `${name}[${index}] is not an IP address or CIDR block: ${shown}`, raw);
  });
}

function normalizeHostPattern(entry) {
  const info = hostPatternInfo(entry);
  return info.valid ? info.normalized : '';
}

function copyNormalizedHostPatterns(value, name) {
  if (value !== undefined && value !== null && typeof value !== 'string'
    && !Array.isArray(value) && !(value instanceof Set)) {
    throw guardError('INVALID_OPTIONS', `${name} must be an array, a Set or a string`, value);
  }
  return copyStrings(value)
    .map((entry) => normalizeHostPattern(entry))
    .filter((entry) => entry.length > 0);
}

function normalizeHostPolicy(policy) {
  const source = policy && typeof policy === 'object' ? policy : {};
  const rawAllow = ownOption(source, 'allow');
  return {
    allow: copyNormalizedHostPatterns(rawAllow, 'hostPolicy.allow'),
    deny: copyNormalizedHostPatterns(ownOption(source, 'deny'), 'hostPolicy.deny'),
    allowPublicSuffix: ownOption(source, 'allowPublicSuffix') === true,
    allowlistConfigured: ownOption(source, 'allowlistConfigured') === true || listOf(rawAllow).length > 0,
  };
}

function normalizeOptions(options) {
  const opts = options && typeof options === 'object' ? options : {};
  const allowedSchemes = normalizeSchemes(ownOption(opts, 'allowedSchemes'));
  const rawPorts = ownOption(opts, 'allowedPorts');
  const allowedPorts = rawPorts === undefined ? 'default-only' : rawPorts;
  const maxInputLength = ownOption(opts, 'maxInputLength');
  const rebindDelayMs = ownOption(opts, 'rebindDelayMs');
  const maxRedirects = ownOption(opts, 'maxRedirects');
  return {
    allowedSchemes,
    allowUserinfo: ownOption(opts, 'allowUserinfo') === true,
    allowedPorts: Array.isArray(allowedPorts) ? allowedPorts.slice() : allowedPorts,
    hostPolicy: normalizeHostPolicy(ownOption(opts, 'hostPolicy')),
    allowSingleLabelHostnames: ownOption(opts, 'allowSingleLabelHostnames') === true,
    allowLoopback: ownOption(opts, 'allowLoopback') === true,
    maxInputLength: Number.isInteger(maxInputLength) && maxInputLength > 0
      ? maxInputLength : DEFAULT_MAX_INPUT_LENGTH,
    idna: ownOption(opts, 'idna') === 'allow-unicode' ? 'allow-unicode' : 'ascii-only',
    allowCidrs: copyCidrs(ownOption(opts, 'allowCidrs'), 'allowCidrs'),
    denyCidrs: copyCidrs(ownOption(opts, 'denyCidrs'), 'denyCidrs'),
    dns: ownOption(opts, 'dns'),
    checkRebinding: ownOption(opts, 'checkRebinding') === true,
    rebindDelayMs: Number.isFinite(rebindDelayMs) && rebindDelayMs >= 0
      ? rebindDelayMs : 50,
    maxRedirects: Number.isInteger(maxRedirects) && maxRedirects >= 0
      ? maxRedirects : 5,
  };
}

/** Reject hostile literal forms before the WHATWG parser can normalize them away. */
function precheck(input, opts) {
  if (typeof input !== 'string') return fail('INVALID_URL', 'URL must be a string', input);
  if (input.length === 0) return fail('INVALID_URL', 'URL is empty', input);
  if (input.length > opts.maxInputLength) return fail('INPUT_TOO_LARGE', `URL exceeds ${opts.maxInputLength} characters`, input);
  if (CONTROL_RE.test(input)) return fail('INVALID_URL', 'control character in URL', input);
  if (input.includes('\u0000')) return fail('INVALID_URL', 'null byte in URL', input);
  if (input.includes('\\')) return fail('INVALID_URL', 'backslash in URL', input);
  if (WHITESPACE_RE.test(input)) return fail('INVALID_URL', 'whitespace in URL', input);
  if (input.trim() !== input) return fail('INVALID_URL', 'leading or trailing whitespace in URL', input);
  if (input.startsWith('//')) return fail('INVALID_URL', 'scheme-relative URLs are not allowed', input);
  return null;
}

function stripTrailingDots(host) {
  let result = host;
  while (result.endsWith('.')) result = result.slice(0, -1);
  return result;
}

function stripTrailingPatternDots(host) {
  let result = host;
  while (IDNA_TRAILING_DOT_RE.test(result)) result = result.slice(0, -1);
  return result;
}

/** A unicode pattern is compared in the punycode form that the URL parser returns. */
function asciiHost(host) {
  if (!/[^\x21-\x7e]/.test(host) || /[/?#@:\\]/.test(host)) return host;
  try {
    return new URL(`http://${host}`).hostname;
  } catch {
    return host;
  }
}

function hostPatternInfo(pattern) {
  const invalid = { valid: false, exact: false, base: '', singleLabel: false, knownPublicSuffix: false, normalized: '' };
  if (typeof pattern !== 'string') return invalid;
  const raw = pattern.trim().toLowerCase();
  if (!raw || WHITESPACE_RE.test(raw) || raw === '*') return invalid;

  let exact = true;
  let prefix = '';
  let base = raw;
  if (base.startsWith('*.')) {
    exact = false;
    prefix = '*.';
    base = base.slice(2);
  } else if (base.startsWith('.')) {
    exact = false;
    prefix = '.';
    base = base.slice(1);
  }
  if (base.length === 0 || IDNA_DOT_ONLY_RE.test(base)) return invalid;
  base = asciiHost(stripTrailingPatternDots(base));
  if (base.length === 0 || base === '*') return invalid;
  return {
    valid: true,
    exact,
    base,
    singleLabel: !IDNA_DOT_SEPARATOR_RE.test(base),
    knownPublicSuffix: PUBLIC_SUFFIXES.has(base),
    normalized: `${prefix}${base}`,
  };
}

function exactInternalSingleLabelPattern(info) {
  return info.valid && info.exact && info.singleLabel && !info.knownPublicSuffix;
}

function hostPatternMatches(host, pattern) {
  const info = hostPatternInfo(pattern);
  if (!info.valid) return false;
  return host === info.base || host.endsWith(`.${info.base}`);
}

/** A denied address also covers its IPv4-mapped, bracketed and uncompressed spellings. */
function ipPatternMatches(host, pattern) {
  const ip = normalizeIp(pattern);
  return ip !== null && cidrContains(ip, host);
}

function hostAllowPatternMatches(host, pattern) {
  const info = hostPatternInfo(pattern);
  if (!info.valid) return false;
  if (exactInternalSingleLabelPattern(info)) return host === info.base;
  return host === info.base || host.endsWith(`.${info.base}`);
}

function exactHostPatternMatches(host, pattern) {
  const info = hostPatternInfo(pattern);
  return info.valid && info.exact && host === info.base;
}

function isPublicSuffixPattern(pattern) {
  const info = hostPatternInfo(pattern);
  if (!info.valid) return false;
  if (info.knownPublicSuffix) return true;
  return info.singleLabel && !exactInternalSingleLabelPattern(info);
}

function checkHostPolicy(hostname, hostPolicy) {
  const host = stripTrailingDots(hostname.toLowerCase());
  const deny = Array.isArray(hostPolicy.deny) ? hostPolicy.deny : [];
  const allow = Array.isArray(hostPolicy.allow) ? hostPolicy.allow : [];
  if (BLOCKED_HOSTNAMES.has(host)) return fail('HOST_DENIED', 'hostname is on the built-in deny list', host);
  for (const suffix of BLOCKED_HOST_SUFFIXES) {
    if (host.endsWith(suffix)) return fail('HOST_DENIED', `hostname ends with blocked suffix ${suffix}`, host);
  }
  for (const pattern of deny) {
    if (hostPatternMatches(host, pattern) || ipPatternMatches(host, pattern)) return fail('HOST_DENIED', `hostname denied by policy (${pattern})`, host);
  }
  if (allow.length > 0 || hostPolicy.allowlistConfigured === true) {
    const evaluations = allow.map((pattern) => ({
      pattern,
      matches: hostAllowPatternMatches(host, pattern),
      publicSuffix: isPublicSuffixPattern(pattern),
    }));
    if (hostPolicy.allowPublicSuffix !== true) {
      const forbidden = evaluations
        .filter((entry) => entry.publicSuffix)
        .map((entry) => entry.pattern)
        .sort();
      if (forbidden.length > 0) {
        return fail('HOST_NOT_ALLOWED', `public suffix cannot be allowlisted (${forbidden[0]})`, host);
      }
    }
    if (!evaluations.some((entry) => entry.matches)) {
      return fail('HOST_NOT_ALLOWED', 'hostname is not on the allow list', host);
    }
  }
  return null;
}

function singleLabelHostnameAllowed(host, opts) {
  if (opts.allowSingleLabelHostnames === true) return true;
  const allow = Array.isArray(opts.hostPolicy.allow) ? opts.hostPolicy.allow : [];
  return allow.some((pattern) => exactHostPatternMatches(host, pattern));
}

/** Validate the string and return a URL object. Synchronous, no network I/O. */
function validateUrl(input, options) {
  const opts = normalizeOptions(options);
  const pre = precheck(input, opts);
  if (pre) return pre;

  // Check the raw scheme before WHATWG normalization or authority inspection.
  const rawSchemeMatch = /^([a-z][a-z\d+.-]*):/i.exec(input);
  const rawScheme = rawSchemeMatch ? `${rawSchemeMatch[1].toLowerCase()}:` : '';
  if (rawScheme && !opts.allowedSchemes.includes(rawScheme)) {
    return fail('UNSAFE_SCHEME', `scheme ${rawScheme} is not allowed`, input);
  }

  // Examine the raw authority before WHATWG normalization can hide encoded hosts.
  // http, https, ws, wss and ftp have an authority even without both slashes.
  const authorityMatch = /^[a-z][a-z\d+.-]*:\/\/([^/?#]*)/i.exec(input)
    || /^(?:https?|wss?|ftp):\/?([^/?#]*)/i.exec(input);
  const rawAuthority = authorityMatch ? authorityMatch[1] : '';
  if (authorityMatch && rawAuthority.length === 0) {
    return fail('INVALID_URL', 'empty hostname', input);
  }
  if (/%[0-9a-f]{2}/i.test(rawAuthority)) {
    return fail('INVALID_URL', 'percent-encoded characters in authority are not allowed', input);
  }
  if (opts.idna === 'ascii-only' && /[^\x21-\x7e]/.test(rawAuthority)) {
    return fail('UNSUPPORTED_IDNA', 'unicode hostname requires idna: allow-unicode', input);
  }
  if (opts.idna === 'ascii-only' && /\bxn--/i.test(rawAuthority)) {
    return fail('UNSUPPORTED_IDNA', 'punycode hostname requires idna: allow-unicode', input);
  }

  let url;
  try {
    url = new URL(input);
  } catch {
    return fail('INVALID_URL', 'URL could not be parsed', input);
  }
  if (!opts.allowedSchemes.includes(url.protocol)) {
    return fail('UNSAFE_SCHEME', `scheme ${url.protocol} is not allowed`, input);
  }
  if ((url.username || url.password) && !opts.allowUserinfo) {
    return fail('USERINFO_FORBIDDEN', 'embedded credentials are not allowed', input);
  }

  let hostname = url.hostname.toLowerCase();
  if (hostname.startsWith('[') && hostname.endsWith(']')) hostname = hostname.slice(1, -1);
  // A single trailing dot is a valid root-qualified FQDN. A second one leaves
  // an empty label that resolvers normalize inconsistently, so it is rejected.
  if (hostname.endsWith('.')) {
    hostname = hostname.slice(0, -1);
    if (hostname.endsWith('.')) {
      return fail('INVALID_URL', 'hostname contains consecutive dots', input);
    }
  }
  if (!hostname) return fail('INVALID_URL', 'empty hostname', input);
  // A leading dot is an empty first label, which resolvers normalize inconsistently.
  if (hostname.startsWith('.')) return fail('INVALID_URL', 'hostname starts with an empty label', input);
  if (hostname.includes('%')) return fail('INVALID_URL', 'percent-encoded hostname is not allowed', input);
  if (opts.idna === 'ascii-only' && /[^\x21-\x7e]/.test(hostname)) {
    return fail('UNSUPPORTED_IDNA', 'unicode hostname requires idna: allow-unicode', input);
  }
  if (hostname.length > 253 || hostname.split('.').some((label) => label.length > 63)) {
    return fail('INVALID_URL', 'hostname or label is too long', input);
  }
  if (hostname.includes('..')) {
    return fail('INVALID_URL', 'hostname contains consecutive dots', input);
  }

  const ipClass = classifyIp(hostname);
  if (ipClass === 'invalid' && !hostname.includes('.') && !singleLabelHostnameAllowed(hostname, opts)) {
    return fail('HOST_DENIED', 'single-label hostnames are not allowed', input);
  }
  const loopbackAllowed = opts.allowLoopback === true && ipClass === 'loopback';
  if ((ipClass === 'private' || (ipClass !== 'public' && ipClass !== 'invalid')) && !loopbackAllowed) {
    return fail('PRIVATE_IP', `host resolves to a non-public range (${ipClass})`, input);
  }
  if (ipClass === 'public' || loopbackAllowed) {
    for (const cidr of opts.denyCidrs) {
      if (cidrContains(cidr, hostname)) return fail('HOST_DENIED', `host denied by CIDR (${cidr})`, input);
    }
    if (opts.allowCidrs.length > 0 && !opts.allowCidrs.some((cidr) => cidrContains(cidr, hostname))) {
      return fail('HOST_NOT_ALLOWED', 'host is not in an allowed CIDR', input);
    }
  }

  const policyFailure = checkHostPolicy(hostname, hostPolicyOrEmpty(opts));
  if (policyFailure) return { ...policyFailure, input: redactInput(input) };

  const defaultPort = DEFAULT_PORTS[url.protocol];
  const port = url.port ? Number(url.port) : defaultPort;
  if (!url.port && defaultPort === undefined) {
    // Custom schemes have no well-known port; the absence of an explicit port is safe.
    return {
      ok: true,
      url,
      normalized: url.href,
      hostname,
      port: undefined,
      ipClass,
      normalizedIp: normalizeIp(hostname),
    };
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return fail('PORT_FORBIDDEN', 'port is outside 1-65535', input);
  }
  if (opts.allowedPorts === 'default-only') {
    if (port !== defaultPort) {
      return fail('PORT_FORBIDDEN', `only port ${defaultPort} is allowed for ${url.protocol}`, input);
    }
  } else if (Array.isArray(opts.allowedPorts)) {
    if (!opts.allowedPorts.includes(port)) return fail('PORT_FORBIDDEN', `port ${port} is not allowed`, input);
  } else if (opts.allowedPorts !== 'any') {
    return fail('PORT_FORBIDDEN', 'allowedPorts must be an array, default-only or any', input);
  }

  return {
    ok: true,
    url,
    normalized: url.href,
    hostname,
    port,
    ipClass,
    normalizedIp: normalizeIp(hostname),
  };
}

function hostPolicyOrEmpty(opts) {
  return opts.hostPolicy && typeof opts.hostPolicy === 'object' ? opts.hostPolicy : {};
}

/** Throwing variant. Error codes are stable; stacks contain no internal frames. */
function assertSafeUrl(input, options) {
  const result = validateUrl(input, options);
  if (!result.ok) throw guardError(result.code, result.detail, input);
  return result;
}

/** Check a hostname against host policy only. Returns true when allowed. */
function isPublicHostname(hostname, options) {
  const opts = normalizeOptions(options);
  if (typeof hostname !== 'string' || !hostname) return false;
  let host = stripTrailingDots(hostname.toLowerCase().replace(/^\[|\]$/g, ''));
  if (!host || host.startsWith('.') || host.includes('..')) return false;
  // Only plain ASCII host characters count. Unicode dot and digit lookalikes
  // are folded into a different host by an IDNA-aware parser downstream, so a
  // policy check on the raw string would approve a host that resolves elsewhere.
  if (!/^[a-z0-9._:-]+$/.test(host)) return false;
  // Read shorthand, octal and hex addresses exactly as the URL parser will.
  if (!host.includes(':')) {
    try {
      host = new URL(`http://${host}/`).hostname;
    } catch {
      return false;
    }
  }
  const ipClass = classifyIp(host);
  if (ipClass === 'invalid' && !host.includes('.') && !singleLabelHostnameAllowed(host, opts)) return false;
  if (host.includes(':')) {
    // A colon-bearing host must be a public IPv6 literal, never a DNS name.
    if (ipClass !== 'public' && !(opts.allowLoopback === true && ipClass === 'loopback')) return false;
  } else if (ipClass !== 'public' && ipClass !== 'invalid' && !(opts.allowLoopback === true && ipClass === 'loopback')) {
    // IP literals must be public unless loopback is explicitly allowed; plain DNS names are verified at resolution time.
    return false;
  }
  for (const cidr of opts.denyCidrs) if (cidrContains(cidr, host)) return false;
  if (opts.allowCidrs.length > 0 && !opts.allowCidrs.some((cidr) => cidrContains(cidr, host))) return false;
  return checkHostPolicy(host, hostPolicyOrEmpty(opts)) === null;
}

/** Freeze a normalized policy, including every nested array, so a guard cannot drift. */
function freezePolicy(opts) {
  Object.freeze(opts.allowedSchemes);
  if (Array.isArray(opts.allowedPorts)) Object.freeze(opts.allowedPorts);
  Object.freeze(opts.allowCidrs);
  Object.freeze(opts.denyCidrs);
  Object.freeze(opts.hostPolicy.allow);
  Object.freeze(opts.hostPolicy.deny);
  Object.freeze(opts.hostPolicy);
  Object.freeze(opts);
  return opts;
}

/** Compile a reusable policy object. */
function createGuard(options) {
  const opts = freezePolicy(normalizeOptions(options));
  return {
    validate: (input) => validateUrl(input, opts),
    assert: (input) => assertSafeUrl(input, opts),
    isPublicHostname: (host) => isPublicHostname(host, opts),
    options: Object.freeze({ ...opts }),
  };
}



exports.normalizeOptions = normalizeOptions;
exports.ownOption = ownOption;
exports.copyCidrs = copyCidrs;
exports.validateUrl = validateUrl;
exports.assertSafeUrl = assertSafeUrl;
exports.isPublicHostname = isPublicHostname;
exports.createGuard = createGuard;
