// Node.js HTTP transport that connects only to addresses checked by urlguard.
// This module is loaded through the runtime/node subpath, never by the edge-safe root.

const { lookup } = require('node:dns/promises');
const { isIP } = require('node:net');
const { pipeline } = require('node:stream');
const { createBrotliDecompress, createGunzip, createInflate } = require('node:zlib');
const { guardError, UrlGuardError } = require('./errors.cjs');
const { normalizeIp } = require('./ip.cjs');
const { validateUrl, normalizeOptions, ownOption } = require('./url.cjs');
const { resolveSafe } = require('./dns.cjs');

const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_BODY_BYTES = 1024 * 1024;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const TOKEN_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const CONTROLLED_HEADERS = new Set([
  'accept-encoding', 'connection', 'content-length', 'expect', 'host', 'keep-alive',
  'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade',
]);
const SENSITIVE_HEADERS = new Set(['authorization', 'cookie', 'proxy-authorization', 'referer']);
const ENTITY_HEADERS = new Set(['content-encoding', 'content-md5', 'content-type']);
const BODY_METHODS = new Set(['PATCH', 'POST', 'PUT']);
const HOP_BY_HOP_HEADERS = new Set([
  'connection', 'content-encoding', 'content-length', 'keep-alive', 'proxy-connection',
  'te', 'trailer', 'transfer-encoding', 'upgrade',
]);

let httpModulesPromise;

function loadHttpModules() {
  if (!httpModulesPromise) {
    httpModulesPromise = Promise.all([import('node:http'), import('node:https')])
      .then(([http, https]) => ({ http, https }));
  }
  return httpModulesPromise;
}

/** Resolve A and AAAA records once with node:dns. */
async function systemResolve(hostname) {
  const answers = await lookup(hostname, { all: true, verbatim: true });
  return answers.map((entry) => entry.address);
}

function now() {
  return typeof performance === 'object' && performance && typeof performance.now === 'function'
    ? performance.now()
    : Date.now();
}

function timeoutError(input) {
  return guardError('REQUEST_TIMEOUT', 'request exceeded its total time limit', input);
}

function makeDeadline(timeoutMs) {
  const end = now() + timeoutMs;
  return {
    remaining(input) {
      const left = end - now();
      if (left <= 0) throw timeoutError(input);
      return left;
    },
  };
}

function raceTimeout(promise, ms, input, signal) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let abortListener = null;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      if (signal && abortListener) signal.removeEventListener('abort', abortListener);
      reject(timeoutError(input));
    }, Math.min(ms, 2_147_483_647));
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (signal && abortListener) signal.removeEventListener('abort', abortListener);
      fn(value);
    };
    promise.then(
      (value) => finish(resolve, value),
      (error) => finish(reject, error),
    );
    if (signal) {
      if (signal.aborted) {
        finish(reject, abortError(input));
        return;
      }
      abortListener = () => finish(reject, abortError(input));
      signal.addEventListener('abort', abortListener, { once: true });
    }
  });
}

function originOf(result) {
  const port = result.port === undefined || result.port === null ? '' : String(result.port);
  return `${result.url.protocol}//${result.hostname}:${port}`;
}

function hopKey(result) {
  return `${originOf(result)}${result.url.pathname}${result.url.search}`;
}

function targetOf(input) {
  if (typeof input === 'string') return input;
  if (input && typeof input === 'object' && typeof input.url === 'string') return input.url;
  return null;
}

function validTimeout(value) {
  if (value === undefined) return DEFAULT_TIMEOUT_MS;
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) {
    throw guardError('INVALID_OPTIONS', 'timeoutMs must be a positive finite number of milliseconds', value);
  }
  return value;
}

function validMaxBodyBytes(value) {
  if (value === undefined) return DEFAULT_MAX_BODY_BYTES;
  if (!Number.isInteger(value) || value < 0) {
    throw guardError('INVALID_OPTIONS', 'maxBodyBytes must be a non-negative integer', value);
  }
  return value;
}

function validCa(value) {
  if (value === undefined) return undefined;
  const copyEntry = (entry) => {
    if (typeof entry === 'string') return entry;
    if (entry instanceof Uint8Array) return Buffer.from(entry);
    return null;
  };
  const invalid = () => guardError('INVALID_OPTIONS', 'ca must be a string, a Uint8Array or an array of those values', typeof value);
  if (!Array.isArray(value)) {
    const copied = copyEntry(value);
    if (copied !== null) return copied;
    throw invalid();
  }
  const copied = value.map(copyEntry);
  if (copied.some((entry) => entry === null)) throw invalid();
  return copied;
}

function listOption(value, name) {
  if (value === undefined) return [];
  if (typeof value === 'string') return [value];
  if (value instanceof Set) return [...value];
  if (Array.isArray(value)) return value.slice();
  throw guardError('INVALID_OPTIONS', `${name} must be an array, a Set or a string`, value);
}

function tokenList(value, name) {
  return listOption(value, name).map((entry, index) => {
    if (typeof entry !== 'string' || !TOKEN_RE.test(entry)) {
      throw guardError('INVALID_OPTIONS', `${name}[${index}] is not a valid HTTP header name`, entry);
    }
    return entry.toLowerCase();
  });
}

function validateMethod(value) {
  if (typeof value !== 'string' || !TOKEN_RE.test(value)) {
    throw guardError('REQUEST_INVALID', 'HTTP method is not a valid token', value);
  }
  return value.toUpperCase();
}

function validateHeaders(value) {
  let headers;
  try {
    headers = new Headers(value || {});
  } catch {
    throw guardError('REQUEST_INVALID', 'HTTP headers could not be read', value);
  }
  const result = new Map();
  for (const [name, headerValue] of headers) {
    if (!TOKEN_RE.test(name)) {
      throw guardError('REQUEST_INVALID', 'HTTP header name is not a valid token', name);
    }
    if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(headerValue) || [...headerValue].some((ch) => ch.charCodeAt(0) > 255)) {
      throw guardError('REQUEST_INVALID', 'HTTP header value is not latin-1 or has a control character', name);
    }
    if (CONTROLLED_HEADERS.has(name)) {
      throw guardError('REQUEST_INVALID', `header ${name} is controlled by the pinned transport`, name);
    }
    result.set(name, headerValue);
  }
  return result;
}

function copyArrayBuffer(buffer) {
  return Buffer.from(new Uint8Array(buffer));
}

function copyView(view) {
  return Buffer.from(new Uint8Array(view.buffer, view.byteOffset, view.byteLength));
}

async function bodyBytes(body) {
  if (body === undefined || body === null) return { bytes: null, contentType: null };
  if (typeof body === 'string') return { bytes: Buffer.from(body, 'utf8'), contentType: 'text/plain;charset=UTF-8' };
  if (body instanceof ArrayBuffer) return { bytes: copyArrayBuffer(body), contentType: null };
  if (ArrayBuffer.isView(body)) return { bytes: copyView(body), contentType: null };
  if (typeof URLSearchParams === 'function' && body instanceof URLSearchParams) {
    return { bytes: Buffer.from(body.toString(), 'utf8'), contentType: 'application/x-www-form-urlencoded;charset=UTF-8' };
  }
  if (typeof Blob === 'function' && body instanceof Blob) {
    return { bytes: copyArrayBuffer(await body.arrayBuffer()), contentType: body.type || null };
  }
  if (body && typeof body.arrayBuffer === 'function') {
    return { bytes: copyArrayBuffer(await body.arrayBuffer()), contentType: null };
  }
  throw guardError(
    'REQUEST_INVALID',
    'body must be a string, ArrayBuffer, typed array, Blob or URLSearchParams so redirects can replay it',
    typeof body,
  );
}

async function initialState(input, init, target) {
  const overrides = init && typeof init === 'object' ? init : {};
  const source = input && typeof input === 'object' ? input : {};
  const isRequest = typeof Request === 'function' && source instanceof Request;
  const sourceOption = (name) => {
    const own = ownOption(source, name);
    if (own !== undefined || !isRequest) return own;
    try {
      return source[name];
    } catch {
      return undefined;
    }
  };
  const methodValue = ownOption(overrides, 'method') !== undefined
    ? ownOption(overrides, 'method')
    : sourceOption('method');
  const method = validateMethod(methodValue === undefined ? 'GET' : methodValue);
  const headersValue = ownOption(overrides, 'headers') !== undefined
    ? ownOption(overrides, 'headers')
    : sourceOption('headers');
  const headers = validateHeaders(headersValue);
  const signal = ownOption(overrides, 'signal') !== undefined
    ? ownOption(overrides, 'signal')
    : sourceOption('signal');
  if (signal !== undefined && signal !== null
    && (typeof signal.aborted !== 'boolean' || typeof signal.addEventListener !== 'function')) {
    throw guardError('REQUEST_INVALID', 'signal must be an AbortSignal', target);
  }

  let bodyValue = ownOption(overrides, 'body');
  const sourceBody = sourceOption('body');
  if (bodyValue === undefined && sourceBody !== undefined && sourceBody !== null) {
    if (typeof source.arrayBuffer === 'function') {
      try {
        bodyValue = await source.arrayBuffer();
      } catch {
        throw guardError('REQUEST_INVALID', 'request body could not be read', target);
      }
    } else {
      bodyValue = sourceBody;
    }
  }
  let body;
  try {
    body = await bodyBytes(bodyValue);
  } catch (error) {
    if (error instanceof UrlGuardError) throw error;
    throw guardError('REQUEST_INVALID', 'request body could not be read', target);
  }
  if ((method === 'GET' || method === 'HEAD') && body.bytes !== null) {
    throw guardError('REQUEST_INVALID', 'GET and HEAD requests cannot carry a body', target);
  }
  if (body.contentType && !headers.has('content-type')) headers.set('content-type', body.contentType);
  return { method, headers, body: body.bytes, signal };
}

function hostHeader(validation) {
  const host = validation.hostname.includes(':') ? `[${validation.hostname}]` : validation.hostname;
  const defaultPort = validation.url.protocol === 'https:' ? 443 : 80;
  return validation.port !== defaultPort ? `${host}:${validation.port}` : host;
}

function decodedUserinfoPart(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function canonicalAddresses(validation, dnsResult) {
  if (validation.normalizedIp) return [validation.normalizedIp];
  if (!dnsResult || dnsResult.skipped || !Array.isArray(dnsResult.addresses) || dnsResult.addresses.length === 0) {
    throw guardError('RESOLUTION_FAILED', 'pinned fetch cannot connect without a checked resolver answer', validation.normalized);
  }
  const result = [];
  const seen = new Set();
  for (const answer of dnsResult.addresses) {
    const normalized = typeof answer === 'string' ? normalizeIp(answer.split('%')[0]) : null;
    if (!normalized) {
      throw guardError('RESOLUTION_FAILED', 'resolver returned an address that cannot be pinned', validation.normalized);
    }
    if (!seen.has(normalized)) {
      seen.add(normalized);
      result.push(normalized);
    }
  }
  return result;
}

async function resolveChecked(validation, opts, deadline, signal) {
  if (validation.normalizedIp) return [validation.normalizedIp];
  let dnsResult;
  try {
    const dnsMs = deadline.remaining(validation.normalized);
    dnsResult = await raceTimeout(
      resolveSafe(validation.hostname, opts, opts),
      dnsMs,
      validation.normalized,
      signal,
    );
  } catch (error) {
    if (error instanceof UrlGuardError) throw error;
    throw guardError('RESOLUTION_FAILED', 'DNS resolution failed', validation.normalized);
  }
  if (!dnsResult.ok) throw guardError(dnsResult.code, dnsResult.detail, validation.normalized);
  return canonicalAddresses(validation, dnsResult);
}

function pinnedLookup(hostname, addresses) {
  return (name, options, callback) => {
    if (name !== hostname) {
      callback(new Error('pinned lookup host mismatch'));
      return;
    }
    const list = addresses.map((address) => ({ address, family: isIP(address) }));
    if (options && options.all) callback(null, list);
    else callback(null, list[0].address, list[0].family);
  };
}

function tlsFailure(error) {
  const code = String(error && error.code ? error.code : '');
  return code.startsWith('ERR_TLS_')
    || code.startsWith('ERR_SSL_')
    || code.includes('CERT')
    || /^(?:EPROTO|UNABLE_TO|DEPTH_ZERO|SELF_SIGNED|SSL)/.test(code);
}

function isUrlGuardError(error) {
  return error instanceof UrlGuardError || (error && error.name === 'UrlGuardError' && typeof error.code === 'string');
}

function transportError(error, url) {
  if (isUrlGuardError(error)) return error;
  const code = String(error && error.code ? error.code : '');
  if (code.startsWith('HPE_')) return guardError('RESPONSE_INVALID', 'HTTP response could not be parsed', url);
  if (tlsFailure(error)) return guardError('TLS_FAILED', 'TLS setup or certificate check failed', url);
  return guardError('REQUEST_FAILED', 'pinned request failed', url);
}

function decoderFactories(encoding, url) {
  if (encoding === undefined || encoding === null || String(encoding).trim() === '') return [];
  const names = String(encoding).split(',').map((part) => part.trim().toLowerCase());
  if (names.some((part) => part.length === 0)) {
    throw guardError('RESPONSE_INVALID', 'response content encoding is empty', url);
  }
  const factories = [];
  for (const name of names) {
    if (name === 'identity') continue;
    if (name === 'gzip' || name === 'x-gzip') factories.push(createGunzip);
    else if (name === 'deflate' || name === 'x-deflate') factories.push(createInflate);
    else if (name === 'br') factories.push(createBrotliDecompress);
    else throw guardError('RESPONSE_INVALID', `response uses unsupported content encoding ${name}`, url);
  }
  return factories.reverse();
}

async function readDecodedBody(response, maxBytes, url) {
  const factories = decoderFactories(response.headers['content-encoding'], url);
  // pipeline passes an early end or an error on to the last stream, pipe would leave it waiting.
  const stream = factories.length === 0
    ? response
    : pipeline([response, ...factories.map((factory) => factory())], () => {});
  let compressedBytes = 0;
  response.on('data', (chunk) => {
    compressedBytes += chunk.length;
  });
  const parts = [];
  let decodedBytes = 0;
  try {
    for await (const chunk of stream) {
      const piece = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      decodedBytes += piece.length;
      if (decodedBytes > maxBytes) {
        throw guardError('RESPONSE_TOO_LARGE', 'response body exceeds the size limit', url);
      }
      parts.push(piece);
    }
  } catch (error) {
    if (isUrlGuardError(error)) throw error;
    if (!(factories.length > 0 && compressedBytes === 0 && response.complete)) {
      throw guardError('RESPONSE_INVALID', 'encoded response body could not be decoded', url);
    }
  }
  if (!response.complete) {
    throw guardError('RESPONSE_INVALID', 'connection closed before the end of the body', url);
  }
  return Buffer.concat(parts);
}

function responseHeaders(rawHeaders, url) {
  const headers = new Headers();
  for (let index = 0; index + 1 < rawHeaders.length; index += 2) {
    const name = rawHeaders[index];
    const value = rawHeaders[index + 1];
    if (HOP_BY_HOP_HEADERS.has(name.toLowerCase())) continue;
    try {
      headers.append(name, value);
    } catch {
      throw guardError('RESPONSE_INVALID', 'response header could not be represented', url);
    }
  }
  return headers;
}

function responseObject(result, url, history) {
  if (result.status < 200 || result.status > 599) {
    throw guardError('RESPONSE_INVALID', 'final HTTP status cannot be represented by fetch Response', url);
  }
  let response;
  try {
    response = new Response(result.body.length === 0 ? null : result.body, {
      status: result.status,
      statusText: result.statusText,
      headers: responseHeaders(result.rawHeaders, url),
    });
  } catch (error) {
    if (isUrlGuardError(error)) throw error;
    throw guardError('RESPONSE_INVALID', 'response could not be represented as a fetch Response', url);
  }
  Object.defineProperties(response, {
    url: { value: url, configurable: true },
    pinnedIp: { value: result.pinnedIp, configurable: true },
    redirects: { value: Object.freeze(history.slice()), configurable: true },
    redirected: { value: history.length > 0, configurable: true },
  });
  return response;
}

function abortError(url) {
  return guardError('REQUEST_FAILED', 'request aborted', url);
}

function performRequest(transport, details) {
  const {
    validation, addresses, method, headers, body, signal, deadline, maxBodyBytes, ca,
  } = details;
  const url = validation.normalized;
  return new Promise((resolve, reject) => {
    const agent = new transport.Agent({ keepAlive: false, maxCachedSessions: 0, proxyEnv: {} });
    let settled = false;
    let timer = null;
    let abortListener = null;
    let req = null;
    const cleanup = () => {
      if (timer) clearTimeout(timer);
      if (signal && abortListener) signal.removeEventListener('abort', abortListener);
    };
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      cleanup();
      try {
        agent.destroy();
      } catch {
        // Agent teardown never changes the result.
      }
      fn(value);
    };
    const fail = (error) => finish(reject, error);
    const succeed = (value) => finish(resolve, value);

    const outgoing = {};
    for (const [name, value] of headers) outgoing[name] = value;
    outgoing.host = hostHeader(validation);
    outgoing['accept-encoding'] = 'gzip, deflate, br';
    outgoing.connection = 'close';
    if (body !== null || BODY_METHODS.has(method)) {
      outgoing['content-length'] = String(body === null ? 0 : body.length);
    }

    const requestOptions = {
      protocol: validation.url.protocol,
      hostname: validation.hostname,
      port: validation.port,
      path: `${validation.url.pathname}${validation.url.search}`,
      method,
      headers: outgoing,
      agent,
      lookup: pinnedLookup(validation.hostname, addresses),
      autoSelectFamily: true,
      autoSelectFamilyAttemptTimeout: 100,
      setHost: false,
    };
    if (validation.url.username || validation.url.password) {
      requestOptions.auth = `${decodedUserinfoPart(validation.url.username)}:${decodedUserinfoPart(validation.url.password)}`;
    }
    if (validation.url.protocol === 'https:') {
      requestOptions.rejectUnauthorized = true;
      requestOptions.minVersion = 'TLSv1.2';
      if (!isIP(validation.hostname)) requestOptions.servername = validation.hostname;
      if (ca !== undefined) requestOptions.ca = ca;
    }

    try {
      req = transport.request(requestOptions);
    } catch (error) {
      try {
        agent.destroy();
      } catch {
        // Agent teardown never changes the result.
      }
      reject(transportError(error, url));
      return;
    }

    // First of all, so that a request destroyed below still has a listener for its late error.
    req.on('error', (error) => {
      fail(transportError(error, url));
    });

    let wait;
    try {
      wait = deadline.remaining(url);
    } catch (error) {
      try {
        req.destroy();
      } catch {
        // Request teardown never changes the result.
      }
      try {
        agent.destroy();
      } catch {
        // Agent teardown never changes the result.
      }
      reject(error);
      return;
    }
    timer = setTimeout(() => {
      const error = timeoutError(url);
      try {
        req.destroy(error);
      } catch {
        // The timeout error is reported below even when destroy itself fails.
      }
      fail(error);
    }, Math.min(wait, 2_147_483_647));

    let connectedAddress = null;
    req.on('socket', (socket) => {
      const capture = () => {
        if (socket && typeof socket.remoteAddress === 'string') connectedAddress = socket.remoteAddress;
      };
      capture();
      if (socket && typeof socket.on === 'function') {
        socket.on('connect', capture);
        socket.on('secureConnect', capture);
      }
    });
    req.on('upgrade', (response, socket) => {
      if (socket && typeof socket.destroy === 'function') socket.destroy();
      fail(guardError('RESPONSE_INVALID', 'protocol upgrade responses are not supported', url));
    });
    req.on('response', (response) => {
      // The body may be refused before anything reads it, a late connection error then has no other listener.
      response.on('error', () => {});
      const rawRemote = connectedAddress || (response.socket && response.socket.remoteAddress) || '';
      const remoteAddress = normalizeIp(rawRemote);
      if (!remoteAddress || !addresses.includes(remoteAddress)) {
        if (response.socket && typeof response.socket.destroy === 'function') response.socket.destroy();
        fail(guardError('REQUEST_FAILED', 'socket peer was not one of the checked addresses', url));
        return;
      }
      readDecodedBody(response, maxBodyBytes, url).then(
        (decoded) => {
          succeed({
            status: response.statusCode,
            statusText: response.statusMessage,
            rawHeaders: response.rawHeaders,
            body: decoded,
            pinnedIp: remoteAddress,
          });
        },
        (error) => {
          fail(error);
        },
      );
    });

    if (signal) {
      if (signal.aborted) {
        const error = abortError(url);
        try {
          req.destroy(error);
        } catch {
          // The abort error is reported below even when destroy itself fails.
        }
        fail(error);
        return;
      }
      abortListener = () => {
        const error = abortError(url);
        try {
          req.destroy(error);
        } catch {
          // The abort error is reported below even when destroy itself fails.
        }
        fail(error);
      };
      signal.addEventListener('abort', abortListener, { once: true });
    }

    try {
      if (body !== null && body.length > 0) {
        req.write(body, () => req.end());
      } else {
        req.end();
      }
    } catch (error) {
      fail(transportError(error, url));
    }
  });
}

function locationValues(rawHeaders) {
  const result = [];
  for (let index = 0; index + 1 < rawHeaders.length; index += 2) {
    if (rawHeaders[index].toLowerCase() === 'location') result.push(rawHeaders[index + 1]);
  }
  return result;
}

function redirectState(status, state, crossOrigin, extraSensitive) {
  const headers = new Map(state.headers);
  let method = state.method;
  let body = state.body;
  if (crossOrigin) {
    for (const name of SENSITIVE_HEADERS) headers.delete(name);
    for (const name of extraSensitive) headers.delete(name);
  }
  const switchToGet = status === 303
    ? method !== 'GET' && method !== 'HEAD'
    : (status === 301 || status === 302) && method === 'POST';
  const dropBody = body !== null && (switchToGet || crossOrigin);
  if (switchToGet) method = 'GET';
  if (dropBody) {
    body = null;
    if (method !== 'HEAD') method = 'GET';
    for (const name of ENTITY_HEADERS) headers.delete(name);
  }
  return { method, headers, body, signal: state.signal };
}

/**
 * Create a fetch-shaped function whose sockets connect only to checked addresses.
 * The original validated name stays in Host, TLS SNI and certificate verification.
 */
function createPinnedFetch(options) {
  const opts = normalizeOptions(options);
  if (opts.dns === undefined) opts.dns = systemResolve;
  const timeoutMs = validTimeout(ownOption(options, 'timeoutMs'));
  const maxBodyBytes = validMaxBodyBytes(ownOption(options, 'maxBodyBytes'));
  const ca = validCa(ownOption(options, 'ca'));
  const extraSensitive = tokenList(ownOption(options, 'sensitiveHeaders'), 'sensitiveHeaders');

  return async function pinnedFetch(input, init) {
    const target = targetOf(input);
    const deadline = makeDeadline(timeoutMs);
    const firstValidation = validateUrl(target, opts);
    if (!firstValidation.ok) throw guardError(firstValidation.code, firstValidation.detail, target);
    let state;
    try {
      const inputMs = deadline.remaining(target);
      state = await raceTimeout(initialState(input, init, target), inputMs, target);
    } catch (error) {
      if (error instanceof UrlGuardError) throw error;
      throw guardError('REQUEST_INVALID', 'request input could not be read', target);
    }
    let http;
    let https;
    try {
      const modulesMs = deadline.remaining(target);
      ({ http, https } = await raceTimeout(loadHttpModules(), modulesMs, target));
    } catch (error) {
      if (error instanceof UrlGuardError) throw error;
      throw guardError('REQUEST_FAILED', 'Node HTTP transport could not be loaded', target);
    }

    let current = firstValidation.normalized;
    const seen = new Set();
    const history = [];

    for (;;) {
      deadline.remaining(current);
      const validation = validateUrl(current, opts);
      if (!validation.ok) throw guardError(validation.code, validation.detail, current);
      if (validation.url.protocol !== 'http:' && validation.url.protocol !== 'https:') {
        throw guardError('UNSAFE_SCHEME', 'pinned fetch supports only http and https URLs', current);
      }
      const key = `${state.method} ${hopKey(validation)}`;
      if (seen.has(key)) throw guardError('REDIRECT_LOOP', 'redirect loop detected', current);
      seen.add(key);

      const addresses = await resolveChecked(validation, opts, deadline, state.signal);
      const transport = validation.url.protocol === 'https:' ? https : http;
      const result = await performRequest(transport, {
        validation,
        addresses,
        method: state.method,
        headers: state.headers,
        body: state.body,
        signal: state.signal,
        deadline,
        maxBodyBytes,
        ca,
      });

      const locations = locationValues(result.rawHeaders);
      if (!REDIRECT_STATUSES.has(result.status) || locations.length === 0) {
        return responseObject(result, validation.normalized, history);
      }
      if (locations.length !== 1) {
        throw guardError('RESPONSE_INVALID', 'redirect response has multiple Location headers', current);
      }
      if (history.length >= opts.maxRedirects) {
        throw guardError('TOO_MANY_HOPS', `more than ${opts.maxRedirects} redirects`, current);
      }
      let nextUrl;
      try {
        nextUrl = new URL(locations[0], current).href;
      } catch {
        throw guardError('INVALID_URL', 'redirect Location could not be parsed', locations[0]);
      }
      const nextValidation = validateUrl(nextUrl, opts);
      if (!nextValidation.ok) throw guardError(nextValidation.code, nextValidation.detail, nextUrl);
      const crossOrigin = originOf(validation) !== originOf(nextValidation);
      history.push(validation.normalized);
      state = redirectState(result.status, state, crossOrigin, extraSensitive);
      current = nextValidation.normalized;
    }
  };
}

exports.createPinnedFetch = createPinnedFetch;
