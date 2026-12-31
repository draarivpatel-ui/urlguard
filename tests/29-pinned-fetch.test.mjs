import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import https from 'node:https';
import zlib from 'node:zlib';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import * as runtimeEsm from '../src/runtime-node.mjs';
import { validateUrl, resolveSafe } from '../src/index.mjs';

const runtimeCjs = createRequire(import.meta.url)('../cjs/runtime-node.cjs');

const CA_CERT = [
  "-----BEGIN CERTIFICATE-----\n",
  "MIIDBjCCAe6gAwIBAgIUMZMQwYMpcaj5I4rN1AAIid3ayYMwDQYJKoZIhvcNAQEL\n",
  "BQAwGzEZMBcGA1UEAwwQdXJsZ3VhcmQgdGVzdCBjYTAeFw0yNjEyMzAyMjAxNDBa\n",
  "Fw0zNjEyMjcyMjAxNDBaMBsxGTAXBgNVBAMMEHVybGd1YXJkIHRlc3QgY2EwggEi\n",
  "MA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDSA4HmEu3+JtYin1FkRdEzvTeW\n",
  "+KhYZG88iae1widQOfQ0X4Ejfehn4VjVz/6XW5n5UeMIWQOUews9kCGChY2YLs9u\n",
  "CvEuAArxayiB6omE1fBh5m5q8NxKZq7dzpoN0FXEFLITEYGbEC2oG9s/HtGN+w5b\n",
  "XeAHVxI3Nga6uE96IClHM0votcH52tC+Alf19/wvBxq9zj63yrPJrPyYSrjD5p5g\n",
  "EsVAxqWFOraITgSE/Yj9fWZLlGF+ry9v8TIo+hEOL6blUA+BhCavnc90QXy1cHsl\n",
  "vRFBD6grUCXELKPYuey85hkSnZXoeNu6huTrjG6fRgkrKA1rFw7d+fwC1MyDAgMB\n",
  "AAGjQjBAMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMB0GA1UdDgQW\n",
  "BBQTvx0lOjlNfo55YChoOyuGrduqmDANBgkqhkiG9w0BAQsFAAOCAQEAbQe18e7n\n",
  "qWf//WaqP55eOIXJrLCXqLDtCyqg+qLN+PIwCe5sh8CahTL4minqOSfm0ALrmEYq\n",
  "n7K5jYorzPiotsEQjC65vdtcid0w4wr4aQIvSPhMKG7cT2wQEeFcxczOEie+Ngyz\n",
  "Q9usZYvBprmbL4vrjSTNa828EJhPFNR7CN3AMkcZVcDx+ub506g8HgjYUxogTPkI\n",
  "oGmzr9qtasFuY+v0jbkuokpgbwAIpTWebNDz0WuqpoUshOfZUMYKkwXeuMKlL5fw\n",
  "Cpz3iJZ5omtQJ/Jiy3DJOLOEzh3asIJ5M7xy1Vl8k5dSBoIkJm3wCxCZfShjoI7q\n",
  "Dalz/huG8Heerg==\n",
  "-----END CERTIFICATE-----\n"
].join('');

const VALID_CERT = [
  "-----BEGIN CERTIFICATE-----\n",
  "MIIDNjCCAh6gAwIBAgIUahMFhjzjP7vYjruSPknwodudSFwwDQYJKoZIhvcNAQEL\n",
  "BQAwGzEZMBcGA1UEAwwQdXJsZ3VhcmQgdGVzdCBjYTAeFw0yNjEyMzAyMjAzNTha\n",
  "Fw0zNjEyMjcyMjAzNThaMBYxFDASBgNVBAMMC2V4YW1wbGUuY29tMIIBIjANBgkq\n",
  "hkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAn1GWeSMzpKDhfTSGNSwDVb0sgepXkLS6\n",
  "hrmoSJoGXSGyjPRCiSD4yA7gLI5OfC0nx8uWZIxtEwsagWyEsaQ5OZonIAUwT+aJ\n",
  "bvl8B1j6B1ZFIjSPcIUs/mYP3JrS6FsPaeVmW2gOFFWweNuPGO/xmk6j13o5TYfE\n",
  "xaR4o9MfhDCsuyVcLjE7sQ04Tr92ZJv9wcyjewvjF0u8dDzMTFc1QhIdqh1qqJJl\n",
  "hiFuMEjmMEbgZmECc6iE+dUmC7jAALBQ5Oc6kmkT/V56UAxmeKjfjeHh4Y2oMQ6y\n",
  "U39dtRfunMVOO4IjFbkv04o1yD7Flifm2dEptqTDqoHD+MISpuiv/wIDAQABo3cw\n",
  "dTAJBgNVHRMEAjAAMAsGA1UdDwQEAwIFoDATBgNVHSUEDDAKBggrBgEFBQcDATAf\n",
  "BgNVHSMEGDAWgBQTvx0lOjlNfo55YChoOyuGrduqmDAlBgNVHREEHjAcggtleGFt\n",
  "cGxlLmNvbYINKi5leGFtcGxlLmNvbTANBgkqhkiG9w0BAQsFAAOCAQEACj8Pheyh\n",
  "qsWX2gzq/IiL/mHJUDRpGDIHSiuGgqFEB20nnBq5YNgBwqs/5Gj8MHrek4IzpZpW\n",
  "HfC0sjRef7LgztJJXosZZHBTD4qS83NnwaSjjzCGIYk3gKUqmdfJcStCe5NSOfWI\n",
  "8WnCYAMNGtf6/pkCt4TpUD+hXKxDDl26YEzmSvE65eGK6aW0jqsS1PNI2IJgccyz\n",
  "CRpKRmSg707Kuxx5HBTOvSRg9zzqF9DyVcuAPRMiy1490nBHhvwUGLG3KJMXc4sg\n",
  "ekluG18v8bwxFBVy8moXHlSTrPn1HkMEzMegGvrEICoR2QoBcPvQqRHlZ63eT/9p\n",
  "LMYjPLdcj3EgsA==\n",
  "-----END CERTIFICATE-----\n"
].join('');

const IP_CERT = [
  "-----BEGIN CERTIFICATE-----\n",
  "MIIDHjCCAgagAwIBAgIUahMFhjzjP7vYjruSPknwodudSF0wDQYJKoZIhvcNAQEL\n",
  "BQAwGzEZMBcGA1UEAwwQdXJsZ3VhcmQgdGVzdCBjYTAeFw0yNjEyMzAyMjAzNTha\n",
  "Fw0zNjEyMjcyMjAzNThaMBQxEjAQBgNVBAMMCTEyNy4wLjAuMTCCASIwDQYJKoZI\n",
  "hvcNAQEBBQADggEPADCCAQoCggEBAJ9RlnkjM6Sg4X00hjUsA1W9LIHqV5C0uoa5\n",
  "qEiaBl0hsoz0Qokg+MgO4CyOTnwtJ8fLlmSMbRMLGoFshLGkOTmaJyAFME/miW75\n",
  "fAdY+gdWRSI0j3CFLP5mD9ya0uhbD2nlZltoDhRVsHjbjxjv8ZpOo9d6OU2HxMWk\n",
  "eKPTH4QwrLslXC4xO7ENOE6/dmSb/cHMo3sL4xdLvHQ8zExXNUISHaodaqiSZYYh\n",
  "bjBI5jBG4GZhAnOohPnVJgu4wACwUOTnOpJpE/1eelAMZnio343h4eGNqDEOslN/\n",
  "XbUX7pzFTjuCIxW5L9OKNcg+xZYn5tnRKbakw6qBw/jCEqbor/8CAwEAAaNhMF8w\n",
  "CQYDVR0TBAIwADALBgNVHQ8EBAMCBaAwEwYDVR0lBAwwCgYIKwYBBQUHAwEwHwYD\n",
  "VR0jBBgwFoAUE78dJTo5TX6OeWAoaDsrhq3bqpgwDwYDVR0RBAgwBocEfwAAATAN\n",
  "BgkqhkiG9w0BAQsFAAOCAQEAEYDmCYO+j4SAvRBVBMM1P2Zd6IjhnERefNSW6kwX\n",
  "QkaqCXW5uXdLvw1jBhiFvkXBPd/yZUjWpfUhwNtuRUuth7pYy65rYsdrBI3f3RtA\n",
  "oCkwrm8Z1Gm2YW/baom/mF/mh45/1OJXR4TVRpJo6FaayZFexFkps3QXxlEqtCnX\n",
  "D/SYUdUfZJy+0yFNgIBrz+KIpmQJ+QCqRrU1kvG0p29T3jvqgc2JjS43mufYuNmD\n",
  "2Jjm559mpvS364WIFKL/VlsokWdTmKdcDerSR1Pq62CMDje39rXaUaS4N1wdg8YM\n",
  "JXsLYEgWsR90xpalOSSAB87mBS+XXSzoZaOg+UYUZtYzwg==\n",
  "-----END CERTIFICATE-----\n"
].join('');

const SERVER_KEY = [
  "-----BEGIN PRI",
  "VATE KEY-----\n",
  "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCfUZZ5IzOkoOF9\n",
  "NIY1LANVvSyB6leQtLqGuahImgZdIbKM9EKJIPjIDuAsjk58LSfHy5ZkjG0TCxqB\n",
  "bISxpDk5micgBTBP5olu+XwHWPoHVkUiNI9whSz+Zg/cmtLoWw9p5WZbaA4UVbB4\n",
  "248Y7/GaTqPXejlNh8TFpHij0x+EMKy7JVwuMTuxDThOv3Zkm/3BzKN7C+MXS7x0\n",
  "PMxMVzVCEh2qHWqokmWGIW4wSOYwRuBmYQJzqIT51SYLuMAAsFDk5zqSaRP9XnpQ\n",
  "DGZ4qN+N4eHhjagxDrJTf121F+6cxU47giMVuS/TijXIPsWWJ+bZ0Sm2pMOqgcP4\n",
  "whKm6K//AgMBAAECggEAK1UEiUQiyrcbPXOowROMgKhoT5mOYYRWa0hZ1g1Wh8Qf\n",
  "jSjuY9+86qTpIhU+kZWyiSv9ZrGvBQvzFJqQaMSS7/DWjWX74u+AF9fxfQodTxuO\n",
  "yCPlk6QVPchCrizKCnqh8Zp8QYZGtg8sZWLKQ+0XGHIlK/lJVqYDxgHa8iv9GXW5\n",
  "ZrH1tg35gde23d+swokrdg2zxN6xkgWWI6SarkSMN/vVfoqPS/QIoaOdKsGiocKt\n",
  "/BucV9MeAdQtYpss/51ZUDkLhBaXLwdGV5Ei/znK+7QoULDOO6KnMOuab4C92ygF\n",
  "4pucGnMPrPxytv6/RQ9MKIRGzGqgQkzoNEl7TxvbyQKBgQDdDjqBGJpUnTulgMvm\n",
  "fW7rnhqSBIm9AKs+oTXYVXUb6pxFa2p1fr9qCcTsDhDTSQpP+gGaE56/GsJtqnsg\n",
  "jgc7tS3cODVmIe0qNBldv+0/Uh8eSzc2yzPVssJxqnmmyaFFb24H4j2XLgEqcXhh\n",
  "jMXkmohwePS5uJdbdVaPV9N/BQKBgQC4gPcHYEaN6/JsVcN/jmRg3i6PLaiPdyLl\n",
  "EYFA/SRFe3qmKOWg7HrdL93anJlmBiOI/KhcBIg+7Z546v3VSyG1f+MFjRWZ/GHT\n",
  "Ve+FjLPWusK4fNumdWVmE7F0x3WwVmGPWCR/TWdQx3wm0jkJoa6gSaWnlI5v0Iz6\n",
  "J3OBAKZ6MwKBgBvLHi/9F+prmoREnV5thvS4/D4/s9G/s8g8HLkGhaLs7JkN2GTN\n",
  "euOqNsg3PIZUOKe1l133+Y2tn6SKOtDtCpvHO+zkZFJjEZ6szkOrTfkYKjF044xQ\n",
  "IEROJYSFGqaN02kXiY4UNAo+Dod3nNsnB/qmM2Fw09RGEUG+jxOWx1DBAoGBAKgK\n",
  "RXMBW6Ec2VGUFxdQ79lN4qfi1Ne9kRmChO9U3zktSjqVmvajCw/y7aOS5x+Fzc2R\n",
  "GCGeuxxdPO0yUXd3Ez+EN5cxtQ/nTo21gg5nZM/Yj0qJ5V/JIk4C96e9llHBit+M\n",
  "TslnDQcEeO2+n9ZG3I3+JZLoeYYbMpsPXWKL3hQDAoGAIBkFRP1jYVkyFyEqne78\n",
  "CYac/q9ElQuEBzpaJyO/2MMsT1TQlObuAZn/bAeIUoyq/qB6u9q1DzyB43huf6cg\n",
  "auk8h4KaGWZ1dramSVXFXVvNjeB1CE7O/lXHMV8xFunc+miRacY+3jfGDwa90Wtt\n",
  "qV+tHm+QbnGZEu9p2Pbp2o8=\n",
  "-----END PRI",
  "VATE KEY-----\n"
].join('');


function bufferBody(body) {
  if (body === undefined || body === null) return Buffer.alloc(0);
  return Buffer.isBuffer(body) ? body : Buffer.from(String(body));
}

function writeSimple(req, res, route) {
  const [status, headers = {}, body] = route;
  const bytes = bufferBody(body);
  const output = { connection: 'close', ...headers };
  const names = Object.keys(output).map((name) => name.toLowerCase());
  if (!names.includes('content-length') && !names.includes('transfer-encoding')) {
    output['content-length'] = String(bytes.length);
  }
  res.writeHead(status, output);
  if (req.method === 'HEAD') res.end();
  else res.end(bytes);
}

async function startServer(t, routes = {}, tls = null) {
  const requests = [];
  const sockets = new Set();
  const snis = [];
  const state = { connections: 0 };

  function handle(req, res) {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      const record = {
        method: req.method,
        path: req.url,
        headers: { ...req.headers },
        rawHeaders: req.rawHeaders.slice(),
        body: Buffer.concat(chunks),
      };
      requests.push(record);
      const route = Object.hasOwn(routes, req.url) ? routes[req.url] : [200, {}, 'ok'];
      if (typeof route === 'function') route(req, res, record);
      else writeSimple(req, res, route);
    });
  }

  const server = tls ? https.createServer(tls, handle) : http.createServer(handle);
  const track = (socket) => {
    state.connections += 1;
    sockets.add(socket);
    if (tls && typeof socket.servername === 'string') snis.push(socket.servername);
    socket.on('close', () => sockets.delete(socket));
  };
  server.on(tls ? 'secureConnection' : 'connection', track);
  server.on('clientError', (error, socket) => {
    if (socket && typeof socket.destroy === 'function') socket.destroy();
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  t.after(() => new Promise((resolve) => {
    for (const socket of sockets) socket.destroy();
    server.close(() => resolve());
    const fallback = setTimeout(resolve, 1000);
    if (typeof fallback.unref === 'function') fallback.unref();
  }));
  return {
    port: server.address().port,
    requests,
    routes,
    snis,
    connections: () => state.connections,
  };
}

function testOptions(resolver, extra = {}) {
  return {
    allowedSchemes: ['http:', 'https:'],
    allowedPorts: 'any',
    allowLoopback: true,
    dns: resolver,
    ...extra,
  };
}

async function loopbackResolver() {
  return ['127.0.0.1'];
}

function pinned(options) {
  return runtimeEsm.createPinnedFetch(options);
}

async function errorCode(promise) {
  try {
    await promise;
  } catch (error) {
    return error && error.code;
  }
  return 'no error';
}

test('loopback is refused unless the explicit allowance is present', async () => {
  const base = { allowedSchemes: ['http:'], allowedPorts: 'any' };
  assert.equal(validateUrl('http://127.0.0.1/', base).code, 'PRIVATE_IP');
  assert.equal(validateUrl('http://127.0.0.1/', { ...base, allowLoopback: true }).ok, true);
  assert.equal((await resolveSafe('example.com', { ...base, dns: loopbackResolver })).code, 'PRIVATE_IP');
  assert.equal((await resolveSafe('example.com', { ...base, allowLoopback: true, dns: loopbackResolver })).ok, true);
  assert.equal(validateUrl('http://127.0.0.1/', {
    ...base, allowLoopback: true, denyCidrs: ['127.0.0.1/32'],
  }).code, 'HOST_DENIED');
});

test('the safe fetch control can still be moved by a later lookup', async (t) => {
  const server = await startServer(t, { '/': [200, {}, 'secret-from-loopback'] });
  let lookupNumber = 0;
  const nextAnswer = () => {
    lookupNumber += 1;
    return lookupNumber <= 2 ? '93.184.216.34' : '127.0.0.1';
  };
  const validationResolver = async () => [nextAnswer()];
  const changingLookup = (hostname, options, callback) => {
    const address = nextAnswer();
    if (options && options.all) callback(null, [{ address, family: 4 }]);
    else callback(null, address, 4);
  };
  const testFetch = (url, init = {}) => new Promise((resolve, reject) => {
    const target = new URL(url);
    const req = http.request({
      hostname: target.hostname,
      port: target.port,
      path: `${target.pathname}${target.search}`,
      method: init.method || 'GET',
      lookup: changingLookup,
      agent: false,
    }, (res) => {
      const chunks = [];
      res.on('data', (chunk) => chunks.push(chunk));
      res.on('end', () => resolve({
        status: res.statusCode,
        headers: new Headers(),
        text: async () => Buffer.concat(chunks).toString('utf8'),
      }));
    });
    req.on('error', reject);
    req.end();
  });
  const { createSafeFetch } = await import('../src/index.mjs');
  const safeFetch = createSafeFetch({
    allowedSchemes: ['http:'],
    allowedPorts: 'any',
    allowLoopback: true,
    dns: validationResolver,
    fetch: testFetch,
  });
  const response = await safeFetch(`http://example.com:${server.port}/`);
  assert.equal(await response.text(), 'secret-from-loopback');
});

test('a DNS answer that changes after the check cannot move the connection', async (t) => {
  const server = await startServer(t);
  let calls = 0;
  const resolver = async () => {
    calls += 1;
    return [calls === 1 ? '127.0.0.1' : '10.0.0.5'];
  };
  const fetcher = pinned(testOptions(resolver));
  const response = await fetcher(`http://example.com:${server.port}/`);
  assert.equal(response.status, 200);
  assert.equal(response.redirected, false);
  assert.equal(await response.text(), 'ok');
  assert.equal(calls, 1);
  assert.deepEqual(await resolver(), ['10.0.0.5']);
  assert.equal(server.requests[0].headers.host, `example.com:${server.port}`);
  assert.equal(response.pinnedIp, '127.0.0.1');
  assert.equal(response.url, `http://example.com:${server.port}/`);
});

test('percent encoded and unicode paths keep their URL encoding', async (t) => {
  const server = await startServer(t);
  for (const path of ['/caf%C3%A9?x=%C3%A9', '/café?x=é']) {
    const before = server.requests.length;
    const response = await pinned(testOptions(loopbackResolver))(`http://example.com:${server.port}${path}`);
    assert.equal(response.status, 200);
    assert.equal(server.requests[before].path, '/caf%C3%A9?x=%C3%A9');
  }
});

test('ESM and CommonJS pinned fetch agree', async (t) => {
  const server = await startServer(t);
  for (const runtime of [runtimeEsm, runtimeCjs]) {
    const response = await runtime.createPinnedFetch(testOptions(loopbackResolver))(`http://example.com:${server.port}/`);
    assert.equal(response.status, 200);
    assert.equal(await response.text(), 'ok');
  }
  assert.equal(server.requests.length, 2);
});

test('a Request input keeps its method, headers, body and signal', async (t) => {
  const server = await startServer(t);
  const url = `http://example.com:${server.port}/`;
  const fetcher = pinned(testOptions(loopbackResolver));
  const request = new Request(url, {
    method: 'POST',
    headers: { 'content-type': 'text/plain', 'x-request-input': 'yes' },
    body: 'payload',
    duplex: 'half',
  });
  const response = await fetcher(request);
  assert.equal(response.status, 200);
  assert.equal(server.requests[0].method, 'POST');
  assert.deepEqual(server.requests[0].body, Buffer.from('payload'));
  assert.equal(server.requests[0].headers['x-request-input'], 'yes');

  const controller = new AbortController();
  controller.abort();
  const aborted = new Request(url, { signal: controller.signal });
  assert.equal(await errorCode(fetcher(aborted)), 'REQUEST_FAILED');
  assert.equal(server.requests.length, 1);
});

test('one disallowed answer poisons a multi answer result', async (t) => {
  const server = await startServer(t);
  const mixed = async () => ['127.0.0.1', '10.0.0.5'];
  const code = await errorCode(pinned(testOptions(mixed))(`http://example.com:${server.port}/`));
  assert.equal(code, 'PRIVATE_IP');
  assert.equal(server.requests.length, 0);
});

test('dns false and an empty answer fail closed', async () => {
  const base = { allowedSchemes: ['http:'], allowedPorts: 'any', allowLoopback: true };
  assert.equal(await errorCode(pinned({ ...base, dns: false })('http://example.com/')), 'RESOLUTION_FAILED');
  assert.equal(await errorCode(pinned({ ...base, dns: async () => [] })('http://example.com/')), 'RESOLUTION_FAILED');
});

test('redirects are checked again and credentials do not cross origins', async (t) => {
  const server = await startServer(t);
  server.routes['/start'] = [302, { location: `http://two.example.com:${server.port}/final` }, ''];
  const headers = {
    authorization: 'Bearer token',
    cookie: 'session=secret',
    'proxy-authorization': 'Basic secret',
    referer: 'https://inside.example/',
    'x-token-secret': 'secret',
    'x-normal': 'kept',
  };
  let resolveCalls = 0;
  const countingResolver = async () => {
    resolveCalls += 1;
    return ['127.0.0.1'];
  };
  const response = await pinned(testOptions(countingResolver, { sensitiveHeaders: ['x-token-secret'] }))(
    `http://one.example.com:${server.port}/start`,
    { headers },
  );
  assert.equal(response.status, 200);
  assert.deepEqual(response.redirects, [`http://one.example.com:${server.port}/start`]);
  assert.equal(response.redirected, true);
  assert.equal(server.requests.length, 2);
  assert.equal(server.requests[0].headers.authorization, 'Bearer token');
  const final = server.requests[1];
  for (const name of ['authorization', 'cookie', 'proxy-authorization', 'referer', 'x-token-secret']) {
    assert.equal(final.headers[name], undefined, name);
  }
  assert.equal(final.headers['x-normal'], 'kept');
  assert.equal(final.headers.host, `two.example.com:${server.port}`);
  assert.equal(server.connections(), 2);
  assert.equal(resolveCalls, 2);
});

test('redirect method changes match fetch rules on one origin', async (t) => {
  const server = await startServer(t);
  const expectations = { 301: 'GET', 302: 'GET', 303: 'GET', 307: 'POST', 308: 'POST' };
  for (const [statusText, expected] of Object.entries(expectations)) {
    const status = Number(statusText);
    server.routes[`/start${status}`] = [status, { location: '/final' }, ''];
    const before = server.requests.length;
    const response = await pinned(testOptions(loopbackResolver))(`http://example.com:${server.port}/start${status}`, {
      method: 'POST',
      headers: { 'content-type': 'text/plain' },
      body: 'payload',
    });
    assert.equal(response.status, 200);
    assert.equal(server.requests.length, before + 2);
    const final = server.requests.at(-1);
    assert.equal(final.method, expected, statusText);
    assert.deepEqual(final.body, expected === 'GET' ? Buffer.alloc(0) : Buffer.from('payload'));
  }
});

test('a 307 body is not replayed across an origin boundary', async (t) => {
  const server = await startServer(t);
  server.routes['/start'] = [307, { location: `http://two.example.com:${server.port}/final` }, ''];
  const response = await pinned(testOptions(loopbackResolver))(`http://one.example.com:${server.port}/start`, {
    method: 'POST',
    headers: { 'content-type': 'text/plain' },
    body: 'payload',
  });
  assert.equal(response.status, 200);
  const final = server.requests.at(-1);
  assert.equal(final.method, 'GET');
  assert.deepEqual(final.body, Buffer.alloc(0));
  assert.equal(final.headers['content-type'], undefined);
});

test('a redirect to a name that resolves inside is blocked', async (t) => {
  const server = await startServer(t);
  server.routes['/start'] = [302, { location: `http://inside.example.com:${server.port}/final` }, ''];
  const resolver = async (hostname) => [hostname === 'inside.example.com' ? '10.0.0.5' : '127.0.0.1'];
  assert.equal(
    await errorCode(pinned(testOptions(resolver))(`http://example.com:${server.port}/start`)),
    'PRIVATE_IP',
  );
  assert.equal(server.requests.length, 1);
});

test('redirects to disallowed addresses, loops and hop limits fail', async (t) => {
  const server = await startServer(t);
  server.routes['/inside'] = [302, { location: `http://10.0.0.5:${server.port}/inside` }, ''];
  server.routes['/loop'] = [302, { location: '/loop' }, ''];
  for (let index = 0; index < 7; index += 1) {
    server.routes[`/chain${index}`] = index < 6
      ? [302, { location: `/chain${index + 1}` }, '']
      : [200, {}, 'done'];
  }
  const fetcher = pinned(testOptions(loopbackResolver));
  assert.equal(await errorCode(fetcher(`http://example.com:${server.port}/inside`)), 'PRIVATE_IP');
  assert.equal(await errorCode(fetcher(`http://example.com:${server.port}/loop`)), 'REDIRECT_LOOP');
  assert.equal(await errorCode(fetcher(`http://example.com:${server.port}/chain0`)), 'TOO_MANY_HOPS');
});

test('multiple Location headers are rejected', async (t) => {
  const server = await startServer(t);
  server.routes['/double'] = [302, { location: ['/one', '/two'] }, ''];
  assert.equal(
    await errorCode(pinned(testOptions(loopbackResolver))(`http://example.com:${server.port}/double`)),
    'RESPONSE_INVALID',
  );
});

test('gzip, deflate and brotli bodies are decoded', async (t) => {
  const server = await startServer(t, {
    '/gzip': [200, { 'content-encoding': 'gzip' }, zlib.gzipSync('gzip answer')],
    '/deflate': [200, { 'content-encoding': 'deflate' }, zlib.deflateSync('deflate answer')],
    '/br': [200, { 'content-encoding': 'br' }, zlib.brotliCompressSync('brotli answer')],
  });
  const fetcher = pinned(testOptions(loopbackResolver));
  for (const [path, expected] of [['/gzip', 'gzip answer'], ['/deflate', 'deflate answer'], ['/br', 'brotli answer']]) {
    const response = await fetcher(`http://example.com:${server.port}${path}`);
    assert.equal(await response.text(), expected);
    assert.equal(response.headers.get('content-encoding'), null);
  }
});

test('decoded size is capped and unknown encodings fail', async (t) => {
  const server = await startServer(t, {
    '/bomb': [200, { 'content-encoding': 'gzip' }, zlib.gzipSync(Buffer.alloc(200_000, 65))],
    '/zstd': [200, { 'content-encoding': 'zstd' }, 'abc'],
    '/large': [200, {}, Buffer.alloc(2_000, 66)],
  });
  const fetcher = pinned(testOptions(loopbackResolver, { maxBodyBytes: 1000 }));
  assert.equal(await errorCode(fetcher(`http://example.com:${server.port}/bomb`)), 'RESPONSE_TOO_LARGE');
  assert.equal(await errorCode(fetcher(`http://example.com:${server.port}/zstd`)), 'RESPONSE_INVALID');
  assert.equal(await errorCode(fetcher(`http://example.com:${server.port}/large`)), 'RESPONSE_TOO_LARGE');
});

test('empty encoded answers are fine, truncated encoded and short bodies are errors', async (t) => {
  const compressed = zlib.gzipSync('hello');
  const server = await startServer(t, {
    '/empty-gzip': [200, { 'content-encoding': 'gzip' }, Buffer.alloc(0)],
    '/bad-gzip': [200, { 'content-encoding': 'gzip' }, compressed.subarray(0, 5)],
    '/trailing-gzip': [200, { 'content-encoding': 'gzip' }, Buffer.concat([compressed, Buffer.from('junk')])],
  });
  server.routes['/short'] = (req, res) => {
    res.writeHead(200, { 'content-length': '10', connection: 'close' });
    res.end('abc');
  };
  const fetcher = pinned(testOptions(loopbackResolver));
  server.routes['/moved'] = [301, { location: '/empty-gzip', 'content-encoding': 'gzip' }, Buffer.alloc(0)];
  const empty = await fetcher(`http://example.com:${server.port}/empty-gzip`);
  assert.equal(await empty.text(), '');
  const redirected = await fetcher(`http://example.com:${server.port}/moved`);
  assert.equal(await redirected.text(), '');
  assert.deepEqual(redirected.redirects, [`http://example.com:${server.port}/moved`]);
  assert.equal(await errorCode(fetcher(`http://example.com:${server.port}/bad-gzip`)), 'RESPONSE_INVALID');
  assert.equal(await errorCode(fetcher(`http://example.com:${server.port}/trailing-gzip`)), 'RESPONSE_INVALID');
  assert.equal(await errorCode(fetcher(`http://example.com:${server.port}/short`)), 'RESPONSE_INVALID');
  const head = await fetcher(`http://example.com:${server.port}/bad-gzip`, { method: 'HEAD' });
  assert.equal(await head.text(), '');
});

test('an unknown encoding on an endless body is refused without a stray error', async (t) => {
  const stray = [];
  const onStray = (error) => stray.push(error);
  process.on('uncaughtException', onStray);
  t.after(() => process.off('uncaughtException', onStray));
  const server = await startServer(t);
  server.routes['/zstd'] = (req, res) => {
    res.writeHead(200, { 'content-encoding': 'zstd' });
    const timer = setInterval(() => res.write(Buffer.alloc(70_000, 1)), 5);
    res.on('close', () => clearInterval(timer));
  };
  const fetcher = pinned(testOptions(loopbackResolver));
  assert.equal(await errorCode(fetcher(`http://example.com:${server.port}/zstd`)), 'RESPONSE_INVALID');
  await new Promise((resolve) => setTimeout(resolve, 100));
  assert.deepEqual(stray, []);
});

test('a connection cut inside an encoded body fails at once, not at the deadline', async (t) => {
  const compressed = zlib.gzipSync(Buffer.from(Array.from({ length: 4000 }, (_, index) => (index * 7919) % 251)));
  const server = await startServer(t);
  for (const encoding of ['gzip', 'identity, gzip', 'gzip, gzip']) {
    server.routes['/cut'] = (req, res) => {
      const body = encoding === 'gzip, gzip' ? zlib.gzipSync(compressed) : compressed;
      res.writeHead(200, { 'content-encoding': encoding, 'content-length': String(body.length) });
      res.write(body.subarray(0, body.length >> 1), () => res.socket.destroy());
    };
    const started = Date.now();
    const fetcher = pinned(testOptions(loopbackResolver, { timeoutMs: 8000 }));
    assert.equal(await errorCode(fetcher(`http://example.com:${server.port}/cut`)), 'RESPONSE_INVALID', encoding);
    assert.ok(Date.now() - started < 4000, `${encoding} took ${Date.now() - started}ms`);
  }
});

test('interim 1xx answers are skipped', async (t) => {
  const server = await startServer(t);
  server.routes['/early'] = (req, res) => {
    res.socket.write('HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n');
    writeSimple(req, res, [200, {}, 'ok']);
  };
  const response = await pinned(testOptions(loopbackResolver))(`http://example.com:${server.port}/early`);
  assert.equal(response.status, 200);
  assert.equal(await response.text(), 'ok');
  assert.equal(response.headers.get('link'), null);
});

test('an abort during DNS finishes without waiting for the deadline', async () => {
  const controller = new AbortController();
  const fetcher = pinned(testOptions(() => new Promise(() => {}), { timeoutMs: 5000 }));
  const started = Date.now();
  const timer = setTimeout(() => controller.abort(), 20);
  const code = await errorCode(fetcher('http://example.com/', { signal: controller.signal }));
  clearTimeout(timer);
  assert.equal(code, 'REQUEST_FAILED');
  assert.ok(Date.now() - started < 2000, `abort took ${Date.now() - started}ms`);
});

test('the total deadline covers DNS and a slow body', async (t) => {
  const hanging = () => new Promise(() => {});
  assert.equal(await errorCode(pinned(testOptions(hanging, { timeoutMs: 120 }))('http://example.com/')), 'REQUEST_TIMEOUT');

  const server = await startServer(t);
  server.routes['/slow'] = (req, res) => {
    res.writeHead(200, { 'content-length': '4', connection: 'close' });
    res.write('a');
    const timer = setTimeout(() => res.end('bcd'), 1200);
    res.on('close', () => clearTimeout(timer));
  };
  const fetcher = pinned(testOptions(loopbackResolver, { timeoutMs: 220 }));
  assert.equal(await errorCode(fetcher(`http://example.com:${server.port}/slow`)), 'REQUEST_TIMEOUT');
});

test('a deadline that ends while the request is created leaves no stray error', async (t) => {
  const stray = [];
  const onStray = (error) => stray.push(error);
  process.on('uncaughtException', onStray);
  // An own property hides the clock. Node 18 does not allow a plain assignment.
  const own = Object.getOwnPropertyDescriptor(performance, 'now');
  const realNow = performance.now.bind(performance);
  const restoreClock = () => {
    if (own) Object.defineProperty(performance, 'now', own);
    else delete performance.now;
  };
  t.after(() => {
    restoreClock();
    process.off('uncaughtException', onStray);
  });
  const server = await startServer(t, { '/': [200, {}, 'ok'] });
  // The next look at the clock after the resolver is the one right after the request exists.
  const resolver = async () => {
    await new Promise((resolve) => setImmediate(resolve));
    Object.defineProperty(performance, 'now', { value: () => realNow() + 1_000_000, configurable: true });
    return ['127.0.0.1'];
  };
  assert.equal(await errorCode(pinned(testOptions(resolver))(`http://example.com:${server.port}/`)), 'REQUEST_TIMEOUT');
  restoreClock();
  await new Promise((resolve) => setTimeout(resolve, 100));
  assert.deepEqual(stray, []);
});

test('an expired input deadline leaves no promise rejection behind', async (t) => {
  const stray = [];
  const onStray = (error) => stray.push(error);
  process.on('unhandledRejection', onStray);
  const own = Object.getOwnPropertyDescriptor(performance, 'now');
  const realNow = performance.now.bind(performance);
  const restoreClock = () => {
    if (own) Object.defineProperty(performance, 'now', own);
    else delete performance.now;
  };
  t.after(() => {
    restoreClock();
    process.off('unhandledRejection', onStray);
  });
  let clockCalls = 0;
  Object.defineProperty(performance, 'now', {
    value: () => {
      clockCalls += 1;
      return clockCalls === 1 ? realNow() : realNow() + 1_000_000;
    },
    configurable: true,
  });
  const body = {
    arrayBuffer: () => new Promise((resolve, reject) => {
      setTimeout(() => reject(new Error('unreadable test body')), 20);
    }),
  };
  const fetcher = pinned(testOptions(loopbackResolver, { timeoutMs: 1000 }));
  assert.equal(await errorCode(fetcher('http://example.com/', { method: 'POST', body })), 'REQUEST_TIMEOUT');
  restoreClock();
  await new Promise((resolve) => setTimeout(resolve, 100));
  assert.deepEqual(stray, []);
});

test('the total deadline is shared across redirect hops', async (t) => {
  const server = await startServer(t);
  server.routes['/timed-start'] = (req, res) => {
    const timer = setTimeout(() => writeSimple(req, res, [302, { location: '/timed-final' }, '']), 180);
    res.on('close', () => clearTimeout(timer));
  };
  server.routes['/timed-final'] = (req, res) => {
    const timer = setTimeout(() => writeSimple(req, res, [200, {}, 'done']), 180);
    res.on('close', () => clearTimeout(timer));
  };
  const fetcher = pinned(testOptions(loopbackResolver, { timeoutMs: 300 }));
  assert.equal(await errorCode(fetcher(`http://example.com:${server.port}/timed-start`)), 'REQUEST_TIMEOUT');
});

test('a direct loopback literal connects without a resolver answer', async (t) => {
  const server = await startServer(t);
  let calls = 0;
  const resolver = async () => {
    calls += 1;
    return [];
  };
  const response = await pinned(testOptions(resolver))(`http://127.0.0.1:${server.port}/`);
  assert.equal(response.status, 200);
  assert.equal(calls, 0);
  assert.equal(response.pinnedIp, '127.0.0.1');
  assert.equal(server.requests[0].headers.host, `127.0.0.1:${server.port}`);
});

test('an endless response is stopped by the decoded size limit', async (t) => {
  const server = await startServer(t);
  server.routes['/endless'] = (req, res) => {
    res.writeHead(200, { 'content-encoding': 'gzip', connection: 'close' });
    const gzip = zlib.createGzip();
    gzip.pipe(res);
    const timer = setInterval(() => {
      gzip.write(Buffer.alloc(200, 67));
      gzip.flush();
    }, 5);
    res.on('close', () => {
      clearInterval(timer);
      gzip.destroy();
    });
  };
  const fetcher = pinned(testOptions(loopbackResolver, { maxBodyBytes: 1000, timeoutMs: 3000 }));
  assert.equal(await errorCode(fetcher(`http://example.com:${server.port}/endless`)), 'RESPONSE_TOO_LARGE');
});

test('the total deadline covers a byte by byte TLS handshake', async (t) => {
  const sockets = new Set();
  const server = net.createServer((socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
    socket.write(Buffer.from([0x16]));
    const timer = setInterval(() => socket.write(Buffer.from([0x03])), 80);
    socket.on('close', () => clearInterval(timer));
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  t.after(() => new Promise((resolve) => {
    for (const socket of sockets) socket.destroy();
    server.close(() => resolve());
    const fallback = setTimeout(resolve, 1000);
    if (typeof fallback.unref === 'function') fallback.unref();
  }));
  const port = server.address().port;
  const response = pinned(testOptions(loopbackResolver, { timeoutMs: 240, ca: CA_CERT }))(`https://example.com:${port}/`);
  assert.equal(await errorCode(response), 'REQUEST_TIMEOUT');
});

test('environment proxy variables are not used', async (t) => {
  const server = await startServer(t);
  const names = ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy'];
  const old = new Map(names.map((name) => [name, process.env[name]]));
  for (const name of names) process.env[name] = 'http://127.0.0.1:1';
  try {
    const response = await pinned(testOptions(loopbackResolver))(`http://example.com:${server.port}/`);
    assert.equal(response.status, 200);
  } finally {
    for (const [name, value] of old) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  }
});

test('controlled headers, bad methods and GET bodies are rejected before any socket', async (t) => {
  const server = await startServer(t);
  const fetcher = pinned(testOptions(loopbackResolver));
  const url = `http://example.com:${server.port}/`;
  assert.equal(await errorCode(fetcher(url, { headers: { host: 'evil.example' } })), 'REQUEST_INVALID');
  assert.equal(await errorCode(fetcher(url, { headers: { 'accept-encoding': 'identity' } })), 'REQUEST_INVALID');
  assert.equal(await errorCode(fetcher(url, { headers: { 'x-bad': 'bad\nvalue' } })), 'REQUEST_INVALID');
  assert.equal(await errorCode(fetcher(url, { headers: { 'x-control': 'bad\u0001value' } })), 'REQUEST_INVALID');
  assert.equal(await errorCode(fetcher(url, { headers: { 'x-delete': 'bad\u007fvalue' } })), 'REQUEST_INVALID');
  assert.equal(await errorCode(fetcher(url, { method: 'BAD METHOD' })), 'REQUEST_INVALID');
  assert.equal(await errorCode(fetcher(url, { body: 'not allowed on GET' })), 'REQUEST_INVALID');
  assert.equal(server.requests.length, 0);
  assert.throws(() => pinned(testOptions(loopbackResolver, { timeoutMs: 0 })), (error) => error.code === 'INVALID_OPTIONS');
  assert.throws(() => pinned(testOptions(loopbackResolver, { maxBodyBytes: -1 })), (error) => error.code === 'INVALID_OPTIONS');
  assert.throws(() => pinned(testOptions(loopbackResolver, { ca: 42 })), (error) => error.code === 'INVALID_OPTIONS');
});

function tlsServerOptions(cert) {
  return { key: SERVER_KEY, cert };
}

test('TLS uses the original name for SNI, Host and certificate verification', async (t) => {
  const server = await startServer(t, {}, tlsServerOptions(VALID_CERT));
  const response = await pinned(testOptions(loopbackResolver, { ca: CA_CERT }))(`https://example.com:${server.port}/`);
  assert.equal(response.status, 200);
  assert.deepEqual(server.snis, ['example.com']);
  assert.equal(server.requests[0].headers.host, `example.com:${server.port}`);
  assert.equal(response.pinnedIp, '127.0.0.1');
});

test('HTTPS connections ignore environment proxy variables', async (t) => {
  const server = await startServer(t, {}, tlsServerOptions(VALID_CERT));
  const names = ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy'];
  const old = new Map(names.map((name) => [name, process.env[name]]));
  for (const name of names) process.env[name] = 'http://127.0.0.1:1';
  try {
    const response = await pinned(testOptions(loopbackResolver, { ca: CA_CERT }))(`https://example.com:${server.port}/`);
    assert.equal(response.status, 200);
  } finally {
    for (const [name, value] of old) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  }
});

test('an untrusted or wrong name certificate is rejected', async (t) => {
  const good = await startServer(t, {}, tlsServerOptions(VALID_CERT));
  assert.equal(
    await errorCode(pinned(testOptions(loopbackResolver))(`https://example.com:${good.port}/`)),
    'TLS_FAILED',
  );

  const wrong = await startServer(t, {}, tlsServerOptions(IP_CERT));
  assert.equal(
    await errorCode(pinned(testOptions(loopbackResolver, { ca: CA_CERT }))(`https://example.com:${wrong.port}/`)),
    'TLS_FAILED',
  );
});

test('an HTTPS to HTTP redirect is refused when HTTP is not allowed', async (t) => {
  const server = await startServer(t, {}, tlsServerOptions(VALID_CERT));
  server.routes['/downgrade'] = [302, { location: `http://example.com:${server.port}/plain` }, ''];
  const options = testOptions(loopbackResolver, { ca: CA_CERT, allowedSchemes: ['https:'] });
  assert.equal(await errorCode(pinned(options)(`https://example.com:${server.port}/downgrade`)), 'UNSAFE_SCHEME');
  assert.equal(server.requests.length, 1);
});

test('the edge-safe root never statically loads the Node transport', () => {
  for (const file of ['src/index.mjs', 'src/chain.mjs', 'src/dns.mjs', 'src/url.mjs', 'src/scan.mjs', 'src/ip.mjs', 'src/errors.mjs']) {
    const text = readFileSync(new URL(`../${file}`, import.meta.url), 'utf8');
    assert.ok(!text.includes('node:http'), file);
    assert.ok(!text.includes('node:https'), file);
    assert.ok(!text.includes('pinned-node'), file);
  }
  const root = readFileSync(new URL('../src/index.mjs', import.meta.url), 'utf8');
  assert.ok(!root.includes('createPinnedFetch'));
});
