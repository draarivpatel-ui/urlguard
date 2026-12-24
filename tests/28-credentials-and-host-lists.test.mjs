import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import * as esm from "../src/index.mjs";

const cjs = createRequire(import.meta.url)("../cjs/index.cjs");

function* hostGenerator() {
  yield "a.example";
}

function fakeResponse(status, location) {
  return {
    status,
    headers: { get: (name) => name.toLowerCase() === "location" ? location : null },
  };
}

for (const [format, u] of [["esm", esm], ["cjs", cjs]]) {
  test(`${format}: a password after an unknown scheme is masked`, () => {
    const input = "bob.smith:hunter2@h/";
    const result = u.validateUrl(input);
    assert.equal(result.ok, false);
    assert.doesNotMatch(JSON.stringify(result), /hunter2/);
    assert.match(result.input, /bob\.smith:\[redacted\]@h\//);
    assert.throws(() => u.assertSafeUrl(input), (error) => {
      assert.doesNotMatch(JSON.stringify(error), /hunter2/);
      return error.code === "UNSAFE_SCHEME";
    });
    const scan = u.scanToolArguments({ url: input });
    assert.equal(scan.ok, false);
    assert.doesNotMatch(JSON.stringify(scan), /hunter2/);
  });

  test(`${format}: unsupported host policy containers fail closed`, () => {
    assert.throws(
      () => u.validateUrl("https://a.example/", { hostPolicy: { deny: hostGenerator() } }),
      (error) => error && error.code === "INVALID_OPTIONS",
    );
    assert.throws(
      () => u.createGuard({ hostPolicy: { deny: hostGenerator() } }),
      (error) => error && error.code === "INVALID_OPTIONS",
    );
    assert.equal(u.validateUrl("https://a.example/", { hostPolicy: { deny: new Set(["a.example"]) } }).code, "HOST_DENIED");
    assert.equal(u.validateUrl("https://a.example/", { hostPolicy: { deny: "a.example" } }).code, "HOST_DENIED");
  });
}

test("a redirect beginning with three slashes is cross-origin and standard credentials stay removed", async () => {
  const calls = [];
  const safeFetch = esm.createSafeFetch({
    allowedSchemes: ["https:"],
    fetch: async (url, init) => {
      calls.push({ url, init });
      return calls.length === 1 ? fakeResponse(302, "///evil.example/x") : fakeResponse(200);
    },
  });
  const response = await safeFetch("https://example.com/start", {
    headers: { authorization: "Bearer secret", cookie: "session=secret" },
  });
  assert.equal(response.status, 200);
  assert.deepEqual(calls.map((call) => call.url), ["https://example.com/start", "https://evil.example/x"]);
  for (const call of calls) {
    assert.equal(call.init.headers.get("authorization"), null);
    assert.equal(call.init.headers.get("cookie"), null);
  }
});
