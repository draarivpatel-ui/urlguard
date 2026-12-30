# @aarivbuildz/urlguard

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/draarivpatel-ui/urlguard/badge)](https://scorecard.dev/viewer/?uri=github.com/draarivpatel-ui/urlguard)

urlguard checks a URL before your server or agent fetches it, and refuses addresses that point into a private network, to a cloud metadata service or to a host you did not allow. `createSafeFetch` repeats the check on every redirect. On Node.js, `createPinnedFetch` can also make the connection itself so it cannot move to a different DNS answer after the check.

It runs on Node.js 18 or newer and has no dependencies. ESM, CommonJS and TypeScript definitions are included. It makes no network request unless you pass a DNS resolver or use `createSafeFetch` or `createPinnedFetch`.

## Install

```sh
npm install @aarivbuildz/urlguard
```

## Quick start

```js
import { validateUrl, assertSafeUrl } from '@aarivbuildz/urlguard';

const result = validateUrl('https://example.com/api');
if (result.ok) {
  console.log(result.normalized, result.hostname, result.port);
}

try {
  assertSafeUrl('http://169.254.169.254/latest/meta-data/', {
    allowedSchemes: ['http:', 'https:'],
  });
} catch (error) {
  console.error(error.code); // PRIVATE_IP
}
```

CommonJS works identically:

```js
const { validateUrl } = require('@aarivbuildz/urlguard');
```

## API

| Function | Purpose |
| --- | --- |
| `validateUrl(input, opts?)` | Synchronous validation. Returns a discriminated result. Throws `INVALID_OPTIONS` for an address range list that cannot be read. |
| `assertSafeUrl(input, opts?)` | Throws `UrlGuardError` with a stable `.code`. |
| `createGuard(opts?)` | Compile a reusable policy. The options are frozen; the returned object is not. |
| `validateRedirectChain(urls, opts?)` | Validate every hop, with DNS pinning and loop detection. |
| `createSafeFetch(opts?)` | Wrap `fetch` with validation, hop limits and credential stripping. |
| `createPinnedFetch(opts?)` | Node.js transport that connects only to checked addresses. Import it from `@aarivbuildz/urlguard/runtime/node`. |
| `scanToolArguments(value, opts?)` | Bounded recursive scan of agent/MCP tool arguments. Throws `INVALID_OPTIONS` for an address range list that cannot be read. |
| `isPublicHostname(host, opts?)` | Hostname-only policy check. Throws `INVALID_OPTIONS` for an address range list that cannot be read. |
| `classifyIp(host)` | Educational IP classification (private, public, loopback, and so on). |

### DNS resolution and rebinding

**Without `dns`, no name is looked up.** A public name that points to a private address, such as one an attacker registers for `127.0.0.1`, then passes. `validateUrl`, `assertSafeUrl`, `isPublicHostname` and `scanToolArguments` never look a name up, even when `dns` is set. Use `createSafeFetch`, `validateRedirectChain` or `resolveSafe` with a resolver for that.

```js
import { validateRedirectChain } from '@aarivbuildz/urlguard';
import { nodeResolve } from '@aarivbuildz/urlguard/runtime/node';

const opts = {
  allowedSchemes: ['https:'],
  dns: nodeResolve,
  checkRebinding: true,
  rebindDelayMs: 50,
};
const result = await validateRedirectChain([
  'https://example.com/',
  'https://www.example.com/',
], opts);
```

When `checkRebinding` is enabled, the resolver is called twice. Both answers must be identical and entirely public. The first public answer is pinned in the result as `pinnedIp`.

`denyCidrs` and `allowCidrs` apply to every address in a DNS answer as well as to addresses written in the URL. If one address is denied, or is outside the allowed blocks, the whole answer is refused.

### Scanner results

The `value` of a finding from `scanToolArguments` is masked like `input`: the user name and password of the address are replaced by `[redacted]`, control characters by `?`, and a long string is cut after 240 characters. To get the original string, read your own arguments at the `path` of the finding. Only the first address in a string is masked. With `allowUserinfo: true`, the `url` and `normalized` fields of an accepted address still hold the password, so do not log those.

### Safe fetch behavior

`createSafeFetch` strips `Authorization`, `Cookie`, `Proxy-Authorization` and `Referer` from every hop, including the first request, and deletes the `credentials` option. Every other header is still sent, also to another site that a redirect points to, so do not put a key in a header such as `X-Api-Key` unless every host you allow may see it. A `Request` keeps its method, headers, signal and body. The `redirect` option of the caller is not used. Only 301, 302, 303, 307 and 308 are treated as redirects; every other 3xx response is returned unchanged. Redirect bodies follow fetch semantics: 301, 302 and 303 switch a POST to GET without a body, 307 and 308 preserve method and body on the same origin, and no body is ever replayed to a different origin: there the request goes on as a GET without the body, which differs from plain `fetch`. Redirect loops are matched on method, origin, path and query.

### Pinned fetch in Node.js

`createPinnedFetch` is a small fetch-shaped transport for Node.js. It is optional and is exported only from `@aarivbuildz/urlguard/runtime/node`, so browser, worker and edge bundles still never load `node:http` or `node:https` through the root package.

```js
import { createPinnedFetch, nodeResolve } from '@aarivbuildz/urlguard/runtime/node';

const pinnedFetch = createPinnedFetch({
  allowedSchemes: ['https:'],
  dns: nodeResolve,
  timeoutMs: 10_000,
  maxBodyBytes: 1024 * 1024,
});

const response = await pinnedFetch('https://example.com/api');
console.log(response.status, response.pinnedIp);
```

For every hop the transport performs no unchecked lookup. Every answer must pass the normal policy, and only those checked answers are given to the connection picker. When `checkRebinding` is enabled the existing double resolution check still applies before pinning. The DNS name stays in the Host header, TLS server name and certificate check. `response.pinnedIp` is the remote address of the socket that answered. Redirects are validated again with the same rules as `createSafeFetch`.

The transport does not use proxy environment variables and does not reuse pooled connections. `timeoutMs` is one total limit for DNS, connection, TLS, the request, the body and redirects. `maxBodyBytes` is counted after gzip, deflate and brotli are unpacked. Trusted roots can be passed as `ca` with Node.js certificate authority semantics, without turning certificate verification off. Unlike `createSafeFetch`, this transport is the sender, so caller credentials may go to the first origin. `Authorization`, `Cookie`, `Proxy-Authorization`, `Referer` and each header named in `sensitiveHeaders` are removed before a cross-origin redirect.

Loopback addresses stay refused by default. `allowLoopback: true` exists for tests and trusted local services. It opens only loopback, not the other private ranges, and `denyCidrs` still wins.

### Custom policy

```js
import { createGuard } from '@aarivbuildz/urlguard';

const guard = createGuard({
  allowedSchemes: ['https:'],
  allowedPorts: [443, 8443],
  hostPolicy: {
    allow: ['*.example.com'],
    deny: ['admin.example.com'],
  },
  denyCidrs: ['8.8.8.0/24', '1.1.1.1'],
});
```

`hostPolicy.allow`, `hostPolicy.deny`, `denyCidrs` and `allowCidrs` also accept a `Set` or a single string. A generator or any other unsupported container throws `INVALID_OPTIONS` instead of becoming an empty policy. An address without a prefix length means that one address. Entries in `denyCidrs` and `allowCidrs` are trimmed. Write IPv4 addresses with all four parts and no leading zeros: `172.16.0.0/12`, not `172.16/12`. An entry that cannot be read, such as `8.8.8.0/33` or an empty string, throws a `UrlGuardError` with code `INVALID_OPTIONS` that names the entry, for example `denyCidrs[1]` (counted from 0). So does a value that is no list at all, such as a number or a plain object. The error is thrown as soon as the options are read: by `createGuard` and `createSafeFetch` when you call them, by `validateUrl`, `isPublicHostname` and `scanToolArguments` instead of returning a result, and as a rejected promise by `resolveSafe` and `validateRedirectChain`. Treat this error as a refusal. Do not catch it and go on with the request, because then nothing was checked. An empty list is allowed. A denied IPv4 address also covers its IPv4-mapped IPv6 form, but not the other way round, so write IPv4 addresses in their short form. A denied unicode name covers its punycode form.

Bare single-label DNS hostnames such as `intranet`, `router` and `nas` are denied by default because resolver search suffixes can turn them into internal destinations. Set `allowSingleLabelHostnames: true` only for a trusted environment, or name the exact host in `hostPolicy.allow`. An exact single-label entry matches only that host, never its subdomains, and does not affect other allowlist entries. Wildcard entries do not lift the single-label block, and built-in denies such as `localhost` and metadata names always win. Allowlist entries are trimmed, lowercased and stripped of trailing IDNA dot separators before public-suffix policy is applied. Entries with interior whitespace, a bare `*` or an empty base are discarded as invalid. If a non-empty allowlist is configured but every entry is empty or invalid, the restriction stays closed and matches no host.

## Threat model

**In scope**

- Non-HTTP(S) schemes, scheme-relative URLs, embedded credentials, backslashes, control characters and null bytes.
- IPv4 decimal, octal, hex and shorthand forms (`2130706433`, `0177.0.0.1`, `0x7f000001`, `127.1`, `127.65535`).
- IPv4-mapped IPv6 (`::ffff:7f00:1`), IPv4-compatible IPv6 (`::7f00:1`), IPv4-translated SIIT (`::ffff:0:7f00:1`), 6to4 (`2002:7f00:1::`), Teredo (decoded with the `0xffffffff` XOR), NAT64 well-known (`64:ff9b::7f00:1`), NAT64 local-use (`64:ff9b:1::/48`), ISATAP interface identifiers that carry an IPv4 address, site-local (`fec0::/10`), reserved `0000::/8` space and zone IDs.
- Multiple trailing dots (`127.0.0.1..`), leading dots, unicode dot variants (`127。0。0。1`), fullwidth digits, percent-encoded zones and mixed-case hex.
- Cloud metadata endpoints (`169.254.169.254`, `100.100.100.200`, `168.63.129.16`, `fd00:ec2::254`, `metadata.google.internal`), CGNAT (`100.64.0.0/10`), loopback, link-local, multicast, documentation and benchmark ranges, and `192.0.0.0/24`.
- IPv4 CIDR allow and deny lists match the IPv4 address embedded in mapped, compatible, SIIT, 6to4 and NAT64 forms.
- DNS answers in blocked ranges, mixed public/private or dual-stack answers in any order, query failures and rebinding windows.
- Redirect chains: scheme/host/port revalidation on every hop, credential stripping, query-aware loop detection, hop limits, cross-origin tracking and no body replay on any cross-origin hop.
- Agent tool arguments: nested objects and arrays with depth and node caps, hostile getters or proxies never abort a scan, URL-valued keys are validated even without a scheme separator, leading spaces and tabs or newlines inside a scheme do not hide a URL, and exhaustion of either cap fails closed with `SCAN_INCOMPLETE`.

**Out of scope**

- Time-of-check/time-of-use between validation and your socket remains in `createSafeFetch`, because the injected `fetch` still performs its own DNS lookup. In Node.js, use `createPinnedFetch` when hard pinning is required.
- Certificate pinning beyond normal trust roots, and response-content scanning. `createPinnedFetch` performs normal certificate verification but does not decide which certificate authorities you should trust.
- BGP hijack or malicious DNS returning public addresses that route internally. Pinning an address cannot prove where the network routes that public address.
- IDNA homoglyph policy beyond the default ASCII-only mode. Enable `idna: 'allow-unicode'` only for trusted inputs.

## Security design notes

- All hostile-input checks run **before** the WHATWG `URL` parser, which silently normalizes many SSRF payloads.
- IPv4 and IPv6 parsing is implemented from scratch. Ambiguous or oversized forms are rejected rather than guessed.
- Error stacks are fixed strings with no internal frames. Inputs are redacted, control characters replaced and credentials masked.
- Options are read only from own properties, so a polluted `Object.prototype`, a hostile prototype or a hostile getter cannot weaken a policy.
- The DNS adapter is a subpath export. Edge bundles never pull in `node:dns`.

## Tests

```sh
npm test
```

The core suite runs 332 tests with `node --test` and requires no runtime dependencies. It contains deterministic bypass vectors, seeded fuzz/property cases, adversarial redirect and DNS cases, CJS and ESM parity checks, and package hygiene checks. Both module formats are exercised in Node. The separate fast-check suite runs with `npm run test:fuzz` after `npm ci`.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) and [GOOD_FIRST_ISSUES.md](GOOD_FIRST_ISSUES.md).

## License

MIT. See [LICENSE](LICENSE).
