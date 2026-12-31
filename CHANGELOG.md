# Changelog

## Unreleased

### Fixed

- An expired total deadline is read before input preparation, DNS resolution or HTTP module loading starts. Before, that startup promise could reject later without a listener.
- A timeout race with an already aborted signal now listens to the promise it wraps before returning.

## 0.3.0 - 2026-12-30

### Added

- `createPinnedFetch` in `@aarivbuildz/urlguard/runtime/node`, a Node.js HTTP and HTTPS transport that connects only to addresses already accepted by the URL and DNS policy. It keeps the checked name in Host, TLS SNI and certificate verification, validates every redirect again, uses one total deadline, limits the decoded response size and never uses proxy environment variables or pooled connections.
- `allowLoopback`, an explicit narrow allowance for tests and trusted local services. Loopback remains refused by default and other private ranges remain refused even when it is enabled.

## 0.2.1 - 2026-12-24

### Security

- A password-shaped authority after any scheme is masked in errors and scanner findings even when the authority slashes are missing or incomplete, covering forms such as `bob.smith:hunter2@h/`.
- A `hostPolicy.allow` or `hostPolicy.deny` value that is not an array, a `Set` or a string throws `INVALID_OPTIONS`. Before, a generator or another unreadable container silently became an empty policy.

## 0.2.0 - 2026-12-24

This release refuses some URLs that 0.1.0 accepted, so read the first list before you update.

### Security and stricter checks

- `denyCidrs` and `allowCidrs` apply to DNS answers in `createSafeFetch`, `resolveSafe` and `validateRedirectChain`. Before, they applied only to addresses written in the URL.
- An address without a prefix length in those lists means that one address. Before, it never matched. A single string or a `Set` works for `hostPolicy.allow`, `hostPolicy.deny`, `denyCidrs` and `allowCidrs`. Before, it was ignored.
- Entries in `denyCidrs` and `allowCidrs` are trimmed, and an entry that cannot be read throws a `UrlGuardError` with the new code `INVALID_OPTIONS`, which names the entry. IPv4 entries need all four parts, without leading zeros, so `172.16/12` is an error. So does a value that is no list at all. Before, both were ignored. `validateUrl`, `isPublicHostname` and `scanToolArguments` throw it too, so do not catch it and go on with the request.
- A denied host is matched in its other spellings: IPv4-mapped, bracketed and uncompressed addresses, and unicode names.
- Single-label names such as `intranet` are refused unless `allowSingleLabelHostnames` is `true` or `hostPolicy.allow` names them.
- An allow list whose entries are all empty or invalid matches no host.
- `scanToolArguments` returns `ok: false` with a `SCAN_INCOMPLETE` finding when it stops at the depth or node limit, and finds URLs with leading spaces, with tabs or newlines inside, or in a list under a URL-named key.
- Shorthand IPv4 addresses such as `127.65535` are classified correctly, and `isPublicHostname` reads numeric names as the URL parser does.
- `192.0.0.0/24`, `fec0::/10`, `home.arpa` and ISATAP addresses that carry a private IPv4 address are refused.
- The ASCII-only rule also covers URLs written without both slashes, such as `https:example.com`.
- The whole password is masked in errors and in the `input` field of results, also in addresses that start with two slashes or have spaces, tabs or newlines in them.
- The `value` of a scanner finding is masked and shortened in the same way. Before, it was the original string. Use the `path` of the finding to read the original from your arguments.

### Fixed

- `createSafeFetch` keeps the method, headers, signal and body of a `Request`. Before, only its address was used and the request went out as an empty GET. Its headers, such as an API key, now also go to another site that a redirect points to; only `Authorization`, `Cookie`, `Proxy-Authorization` and `Referer` are removed.
- The exported helpers `parseCidr` and `cidrContains` accept an address without a prefix length, and `parseIpv4` reads a large last part, such as `127.65535`.
- `createSafeFetch` follows a form post that redirects back to its own URL.
- The TypeScript definitions compile without `skipLibCheck`, and work with `require` under `module: node16`.
- URL credential masking takes linear time.
