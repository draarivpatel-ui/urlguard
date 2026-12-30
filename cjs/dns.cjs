// DNS resolution, private-range filtering and DNS-rebinding detection.
// All network I/O flows through an injected resolver.

const { fail } = require('./errors.cjs');
const { classifyIp, cidrContains, normalizeIp } = require('./ip.cjs');
const { copyCidrs, ownOption } = require('./url.cjs');

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function normalizeDnsOptions(options, base) {
  const opts = base && typeof base === 'object' ? base : {};
  const incoming = options && typeof options === 'object' ? options : {};
  const incomingDns = ownOption(incoming, 'dns');
  const incomingRebind = ownOption(incoming, 'checkRebinding');
  const incomingDelay = ownOption(incoming, 'rebindDelayMs');
  const incomingDeny = ownOption(incoming, 'denyCidrs');
  const incomingAllow = ownOption(incoming, 'allowCidrs');
  const dns = incomingDns !== undefined ? incomingDns : ownOption(opts, 'dns');
  return {
    dns,
    checkRebinding: incomingRebind !== undefined ? incomingRebind : ownOption(opts, 'checkRebinding') === true,
    rebindDelayMs: incomingDelay !== undefined ? incomingDelay : (ownOption(opts, 'rebindDelayMs') ?? 50),
    denyCidrs: copyCidrs(incomingDeny !== undefined ? incomingDeny : ownOption(opts, 'denyCidrs'), 'denyCidrs'),
    allowCidrs: copyCidrs(incomingAllow !== undefined ? incomingAllow : ownOption(opts, 'allowCidrs'), 'allowCidrs'),
    allowLoopback: ownOption(incoming, 'allowLoopback') !== undefined ? ownOption(incoming, 'allowLoopback') === true : ownOption(opts, 'allowLoopback') === true,
  };
}

function addressList(result) {
  if (!Array.isArray(result)) return [];
  return result
    .map((entry) => {
      if (typeof entry === 'string') return entry;
      if (entry && typeof entry === 'object' && typeof entry.address === 'string') return entry.address;
      return null;
    })
    .filter((address) => address !== null);
}

async function resolveOnce(opts, hostname) {
  const raw = await opts.dns(hostname);
  const addresses = addressList(raw);
  if (addresses.length === 0) return { ok: false, code: 'RESOLUTION_FAILED', detail: 'resolver returned no addresses' };
  for (const address of addresses) {
    const ipClass = classifyIp(address);
    if (ipClass !== 'public' && !(opts.allowLoopback === true && ipClass === 'loopback')) {
      return { ok: false, code: 'PRIVATE_IP', detail: `DNS result ${address} is in non-public range ${ipClass}` };
    }
    // classifyIp ignores spaces and a zone suffix, so match the same bare address.
    const bare = normalizeIp(address.split('%')[0]);
    if (opts.denyCidrs.some((cidr) => cidrContains(cidr, bare))) {
      return { ok: false, code: 'HOST_DENIED', detail: `DNS result ${bare} is denied by CIDR` };
    }
    if (opts.allowCidrs.length > 0 && !opts.allowCidrs.some((cidr) => cidrContains(cidr, bare))) {
      return { ok: false, code: 'HOST_NOT_ALLOWED', detail: `DNS result ${bare} is not in an allowed CIDR` };
    }
  }
  return { ok: true, addresses: addresses.slice().sort() };
}

/** Resolve a hostname, verify all results are public, optionally detect rebinding. */
async function resolveSafe(hostname, options, baseOptions) {
  const opts = normalizeDnsOptions(options, baseOptions);
  if (opts.dns === false || opts.dns === undefined || opts.dns === null) {
    return { ok: true, skipped: true, addresses: [] };
  }
  if (typeof opts.dns !== 'function') {
    return fail('RESOLUTION_FAILED', 'dns resolver must be a function or false', hostname);
  }
  let first;
  try {
    first = await resolveOnce(opts, hostname);
  } catch {
    return fail('RESOLUTION_FAILED', 'DNS resolution failed', hostname);
  }
  if (!first.ok) return { ...first, input: hostname };
  if (!opts.checkRebinding) return first;

  const wait = Number.isFinite(opts.rebindDelayMs) && opts.rebindDelayMs >= 0 ? opts.rebindDelayMs : 50;
  if (wait > 0) await delay(wait);
  let second;
  try {
    second = await resolveOnce(opts, hostname);
  } catch {
    return fail('RESOLUTION_FAILED', 'DNS resolution failed on second lookup', hostname);
  }
  if (!second.ok) return { ...second, input: hostname };
  if (first.addresses.join(',') !== second.addresses.join(',')) {
    return fail('DNS_REBIND', 'DNS answer changed between lookups', hostname);
  }
  return { ok: true, addresses: first.addresses, pinnedIp: first.addresses[0] };
}

exports.resolveSafe = resolveSafe;
