// Bounded recursive scanner for agent tool arguments. Never evaluates input.

const { redactInput } = require('./errors.cjs');
const { validateUrl, normalizeOptions, ownOption } = require('./url.cjs');

const DEFAULT_MAX_DEPTH = 12;
const DEFAULT_MAX_NODES = 10_000;
const URL_KEY_RE = /^(url|uri|href|link|target|endpoint|website|webhook|callback|redirect|redirect_uri|next|return_to|image_url|avatar_url|src|dest|destination)$/i;
const SCHEME_RE = /^[a-z][a-z\d+.-]*:/i;
// WHATWG parses these schemes as an authority even without slashes, so
// "https:127.0.0.1" is a real network destination and must be scanned.
const SPECIAL_SCHEME_RE = /^(https?|wss?|ftp|file):/i;

// The URL parser drops leading spaces and control characters, and drops tabs
// and newlines anywhere, so both are removed before looking for a scheme.
const LEADING_IGNORED_RE = /^[\u0000-\u0020]+/;
const IGNORED_ANYWHERE_RE = /[\t\n\r]/g;

function looksLikeUrl(value) {
  if (typeof value !== 'string') return false;
  const text = value.replace(LEADING_IGNORED_RE, '');
  // Only well-known schemes are looked for after joining lines, so prose with
  // a URL on its second line is not mistaken for one long unknown scheme.
  return /^[a-z][a-z\d+.-]*:\/\//i.test(text)
    || SPECIAL_SCHEME_RE.test(text.replace(IGNORED_ANYWHERE_RE, ''));
}

/** A string held under a URL-named key is a destination whatever its scheme. */
function looksLikeUrlValue(value) {
  if (typeof value !== 'string') return false;
  // Here the whole string is the destination, so read it as the URL parser
  // does, which also reads a backslash as a slash.
  const text = value.replace(LEADING_IGNORED_RE, '').replace(IGNORED_ANYWHERE_RE, '');
  return SCHEME_RE.test(text) || /^[\\/]{2}/.test(text);
}

/**
 * Recursively scan nested JSON-ish values for URLs and validate each one.
 * Cycles are safely reported and do not hang the scanner.
 */
function scanToolArguments(value, options) {
  const opts = options && typeof options === 'object' ? options : {};
  const maxDepthOption = ownOption(opts, 'maxDepth');
  const maxNodesOption = ownOption(opts, 'maxNodes');
  const maxDepth = Number.isInteger(maxDepthOption) && maxDepthOption >= 0
    ? maxDepthOption : DEFAULT_MAX_DEPTH;
  const maxNodes = Number.isInteger(maxNodesOption) && maxNodesOption > 0
    ? maxNodesOption : DEFAULT_MAX_NODES;
  // Read here, outside the walk, so an options error reaches the caller.
  const validationOptions = normalizeOptions(ownOption(opts, 'options') || opts);
  const findings = [];
  const seen = new WeakSet();
  let nodes = 0;
  let truncated = false;
  let incompleteRecorded = false;

  function markIncomplete(path, detail) {
    truncated = true;
    if (incompleteRecorded) return;
    incompleteRecorded = true;
    findings.push({
      path,
      value: '<not scanned>',
      ok: false,
      code: 'SCAN_INCOMPLETE',
      detail,
    });
  }

  function visit(node, path, depth, inUrlList = false) {
    nodes += 1;
    if (nodes > maxNodes) {
      markIncomplete(path, `scan stopped at the node budget of ${maxNodes}; coverage is incomplete`);
      return;
    }
    if (depth > maxDepth) {
      markIncomplete(path, `scan stopped at the depth limit of ${maxDepth}; coverage is incomplete`);
      return;
    }
    try {
      visitValue(node, path, depth, inUrlList);
    } catch {
      // Hostile getters, proxies and exotic objects must never abort the scan.
      findings.push({
        path,
        value: '<unreadable>',
        ok: false,
        code: 'INVALID_URL',
        detail: 'value could not be inspected',
      });
    }
  }

  function visitValue(node, path, depth, inUrlList) {
    if (typeof node === 'string') {
      if (!(inUrlList ? looksLikeUrlValue(node) : looksLikeUrl(node))) return;
      const result = validateUrl(node, validationOptions);
      findings.push({ path, value: redactInput(node), ...result });
      return;
    }
    if (node === null || typeof node !== 'object') return;
    if (seen.has(node)) return;
    seen.add(node);
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length && nodes <= maxNodes; i += 1) visit(node[i], `${path}[${i}]`, depth + 1, inUrlList);
      return;
    }
    for (const [key, child] of Object.entries(node)) {
      if (nodes > maxNodes) break;
      if (typeof child === 'string' && URL_KEY_RE.test(key) && looksLikeUrlValue(child)) {
        const result = validateUrl(child, validationOptions);
        findings.push({ path: `${path}.${key}`, value: redactInput(child), ...result });
      } else {
        visit(child, `${path}.${key}`, depth + 1, Array.isArray(child) && URL_KEY_RE.test(key));
      }
    }
  }

  visit(value, '$', 0);
  const rejected = findings.filter((finding) => !finding.ok);
  return {
    ok: rejected.length === 0 && !truncated,
    findings,
    rejected: rejected.length,
    scanned: findings.length,
    truncated,
  };
}

exports.scanToolArguments = scanToolArguments;
