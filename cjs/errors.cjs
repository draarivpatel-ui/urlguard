// Structured, stable errors. No internal frames are exposed to callers.

const MAX_INPUT_DISPLAY = 240;
const CONTROL_RE = /[\u0000-\u001f\u007f-\u009f]/g;
const REGEX_WHITESPACE = /\s/;
// Everything before the user name when the text is one address. As in the URL
// parser, leading spaces and control characters are skipped, tabs and newlines
// are skipped anywhere, and these schemes need no slashes. The group holds the
// start of an address with any other scheme.
const GAP = '[\\t\\n\\r]*';
const SPECIAL_SCHEMES = ['https', 'http', 'wss', 'ws', 'ftp'].map((name) => [...name].join(GAP)).join('|');
const ADDRESS_START_RE = new RegExp(
  `^[\\u0000-\\u0020]*(?:(?:(?:${SPECIAL_SCHEMES})${GAP}:|[\\\\/]${GAP}[\\\\/])[\\\\/\\t\\n\\r]*`
    + `|([a-z][a-z\\d+.\\-\\t\\n\\r]*:${GAP}/${GAP}/${GAP}))`,
  'i',
);

function asciiAlpha(code) {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function schemeChar(code) {
  return asciiAlpha(code) || (code >= 48 && code <= 57) || code === 43 || code === 45 || code === 46;
}

function firstCredentialMatch(text) {
  let scheme = -1;
  let colon = -1;
  let slash = -1;
  let userinfo = -1;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    const code = ch.charCodeAt(0);
    let nextScheme = -1;
    let nextColon = -1;
    let nextSlash = -1;
    let nextUserinfo = -1;
    if (scheme !== -1) {
      if (schemeChar(code)) nextScheme = scheme;
      if (ch === ':') nextColon = scheme;
    }
    if (colon !== -1 && ch === '/') nextSlash = colon;
    if (slash !== -1 && ch === '/') nextUserinfo = slash;
    if (userinfo !== -1) {
      if (ch === '@') {
        // The last @ before a slash or a space ends the credentials.
        let end = i;
        for (let j = i + 1; j < text.length && text[j] !== '/' && !REGEX_WHITESPACE.test(text[j]); j += 1) {
          if (text[j] === '@') end = j;
        }
        return { start: userinfo, end };
      }
      if (ch !== '/' && !REGEX_WHITESPACE.test(ch)) nextUserinfo = userinfo;
    }
    if (asciiAlpha(code) && nextScheme === -1) nextScheme = i;
    scheme = nextScheme;
    colon = nextColon;
    slash = nextSlash;
    userinfo = nextUserinfo;
  }
  return null;
}

function firstSchemeCredentialMatch(text) {
  let scheme = 0;
  while (scheme < text.length && REGEX_WHITESPACE.test(text[scheme])) scheme += 1;
  if (!asciiAlpha(text.charCodeAt(scheme))) return null;
  let colon = scheme + 1;
  while (colon < text.length && schemeChar(text.charCodeAt(colon))) colon += 1;
  if (colon >= text.length || text[colon] !== ':') return null;
  let authority = colon + 1;
  let slashes = 0;
  while (authority < text.length && slashes < 2 && (text[authority] === '/' || text[authority] === '\\')) {
    authority += 1;
    slashes += 1;
  }
  let end = authority;
  let at = -1;
  while (end < text.length && text[end] !== '/' && !REGEX_WHITESPACE.test(text[end])) {
    if (text[end] === '@') at = end;
    end += 1;
  }
  return at === -1 ? null : { start: authority, end: at };
}

function redactCredentials(text) {
  const match = firstCredentialMatch(text);
  if (match) {
    let colon = match.start + 1;
    while (colon < match.end && schemeChar(text.charCodeAt(colon))) colon += 1;
    const schemeEnd = colon + 3;
    return `${text.slice(0, schemeEnd)}[redacted]@${text.slice(match.end + 1)}`;
  }
  const schemeMatch = firstSchemeCredentialMatch(text);
  if (!schemeMatch) return text;
  return `${text.slice(0, schemeMatch.start)}[redacted]${text.slice(schemeMatch.end)}`;
}

/** Mask the credentials of a text that starts with an address. */
function redactAddress(text, raw) {
  const start = ADDRESS_START_RE.exec(raw);
  if (!start) return text;
  const from = start[0].length;
  // With any other scheme a backslash does not end the host.
  let authority = (start[1] ? /^[^/]*/ : /^[^\\/]*/).exec(text.slice(from))[0];
  let at = authority.lastIndexOf('@');
  // A password may contain a space. Without a colon there is no password, and
  // an @ after a space belongs to the prose that follows the address.
  if (!authority.slice(0, Math.max(at, 0)).includes(':')) {
    authority = authority.split(REGEX_WHITESPACE, 1)[0];
    at = authority.lastIndexOf('@');
  }
  return at < 0 ? text : `${text.slice(0, from)}[redacted]${text.slice(from + at)}`;
}

function safeString(value) {
  if (typeof value === 'string') return value;
  if (value === null || value === undefined) return '';
  try {
    return String(value);
  } catch {
    return '<unprintable>';
  }
}

/** Mask credentials and control characters so a result or error never leaks them. */
function redactInput(value) {
  const raw = safeString(value);
  // Each control character becomes one character, so positions stay the same.
  let text = redactCredentials(redactAddress(raw.replace(CONTROL_RE, '?'), raw));
  if (text.length > MAX_INPUT_DISPLAY) text = `${text.slice(0, MAX_INPUT_DISPLAY)}...[truncated]`;
  return text;
}

class UrlGuardError extends Error {
  constructor(code, reason, input) {
    const message = safeString(reason) || 'URL rejected';
    super(message);
    this.name = 'UrlGuardError';
    this.code = safeString(code) || 'INVALID_URL';
    this.reason = message;
    this.input = redactInput(input);
    // A fixed, non-leaking stack keeps internal file paths and call frames out of logs.
    this.stack = `UrlGuardError [${this.code}]: ${this.reason}`;
  }

  toJSON() {
    return { name: this.name, code: this.code, reason: this.reason, input: this.input };
  }
}

function guardError(code, reason, input) {
  return new UrlGuardError(code, reason, input);
}

function fail(code, reason, input) {
  return { ok: false, code, detail: reason, input: redactInput(input) };
}

exports.redactInput = redactInput;
exports.UrlGuardError = UrlGuardError;
exports.guardError = guardError;
exports.fail = fail;
