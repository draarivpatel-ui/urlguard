// Structured, stable errors. No internal frames are exposed to callers.

const MAX_INPUT_DISPLAY = 240;
const CONTROL_RE = /[\u0000-\u001f\u007f-\u009f]/g;
const REGEX_WHITESPACE = /\s/;
// These schemes carry credentials whatever the number or kind of slashes.
const SPECIAL_CREDENTIAL_RE = /^((?:https?|wss?|ftp):[\\/]*)[^\\/\s]*@/i;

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

function redactCredentials(text) {
  const match = firstCredentialMatch(text);
  if (!match) return text;
  let colon = match.start + 1;
  while (colon < match.end && schemeChar(text.charCodeAt(colon))) colon += 1;
  const schemeEnd = colon + 3;
  return `${text.slice(0, schemeEnd)}[redacted]@${text.slice(match.end + 1)}`;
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
  let text = safeString(value).replace(CONTROL_RE, '?');
  text = redactCredentials(text.replace(SPECIAL_CREDENTIAL_RE, '$1[redacted]@'));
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
