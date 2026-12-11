// RFC 8785 JSON Canonicalization Scheme (JCS).
// https://www.rfc-editor.org/rfc/rfc8785
//
// - Numbers: ECMAScript Number::toString (RFC 8785 section 3.2.2.3). NaN and
//   Infinity are errors. -0 serializes as 0.
// - Strings: ECMAScript JSON string escaping (section 3.2.2.2). Lone surrogates
//   are errors.
// - Object keys: sorted by UTF-16 code units, locale independent (section 3.2.3).
// - Arrays keep their order.
//
// Input is a JavaScript value that already holds parsed JSON data. Object
// properties whose value is `undefined` are skipped (same as JSON.stringify and
// a JSON round trip). Anything that is not JSON data (undefined in arrays,
// functions, symbols, bigint, class instances other than plain objects/arrays)
// throws, so a signer never signs bytes that a verifier cannot reproduce.

const SHORT_ESCAPES = {
  0x08: '\\b',
  0x09: '\\t',
  0x0a: '\\n',
  0x0c: '\\f',
  0x0d: '\\r',
  0x22: '\\"',
  0x5c: '\\\\',
};

function serializeString(str) {
  let out = '"';
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = i + 1 < str.length ? str.charCodeAt(i + 1) : 0;
      if (next < 0xdc00 || next > 0xdfff) {
        throw new TypeError(`JCS: lone high surrogate at index ${i}`);
      }
      out += str[i] + str[i + 1];
      i++;
      continue;
    }
    if (c >= 0xdc00 && c <= 0xdfff) {
      throw new TypeError(`JCS: lone low surrogate at index ${i}`);
    }
    const short = SHORT_ESCAPES[c];
    if (short !== undefined) out += short;
    else if (c < 0x20) out += '\\u' + c.toString(16).padStart(4, '0');
    else out += str[i];
  }
  return out + '"';
}

function serializeNumber(n) {
  if (!Number.isFinite(n)) {
    throw new TypeError(`JCS: ${n} is not a valid JSON number`);
  }
  // Object.is(n, -0) -> "0"; String(-0) already yields "0".
  return String(n);
}

// Compare by UTF-16 code units. JavaScript's default `<` on strings already
// does exactly this (no locale), but we spell it out to make the intent clear.
function compareUtf16(a, b) {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const d = a.charCodeAt(i) - b.charCodeAt(i);
    if (d !== 0) return d;
  }
  return a.length - b.length;
}

function isPlainObject(v) {
  if (v === null || typeof v !== 'object') return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

function serialize(value, stack) {
  if (value === null) return 'null';
  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false';
    case 'number':
      return serializeNumber(value);
    case 'string':
      return serializeString(value);
    case 'object':
      break;
    default:
      throw new TypeError(`JCS: unsupported type ${typeof value}`);
  }
  if (stack.has(value)) throw new TypeError('JCS: circular structure');
  stack.add(value);
  let out;
  if (Array.isArray(value)) {
    const parts = [];
    for (let i = 0; i < value.length; i++) {
      if (value[i] === undefined) throw new TypeError(`JCS: undefined at array index ${i}`);
      parts.push(serialize(value[i], stack));
    }
    out = '[' + parts.join(',') + ']';
  } else if (isPlainObject(value)) {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort(compareUtf16);
    const parts = [];
    for (const k of keys) parts.push(serializeString(k) + ':' + serialize(value[k], stack));
    out = '{' + parts.join(',') + '}';
  } else {
    throw new TypeError(
      `JCS: unsupported object type ${Object.prototype.toString.call(value)} (only plain objects and arrays)`
    );
  }
  stack.delete(value);
  return out;
}

/**
 * Canonicalize a JSON value per RFC 8785 (JCS).
 * @param {unknown} obj parsed JSON data
 * @returns {string} canonical JSON text (encode as UTF-8 before hashing/signing)
 */
export function canonicalize(obj) {
  if (obj === undefined) throw new TypeError('JCS: cannot canonicalize undefined');
  return serialize(obj, new Set());
}

/**
 * Canonicalize and UTF-8 encode (RFC 8785 section 3.2.4).
 * @param {unknown} obj
 * @returns {Uint8Array}
 */
export function canonicalizeToBytes(obj) {
  return new TextEncoder().encode(canonicalize(obj));
}
