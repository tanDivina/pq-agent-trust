// Strict base64url (RFC 4648 section 5) without padding. No Buffer, so it runs
// in browsers too.

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const LOOKUP = new Int16Array(128).fill(-1);
for (let i = 0; i < ALPHABET.length; i++) LOOKUP[ALPHABET.charCodeAt(i)] = i;

/** @param {Uint8Array} bytes @returns {string} */
export function toBase64url(bytes) {
  if (!(bytes instanceof Uint8Array)) throw new TypeError('toBase64url: expected Uint8Array');
  let out = '';
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out += ALPHABET[(n >> 18) & 63] + ALPHABET[(n >> 12) & 63] + ALPHABET[(n >> 6) & 63] + ALPHABET[n & 63];
  }
  const rest = bytes.length - i;
  if (rest === 1) {
    const n = bytes[i] << 16;
    out += ALPHABET[(n >> 18) & 63] + ALPHABET[(n >> 12) & 63];
  } else if (rest === 2) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
    out += ALPHABET[(n >> 18) & 63] + ALPHABET[(n >> 12) & 63] + ALPHABET[(n >> 6) & 63];
  }
  return out;
}

/**
 * Decode strict unpadded base64url. Rejects padding, whitespace, the standard
 * base64 alphabet (+ /), impossible lengths and non-zero trailing bits, so every
 * byte string has exactly one accepted encoding.
 * @param {string} str
 * @returns {Uint8Array}
 */
export function fromBase64url(str) {
  if (typeof str !== 'string') throw new TypeError('fromBase64url: expected string');
  if (str.length % 4 === 1) throw new TypeError('fromBase64url: invalid length');
  const out = new Uint8Array(Math.floor((str.length * 3) / 4));
  let buf = 0;
  let bits = 0;
  let o = 0;
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    const v = c < 128 ? LOOKUP[c] : -1;
    if (v < 0) throw new TypeError(`fromBase64url: invalid character at ${i}`);
    buf = (buf << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (buf >> bits) & 0xff;
    }
  }
  if (bits > 0 && (buf & ((1 << bits) - 1)) !== 0) {
    throw new TypeError('fromBase64url: non-canonical trailing bits');
  }
  return out;
}
