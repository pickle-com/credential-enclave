// Bytes and their written forms. The bridge speaks base64url without padding; this module parses
// and writes formats only (base64, UTF-8, hexadecimal, JSON).

const B64U_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/** A failure with a code (the name the caller of a procedure sees) and a message that holds no
 *  secret and no body of a response. */
function fail(code, message) {
  return new SecureError(code, message === undefined ? "" : message);
}

/** The code of a failure: the code of a SecureError, program_error for any other value. */
function failureCode(error) {
  return error !== null && typeof error === "object" && typeof error.code === "string" && error.code !== ""
    ? error.code : "program_error";
}

/** Uint8Array -> base64url without padding. */
function b64u(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i];
    const b = bytes[i + 1];
    const c = bytes[i + 2];
    out += B64U_ALPHABET[a >> 2] + B64U_ALPHABET[((a & 3) << 4) | ((b === undefined ? 0 : b) >> 4)];
    if (b !== undefined) out += B64U_ALPHABET[((b & 15) << 2) | ((c === undefined ? 0 : c) >> 6)];
    if (c !== undefined) out += B64U_ALPHABET[c & 63];
  }
  return out;
}

/** Base64 -> bytes in the one form asked for, or null. With url true the form is the URL-safe
 *  alphabet without padding; with url false the standard alphabet with its padding (a length that
 *  is a multiple of four, one or two "=" at the end only). A text whose last character carries
 *  bits that belong to no byte is refused. */
function decodeStrict(encoded, url) {
  if (typeof encoded !== "string") return null;
  if (!(url ? /^[A-Za-z0-9_-]*$/ : /^[A-Za-z0-9+/]*={0,2}$/).test(encoded)) return null;
  if (!url && encoded.length % 4 !== 0) return null;
  let length = encoded.length;
  while (length > 0 && encoded[length - 1] === "=") length -= 1;
  if (length % 4 === 1) return null;
  const out = new Uint8Array(Math.floor((length * 3) / 4));
  let bits = 0;
  let acc = 0;
  let at = 0;
  for (let i = 0; i < length; i += 1) {
    const code = encoded.charCodeAt(i);
    const value = code >= 65 && code <= 90 ? code - 65 : code >= 97 && code <= 122 ? code - 71
      : code >= 48 && code <= 57 ? code + 4 : code === 43 || code === 45 ? 62 : 63;
    acc = ((acc << 6) | value) & 0xfff;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[at] = (acc >> bits) & 255;
      at += 1;
    }
  }
  return (acc & ((1 << bits) - 1)) === 0 ? out : null;
}

/** base64url without padding -> bytes, or null for any other text. */
function b64uBytes(encoded) {
  return decodeStrict(encoded, true);
}

/** Standard base64 with its padding -> bytes, or null for any other text. */
function b64Bytes(encoded) {
  return decodeStrict(encoded, false);
}

/** The bytes of a base64url value that must be one (a value of the bridge, a value this program
 *  made): program_error for any other text. */
function bytesOf(encoded) {
  const bytes = b64uBytes(encoded);
  if (bytes === null) throw fail("program_error", "base64url");
  return bytes;
}

/** base64url of exactly length bytes -> bytes, or null. */
function b64uOfLength(encoded, length) {
  const bytes = b64uBytes(encoded);
  return bytes !== null && bytes.length === length ? bytes : null;
}

/** A string -> its UTF-8 bytes. Half of a surrogate pair is written as U+FFFD. */
function utf8(value) {
  const out = [];
  for (const symbol of String(value)) {
    let code = symbol.codePointAt(0);
    if (code >= 0xd800 && code <= 0xdfff) code = 0xfffd;
    if (code < 0x80) {
      out.push(code);
    } else if (code < 0x800) {
      out.push(0xc0 | (code >> 6), 0x80 | (code & 63));
    } else if (code < 0x10000) {
      out.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 63), 0x80 | (code & 63));
    } else {
      out.push(0xf0 | (code >> 18), 0x80 | ((code >> 12) & 63), 0x80 | ((code >> 6) & 63), 0x80 | (code & 63));
    }
  }
  return new Uint8Array(out);
}

/** UTF-8 bytes -> a string, or null for bytes that are not UTF-8 (a form that is not the
 *  shortest, a surrogate, a value above U+10FFFF, a cut sequence). */
function utf8Text(bytes) {
  let out = "";
  let at = 0;
  while (at < bytes.length) {
    const lead = bytes[at];
    const size = lead < 0x80 ? 1 : lead >= 0xc2 && lead < 0xe0 ? 2 : lead >= 0xe0 && lead < 0xf0 ? 3
      : lead >= 0xf0 && lead < 0xf5 ? 4 : 0;
    if (size === 0 || at + size > bytes.length) return null;
    let code = size === 1 ? lead : size === 2 ? lead & 0x1f : size === 3 ? lead & 0x0f : lead & 0x07;
    for (let i = 1; i < size; i += 1) {
      const next = bytes[at + i];
      if ((next & 0xc0) !== 0x80) return null;
      code = (code << 6) | (next & 0x3f);
    }
    if (size === 3 && (code < 0x800 || (code >= 0xd800 && code <= 0xdfff))) return null;
    if (size === 4 && (code < 0x10000 || code > 0x10ffff)) return null;
    out += String.fromCodePoint(code);
    at += size;
  }
  return out;
}

/** Bytes -> lower-case hexadecimal. */
function hex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) out += (bytes[i] < 16 ? "0" : "") + bytes[i].toString(16);
  return out;
}

/** The concatenation of byte arrays, in order. */
function concat(...parts) {
  let total = 0;
  for (const part of parts) total += part.length;
  const out = new Uint8Array(total);
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

/** Whether two byte arrays have the same length and content. */
function equal(a, b) {
  if (a.length !== b.length) return false;
  let difference = 0;
  for (let i = 0; i < a.length; i += 1) difference |= a[i] ^ b[i];
  return difference === 0;
}

/** Sets every element of the arrays to zero: an array that held a secret value does not keep it
 *  after its work. */
function wipe(...arrays) {
  for (const array of arrays) array.fill(0);
}

/** Whether a value is a JSON object (an array is none). */
function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** The member key of a JSON object; undefined when value is no object or has no such member. */
function member(value, key) {
  return isObject(value) && Object.prototype.hasOwnProperty.call(value, key) ? value[key] : undefined;
}

/** The UTF-8 bytes of the JSON of a value as this protocol writes it: no white space, the keys of
 *  an object in the order the value holds them, integers without an exponent. */
function jsonBytes(value) {
  return utf8(JSON.stringify(value));
}

/** The JSON value of a text, or undefined for a text that is not one JSON value. */
function parseJson(json) {
  if (typeof json !== "string") return undefined;
  try {
    return JSON.parse(json);
  } catch (error) {
    return undefined;
  }
}

/** The SHA-256 of bytes, as bytes. */
function sha256(bytes) {
  return bytesOf(native.sha256(b64u(bytes)));
}

/** A text of the operator domain as a protected screen and a row may show it: no line break, no
 *  control character, at most limit characters. A value that is no string is the empty text. */
function declaredText(value, limit) {
  if (typeof value !== "string") return "";
  let out = "";
  let count = 0;
  for (const symbol of value) {
    const code = symbol.codePointAt(0);
    if (code < 0x20 || (code >= 0x7f && code <= 0x9f) || code === 0x2028 || code === 0x2029) continue;
    if (count >= limit) break;
    out += symbol;
    count += 1;
  }
  return out;
}

/** Whether a text holds a line break or a control character. */
function hasControl(value) {
  for (const symbol of value) {
    const code = symbol.codePointAt(0);
    if (code < 0x20 || (code >= 0x7f && code <= 0x9f) || code === 0x2028 || code === 0x2029) return true;
  }
  return false;
}
