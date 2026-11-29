// The readers of the formats the verification takes: CBOR and COSE_Sign1 (an attestation
// document), DER and X.509 (a certificate), PEM, and JSON texts in one form. A reader takes a
// value in one form only and gives null (or throws malformed) for every other: the values are
// public values that anyone may hand to the program.

/** The failure of a reader of CBOR. */
function malformed(reason) {
  return fail("malformed", reason);
}

/** CBOR (RFC 8949) -> a value: integers, bstr (Uint8Array), tstr, arrays, maps (Map), false, true
 *  and null. Arrays and maps are read in the definite and in the indefinite form, strings in the
 *  definite form only. The tag 18 around the outermost value is taken off; any other tag, a value
 *  deeper than DER_MAX_DEPTH, a container of more than DER_MAX_ITEMS elements and bytes after the
 *  value are malformed. */
function cborDecode(bytes) {
  let at = 0;
  function need(count) {
    if (at + count > bytes.length) throw malformed("cbor truncated");
  }
  function argument(additional) {
    if (additional < 24) return additional;
    const width = additional === 24 ? 1 : additional === 25 ? 2 : additional === 26 ? 4 : additional === 27 ? 8 : 0;
    if (width === 0) throw malformed("cbor length form");
    need(width);
    let value = 0;
    for (let i = 0; i < width; i += 1) value = value * 256 + bytes[at + i];
    at += width;
    if (!Number.isSafeInteger(value)) throw malformed("cbor number");
    return value;
  }
  function atBreak() {
    need(1);
    if (bytes[at] !== 0xff) return false;
    at += 1;
    return true;
  }
  function item(depth) {
    if (depth > DER_MAX_DEPTH) throw malformed("cbor depth");
    need(1);
    const initial = bytes[at];
    at += 1;
    const major = initial >> 5;
    const additional = initial & 31;
    if (major === 0) return argument(additional);
    if (major === 1) return -1 - argument(additional);
    if (major === 2 || major === 3) {
      if (additional === 31) throw malformed("cbor string form");
      const length = argument(additional);
      need(length);
      const slice = bytes.subarray(at, at + length);
      at += length;
      if (major === 2) return slice;
      const decoded = utf8Text(slice);
      if (decoded === null) throw malformed("cbor text");
      return decoded;
    }
    if (major === 4 || major === 5) {
      const out = major === 4 ? [] : new Map();
      const count = additional === 31 ? -1 : argument(additional);
      let read = 0;
      while (count < 0 ? !atBreak() : read < count) {
        if (read >= DER_MAX_ITEMS) throw malformed("cbor items");
        if (major === 4) {
          out.push(item(depth + 1));
        } else {
          const key = item(depth + 1);
          out.set(key, item(depth + 1));
        }
        read += 1;
      }
      return out;
    }
    if (major === 7 && additional === 20) return false;
    if (major === 7 && additional === 21) return true;
    if (major === 7 && additional === 22) return null;
    throw malformed("cbor value");
  }
  // The tag 18 (COSE_Sign1) around the outermost value: 0xd2.
  if (bytes.length > 0 && bytes[0] === 0xd2) at = 1;
  const value = item(0);
  if (at !== bytes.length) throw malformed("cbor trailing bytes");
  return value;
}

/** The CBOR encoding of one bstr (the head followed by the content bytes). */
function cborByteString(bytes) {
  const n = bytes.length;
  const head = n < 24 ? [0x40 | n] : n < 256 ? [0x58, n] : n < 65536 ? [0x59, n >> 8, n & 255]
    : [0x5a, (n >>> 24) & 255, (n >> 16) & 255, (n >> 8) & 255, n & 255];
  return concat(new Uint8Array(head), bytes);
}

/** The bytes a COSE_Sign1 signature covers: the CBOR array ["Signature1", protected, h'', payload],
 *  whose second and fourth element are the received bstr values as they are. */
function coseSignedBytes(protectedHeader, payload) {
  // 0x84 is an array of 4 elements, 0x6a the head of a 10-byte tstr, 0x40 a bstr of length 0.
  const context = new Uint8Array([0x84, 0x6a, 0x53, 0x69, 0x67, 0x6e, 0x61, 0x74, 0x75, 0x72, 0x65, 0x31]);
  return concat(context, cborByteString(protectedHeader), new Uint8Array([0x40]), cborByteString(payload));
}

/** One element of DER in bytes at the offset at, before limit: {tag, at, content, end}. null for
 *  bytes that are not one element: a tag of more than one byte, a length that is not in its
 *  shortest form or takes more than four bytes, an element that runs past limit. */
function derElement(bytes, at, limit) {
  if (at + 2 > limit) return null;
  const tag = bytes[at];
  if ((tag & 0x1f) === 0x1f) return null;
  let length = bytes[at + 1];
  let content = at + 2;
  if (length >= 0x80) {
    const count = length & 0x7f;
    if (count < 1 || count > 4 || content + count > limit || bytes[content] === 0) return null;
    length = 0;
    for (let i = 0; i < count; i += 1) length = length * 256 + bytes[content + i];
    if (length < 0x80) return null;
    content += count;
  }
  if (content + length > limit) return null;
  return { tag: tag, at: at, content: content, end: content + length };
}

/** The elements of DER that fill bytes from the offset from to the offset to, in order; null when
 *  the bytes between the two are not such elements, or are more than DER_MAX_ITEMS of them. */
function derElements(bytes, from, to) {
  const found = [];
  let at = from;
  while (at < to) {
    const next = derElement(bytes, at, to);
    if (next === null || found.length >= DER_MAX_ITEMS) return null;
    found.push(next);
    at = next.end;
  }
  return found;
}

/** The seconds since 1970-01-01T00:00:00Z a UTCTime or a GeneralizedTime of a certificate states
 *  (YYMMDDHHMMSSZ or YYYYMMDDHHMMSSZ: a two-digit year below 50 is of the century 2000, the others
 *  of 1900); null for an element of another form and for a day no calendar has. */
function derTime(bytes, element) {
  const digits = element.tag === 0x17 ? 12 : element.tag === 0x18 ? 14 : 0;
  if (digits === 0 || element.end - element.content !== digits + 1 || bytes[element.end - 1] !== 0x5a) return null;
  const number = function (start, count) {
    let value = 0;
    for (let i = 0; i < count; i += 1) {
      const digit = bytes[element.content + start + i] - 0x30;
      if (!(digit >= 0 && digit <= 9)) return NaN;
      value = value * 10 + digit;
    }
    return value;
  };
  const wide = digits - 10;
  let year = number(0, wide);
  if (wide === 2) year += year < 50 ? 2000 : 1900;
  const parts = [year, number(wide, 2), number(wide + 2, 2), number(wide + 4, 2), number(wide + 6, 2), number(wide + 8, 2)];
  if (parts.some(Number.isNaN) || year < 1950 || parts[1] < 1 || parts[1] > 12 || parts[2] < 1 ||
      parts[3] > 23 || parts[4] > 59 || parts[5] > 59) {
    return null;
  }
  const moment = new Date(Date.UTC(year, parts[1] - 1, parts[2], parts[3], parts[4], parts[5]));
  return moment.getUTCDate() === parts[2] ? moment.getTime() / 1000 : null;
}

// The object identifiers the reading of a certificate looks for, as the hexadecimal of their
// content bytes: the basic constraints (2.5.29.19), the arc of the extensions of Fulcio
// (1.3.6.1.4.1.57264.1) and the ECDSA signatures with SHA-256 and SHA-384.
const OID_BASIC_CONSTRAINTS = "551d13";
const OID_FULCIO = "2b0601040183bf3001";
const OID_ECDSA_HASHES = { "2a8648ce3d040302": "sha256", "2a8648ce3d040303": "sha384" };

/** Reads an X.509 certificate from its DER: {der, tbs, algorithm, signature, issuer, subject,
 *  notBefore, notAfter, key, extensions}. tbs is the signed part as it is encoded, algorithm the
 *  hexadecimal of the identifier of the signature algorithm, signature the signature value,
 *  issuer and subject the two names as they are encoded, notBefore and notAfter the validity in
 *  seconds since 1970, key the SubjectPublicKeyInfo as it is encoded, and extensions a Map from
 *  the hexadecimal of the identifier of an extension to its value. null for bytes that are not
 *  one such certificate, for bytes after it, for a signed part whose signature algorithm is not
 *  the one of the certificate, and for a certificate that holds an extension twice. */
function readCertificate(der) {
  const outer = derElement(der, 0, der.length);
  if (outer === null || outer.tag !== 0x30 || outer.end !== der.length) return null;
  const parts = derElements(der, outer.content, outer.end);
  if (parts === null || parts.length !== 3 || parts[0].tag !== 0x30 || parts[1].tag !== 0x30 ||
      parts[2].tag !== 0x03 || parts[2].end - parts[2].content < 1 || der[parts[2].content] !== 0) {
    return null;
  }
  const fields = derElements(der, parts[0].content, parts[0].end);
  const names = derElements(der, parts[1].content, parts[1].end);
  if (fields === null || names === null || names.length < 1 || names[0].tag !== 0x06) return null;
  const first = fields.length > 0 && fields[0].tag === 0xa0 ? 1 : 0;
  const tags = [0x02, 0x30, 0x30, 0x30, 0x30, 0x30];
  if (fields.length < first + 6) return null;
  for (let i = 0; i < 6; i += 1) {
    if (fields[first + i].tag !== tags[i]) return null;
  }
  const piece = function (element) { return der.subarray(element.at, element.end); };
  if (!equal(piece(fields[first + 1]), piece(parts[1]))) return null;
  const validity = derElements(der, fields[first + 3].content, fields[first + 3].end);
  if (validity === null || validity.length !== 2) return null;
  const notBefore = derTime(der, validity[0]);
  const notAfter = derTime(der, validity[1]);
  if (notBefore === null || notAfter === null) return null;
  const extensions = new Map();
  for (let i = first + 6; i < fields.length; i += 1) {
    const field = fields[i];
    if (field.tag === 0x81 || field.tag === 0x82) continue;
    const list = field.tag === 0xa3 ? derElements(der, field.content, field.end) : null;
    const items = list !== null && list.length === 1 && list[0].tag === 0x30
      ? derElements(der, list[0].content, list[0].end) : null;
    if (items === null) return null;
    for (const item of items) {
      const inner = item.tag === 0x30 ? derElements(der, item.content, item.end) : null;
      if (inner === null || (inner.length !== 2 && inner.length !== 3) || inner[0].tag !== 0x06 ||
          inner[inner.length - 1].tag !== 0x04 || (inner.length === 3 && inner[1].tag !== 0x01)) {
        return null;
      }
      const identifier = hex(der.subarray(inner[0].content, inner[0].end));
      if (extensions.has(identifier)) return null;
      const value = inner[inner.length - 1];
      extensions.set(identifier, der.subarray(value.content, value.end));
    }
  }
  return {
    der: der, tbs: piece(parts[0]), algorithm: hex(der.subarray(names[0].content, names[0].end)),
    signature: der.subarray(parts[2].content + 1, parts[2].end),
    issuer: piece(fields[first + 2]), subject: piece(fields[first + 4]),
    notBefore: notBefore, notAfter: notAfter, key: piece(fields[first + 5]), extensions: extensions,
  };
}

/** Whether a certificate is one of a certificate authority: the value of its basic constraints is
 *  a SEQUENCE that begins with a BOOLEAN that is not 0. */
function certificateAuthority(certificate) {
  const value = certificate.extensions.get(OID_BASIC_CONSTRAINTS);
  const sequence = value === undefined ? null : derElement(value, 0, value.length);
  if (sequence === null || sequence.tag !== 0x30 || sequence.end !== value.length) return false;
  const inner = derElements(value, sequence.content, sequence.end);
  return inner !== null && inner.length > 0 && inner[0].tag === 0x01 &&
    inner[0].end - inner[0].content === 1 && value[inner[0].content] !== 0;
}

/** The text of the extension 1.3.6.1.4.1.57264.1.{number} of a certificate, whose value is the
 *  DER of one UTF8String; undefined when the certificate has no such extension or its value is not
 *  such a string. */
function fulcioText(certificate, number) {
  const value = certificate.extensions.get(OID_FULCIO + (number < 16 ? "0" : "") + number.toString(16));
  const string = value === undefined ? null : derElement(value, 0, value.length);
  if (string === null || string.tag !== 0x0c || string.end !== value.length) return undefined;
  const decoded = utf8Text(value.subarray(string.content, string.end));
  return decoded === null ? undefined : decoded;
}

// The first bytes of the SubjectPublicKeyInfo (DER) of an ECDSA public key with an uncompressed
// point, by curve. The point follows them (0x04 and two coordinates of size bytes).
const EC_KEY_FORMS = [
  { curve: "p256", size: 32, head: "3059301306072a8648ce3d020106082a8648ce3d030107034200" },
  { curve: "p384", size: 48, head: "3076301006072a8648ce3d020106052b81040022036200" },
];

/** The ECDSA public key of a SubjectPublicKeyInfo (DER) on P-256 or P-384 with an uncompressed
 *  point: {curve, size, point}; null for any other bytes. */
function ecKey(spki) {
  for (const form of EC_KEY_FORMS) {
    const head = form.head.length / 2;
    if (spki.length === head + 1 + 2 * form.size && hex(spki.subarray(0, head)) === form.head && spki[head] === 0x04) {
      return { curve: form.curve, size: form.size, point: spki.subarray(head) };
    }
  }
  return null;
}

/** The ECDSA P-256 public key of an uncompressed point (65 bytes): {curve, size, point}, or null. */
function p256Key(point) {
  return point.length === 65 && point[0] === 0x04 ? { curve: "p256", size: 32, point: point } : null;
}

/** The SubjectPublicKeyInfo (DER) of an ECDSA P-256 public key with the uncompressed point given. */
function p256Spki(point) {
  const head = EC_KEY_FORMS[0].head;
  const out = new Uint8Array(head.length / 2 + point.length);
  for (let i = 0; i < head.length / 2; i += 1) out[i] = parseInt(head.substr(2 * i, 2), 16);
  out.set(point, head.length / 2);
  return out;
}

/** The r and the s of an ECDSA signature in ASN.1 DER as size bytes each, r first; null for bytes
 *  that are not the DER of two non-negative integers of at most size bytes without a byte they do
 *  not need. */
function ecdsaRaw(signature, size) {
  const outer = derElement(signature, 0, signature.length);
  if (outer === null || outer.tag !== 0x30 || outer.end !== signature.length) return null;
  const parts = derElements(signature, outer.content, outer.end);
  if (parts === null || parts.length !== 2) return null;
  const raw = new Uint8Array(2 * size);
  for (let i = 0; i < 2; i += 1) {
    const part = parts[i];
    let from = part.content;
    const length = part.end - from;
    if (part.tag !== 0x02 || length < 1 || signature[from] >= 0x80 ||
        (length > 1 && signature[from] === 0 && signature[from + 1] < 0x80)) {
      return null;
    }
    if (signature[from] === 0) from += 1;
    if (part.end - from > size) return null;
    raw.set(signature.subarray(from, part.end), (i + 1) * size - (part.end - from));
  }
  return raw;
}

/** Whether signature (ASN.1 DER) is the ECDSA signature of key (ecKey) over message with the hash
 *  named (sha256, sha384). */
function ecdsaSigned(key, hash, message, signature) {
  const raw = key === null ? null : ecdsaRaw(signature, key.size);
  if (raw === null) return false;
  try {
    return native.ecdsaVerify({
      curve: key.curve, hash: hash, format: "raw", publicKey: b64u(key.point),
      message: b64u(message), signature: b64u(raw),
    }) === true;
  } catch (error) {
    if (failureCode(error) === "cancelled") throw error;
    return false;
  }
}

/** The DER of a PEM text of the kind CERTIFICATE: the standard base64 between the line
 *  -----BEGIN CERTIFICATE----- and the line -----END CERTIFICATE-----, without its white space;
 *  null for any other text. */
function pemCertificate(pem) {
  const begin = "-----BEGIN CERTIFICATE-----";
  const end = "-----END CERTIFICATE-----";
  const trimmed = pem.replace(/^[\t\n\r ]+/, "").replace(/[\t\n\r ]+$/, "");
  if (trimmed.length < begin.length + end.length || trimmed.slice(0, begin.length) !== begin ||
      trimmed.slice(trimmed.length - end.length) !== end) {
    return null;
  }
  return b64Bytes(trimmed.slice(begin.length, trimmed.length - end.length).replace(/[ \t\n\f\r]/g, ""));
}

// ---- JSON texts in one form ----

// The most arrays and objects inside one another of a JSON value of a proof.
const JSON_MAX_DEPTH = 32;

/** Whether a JSON value holds only finite numbers and is not deeper than JSON_MAX_DEPTH. */
function soundJson(value, depth) {
  if (typeof value === "number") return Number.isFinite(value);
  if (value === null || typeof value !== "object") return true;
  if (depth >= JSON_MAX_DEPTH) return false;
  const items = Array.isArray(value) ? value : Object.keys(value).map(function (key) { return value[key]; });
  for (const item of items) {
    if (!soundJson(item, depth + 1)) return false;
  }
  return true;
}

/** Whether an object of a JSON text states a key twice. The text is one JSON.parse read. */
function statesKeyTwice(json) {
  const stack = [];
  const end = json.length;
  let at = 0;
  let key = false;
  while (at < end) {
    const symbol = json[at];
    if (symbol === "\"") {
      const from = at;
      at += 1;
      while (at < end && json[at] !== "\"") at += json[at] === "\\" ? 2 : 1;
      at += 1;
      if (key) {
        const name = parseJson(json.slice(from, at));
        const keys = stack[stack.length - 1];
        if (typeof name !== "string" || keys.has(name)) return true;
        keys.add(name);
        key = false;
      }
      continue;
    }
    if (symbol === "{") {
      stack.push(new Set());
      key = true;
    } else if (symbol === "[") {
      stack.push(null);
      key = false;
    } else if (symbol === "}" || symbol === "]") {
      stack.pop();
      key = false;
    } else if (symbol === ",") {
      key = stack.length > 0 && stack[stack.length - 1] !== null;
    }
    at += 1;
  }
  return false;
}

/** The JSON value of bytes in the one form a proof takes: UTF-8, one JSON value, not deeper than
 *  JSON_MAX_DEPTH, and no object that states a key twice. undefined for any other bytes. */
function jsonOfBytes(bytes) {
  const decoded = utf8Text(bytes);
  const value = decoded === null ? undefined : parseJson(decoded);
  if (value === undefined || !soundJson(value, 0) || statesKeyTwice(decoded)) return undefined;
  return value;
}

/** A count of a proof (the time and the index of its log entry, the index and the tree size of
 *  its inclusion proof): the non-negative integer a string of 1 to 16 decimal digits without a
 *  leading zero writes, when it is at most 2^53 - 1; otherwise null. A count written as a JSON
 *  number is none. */
function countOf(value) {
  if (typeof value !== "string" || !/^(0|[1-9][0-9]{0,15})$/.test(value)) return null;
  const number = Number(value);
  return Number.isSafeInteger(number) ? number : null;
}
