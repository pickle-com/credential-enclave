// Pickle secure program. Source: https://github.com/pickle-com/credential-enclave (secure-program/).
(function () {
  "use strict";
  const VERSION = 107;
  // ---- bytes.js ----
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
  // ---- constants.js ----
  // The constants of the program. Times and lengths without a unit are milliseconds. These are
  // values of the source of the program, not runtime settings.

  // The format number of the credential log this program reads. The program hands the user key only
  // to a node that writes records of this number.
  const LOG_FORMAT = 4;
  // The period of the delegation a new encryption key starts with, and the period a screen offers on
  // a device that keeps none: the longest period.
  const FIRST_PERIOD_DAYS = 30;
  // The shortest interval between two renewals of one key in one runtime.
  const RENEW_INTERVAL_MS = 600000;
  // The shortest interval between two checks of the served program in one runtime.
  const PROGRAM_CHECK_INTERVAL_MS = 600000;
  // The most sources one check of the served program receives.
  const PROGRAM_CANDIDATES = 3;
  // How long the judgement of the key of the account stays in the memory of the runtime.
  const KEY_JUDGE_TTL_MS = 60000;
  // The most pages one read of the setting records of a key reads.
  const SETTING_READ_PAGES = 2;
  // The records of one page of the access log, and the names one request for record contents
  // carries.
  const PAGE_ITEMS = 100;
  // The pages of the list one reading of older records, or of the first content, asks for at most
  // while it has fewer than PAGE_ITEMS records.
  const OLDER_PAGES = 12;
  // How long before the first setting record of a key the grant events of the nodes before the
  // rebuild stop being rows of the access log (compatGrantCut). The clocks of two nodes may differ
  // by less than this.
  const EARLIER_GRANT_SLACK_MS = 60000;
  // The length of the use summary of the access log, in days.
  const SUMMARY_DAYS = 7;
  // The most further requests the read that fills the use summary sends.
  const SUMMARY_REQUESTS = 3;
  // How long after a protected screen was shown its confirming actions are not taken.
  const SCREEN_ARM_MS = 500;
  // The interval at which the state of a master key transfer in progress is read.
  const TRANSFER_POLL_MS = 2000;
  // The length limits of a text of the operator domain handed to a protected screen.
  const DECLARED_TEXT_CHARS = 64;
  const DECLARED_CONTEXT_CHARS = 256;
  const DECLARED_IDENTITY_CHARS = 254;
  // How long a protected screen shows a stored vault value.
  const REVEAL_MS = 60000;
  // The limits of the reader of DER and CBOR: the depth of a value and the number of its elements.
  const DER_MAX_DEPTH = 16;
  const DER_MAX_ITEMS = 256;

  // ---- Time limits ----

  // One request to the backend that names no other limit.
  const REQUEST_TIMEOUT_MS = 15000;
  // The request for the verification material of the nodes.
  const NODES_TIMEOUT_MS = 10000;
  // The transport of commands: the backend carries the command to the node, and the node reads the
  // setting records and stores one (the store of one record ends within 10 seconds on the node).
  const COMMAND_TIMEOUT_MS = 40000;
  // The whole of a change of the setting and of a turning off, the wait for the gate included.
  const CHANGE_DEADLINE_MS = 45000;
  // One page of a list of record names.
  const LIST_TIMEOUT_MS = 6000;
  // The whole of the first content of the access log.
  const FIRST_CONTENT_DEADLINE_MS = 10000;
  // The whole of one page of older records.
  const OLDER_DEADLINE_MS = 10000;
  // The whole of one procedure and of one action of a protected screen, without the time the user
  // spends.
  const PROCEDURE_DEADLINE_MS = 90000;
  // ---- trust.js ----
  // What every verification starts from. The assembly puts the values of protocol/trust/ of the
  // same commit into the line below: the AWS Nitro Enclaves root certificates (nitro_roots), the
  // certificate authorities of Sigstore (certificate_authorities: root and intermediate), the public
  // keys of the transparency logs (transparency_logs), the public repository (repository: address,
  // id, owner_id) and the operator signing keys (operator_keys: key, public). Certificates are the
  // base64url of their DER, public keys the base64url of their uncompressed point.
  const TRUST = {"certificate_authorities":[{"intermediate":"MIICGjCCAaGgAwIBAgIUALnViVfnU0brJasmRkHrn_UnfaQwCgYIKoZIzj0EAwMwKjEVMBMGA1UEChMMc2lnc3RvcmUuZGV2MREwDwYDVQQDEwhzaWdzdG9yZTAeFw0yMjA0MTMyMDA2MTVaFw0zMTEwMDUxMzU2NThaMDcxFTATBgNVBAoTDHNpZ3N0b3JlLmRldjEeMBwGA1UEAxMVc2lnc3RvcmUtaW50ZXJtZWRpYXRlMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE8RVS_ysH-NOvuDZyPIZtilgUF9NlarYpAd9HP1vBBH1U5CV77LSS7s0ZiH4nE7Hv7ptS6LvvR_STk798LVgMzLlJ4HeIfF3tHSaexLcYpSASr1kS0N_RgBJz_9jWCiXno3sweTAOBgNVHQ8BAf8EBAMCAQYwEwYDVR0lBAwwCgYIKwYBBQUHAwMwEgYDVR0TAQH_BAgwBgEB_wIBADAdBgNVHQ4EFgQU39Ppz1YkEZb5qNjpKFWixi4YZD8wHwYDVR0jBBgwFoAUWMAeX5FFpWapesyQoZMi0CrFxfowCgYIKoZIzj0EAwMDZwAwZAIwPCsQK4DYiZYDPIaDi5HFKnfxXx6ASSVmERfsynYBiX2X6SJRnZU84_9DZdnFvvxmAjBOt6QpBlc4J_0DxvkTCqpclvziL6BCCPnjdlIB3Pu3BxsPmygUY7Ii2zbdCdliiow","root":"MIIB9zCCAXygAwIBAgIUALZNAPFdxHPwjeDloDwyYChAO_4wCgYIKoZIzj0EAwMwKjEVMBMGA1UEChMMc2lnc3RvcmUuZGV2MREwDwYDVQQDEwhzaWdzdG9yZTAeFw0yMTEwMDcxMzU2NTlaFw0zMTEwMDUxMzU2NThaMCoxFTATBgNVBAoTDHNpZ3N0b3JlLmRldjERMA8GA1UEAxMIc2lnc3RvcmUwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAAT7XeFT4rb3PQGwS4IajtLk3_OlnpgangaBclYpsYBr5i-4ynB07ceb3LP0OIOZdxexX69c5iVuyJRQ-Hz05yi-UF3uBWAlHpiS5sh0-H2GHE7SXrk1EC5m1Tr19L9gg92jYzBhMA4GA1UdDwEB_wQEAwIBBjAPBgNVHRMBAf8EBTADAQH_MB0GA1UdDgQWBBRYwB5fkUWlZql6zJChkyLQKsXF-jAfBgNVHSMEGDAWgBRYwB5fkUWlZql6zJChkyLQKsXF-jAKBggqhkjOPQQDAwNpADBmAjEAj1nHeXZp-13NWBNa-EDsDP8G1WWg1tCMWP_WHPqpaVo0jhsweNFZgSs0eE7wYI4qAjEA2WB9ot98sIkoF3vZYdd3_VtWB5b9TNMea7Ix_stJ5TfcLLeABLE4BNJOsQ4vnBHJ"}],"nitro_roots":["MIICETCCAZagAwIBAgIRAPkxdWgbkK_hHUbMtOTn-FYwCgYIKoZIzj0EAwMwSTELMAkGA1UEBhMCVVMxDzANBgNVBAoMBkFtYXpvbjEMMAoGA1UECwwDQVdTMRswGQYDVQQDDBJhd3Mubml0cm8tZW5jbGF2ZXMwHhcNMTkxMDI4MTMyODA1WhcNNDkxMDI4MTQyODA1WjBJMQswCQYDVQQGEwJVUzEPMA0GA1UECgwGQW1hem9uMQwwCgYDVQQLDANBV1MxGzAZBgNVBAMMEmF3cy5uaXRyby1lbmNsYXZlczB2MBAGByqGSM49AgEGBSuBBAAiA2IABPwCVOumCMHzaHDimtqQvkY4MpJzbolL__Zy2YlES1BR5TSksfbb48C8WBoyt7F2Bw7eEtaaP-ohG2bnUs990d0JX28TcPQXCEPZ3BABIeTPYwEoCWZEh8l5YoQwTcU_9KNCMEAwDwYDVR0TAQH_BAUwAwEB_zAdBgNVHQ4EFgQUkCW1DdkFR-eWw5b6cp3PmanfS5YwDgYDVR0PAQH_BAQDAgGGMAoGCCqGSM49BAMDA2kAMGYCMQCjfy-Rocm9Xue4YnwWmNJVA44fA0P5W2OpYow9OYCVRaEevL8uO1XYru5xtMPWrfMCMQCi85sWBbJwKKXdS6BptQFuZbT73o_gBh1qUxl_nNr12UO8Yfwr6wPLb-6NIwLz3_Y"],"operator_keys":[{"key":"d7f37c9078039593","public":"BMmAKgzDJrstCVvT7NlSQxUEqOAGTX4IECkxeAD6GvJ7XcMi2Gd6vBkCfXvFBO-zk1PF3zDbVTUI8Q8lgqXI3pU"},{"key":"3da468360f48585d","public":"BNMWk6iRqq6bzUIKNZkNwIgQVOApLg2oen0AkkhrT7SJP-rL3BMpWcSwHnCIj3_sUvYRMQJR9BaYh3yJWb9QFss"},{"key":"25966fcd07ef9a08","public":"BFB21MAaY0tOJV9qcED16E1pY0P1OvsWzr8T-rqt7mpqhsLDJmfVfufDmHP7-7ANpqZMisXc3JdFA0bwWn3VGy8"}],"repository":{"address":"https://github.com/pickle-com/credential-enclave","id":"1400118248","owner_id":"151645824"},"transparency_logs":["BNhtmPtrWm3U1eQXBogSMdGvXwBcK5AW5i0hrZLOC96l-smGNM7nwZ4QvFK_4sueRoVj__QP22Ni4Qt9DPfkWLc"]};

  // The log store of each env: the value that names the buckets, the AWS region, the AWS account
  // that owns the buckets and the number of buckets. A node receives the user key only when the log
  // store of its binding equals the value of the env of the device.
  const LOG_STORES = {
    prod: { name: "character-credential-log-prod", region: "us-west-2", account: "553424001018", buckets: 1024 },
    dev: { name: "character-credential-log-dev", region: "us-west-2", account: "553424001018", buckets: 32 },
    alpha: { name: "character-credential-log-alpha", region: "us-west-2", account: "553424001018", buckets: 32 },
  };
  // ---- runtime.js ----
  // The frame of the program: what the app build can do, the events, the lines the work runs on,
  // the time limits, the requests to the backend and the values kept on the device.

  // ---- What the app build can do ----

  /** Whether the app build has the bridge primitive name. Every other part of the program asks
   *  through this function and through the functions below, and never reads native for a primitive
   *  an app build may lack. */
  function has(name) {
    return typeof native[name] === "function";
  }

  // The env of the device of this runtime (null: not read yet).
  let envOfDevice = null;

  /** The env of the device: prod, dev, alpha or local. */
  function deviceEnv() {
    if (envOfDevice === null) envOfDevice = has("appState") ? String(native.deviceInfo().env) : compatDeviceEnv();
    return envOfDevice;
  }

  /** {foreground, signed_in}: whether the app is on the screen and whether an account is logged in. */
  function appState() {
    return has("appState") ? native.appState() : compatAppState();
  }

  function keyStoreNames() {
    return has("keyStoreNames") ? native.keyStoreNames() : compatKeyStoreNames();
  }

  function keyStoreRead(name) {
    return has("keyStoreRead") ? native.keyStoreRead(name) : compatKeyStoreRead(name);
  }

  function keyStoreAdd(name, value) {
    return has("keyStoreAdd") ? native.keyStoreAdd(name, value) : compatKeyStoreAdd(name, value);
  }

  /** The names of the master key items the platform account store does not hold yet. */
  function keyStorePendingNames() {
    return has("keyStorePendingNames") ? native.keyStorePendingNames() : [];
  }

  /** {version, sha256} of the program of this runtime. */
  function programInfo() {
    return has("programInfo") ? native.programInfo() : compatProgramInfo();
  }

  // ---- Small helpers ----

  function noop() {}

  /** The outcome of a promise as a value: {ok: true, value} or {ok: false, error}. */
  function settled(promise) {
    return Promise.resolve(promise).then(
      function (value) { return { ok: true, value: value }; },
      function (error) { return { ok: false, error: error }; });
  }

  // ---- Time limits ----

  /** A promise that ends after ms of the bridge (sleep takes at most 60,000 at a time). */
  async function sleepFor(ms) {
    let left = Math.max(0, ms);
    do {
      const step = Math.min(left, 60000);
      await native.sleep(step);
      left -= step;
    } while (left > 0);
  }

  /** The value of promise, or the failure timeout when ms pass first. What a request answers after
   *  its time passed is dropped. */
  function within(ms, promise) {
    return new Promise(function (resolve, reject) {
      let done = false;
      Promise.resolve(promise).then(
        function (value) { if (!done) { done = true; resolve(value); } },
        function (error) { if (!done) { done = true; reject(error); } });
      sleepFor(ms).then(function () { if (!done) { done = true; reject(fail("timeout")); } }, noop);
    });
  }

  /** The bounded time of one piece of work (a procedure, an action of a protected screen): limitMs
   *  from now, without the time the user spends. check fails with timeout once the time passed, so
   *  no further step starts; user waits for something the user does without counting its time. */
  function newTurn(limitMs) {
    const turn = {
      limitAt: native.nowMs() + limitMs,
      remaining: function () { return turn.limitAt - native.nowMs(); },
      check: function () { if (turn.remaining() <= 0) throw fail("timeout"); },
      user: async function (promise) {
        const from = native.nowMs();
        try {
          return await promise;
        } finally {
          turn.limitAt += Math.max(0, native.nowMs() - from);
        }
      },
    };
    return turn;
  }

  /** The time a step may take: ms, or what is left of turn when that is less. */
  function stepLimit(ms, turn) {
    if (turn === undefined || turn === null) return ms;
    turn.check();
    return Math.min(ms, turn.remaining());
  }

  // ---- The lines ----

  // The three lines: the work of one line runs one after another, the lines do not wait for each
  // other. user: the procedures and the actions of the protected screens. delegation: what wake
  // starts. read: the reads of the records.
  const lines = { user: Promise.resolve(), delegation: Promise.resolve(), read: Promise.resolve() };

  /** Runs work on a line after the work before it ended. A failure of work goes to its caller only. */
  function onLine(line, work) {
    const run = lines[line].then(work);
    lines[line] = run.then(noop, noop);
    return run;
  }

  // ---- Requests to the backend ----

  /** One request to the backend. The JSON object of a response of status 200; every other response
   *  is a failure with a code: too_many_requests for 429, otherwise the text detail of the body, or
   *  unavailable when there is none. The failure carries the status. timeoutMs is the limit of the
   *  request (REQUEST_TIMEOUT_MS without it), and turn the turn of the work that sends it. */
  async function api(method, path, body, query, timeoutMs, turn) {
    const limit = stepLimit(timeoutMs === undefined || timeoutMs === null ? REQUEST_TIMEOUT_MS : timeoutMs, turn);
    const request = { method: method, path: path, timeoutMs: limit };
    if (query !== undefined && query !== null) request.query = query;
    if (body !== undefined && body !== null) request.body = JSON.stringify(body);
    const response = await within(limit, native.http(request));
    const json = parseJson(response.body);
    if (response.status === 200) {
      if (!isObject(json)) throw fail("unavailable", method + " " + path);
      return json;
    }
    const detail = member(json, "detail");
    const code = response.status === 429 ? "too_many_requests"
      : typeof detail === "string" && /^[a-z0-9_]{1,64}$/.test(detail) ? detail : "unavailable";
    const failure = fail(code, method + " " + path);
    failure.status = response.status;
    throw failure;
  }

  // ---- The values kept on the device ----

  function isSetting(value) {
    return isObject(value) && Number.isSafeInteger(value.gen) && value.gen >= 1 &&
      (value.state === "on" || value.state === "off") && Number.isSafeInteger(value.days) &&
      (value.state === "on" ? value.days >= 1 && value.days <= 30 : value.days === 0);
  }

  function isPeriod(value) {
    return Number.isSafeInteger(value) && value >= 1 && value <= 30;
  }

  /** Whether a kept value has the form of its key. */
  function storedForm(key, value) {
    if (key.indexOf("delegation.") === 0) {
      return (value.setting === null || isSetting(value.setting)) && typeof value.off_pending === "boolean" &&
        isPeriod(value.period_days);
    }
    if (key.indexOf("log.") === 0) return Number.isSafeInteger(value.read_ms) && value.read_ms >= 0;
    if (key === "account") return typeof value.key_id === "string" && /^[0-9a-f]{16}$/.test(value.key_id);
    if (key.indexOf("compat.") === 0) return compatStoredForm(key, value);
    return false;
  }

  /** The value kept under key, or null: a value that is absent, is not JSON, is not an object, has
   *  another v, or has a field outside its form is no value. */
  function readStored(key) {
    const value = parseJson(native.storeGet(key));
    return isObject(value) && value.v === 1 && storedForm(key, value) ? value : null;
  }

  /** Keeps the fields of value under key (null removes the key). */
  function writeStored(key, value) {
    native.storeSet(key, value === null ? null : JSON.stringify(Object.assign({ v: 1 }, value)));
  }

  // ---- What the program publishes to the ordinary screens ----

  /** The values the ordinary screens read: key_state, delegation, key_pending and named_secrets
   *  (whether the vault of named secrets is on for the account, as the backend told the device).
   *  They are values of the operator domain, and the program judges nothing by them. */
  function publicValues() {
    const judged = judgedKey();
    const kept = readStored("account");
    const keys = deviceKeys();
    const keyId = judged !== null ? judged.keyId : kept === null ? null : kept.key_id;
    const held = keyId !== null && keys.some(function (key) { return key.keyId === keyId; });
    const values = { key_state: judged !== null ? judged.keyState : held ? "present" : null, delegation: null };
    const delegation = held ? readStored("delegation." + keyId) : null;
    if (delegation !== null) {
      values.delegation = knowsOn(delegation)
        ? { state: "on", days: delegation.setting.days } : { state: "off", days: delegation.period_days };
    }
    values.key_pending = keyStorePendingNames().length > 0;
    values.named_secrets = judged !== null && judged.namedSecrets === true;
    return values;
  }

  /** Publishes the values anew. */
  function publishState() {
    if (has("screenOpen")) native.publish({ state: publicValues() });
    else compatPublishState();
  }

  // ---- The events ----

  // How many pieces of work of wake the delegation line holds (one running and one waiting at most).
  let wakeJobs = 0;

  /** The work of an app that came to the screen: the check of the served program, the judgement of
   *  the key of the account with the renewal of its delegation and the turning off that is not
   *  confirmed, and the read of the master key transfer requests. It starts the work and does not
   *  wait for it. */
  function wake() {
    if (wakeJobs >= 2) return;
    wakeJobs += 1;
    onLine("delegation", async function () {
      try {
        await wakeWork();
      } finally {
        wakeJobs -= 1;
      }
    }).then(noop, noop);
  }

  async function wakeWork() {
    if (appState().signed_in !== true) return;
    const checked = settled(checkProgram());
    const renewed = settled((async function () {
      const judged = await judgeKey();
      if (judged.key !== null) await renew(judged.key);
      await settled(resendOffs(judged));
      await readTransferRequests(judged);
    })());
    await checked;
    await renewed;
  }

  /** One event of the app. A failure of the handling is dropped: it is no signal of a problem, and
   *  what was not done is done at a later event. */
  function handleEvent(name, payload) {
    if (name === "start") {
      deviceEnv();
      publishState();
      wake();
    } else if (name === "foreground") {
      screenForegrounded();
      wake();
    } else if (name === "session") {
      if (isObject(payload) && payload.signed_in === true) {
        wake();
        return;
      }
      closeOpenScreen();
      forgetTransfer();
      forgetJudgedKey();
      forgetHybridLogKeys();
      forgetLogBodySecrets();
      if (has("screenOpen")) {
        native.publish({ state: { key_state: null, delegation: null, key_pending: null, named_secrets: null } });
      }
    } else if (name === "push") {
      onLine("delegation", async function () {
        if (appState().signed_in !== true) return;
        await readTransferRequests(await judgeKey());
      }).then(noop, noop);
    }
  }
  // ---- sha3.js ----
  // SHA-3 (FIPS 202) over byte arrays: SHA3-256, SHA3-512, SHAKE128 and SHAKE256. The bridge has
  // none of them, so the program computes them. A lane of the state of Keccak-p[1600, 24] is two
  // 32-bit words of an Int32Array, the low half first: every value the interpreter handles is a
  // 32-bit integer.

  // The round constants of the step iota, two words a round, from the linear feedback shift register
  // of FIPS 202 (Algorithms 5 and 6): the bit 2^j - 1 of the constant of round r is rc(j + 7r).
  const KECCAK_ROUND_WORDS = (function () {
    const words = new Int32Array(48);
    let register = 1;
    for (let round = 0; round < 24; round += 1) {
      for (let j = 0; j < 7; j += 1) {
        const position = (1 << j) - 1;
        if ((register & 1) === 1) words[2 * round + (position >> 5)] |= 1 << (position & 31);
        register <<= 1;
        if ((register & 0x100) !== 0) register ^= 0x171;
      }
    }
    return words;
  })();

  /** Keccak-p[1600, 24] on a state of 50 words, in place. The lanes stay in local variables through
   *  the rounds, which an interpreter reads several times faster than the elements of an array: the
   *  lane (x, y) is the words 2 (5 y + x) and 2 (5 y + x) + 1 of a and of b. One round, by the steps
   *  of FIPS 202 (3.2): theta adds to every lane of column x the value d of that column, the parity
   *  of column x - 1 and the parity of column x + 1 rotated by one bit; rho rotates the lane (x, y)
   *  by its offset (Table 2), and pi puts it at (y, 2 x + 3 y) of b; chi makes every lane of a from
   *  three lanes of its row of b; iota adds the round constant to lane (0, 0). */
  function keccakPermute(s) {
    const constants = KECCAK_ROUND_WORDS;
    let a0 = s[0];
    let a1 = s[1];
    let a2 = s[2];
    let a3 = s[3];
    let a4 = s[4];
    let a5 = s[5];
    let a6 = s[6];
    let a7 = s[7];
    let a8 = s[8];
    let a9 = s[9];
    let a10 = s[10];
    let a11 = s[11];
    let a12 = s[12];
    let a13 = s[13];
    let a14 = s[14];
    let a15 = s[15];
    let a16 = s[16];
    let a17 = s[17];
    let a18 = s[18];
    let a19 = s[19];
    let a20 = s[20];
    let a21 = s[21];
    let a22 = s[22];
    let a23 = s[23];
    let a24 = s[24];
    let a25 = s[25];
    let a26 = s[26];
    let a27 = s[27];
    let a28 = s[28];
    let a29 = s[29];
    let a30 = s[30];
    let a31 = s[31];
    let a32 = s[32];
    let a33 = s[33];
    let a34 = s[34];
    let a35 = s[35];
    let a36 = s[36];
    let a37 = s[37];
    let a38 = s[38];
    let a39 = s[39];
    let a40 = s[40];
    let a41 = s[41];
    let a42 = s[42];
    let a43 = s[43];
    let a44 = s[44];
    let a45 = s[45];
    let a46 = s[46];
    let a47 = s[47];
    let a48 = s[48];
    let a49 = s[49];
    for (let round = 0; round < 48; round += 2) {
      // theta: the parity of every column.
      const c0 = a0 ^ a10 ^ a20 ^ a30 ^ a40;
      const c1 = a1 ^ a11 ^ a21 ^ a31 ^ a41;
      const c2 = a2 ^ a12 ^ a22 ^ a32 ^ a42;
      const c3 = a3 ^ a13 ^ a23 ^ a33 ^ a43;
      const c4 = a4 ^ a14 ^ a24 ^ a34 ^ a44;
      const c5 = a5 ^ a15 ^ a25 ^ a35 ^ a45;
      const c6 = a6 ^ a16 ^ a26 ^ a36 ^ a46;
      const c7 = a7 ^ a17 ^ a27 ^ a37 ^ a47;
      const c8 = a8 ^ a18 ^ a28 ^ a38 ^ a48;
      const c9 = a9 ^ a19 ^ a29 ^ a39 ^ a49;
      // theta, rho and pi for the lanes of column 0.
      const d0 = c8 ^ ((c2 << 1) | (c3 >>> 31));
      const d1 = c9 ^ ((c3 << 1) | (c2 >>> 31));
      a0 ^= d0;
      a1 ^= d1;
      const b0 = a0;
      const b1 = a1;
      a10 ^= d0;
      a11 ^= d1;
      const b32 = (a11 << 4) | (a10 >>> 28);
      const b33 = (a10 << 4) | (a11 >>> 28);
      a20 ^= d0;
      a21 ^= d1;
      const b14 = (a20 << 3) | (a21 >>> 29);
      const b15 = (a21 << 3) | (a20 >>> 29);
      a30 ^= d0;
      a31 ^= d1;
      const b46 = (a31 << 9) | (a30 >>> 23);
      const b47 = (a30 << 9) | (a31 >>> 23);
      a40 ^= d0;
      a41 ^= d1;
      const b28 = (a40 << 18) | (a41 >>> 14);
      const b29 = (a41 << 18) | (a40 >>> 14);
      // theta, rho and pi for the lanes of column 1.
      const d2 = c0 ^ ((c4 << 1) | (c5 >>> 31));
      const d3 = c1 ^ ((c5 << 1) | (c4 >>> 31));
      a2 ^= d2;
      a3 ^= d3;
      const b20 = (a2 << 1) | (a3 >>> 31);
      const b21 = (a3 << 1) | (a2 >>> 31);
      a12 ^= d2;
      a13 ^= d3;
      const b2 = (a13 << 12) | (a12 >>> 20);
      const b3 = (a12 << 12) | (a13 >>> 20);
      a22 ^= d2;
      a23 ^= d3;
      const b34 = (a22 << 10) | (a23 >>> 22);
      const b35 = (a23 << 10) | (a22 >>> 22);
      a32 ^= d2;
      a33 ^= d3;
      const b16 = (a33 << 13) | (a32 >>> 19);
      const b17 = (a32 << 13) | (a33 >>> 19);
      a42 ^= d2;
      a43 ^= d3;
      const b48 = (a42 << 2) | (a43 >>> 30);
      const b49 = (a43 << 2) | (a42 >>> 30);
      // theta, rho and pi for the lanes of column 2.
      const d4 = c2 ^ ((c6 << 1) | (c7 >>> 31));
      const d5 = c3 ^ ((c7 << 1) | (c6 >>> 31));
      a4 ^= d4;
      a5 ^= d5;
      const b40 = (a5 << 30) | (a4 >>> 2);
      const b41 = (a4 << 30) | (a5 >>> 2);
      a14 ^= d4;
      a15 ^= d5;
      const b22 = (a14 << 6) | (a15 >>> 26);
      const b23 = (a15 << 6) | (a14 >>> 26);
      a24 ^= d4;
      a25 ^= d5;
      const b4 = (a25 << 11) | (a24 >>> 21);
      const b5 = (a24 << 11) | (a25 >>> 21);
      a34 ^= d4;
      a35 ^= d5;
      const b36 = (a34 << 15) | (a35 >>> 17);
      const b37 = (a35 << 15) | (a34 >>> 17);
      a44 ^= d4;
      a45 ^= d5;
      const b18 = (a45 << 29) | (a44 >>> 3);
      const b19 = (a44 << 29) | (a45 >>> 3);
      // theta, rho and pi for the lanes of column 3.
      const d6 = c4 ^ ((c8 << 1) | (c9 >>> 31));
      const d7 = c5 ^ ((c9 << 1) | (c8 >>> 31));
      a6 ^= d6;
      a7 ^= d7;
      const b10 = (a6 << 28) | (a7 >>> 4);
      const b11 = (a7 << 28) | (a6 >>> 4);
      a16 ^= d6;
      a17 ^= d7;
      const b42 = (a17 << 23) | (a16 >>> 9);
      const b43 = (a16 << 23) | (a17 >>> 9);
      a26 ^= d6;
      a27 ^= d7;
      const b24 = (a26 << 25) | (a27 >>> 7);
      const b25 = (a27 << 25) | (a26 >>> 7);
      a36 ^= d6;
      a37 ^= d7;
      const b6 = (a36 << 21) | (a37 >>> 11);
      const b7 = (a37 << 21) | (a36 >>> 11);
      a46 ^= d6;
      a47 ^= d7;
      const b38 = (a47 << 24) | (a46 >>> 8);
      const b39 = (a46 << 24) | (a47 >>> 8);
      // theta, rho and pi for the lanes of column 4.
      const d8 = c6 ^ ((c0 << 1) | (c1 >>> 31));
      const d9 = c7 ^ ((c1 << 1) | (c0 >>> 31));
      a8 ^= d8;
      a9 ^= d9;
      const b30 = (a8 << 27) | (a9 >>> 5);
      const b31 = (a9 << 27) | (a8 >>> 5);
      a18 ^= d8;
      a19 ^= d9;
      const b12 = (a18 << 20) | (a19 >>> 12);
      const b13 = (a19 << 20) | (a18 >>> 12);
      a28 ^= d8;
      a29 ^= d9;
      const b44 = (a29 << 7) | (a28 >>> 25);
      const b45 = (a28 << 7) | (a29 >>> 25);
      a38 ^= d8;
      a39 ^= d9;
      const b26 = (a38 << 8) | (a39 >>> 24);
      const b27 = (a39 << 8) | (a38 >>> 24);
      a48 ^= d8;
      a49 ^= d9;
      const b8 = (a48 << 14) | (a49 >>> 18);
      const b9 = (a49 << 14) | (a48 >>> 18);
      // chi, a row at a time.
      a0 = b0 ^ (~b2 & b4);
      a1 = b1 ^ (~b3 & b5);
      a2 = b2 ^ (~b4 & b6);
      a3 = b3 ^ (~b5 & b7);
      a4 = b4 ^ (~b6 & b8);
      a5 = b5 ^ (~b7 & b9);
      a6 = b6 ^ (~b8 & b0);
      a7 = b7 ^ (~b9 & b1);
      a8 = b8 ^ (~b0 & b2);
      a9 = b9 ^ (~b1 & b3);
      a10 = b10 ^ (~b12 & b14);
      a11 = b11 ^ (~b13 & b15);
      a12 = b12 ^ (~b14 & b16);
      a13 = b13 ^ (~b15 & b17);
      a14 = b14 ^ (~b16 & b18);
      a15 = b15 ^ (~b17 & b19);
      a16 = b16 ^ (~b18 & b10);
      a17 = b17 ^ (~b19 & b11);
      a18 = b18 ^ (~b10 & b12);
      a19 = b19 ^ (~b11 & b13);
      a20 = b20 ^ (~b22 & b24);
      a21 = b21 ^ (~b23 & b25);
      a22 = b22 ^ (~b24 & b26);
      a23 = b23 ^ (~b25 & b27);
      a24 = b24 ^ (~b26 & b28);
      a25 = b25 ^ (~b27 & b29);
      a26 = b26 ^ (~b28 & b20);
      a27 = b27 ^ (~b29 & b21);
      a28 = b28 ^ (~b20 & b22);
      a29 = b29 ^ (~b21 & b23);
      a30 = b30 ^ (~b32 & b34);
      a31 = b31 ^ (~b33 & b35);
      a32 = b32 ^ (~b34 & b36);
      a33 = b33 ^ (~b35 & b37);
      a34 = b34 ^ (~b36 & b38);
      a35 = b35 ^ (~b37 & b39);
      a36 = b36 ^ (~b38 & b30);
      a37 = b37 ^ (~b39 & b31);
      a38 = b38 ^ (~b30 & b32);
      a39 = b39 ^ (~b31 & b33);
      a40 = b40 ^ (~b42 & b44);
      a41 = b41 ^ (~b43 & b45);
      a42 = b42 ^ (~b44 & b46);
      a43 = b43 ^ (~b45 & b47);
      a44 = b44 ^ (~b46 & b48);
      a45 = b45 ^ (~b47 & b49);
      a46 = b46 ^ (~b48 & b40);
      a47 = b47 ^ (~b49 & b41);
      a48 = b48 ^ (~b40 & b42);
      a49 = b49 ^ (~b41 & b43);
      // iota.
      a0 ^= constants[round];
      a1 ^= constants[round + 1];
    }
    s[0] = a0;
    s[1] = a1;
    s[2] = a2;
    s[3] = a3;
    s[4] = a4;
    s[5] = a5;
    s[6] = a6;
    s[7] = a7;
    s[8] = a8;
    s[9] = a9;
    s[10] = a10;
    s[11] = a11;
    s[12] = a12;
    s[13] = a13;
    s[14] = a14;
    s[15] = a15;
    s[16] = a16;
    s[17] = a17;
    s[18] = a18;
    s[19] = a19;
    s[20] = a20;
    s[21] = a21;
    s[22] = a22;
    s[23] = a23;
    s[24] = a24;
    s[25] = a25;
    s[26] = a26;
    s[27] = a27;
    s[28] = a28;
    s[29] = a29;
    s[30] = a30;
    s[31] = a31;
    s[32] = a32;
    s[33] = a33;
    s[34] = a34;
    s[35] = a35;
    s[36] = a36;
    s[37] = a37;
    s[38] = a38;
    s[39] = a39;
    s[40] = a40;
    s[41] = a41;
    s[42] = a42;
    s[43] = a43;
    s[44] = a44;
    s[45] = a45;
    s[46] = a46;
    s[47] = a47;
    s[48] = a48;
    s[49] = a49;
  }

  /** The sponge of Keccak[1600] with pad10*1 over bytes: length bytes of output for input, with the
   *  rate in bytes (a multiple of 8) and the suffix of the function: the bits the function appends
   *  to its input and the first bit of the padding, as the byte they make. */
  function keccakSponge(rate, suffix, input, length) {
    const state = new Int32Array(50);
    const words = rate >> 2;
    let at = 0;
    while (input.length - at >= rate) {
      for (let word = 0; word < words; word += 1) {
        state[word] ^= input[at] | (input[at + 1] << 8) | (input[at + 2] << 16) | (input[at + 3] << 24);
        at += 4;
      }
      keccakPermute(state);
    }
    const rest = input.length - at;
    for (let i = 0; i < rest; i += 1) state[i >> 2] ^= input[at + i] << ((i & 3) << 3);
    state[rest >> 2] ^= suffix << ((rest & 3) << 3);
    state[words - 1] ^= 0x80 << 24;
    const out = new Uint8Array(length);
    let made = 0;
    while (made < length) {
      keccakPermute(state);
      for (let i = 0; i < rate && made < length; i += 1) {
        out[made] = (state[i >> 2] >>> ((i & 3) << 3)) & 255;
        made += 1;
      }
    }
    wipe(state);
    return out;
  }

  /** SHA3-256 of bytes: 32 bytes. */
  function sha3_256(bytes) {
    return keccakSponge(136, 0x06, bytes, 32);
  }

  /** SHA3-512 of bytes: 64 bytes. */
  function sha3_512(bytes) {
    return keccakSponge(72, 0x06, bytes, 64);
  }

  /** The first length bytes of SHAKE128 of bytes. */
  function shake128(bytes, length) {
    return keccakSponge(168, 0x1f, bytes, length);
  }

  /** The first length bytes of SHAKE256 of bytes. */
  function shake256(bytes, length) {
    return keccakSponge(136, 0x1f, bytes, length);
  }
  // ---- mlkem.js ----
  // ML-KEM-768 (FIPS 203) over byte arrays: the key pair of the seeds d and z, the check of an
  // encapsulation key, the encapsulation, and the decapsulation with the implicit rejection. The
  // bridge has no primitive for it, so the program computes it.
  //
  // A coefficient is a 32-bit integer of an Int32Array, and every step on it is an addition, a
  // subtraction, a multiplication or a shift of 32-bit integers: no step divides and no step makes
  // a number with a fraction (FIPS 203, 3.3). The steps a secret value passes through branch on no
  // coefficient and read no table at one. The two that branch on a value read public bytes only:
  // the sampling of the matrix (mlkemSampleNtt) and the check of an encapsulation key
  // (mlkemKeyChecked). A polynomial handed from one step to the next has coefficients from 0 to
  // q - 1 (mlkemCanonical) unless the step says otherwise. The loops that run thousands of times an
  // operation write the reduction of montgomeryReduce out, because a call costs an interpreter more
  // than the reduction does. An array that held a secret value is set to zero when its work is
  // done (wipe).

  const MLKEM_Q = 3329;
  const MLKEM_EK_BYTES = 1184;
  const MLKEM_DK_BYTES = 2400;
  const MLKEM_CT_BYTES = 1088;
  // 2^16 modulo q (montgomeryReduce divides by 2^16), 2^32 modulo q, and 2^32 / 128 modulo q (3303
  // is the inverse of 128: FIPS 203, Algorithm 10).
  const MLKEM_R = 65536 % MLKEM_Q;
  const MLKEM_R2 = (MLKEM_R * MLKEM_R) % MLKEM_Q;
  const MLKEM_INVERSE_SCALE = (MLKEM_R2 * 3303) % MLKEM_Q;

  // The powers of the root of unity 17 of FIPS 203 (Appendix A): zetas[i] is 17^BitRev7(i) and
  // gammas[i] is 17^(2 BitRev7(i) + 1), each times 2^16 modulo q and from -q/2 to q/2, the form in
  // which montgomeryReduce takes a factor.
  const MLKEM_ROOTS = (function () {
    const powers = new Int32Array(256);
    let power = MLKEM_R;
    for (let exponent = 0; exponent < 256; exponent += 1) {
      powers[exponent] = power > 1664 ? power - MLKEM_Q : power;
      power = (power * 17) % MLKEM_Q;
    }
    const zetas = new Int32Array(128);
    const gammas = new Int32Array(128);
    for (let i = 0; i < 128; i += 1) {
      let reversed = 0;
      for (let bit = 0; bit < 7; bit += 1) reversed |= ((i >> bit) & 1) << (6 - bit);
      zetas[i] = powers[reversed];
      gammas[i] = powers[2 * reversed + 1];
    }
    return { zetas: zetas, gammas: gammas };
  })();

  /** a / 2^16 modulo q for an integer a of absolute value below 2^30, as an integer of absolute
   *  value at most |a| / 2^16 + q / 2 (the Montgomery reduction). -3327 is the inverse of q modulo
   *  2^16 written so that its product with 16 bits stays a 32-bit integer. */
  function montgomeryReduce(a) {
    return (a - ((((a & 0xffff) * -3327) << 16) >> 16) * 3329) >> 16;
  }

  /** Brings every coefficient of f, of absolute value below 2^20, to its value from 0 to q - 1. For
   *  n from 0 to 2^22 - 1, ((n >>> 6) * 20158) >>> 20 is the whole part of n / q or one less (20158
   *  is the whole part of 2^26 / q), so what is left of n is below 2 q and q is taken off it once
   *  more when it is not below q. */
  function mlkemCanonical(f) {
    for (let i = 0; i < 256; i += 1) {
      const n = f[i] + 512 * 3329;
      const rest = n - (((n >>> 6) * 20158) >>> 20) * 3329;
      f[i] = rest - (3329 & ((3328 - rest) >> 31));
    }
  }

  /** NTT (FIPS 203, Algorithm 9), in place. The coefficients of f have an absolute value of at most
   *  q; those of the result are below 2^15 and are not brought back. */
  function mlkemNtt(f) {
    const zetas = MLKEM_ROOTS.zetas;
    let i = 1;
    for (let length = 128; length >= 2; length >>= 1) {
      for (let start = 0; start < 256; start += 2 * length) {
        const zeta = zetas[i];
        i += 1;
        const end = start + length;
        for (let j = start; j < end; j += 1) {
          const a = zeta * f[j + length];
          const t = (a - ((((a & 0xffff) * -3327) << 16) >> 16) * 3329) >> 16;
          const b = f[j];
          f[j + length] = b - t;
          f[j] = b + t;
        }
      }
    }
  }

  /** The inverse NTT (FIPS 203, Algorithm 10), in place, of a polynomial whose coefficients carry
   *  the factor 1 / 2^16 that mlkemMultiplyAdd leaves: the last step multiplies by 2^32 / 128 and so
   *  takes that factor away. The coefficients of f are from 0 to q - 1; those of the result have an
   *  absolute value below 2^14. */
  function mlkemInverseNtt(f) {
    const zetas = MLKEM_ROOTS.zetas;
    let i = 127;
    for (let length = 2; length <= 128; length <<= 1) {
      for (let start = 0; start < 256; start += 2 * length) {
        const zeta = zetas[i];
        i -= 1;
        const end = start + length;
        for (let j = start; j < end; j += 1) {
          const t = f[j];
          const b = f[j + length];
          const a = zeta * (b - t);
          f[j] = t + b;
          f[j + length] = (a - ((((a & 0xffff) * -3327) << 16) >> 16) * 3329) >> 16;
        }
      }
    }
    for (let j = 0; j < 256; j += 1) f[j] = montgomeryReduce(f[j] * MLKEM_INVERSE_SCALE);
  }

  /** Adds the product of two NTT representations (MultiplyNTTs, FIPS 203, Algorithm 11) to sum,
   *  with the factor 1 / 2^16 on every coefficient of the product. The coefficients of f are from 0
   *  to q - 1 and those of g have an absolute value below 2^15. */
  function mlkemMultiplyAdd(sum, f, g) {
    const gammas = MLKEM_ROOTS.gammas;
    for (let i = 0; i < 128; i += 1) {
      const a0 = f[2 * i];
      const a1 = f[2 * i + 1];
      const b0 = g[2 * i];
      const b1 = g[2 * i + 1];
      // c0 = a0 b0 + a1 b1 gamma and c1 = a0 b1 + a1 b0 (BaseCaseMultiply, Algorithm 12).
      const p = a1 * b1;
      const c0 = a0 * b0 + ((p - ((((p & 0xffff) * -3327) << 16) >> 16) * 3329) >> 16) * gammas[i];
      const c1 = a0 * b1 + a1 * b0;
      sum[2 * i] += (c0 - ((((c0 & 0xffff) * -3327) << 16) >> 16) * 3329) >> 16;
      sum[2 * i + 1] += (c1 - ((((c1 & 0xffff) * -3327) << 16) >> 16) * 3329) >> 16;
    }
  }

  /** ByteEncode12 of f into the 384 bytes of out from at. */
  function mlkemEncode12(f, out, at) {
    for (let i = 0; i < 128; i += 1) {
      const a = f[2 * i];
      const b = f[2 * i + 1];
      out[at + 3 * i] = a & 255;
      out[at + 3 * i + 1] = (a >> 8) | ((b & 15) << 4);
      out[at + 3 * i + 2] = b >> 4;
    }
  }

  /** ByteDecode12 of the 384 bytes of bytes from at: every 12 bits modulo q. */
  function mlkemDecode12(bytes, at) {
    const f = new Int32Array(256);
    for (let i = 0; i < 128; i += 1) {
      const a = bytes[at + 3 * i] | ((bytes[at + 3 * i + 1] & 15) << 8);
      const b = (bytes[at + 3 * i + 1] >> 4) | (bytes[at + 3 * i + 2] << 4);
      f[2 * i] = a - (3329 & ((3328 - a) >> 31));
      f[2 * i + 1] = b - (3329 & ((3328 - b) >> 31));
    }
    return f;
  }

  /** Compress_d of a coefficient from 0 to q - 1 (FIPS 203, 4.7): 2^d x / q rounded to the nearest
   *  integer, modulo 2^d. That is the whole part of (2^d x + 1664) / q, found as in mlkemCanonical:
   *  the estimate, and one more when what is left is not below q. */
  function mlkemCompress(x, d) {
    const n = (x << d) + 1664;
    const estimate = ((n >>> 6) * 20158) >>> 20;
    return (estimate + ((3328 - (n - estimate * 3329)) >>> 31)) & ((1 << d) - 1);
  }

  /** SampleNTT (FIPS 203, Algorithm 7) of seed, 34 bytes: the first 256 values below q among the
   *  12-bit values of SHAKE128 of the seed. Three blocks of the stream hold enough of them for 99 of
   *  100 seeds; the stream is made anew with one block more until it does. */
  function mlkemSampleNtt(seed) {
    const f = new Int32Array(256);
    for (let blocks = 3; ; blocks += 1) {
      const stream = shake128(seed, 168 * blocks);
      let count = 0;
      for (let at = 0; at < stream.length && count < 256; at += 3) {
        const d1 = stream[at] | ((stream[at + 1] & 15) << 8);
        const d2 = (stream[at + 1] >> 4) | (stream[at + 2] << 4);
        if (d1 < MLKEM_Q) {
          f[count] = d1;
          count += 1;
        }
        if (d2 < MLKEM_Q && count < 256) {
          f[count] = d2;
          count += 1;
        }
      }
      if (count === 256) return f;
    }
  }

  /** The matrix of the seed rho (32 bytes) as nine polynomials: the one of row i and column j, at
   *  3 i + j, is SampleNTT(rho, j, i). */
  function mlkemMatrix(rho) {
    const seed = new Uint8Array(34);
    seed.set(rho);
    const matrix = [];
    for (let i = 0; i < 3; i += 1) {
      for (let j = 0; j < 3; j += 1) {
        seed[32] = j;
        seed[33] = i;
        matrix.push(mlkemSampleNtt(seed));
      }
    }
    return matrix;
  }

  /** SamplePolyCBD_2 of PRF_2 of input (FIPS 203, Algorithm 8): input is the 32 bytes of the seed
   *  and the byte of the counter. A coefficient is from -2 to 2. */
  function mlkemSampleNoise(input) {
    const stream = shake256(input, 128);
    const f = new Int32Array(256);
    for (let i = 0; i < 128; i += 1) {
      const bits = stream[i];
      f[2 * i] = (bits & 1) + ((bits >> 1) & 1) - ((bits >> 2) & 1) - ((bits >> 3) & 1);
      f[2 * i + 1] = ((bits >> 4) & 1) + ((bits >> 5) & 1) - ((bits >> 6) & 1) - (bits >> 7);
    }
    wipe(stream);
    return f;
  }

  /** ML-KEM.KeyGen_internal (FIPS 203, Algorithms 13 and 16) of the seeds d and z, 32 bytes each:
   *  {ek, dk}, the encapsulation key (1184 bytes) and the decapsulation key (2400 bytes). */
  function mlkemKeyPair(d, z) {
    // G(d || k) with k = 3, the number of polynomials of a vector of ML-KEM-768.
    const seed = new Uint8Array(33);
    seed.set(d);
    seed[32] = 3;
    const expanded = sha3_512(seed);
    const matrix = mlkemMatrix(expanded.subarray(0, 32));
    const input = new Uint8Array(33);
    input.set(expanded.subarray(32, 64));
    const s = [];
    const e = [];
    for (let n = 0; n < 6; n += 1) {
      input[32] = n;
      const noise = mlkemSampleNoise(input);
      mlkemNtt(noise);
      if (n < 3) {
        mlkemCanonical(noise);
        s.push(noise);
      } else {
        e.push(noise);
      }
    }
    const ek = new Uint8Array(MLKEM_EK_BYTES);
    const dk = new Uint8Array(MLKEM_DK_BYTES);
    const t = new Int32Array(256);
    for (let i = 0; i < 3; i += 1) {
      t.fill(0);
      for (let j = 0; j < 3; j += 1) mlkemMultiplyAdd(t, matrix[3 * i + j], s[j]);
      for (let n = 0; n < 256; n += 1) t[n] = montgomeryReduce(t[n] * MLKEM_R2) + e[i][n];
      mlkemCanonical(t);
      mlkemEncode12(t, ek, 384 * i);
      mlkemEncode12(s[i], dk, 384 * i);
    }
    ek.set(expanded.subarray(0, 32), 1152);
    dk.set(ek, 1152);
    dk.set(sha3_256(ek), 2336);
    dk.set(z, 2368);
    wipe(seed, expanded, input, t, ...s, ...e);
    return { ek: ek, dk: dk };
  }

  /** Whether ek passes the check of an encapsulation key (FIPS 203, 7.2): 1184 bytes whose 12-bit
   *  values are all below q. */
  function mlkemKeyChecked(ek) {
    if (ek.length !== MLKEM_EK_BYTES) return false;
    for (let at = 0; at < 1152; at += 3) {
      const first = ek[at] | ((ek[at + 1] & 15) << 8);
      const second = (ek[at + 1] >> 4) | (ek[at + 2] << 4);
      if (first >= MLKEM_Q || second >= MLKEM_Q) return false;
    }
    return true;
  }

  /** K-PKE.Encrypt (FIPS 203, Algorithm 14) of the message m with the randomness r under the
   *  encryption key ek: the ciphertext, 1088 bytes. */
  function mlkemEncrypt(ek, m, r) {
    const matrix = mlkemMatrix(ek.subarray(1152, 1184));
    const input = new Uint8Array(33);
    input.set(r);
    const noise = [];
    for (let n = 0; n < 7; n += 1) {
      input[32] = n;
      noise.push(mlkemSampleNoise(input));
      if (n < 3) mlkemNtt(noise[n]);
    }
    const c = new Uint8Array(MLKEM_CT_BYTES);
    const u = new Int32Array(256);
    for (let i = 0; i < 3; i += 1) {
      u.fill(0);
      for (let j = 0; j < 3; j += 1) mlkemMultiplyAdd(u, matrix[3 * j + i], noise[j]);
      mlkemCanonical(u);
      mlkemInverseNtt(u);
      for (let n = 0; n < 256; n += 1) u[n] += noise[3 + i][n];
      mlkemCanonical(u);
      for (let n = 0; n < 64; n += 1) {
        const a = mlkemCompress(u[4 * n], 10);
        const b = mlkemCompress(u[4 * n + 1], 10);
        const g = mlkemCompress(u[4 * n + 2], 10);
        const h = mlkemCompress(u[4 * n + 3], 10);
        const at = 320 * i + 5 * n;
        c[at] = a & 255;
        c[at + 1] = (a >> 8) | ((b & 63) << 2);
        c[at + 2] = (b >> 6) | ((g & 15) << 4);
        c[at + 3] = (g >> 4) | ((h & 3) << 6);
        c[at + 4] = h >> 2;
      }
    }
    u.fill(0);
    for (let j = 0; j < 3; j += 1) mlkemMultiplyAdd(u, mlkemDecode12(ek, 384 * j), noise[j]);
    mlkemCanonical(u);
    mlkemInverseNtt(u);
    for (let n = 0; n < 256; n += 1) u[n] += noise[6][n] + 1665 * ((m[n >> 3] >> (n & 7)) & 1);
    mlkemCanonical(u);
    for (let n = 0; n < 128; n += 1) {
      c[960 + n] = mlkemCompress(u[2 * n], 4) | (mlkemCompress(u[2 * n + 1], 4) << 4);
    }
    wipe(input, u, ...noise);
    return c;
  }

  /** K-PKE.Decrypt (FIPS 203, Algorithm 15) of the ciphertext c with the decryption key at the
   *  front of dk: the message, 32 bytes. */
  function mlkemDecrypt(dk, c) {
    const w = new Int32Array(256);
    const u = new Int32Array(256);
    for (let i = 0; i < 3; i += 1) {
      for (let n = 0; n < 64; n += 1) {
        const at = 320 * i + 5 * n;
        u[4 * n] = (3329 * (c[at] | ((c[at + 1] & 3) << 8)) + 512) >> 10;
        u[4 * n + 1] = (3329 * ((c[at + 1] >> 2) | ((c[at + 2] & 15) << 6)) + 512) >> 10;
        u[4 * n + 2] = (3329 * ((c[at + 2] >> 4) | ((c[at + 3] & 63) << 4)) + 512) >> 10;
        u[4 * n + 3] = (3329 * ((c[at + 3] >> 6) | (c[at + 4] << 2)) + 512) >> 10;
      }
      mlkemNtt(u);
      const s = mlkemDecode12(dk, 384 * i);
      mlkemMultiplyAdd(w, s, u);
      wipe(s);
    }
    mlkemCanonical(w);
    mlkemInverseNtt(w);
    for (let n = 0; n < 256; n += 1) {
      const v = (c[960 + (n >> 1)] >> ((n & 1) << 2)) & 15;
      w[n] = ((3329 * v + 8) >> 4) - w[n];
    }
    mlkemCanonical(w);
    const m = new Uint8Array(32);
    for (let n = 0; n < 256; n += 1) m[n >> 3] |= mlkemCompress(w[n], 1) << (n & 7);
    wipe(w, u);
    return m;
  }

  /** ML-KEM.Encaps_internal (FIPS 203, Algorithm 17) with the randomness m, 32 bytes, for a checked
   *  encapsulation key ek: {secret, ciphertext}, 32 and 1088 bytes. */
  function mlkemEncapsulate(ek, m) {
    const hashed = concat(m, sha3_256(ek));
    const derived = sha3_512(hashed);
    const ciphertext = mlkemEncrypt(ek, m, derived.subarray(32, 64));
    const secret = derived.slice(0, 32);
    wipe(hashed, derived);
    return { secret: secret, ciphertext: ciphertext };
  }

  /** ML-KEM.Decaps_internal (FIPS 203, Algorithm 18) of a ciphertext of 1088 bytes with the
   *  decapsulation key dk: the shared secret, 32 bytes. For a ciphertext that is not the encryption
   *  of what it decrypts to, the secret is the one of the implicit rejection: which of the two it is
   *  decides no branch and is no part of the result. */
  function mlkemDecapsulate(dk, ciphertext) {
    const m = mlkemDecrypt(dk, ciphertext);
    const hashed = concat(m, dk.subarray(2336, 2368));
    const derived = sha3_512(hashed);
    const refusal = concat(dk.subarray(2368, 2400), ciphertext);
    const rejected = shake256(refusal, 32);
    const again = mlkemEncrypt(dk.subarray(1152, 2336), m, derived.subarray(32, 64));
    let difference = 0;
    for (let i = 0; i < MLKEM_CT_BYTES; i += 1) difference |= ciphertext[i] ^ again[i];
    const mask = (0 - difference) >> 31;
    const secret = new Uint8Array(32);
    for (let i = 0; i < 32; i += 1) secret[i] = derived[i] ^ (mask & (derived[i] ^ rejected[i]));
    wipe(m, hashed, derived, refusal, rejected, again);
    return secret;
  }
  // ---- hybrid.js ----
  // The hybrid seal: HPKE (RFC 9180) in base mode with the KEM MLKEM768-X25519 (X-Wing,
  // draft-connolly-cfrg-xwing-kem, KEM id 0x647a), HKDF-SHA256 and ChaCha20-Poly1305. The seal of
  // the bridge (native.hpkeSeal) knows the KEM X25519 only, so the program computes this one: the
  // KEM from ML-KEM-768 (mlkem.js), SHA-3 (sha3.js) and the X25519 of the bridge, the key schedule
  // from the HMAC and the HKDF of the bridge, and the sealing with the ChaCha20-Poly1305 of the
  // bridge. A seal to a node whose binding states a hybrid sealing key is made here, and the body
  // secret of a content of the access log that a node sealed to the hybrid log key of the account
  // is exported here.

  // The name of the KEM in the JSON of this protocol.
  const HYBRID_KEM = "mlkem768-x25519";
  // A public key: the ML-KEM-768 encapsulation key (1,184 bytes) and the X25519 public key.
  const HYBRID_PUBLIC_BYTES = 1216;
  // An encapsulation: the ML-KEM-768 ciphertext (1,088 bytes) and the X25519 public key of the sender.
  const HYBRID_ENC_BYTES = 1120;
  // The label of the combiner of X-Wing.
  const HYBRID_LABEL = new Uint8Array([0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c]);
  // What every labeled value of the key schedule begins with: "HPKE-v1" and the suite id, which is
  // "HPKE", the KEM id 0x647a, the KDF id 0x0001 and the AEAD id 0x0003 (RFC 9180, 5.1).
  const HYBRID_SUITE = concat(utf8("HPKE-v1"), utf8("HPKE"), new Uint8Array([0x64, 0x7a, 0x00, 0x01, 0x00, 0x03]));

  /** The hybrid key pair of a seed (32 bytes, base64url): {publicKey, decapsulationKey, privateX}.
   *  SHAKE256 of the seed gives the seeds d and z of the ML-KEM-768 key pair and the X25519 private
   *  key. publicKey is the 1,216 bytes of the public key; decapsulationKey (the ML-KEM-768
   *  decapsulation key) and privateX (the X25519 private key, base64url) are what a decapsulation
   *  reads, so a pair that is kept pays the key generation once. */
  function hybridKeyPair(seed) {
    const seedBytes = bytesOf(seed);
    const expanded = shake256(seedBytes, 96);
    const pair = mlkemKeyPair(expanded.subarray(0, 32), expanded.subarray(32, 64));
    const privateX = b64u(expanded.subarray(64, 96));
    wipe(seedBytes, expanded);
    return {
      publicKey: concat(pair.ek, bytesOf(native.x25519PublicKey(privateX))), decapsulationKey: pair.dk,
      privateX: privateX,
    };
  }

  /** The combiner of X-Wing: SHA3-256 of the ML-KEM-768 shared secret, the X25519 shared secret, the
   *  X25519 public key of the sender, the X25519 public key of the recipient and the label. */
  function hybridCombine(sharedM, sharedX, senderX, recipientX) {
    const input = concat(sharedM, sharedX, senderX, recipientX, HYBRID_LABEL);
    const secret = sha3_256(input);
    wipe(input);
    return secret;
  }

  /** The encapsulation to a hybrid public key with eseed, 64 bytes: the first 32 are the randomness
   *  of the ML-KEM-768 encapsulation and the last 32 the X25519 private key of the sender. Returns
   *  {enc, secret}: the 1,120 bytes for the recipient and the shared secret, 32 bytes. A key of
   *  another length, and a key whose first 1,184 bytes do not pass the check of an ML-KEM-768
   *  encapsulation key (FIPS 203, 7.2), is refused before anything is computed: crypto_failed, the
   *  failure of a seal of the bridge. */
  function hybridEncapsulate(publicKey, eseed) {
    if (publicKey.length !== HYBRID_PUBLIC_BYTES || !mlkemKeyChecked(publicKey.subarray(0, MLKEM_EK_BYTES))) {
      throw fail("crypto_failed", "hybrid public key");
    }
    const recipientX = publicKey.subarray(MLKEM_EK_BYTES);
    const privateX = b64u(eseed.subarray(32, 64));
    const senderX = bytesOf(native.x25519PublicKey(privateX));
    const sharedX = bytesOf(native.x25519(privateX, b64u(recipientX)));
    const made = mlkemEncapsulate(publicKey.subarray(0, MLKEM_EK_BYTES), eseed.subarray(0, 32));
    const secret = hybridCombine(made.secret, sharedX, senderX, recipientX);
    wipe(made.secret, sharedX);
    return { enc: concat(made.ciphertext, senderX), secret: secret };
  }

  /** The shared secret (32 bytes) of an encapsulation for a hybrid key pair. An enc of another
   *  length than 1,120 bytes is refused (crypto_failed). An enc that was not made for the pair gives
   *  another secret and no failure: the ML-KEM-768 part rejects implicitly. */
  function hybridDecapsulate(pair, enc) {
    if (enc.length !== HYBRID_ENC_BYTES) throw fail("crypto_failed", "hybrid enc");
    const senderX = enc.subarray(MLKEM_CT_BYTES);
    const sharedX = bytesOf(native.x25519(pair.privateX, b64u(senderX)));
    const sharedM = mlkemDecapsulate(pair.decapsulationKey, enc.subarray(0, MLKEM_CT_BYTES));
    const secret = hybridCombine(sharedM, sharedX, senderX, pair.publicKey.subarray(MLKEM_EK_BYTES));
    wipe(sharedM, sharedX);
    return secret;
  }

  /** The key schedule context of the base mode for an info (RFC 9180, 5.1): the mode 0x00,
   *  psk_id_hash and info_hash. Each hash is LabeledExtract without a salt, which is HMAC-SHA256
   *  under 32 zero bytes. */
  function hybridContext(info) {
    const hashed = function (label, value) {
      return bytesOf(native.hmac("sha256", b64u(new Uint8Array(32)), b64u(concat(HYBRID_SUITE, utf8(label), value))));
    };
    return concat(new Uint8Array(1), hashed("psk_id_hash", new Uint8Array(0)), hashed("info_hash", info));
  }

  /** One value of the key schedule of a shared secret (RFC 9180, 5.1), length bytes in base64url:
   *  LabeledExpand(secret, label, context, length), where secret is LabeledExtract(shared secret,
   *  "secret", ""). The HKDF of the bridge extracts and expands in one call, so the shared secret is
   *  its salt and the labeled empty value its input. label is key, base_nonce or exp. */
  function hybridScheduled(sharedSecret, label, context, length) {
    return native.hkdf(
      "sha256", b64u(concat(HYBRID_SUITE, utf8("secret"))), b64u(sharedSecret),
      b64u(concat(new Uint8Array([0, length]), HYBRID_SUITE, utf8(label), context)), length);
  }

  /** Seals plaintext to a hybrid public key (1,216 bytes) with an info and an aad, all bytes:
   *  {enc, ciphertext} in base64url, the form in which native.hpkeSeal answers. The 64 random bytes
   *  of the encapsulation are new with every seal, and the key and the nonce of the seal are used
   *  this once. Throws crypto_failed for a key no seal can be made for (hybridEncapsulate). */
  function hybridSeal(publicKey, info, aad, plaintext) {
    const eseed = bytesOf(native.randomBytes(64));
    const made = hybridEncapsulate(publicKey, eseed);
    wipe(eseed);
    const context = hybridContext(info);
    const key = hybridScheduled(made.secret, "key", context, 32);
    const nonce = hybridScheduled(made.secret, "base_nonce", context, 12);
    wipe(made.secret);
    return {
      enc: b64u(made.enc),
      ciphertext: native.aeadSeal({
        alg: "chacha20poly1305", key: key, nonce: nonce, aad: b64u(aad), plaintext: b64u(plaintext),
      }),
    };
  }

  /** Export(exporterContext, 32) of the HPKE receiver context a hybrid key pair sets up for an enc
   *  with an info (RFC 9180, 5.3), in base64url: LabeledExpand(exporter_secret, "sec",
   *  exporterContext, 32), which for 32 bytes is one HMAC-SHA256 under the exporter secret. Throws
   *  crypto_failed for an enc of another length than 1,120 bytes. */
  function hybridExport(pair, enc, info, exporterContext) {
    const secret = hybridDecapsulate(pair, enc);
    const exporter = hybridScheduled(secret, "exp", hybridContext(info), 32);
    wipe(secret);
    return native.hmac("sha256", exporter, b64u(concat(
      new Uint8Array([0, 32]), HYBRID_SUITE, utf8("sec"), exporterContext, new Uint8Array([1]))));
  }
  // ---- keys.js ----
  // The master keys of the device, what is derived from a master key, and the key the account uses.

  // The name of the item of a master key in the platform secret store: "k." and the key_id.
  const KEY_ITEM_NAME = /^k\.[0-9a-f]{16}$/;

  /** Every key derived from a master key (32 bytes, base64url): the account signing seed and public
   *  key, the log decryption private and public key, the user key, the log name key and the key_id.
   *  Nothing of it is kept on the device: the same master key gives the same values. */
  function deriveKeys(masterKey) {
    const info = function (name) { return b64u(utf8(name)); };
    const signSeed = native.hkdf("sha256", masterKey, null, info("pickle.secure.v1.sign"), 32);
    const logSk = native.hkdf("sha256", masterKey, null, info("pickle.secure.v1.log"), 32);
    const userKey = native.hkdf("sha256", masterKey, null, info("pickle.secure.v1.user-key"), 32);
    const signPk = native.ed25519PublicKey(signSeed);
    return {
      masterKey: masterKey,
      signSeed: signSeed,
      signPk: signPk,
      logSk: logSk,
      logPk: native.x25519PublicKey(logSk),
      userKey: userKey,
      nameKey: native.hkdf("sha256", userKey, null, info("pickle.secure.v4.log-name"), 32),
      keyId: hex(sha256(bytesOf(signPk)).subarray(0, 8)),
    };
  }

  // The hybrid log key pairs this runtime derived, by key_id.
  const hybridLogKeys = new Map();

  /** The hybrid log key pair of a key (hybridKeyPair): the pair of the seed that HKDF-SHA256 gives
   *  from the master key with the info pickle.secure.v1.log-hybrid. A node whose binding states a
   *  hybrid sealing key seals the contents of the records of the key to the public key of the pair.
   *  The pair is derived at its first use and kept in the memory of the runtime only, until the
   *  session ends (forgetHybridLogKeys), so a session pays the key generation of ML-KEM-768 once for
   *  a key. What deriveKeys gives does not depend on it. */
  function hybridLogKey(key) {
    let pair = hybridLogKeys.get(key.keyId);
    if (pair === undefined) {
      pair = hybridKeyPair(native.hkdf("sha256", key.masterKey, null, b64u(utf8("pickle.secure.v1.log-hybrid")), 32));
      hybridLogKeys.set(key.keyId, pair);
    }
    return pair;
  }

  /** Drops the hybrid log key pairs this runtime derived. */
  function forgetHybridLogKeys() {
    for (const pair of hybridLogKeys.values()) wipe(pair.decapsulationKey);
    hybridLogKeys.clear();
  }

  /** The key of the record id (16 bytes, base64url) under a user key. */
  function recordKey(userKey, id) {
    return native.hkdf("sha256", userKey, id, b64u(utf8("pickle.secure.v1.record")), 32);
  }

  /** The bytes a credential record binds besides its plaintext (base64url). */
  function recordAad(record) {
    return b64u(utf8([
      "pickle.secure.v1.record", "1", record.id, record.user_id, record.key_id, record.custody, record.kind,
      record.provider,
    ].join("\n")));
  }

  /** Makes one credential record of a key for the account userId: the plaintext bytes encrypted with
   *  ChaCha20-Poly1305 under the key of a new random id (or of id, for a record that replaces one)
   *  and a new random nonce. */
  function sealRecord(key, userId, kind, provider, plaintext, id) {
    const record = {
      v: 1, id: id === undefined ? native.randomBytes(16) : id, user_id: userId, key_id: key.keyId,
      custody: "enclave", kind: kind, provider: provider, nonce: native.randomBytes(12), ct: "",
    };
    record.ct = native.aeadSeal({
      alg: "chacha20poly1305", key: recordKey(key.userKey, record.id), nonce: record.nonce, aad: recordAad(record),
      plaintext: b64u(plaintext),
    });
    return record;
  }

  /** The plaintext bytes of a credential record of a key, or null when the record has another form,
   *  another key_id or another custody, or does not open. */
  function openRecord(key, record) {
    const sealed = isObject(record) ? b64uBytes(record.ct) : null;
    if (sealed === null || sealed.length < 16 || record.v !== 1 || record.key_id !== key.keyId ||
        record.custody !== "enclave" || typeof record.user_id !== "string" || typeof record.kind !== "string" ||
        typeof record.provider !== "string" || b64uOfLength(record.id, 16) === null ||
        b64uOfLength(record.nonce, 12) === null) {
      return null;
    }
    try {
      return bytesOf(native.aeadOpen({
        alg: "chacha20poly1305", key: recordKey(key.userKey, record.id), nonce: record.nonce, aad: recordAad(record),
        ciphertext: record.ct,
      }));
    } catch (error) {
      return null;
    }
  }

  /** The master keys this device holds, as derived keys, in the order of their key_id. An item
   *  whose name is "k." and a key_id is a master key when its value is 32 bytes whose key_id is the
   *  one of the name; an item of another name is one an earlier program made (compatDeviceKey).
   *  Nothing the backend says takes part. */
  function deviceKeys() {
    const found = new Map();
    let names = [];
    try {
      names = keyStoreNames();
    } catch (error) {
      if (failureCode(error) === "cancelled") throw error;
      names = [];
    }
    for (const name of Array.isArray(names) ? names : []) {
      if (typeof name !== "string") continue;
      let key = null;
      try {
        const value = keyStoreRead(name);
        const bytes = typeof value === "string" ? b64uBytes(value) : null;
        if (bytes === null || bytes.length !== 32) continue;
        if (KEY_ITEM_NAME.test(name)) {
          const derived = deriveKeys(b64u(bytes));
          if (derived.keyId === name.slice(2)) key = derived;
        } else {
          key = compatDeviceKey(name, b64u(bytes));
        }
      } catch (error) {
        if (failureCode(error) === "cancelled") throw error;
        key = null;
      }
      if (key !== null && !found.has(key.keyId)) found.set(key.keyId, key);
    }
    return Array.from(found.keys()).sort().map(function (keyId) { return found.get(keyId); });
  }

  /** The key of key_id among the master keys of this device, or null. */
  function deviceKey(keyId) {
    const keys = deviceKeys();
    for (const key of keys) {
      if (key.keyId === keyId) return key;
    }
    return null;
  }

  // The last judgement of this runtime {atMs, userId, keyId, keyState} (null: none yet, or dropped).
  let judgement = null;

  /** The judgement of the key of the account this runtime made last, or null. */
  function judgedKey() {
    return judgement;
  }

  function forgetJudgedKey() {
    judgement = null;
  }

  /** The judgement of the key of the account: {userId, keyId, keyState, key}. keyId is the key_id
   *  the backend says is registered (null: none), keyState is present (that master key is on this
   *  device: key is its derived keys), waiting (it is not) or absent (no key is registered). The
   *  judgement is kept in the memory of the runtime for KEY_JUDGE_TTL_MS. A failed request leaves
   *  what was judged and published before. */
  async function judgeKey(turn) {
    if (judgement !== null && native.nowMs() - judgement.atMs < KEY_JUDGE_TTL_MS && native.nowMs() >= judgement.atMs) {
      return {
        userId: judgement.userId, keyId: judgement.keyId, keyState: judgement.keyState,
        key: judgement.keyState === "present" ? deviceKey(judgement.keyId) : null,
      };
    }
    const account = await api("GET", "/api/secure/v4/account", null, null, null, turn);
    const userId = account.user_id;
    const keyId = account.key_id === undefined ? null : account.key_id;
    if (typeof userId !== "string" || userId === "" || !(keyId === null || (typeof keyId === "string" && /^[0-9a-f]{16}$/.test(keyId)))) {
      throw fail("unavailable", "account");
    }
    if (!has("keyStoreNames") && keyId !== null) compatLearnKey(keyId);
    const key = keyId === null ? null : deviceKey(keyId);
    const keyState = keyId === null ? "absent" : key !== null ? "present" : "waiting";
    judgement = {
      atMs: native.nowMs(), userId: userId, keyId: keyId, keyState: keyState,
      namedSecrets: account.named_secrets === true,
    };
    writeStored("account", keyId === null ? null : { key_id: keyId });
    publishState();
    return { userId: userId, keyId: keyId, keyState: keyState, key: key };
  }

  /** The judgement when the key of the account is on this device; key_required otherwise. */
  async function presentKey(turn) {
    const judged = await judgeKey(turn);
    if (judged.keyState !== "present" || judged.key === null) throw fail("key_required", judged.keyState);
    return judged;
  }

  /** Whether the device holds the key of the account, as far as it knows without asking the backend:
   *  the key of the key_id it judged last, in the memory of the runtime or kept from an earlier run.
   *  A panel opens under the finger of the user and does not wait for a request: it opens when this
   *  holds, and the action that saves on it judges the key anew. When it does not hold (no judgement
   *  was ever kept, or that key is not on the device) the judgement of judgeKey decides. */
  function holdsJudgedKey() {
    const kept = judgement !== null ? { key_id: judgement.keyId } : readStored("account");
    const keyId = kept === null ? null : kept.key_id;
    return typeof keyId === "string" && deviceKey(keyId) !== null;
  }

  /** The proof that the device holds the account signing key it registers on the account userId:
   *  the signature of that key over the account id. */
  function registrationProof(key, userId) {
    return native.ed25519Sign(key.signSeed, b64u(utf8("pickle.secure.v4.register\n" + userId)));
  }

  /** Makes a master key, registers it on the account, puts it into the platform secret store and
   *  sends the setting command that turns its delegation on for FIRST_PERIOD_DAYS days. replace is
   *  true when the account has a registered key that this device does not hold. The registration
   *  comes before the item: the store has no operation that removes an item, and a key whose
   *  registration failed would stay on the device and in the platform account store with no account
   *  that uses it. Returns {key_state, key_id, delegation}: delegation is on when the nodes
   *  answered that the setting is recorded, and unconfirmed when no answer said so. */
  async function makeKey(judged, replace, turn) {
    const masterKey = native.randomBytes(32);
    const key = deriveKeys(masterKey);
    await api("PUT", "/api/secure/v4/account/key", {
      sign_pk: key.signPk, log_pk: key.logPk, proof: registrationProof(key, judged.userId), replace: replace,
    }, null, null, turn);
    keyStoreAdd("k." + key.keyId, masterKey);
    writeStored("delegation." + key.keyId, { setting: null, off_pending: false, period_days: FIRST_PERIOD_DAYS });
    forgetJudgedKey();
    writeStored("account", { key_id: key.keyId });
    publishState();
    // The key is made whatever the setting command comes to: a command no answer confirmed leaves
    // the delegation unconfirmed, and the program does not send it again by itself.
    let delegation = "on";
    try {
      await changeSetting(key, FIRST_PERIOD_DAYS, null, turn);
    } catch (error) {
      if (failureCode(error) === "cancelled") throw error;
      delegation = "unconfirmed";
    }
    return { key_state: "present", key_id: key.keyId, delegation: delegation };
  }
  // ---- der.js ----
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
  // ---- verify.js ----
  // The verifications: the attestation document of a node, the record of a release in the public
  // ledger (the proof), the operator signature, a node, and a value a node signed. No function of
  // this module reads the clock of the device or sends a request.

  /** The failure of a verification. reason names the check that failed; it is no secret. */
  function unverified(reason) {
    return fail("unverified", reason);
  }

  // What the verifications start from, read from TRUST at the first use (the top level reads
  // nothing): the certificates read, the logs with their identifiers, the operator keys.
  let trustRead = null;

  function trust() {
    if (trustRead === null) {
      trustRead = {
        nitroRoots: TRUST.nitro_roots,
        authorities: TRUST.certificate_authorities.map(function (authority) {
          return {
            root: readCertificate(bytesOf(authority.root)),
            intermediate: readCertificate(bytesOf(authority.intermediate)),
          };
        }),
        logs: TRUST.transparency_logs.map(function (encoded) {
          const point = bytesOf(encoded);
          const id = sha256(p256Spki(point));
          return { id: hex(id), hint: id.subarray(0, 4), key: p256Key(point) };
        }),
        repository: TRUST.repository,
        operatorKeys: TRUST.operator_keys.map(function (item) {
          return { key: item.key, public: p256Key(bytesOf(item.public)) };
        }),
      };
    }
    return trustRead;
  }

  // ---- The binding and the attestation document ----

  /** Whether a value has the form of a log store value: {name, region, account, buckets}. */
  function isLogStore(value) {
    return isObject(value) && typeof value.name === "string" && /^[a-z0-9][a-z0-9-]{1,56}[a-z0-9]$/.test(value.name) &&
      typeof value.region === "string" && /^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$/.test(value.region) &&
      typeof value.account === "string" && /^[0-9]{12}$/.test(value.account) &&
      Number.isSafeInteger(value.buckets) && value.buckets >= 1 && value.buckets <= 10000;
  }

  function sameLogStore(a, b) {
    return a.name === b.name && a.region === b.region && a.account === b.account && a.buckets === b.buckets;
  }

  /** Reads the binding a node put into its document: UTF-8 JSON of at most 512 bytes with v 4, the
   *  signing and the sealing public key (32 bytes each), env, role, log and format. local is whether
   *  the document is one of a development node: an attested document states prod, dev or alpha with
   *  a log store and a format, and whether the env of a development node is the one of the verifier
   *  is judged with the placement. A binding that holds seal_hybrid_hash states a hybrid sealing
   *  key by its SHA-256 (32 bytes): sealHybridHash of the result is that value, and null for a
   *  binding without the member. Members the program does not know are passed over. Throws
   *  unverified for any other bytes. */
  function readBinding(bytes, local) {
    const binding = bytes.length <= 512 ? jsonOfBytes(bytes) : undefined;
    const sign = b64uOfLength(member(binding, "sign"), 32);
    const seal = b64uOfLength(member(binding, "seal"), 32);
    if (!isObject(binding) || binding.v !== 4 || sign === null || seal === null) throw unverified("binding");
    const envs = local ? ["prod", "dev", "alpha", "local"] : ["prod", "dev", "alpha"];
    if (envs.indexOf(binding.env) < 0 || ["call", "reserve"].indexOf(binding.role) < 0) throw unverified("binding");
    if (!local && (!isLogStore(binding.log) || !Number.isSafeInteger(binding.format))) throw unverified("binding");
    const stated = member(binding, "seal_hybrid_hash");
    const sealHybridHash = stated === undefined ? null : b64uOfLength(stated, 32);
    if (stated !== undefined && sealHybridHash === null) throw unverified("binding");
    return {
      sign: sign, seal: seal, env: binding.env, role: binding.role, log: binding.log, format: binding.format,
      sealHybridHash: sealHybridHash,
    };
  }

  /** The rule of the hybrid sealing key. The hybrid sealing public key of a node (1,216 bytes) is
   *  too long for its binding, so the binding states the SHA-256 of the key and the verification
   *  material carries the key as seal_hybrid. For a binding that states the hash, seal_hybrid of the
   *  material is the base64url of 1,216 bytes whose SHA-256 is that value, and the result is that
   *  text; a material without it, with a value of another form or length, or with another key throws
   *  unverified. So whoever carries the material cannot make this device seal with X25519 alone to a
   *  node that states a hybrid sealing key. For a binding that states no hash the result is null,
   *  and seal_hybrid of the material is not read, whatever it holds. */
  function readSealHybrid(material, binding) {
    if (binding.sealHybridHash === null) return null;
    const carried = member(material, "seal_hybrid");
    const key = b64uOfLength(carried, HYBRID_PUBLIC_BYTES);
    if (key === null || !equal(sha256(key), binding.sealHybridHash)) throw unverified("hybrid sealing key");
    return carried;
  }

  /** Verifies the attestation document of a node of platform nitro (COSE_Sign1 over a CBOR payload)
   *  against the AWS Nitro Enclaves root certificates and returns {pcr0, pcr1, pcr2, binding}: the
   *  measurement (lower-case hexadecimal) and the binding read from user_data. The certificates are
   *  judged at the time the document states. A document of an enclave in debug mode (a PCR that is
   *  all zero) does not verify. Throws unverified. */
  function verifyAttestation(document) {
    let cose = null;
    let header = null;
    let fields = null;
    try {
      cose = cborDecode(document);
      if (!Array.isArray(cose) || cose.length !== 4 || !(cose[0] instanceof Uint8Array) || !(cose[1] instanceof Map) ||
          !(cose[2] instanceof Uint8Array) || !(cose[3] instanceof Uint8Array)) {
        throw malformed("cose");
      }
      header = cborDecode(cose[0]);
      fields = cborDecode(cose[2]);
    } catch (error) {
      if (failureCode(error) === "cancelled") throw error;
      throw unverified("document form");
    }
    const signature = cose[3];
    if (!(header instanceof Map) || header.size !== 1 || header.get(1) !== -35 || signature.length !== 96) {
      throw unverified("document algorithm");
    }
    if (!(fields instanceof Map)) throw unverified("document fields");
    const timestamp = fields.get("timestamp");
    const pcrs = fields.get("pcrs");
    const certificate = fields.get("certificate");
    const bundle = fields.get("cabundle");
    const userData = fields.get("user_data");
    if (typeof fields.get("module_id") !== "string" || fields.get("digest") !== "SHA384" ||
        !Number.isSafeInteger(timestamp) || timestamp < 0 || !(pcrs instanceof Map) ||
        !(certificate instanceof Uint8Array) || !Array.isArray(bundle) || bundle.length < 1 ||
        !(userData instanceof Uint8Array)) {
      throw unverified("document fields");
    }
    for (const authority of bundle) {
      if (!(authority instanceof Uint8Array)) throw unverified("document fields");
    }
    const measurement = {};
    for (const index of [0, 1, 2]) {
      const value = pcrs.get(index);
      if (!(value instanceof Uint8Array) || value.length !== 48) throw unverified("measurement");
      if (/^0+$/.test(hex(value))) throw unverified("debug mode");
      measurement["pcr" + index] = hex(value);
    }
    // The chain: the leaf is certificate, the intermediates are the elements of cabundle from the
    // second on, the anchors are the root certificates of this program.
    const leaf = b64u(certificate);
    const chain = native.x509Verify({
      leaf: leaf, intermediates: bundle.slice(1).map(b64u), anchors: trust().nitroRoots,
      atEpochS: Math.floor(timestamp / 1000),
    });
    if (!isObject(chain) || chain.ok !== true) throw unverified("certificate chain");
    const key = native.x509PublicKey(leaf);
    if (!isObject(key) || key.algorithm !== "ec" || key.bits !== 384) throw unverified("certificate key");
    const signed = native.ecdsaVerify({
      curve: "p384", hash: "sha384", format: "raw", publicKey: key.publicKey,
      message: b64u(coseSignedBytes(cose[0], cose[2])), signature: b64u(signature),
    });
    if (signed !== true) throw unverified("document signature");
    return {
      pcr0: measurement.pcr0, pcr1: measurement.pcr1, pcr2: measurement.pcr2, binding: readBinding(userData, false),
    };
  }

  /** Reads the document of a development node: UTF-8 JSON {v: 4, platform: "local", binding} without
   *  a signature. Returns its binding. Throws unverified. */
  function readLocalDocument(document) {
    const fields = jsonOfBytes(document);
    const binding = b64uBytes(member(fields, "binding"));
    if (!isObject(fields) || fields.v !== 4 || fields.platform !== "local" || binding === null) {
      throw unverified("local document");
    }
    return readBinding(binding, true);
  }

  // ---- The record of a release in the public ledger ----

  const PROOF_MAX_BYTES = 65536;
  const PROOF_PATH_HASHES = 64;
  const PROOF_PAYLOAD_TYPE = "application/vnd.in-toto+json";
  const PROOF_PREDICATE_TYPE = "https://pickle.com/credential-enclave/statement/v4";
  const PROOF_TOKEN_ISSUER = "https://token.actions.githubusercontent.com";

  function isHex(value, length) {
    return typeof value === "string" && value.length === length && /^[0-9a-f]+$/.test(value);
  }

  /** Reads a release statement of the kind given (node, program, definitions) from the predicate of
   *  an in-toto statement: the members of that kind in their forms, with release in the form of the
   *  tag of that kind. Returns the statement or null. Other members are not read. */
  function readReleaseStatement(predicate, kind) {
    if (!isObject(predicate) || predicate.kind !== kind || typeof predicate.release !== "string" ||
        !isHex(predicate.git_commit, 40)) {
      return null;
    }
    const read = { kind: kind, release: predicate.release, git_commit: predicate.git_commit };
    if (kind === "node") {
      if (!/^v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$/.test(read.release)) return null;
      for (const name of ["pcr0", "pcr1", "pcr2"]) {
        if (!isHex(predicate[name], 96) || /^0+$/.test(predicate[name])) return null;
        read[name] = predicate[name];
      }
      return read;
    }
    if (!isHex(predicate.sha256, 64)) return null;
    read.sha256 = predicate.sha256;
    if (kind === "program") {
      if (!Number.isSafeInteger(predicate.version) || predicate.version < 1 ||
          read.release !== "secure-program-v" + String(predicate.version)) {
        return null;
      }
      read.version = predicate.version;
      return read;
    }
    return kind === "definitions" && /^definitions-v[0-9]+$/.test(read.release) ? read : null;
  }

  /** The bytes the signature of a DSSE envelope covers (its pre-authentication encoding). */
  function preAuthentication(payloadType, payload) {
    const type = utf8(payloadType);
    return concat(utf8("DSSEv1 " + type.length + " "), type, utf8(" " + payload.length + " "), payload);
  }

  /** The root of the Merkle tree of size leaves (RFC 6962) in which the leaf index has the hash
   *  leaf, by the audit path from that leaf upwards; null when the index is not below the size and
   *  when the path is shorter or longer than the way from that leaf to the root. */
  function auditRoot(leaf, index, size, path) {
    if (!(index < size)) return null;
    const inner = new Uint8Array([0x01]);
    let node = index;
    let last = size - 1;
    let root = leaf;
    for (const sibling of path) {
      if (last === 0) return null;
      if (node % 2 === 1 || node === last) {
        root = sha256(concat(inner, sibling, root));
        while (node % 2 === 0 && node !== 0) {
          node = Math.floor(node / 2);
          last = Math.floor(last / 2);
        }
      } else {
        root = sha256(concat(inner, root, sibling));
      }
      node = Math.floor(node / 2);
      last = Math.floor(last / 2);
    }
    return last === 0 ? root : null;
  }

  /** Whether checkpoint is the note of the head of the tree of treeSize leaves with the root
   *  rootHash that log signed. The part before the first empty line, with the line feed that ends
   *  it, is the note: its first line is not empty, its second line the size in decimal and its third
   *  line the standard base64 of the root. A line after the empty line is a line of the log when it
   *  is U+2014, a space, a name, a space and the standard base64 of more than four bytes that begin
   *  with the first four bytes of the identifier of the log. The checkpoint holds at least one line
   *  of the log, and the bytes after the first four of every line of the log are an ECDSA signature
   *  of the log key over the note. */
  function checkpointSigned(checkpoint, treeSize, rootHash, log) {
    if (typeof checkpoint !== "string") return false;
    const cut = checkpoint.indexOf("\n\n");
    if (cut < 0) return false;
    const lines = checkpoint.slice(0, cut).split("\n");
    const stated = lines.length >= 3 ? b64Bytes(lines[2]) : null;
    if (lines[0] === "" || lines[1] !== String(treeSize) || stated === null || !equal(stated, rootHash)) return false;
    const note = utf8(checkpoint.slice(0, cut) + "\n");
    const head = String.fromCharCode(0x2014) + " ";
    let signed = false;
    for (const line of checkpoint.slice(cut + 2).split("\n")) {
      const space = line.indexOf(" ", 2);
      const named = line.slice(0, 2) === head && space > 2 ? b64Bytes(line.slice(space + 1)) : null;
      if (named === null || named.length <= 4 || !equal(named.subarray(0, 4), log.hint)) continue;
      if (!ecdsaSigned(log.key, "sha256", note, named.subarray(4))) return false;
      signed = true;
    }
    return signed;
  }

  /** Verifies the record of a release in the public ledger (proof: a Sigstore bundle as GitHub
   *  writes it for an attestation) for the kind of release expected and returns the release
   *  statement it holds. The checks, in this order: the form of the bundle; the release statement
   *  (the predicate of the in-toto statement of the envelope); the time the ledger took the entry;
   *  the certificate (issued by a certificate authority of this program, and valid with it at that
   *  time); what the certificate states of the run (the public repository, the tag and the commit
   *  of the statement, a push); the signature of the envelope; the entry of the ledger (its body,
   *  its signed entry timestamp, its inclusion proof and its checkpoint). Throws unverified with the
   *  first check that fails. */
  function verifyProof(proof, kind) {
    const held = trust();
    const material = member(proof, "verificationMaterial");
    const certificateText = member(member(material, "certificate"), "rawBytes");
    const entries = member(material, "tlogEntries");
    const envelope = member(proof, "dsseEnvelope");
    const payloadText = member(envelope, "payload");
    const payloadType = member(envelope, "payloadType");
    const signatures = member(envelope, "signatures");
    if (!isObject(proof) || typeof certificateText !== "string" || !Array.isArray(entries) || entries.length !== 1 ||
        !isObject(entries[0]) || typeof payloadText !== "string" || typeof payloadType !== "string" ||
        !Array.isArray(signatures) || signatures.length !== 1 || typeof member(signatures[0], "sig") !== "string" ||
        !soundJson(proof, 0) || jsonBytes(proof).length > PROOF_MAX_BYTES) {
      throw unverified("proof form");
    }
    const entry = entries[0];

    const payload = b64Bytes(payloadText);
    const attested = payload === null ? undefined : jsonOfBytes(payload);
    const statement = payloadType === PROOF_PAYLOAD_TYPE && member(attested, "predicateType") === PROOF_PREDICATE_TYPE
      ? readReleaseStatement(member(attested, "predicate"), kind) : null;
    if (statement === null) throw unverified("release statement");

    const integratedTime = countOf(member(entry, "integratedTime"));
    if (integratedTime === null) throw unverified("entry time");

    const leafDer = b64Bytes(certificateText);
    const leaf = leafDer === null ? null : readCertificate(leafDer);
    const hash = leaf === null ? undefined : OID_ECDSA_HASHES[leaf.algorithm];
    const authority = leaf === null || hash === undefined ? undefined : held.authorities.find(function (item) {
      return item.root !== null && item.intermediate !== null && equal(leaf.issuer, item.intermediate.subject) &&
        ecdsaSigned(ecKey(item.intermediate.key), hash, leaf.tbs, leaf.signature);
    });
    if (authority === undefined) throw unverified("certificate issuer");
    for (const certificate of [leaf, authority.intermediate, authority.root]) {
      if (!(certificate.notBefore <= integratedTime && integratedTime <= certificate.notAfter)) {
        throw unverified("certificate validity");
      }
    }
    if (certificateAuthority(leaf)) throw unverified("certificate authority");

    const run = [
      [8, PROOF_TOKEN_ISSUER], [12, held.repository.address], [13, statement.git_commit],
      [14, "refs/tags/" + statement.release], [15, held.repository.id], [17, held.repository.owner_id], [20, "push"],
    ];
    for (const item of run) {
      if (fulcioText(leaf, item[0]) !== item[1]) throw unverified("run " + item[0]);
    }

    const signature = b64Bytes(member(signatures[0], "sig"));
    const leafKey = ecKey(leaf.key);
    if (signature === null || leafKey === null || leafKey.curve !== "p256" ||
        !ecdsaSigned(leafKey, "sha256", preAuthentication(payloadType, payload), signature)) {
      throw unverified("statement signature");
    }

    const keyId = b64Bytes(member(member(entry, "logId"), "keyId"));
    const logId = keyId === null || keyId.length !== 32 ? "" : hex(keyId);
    const log = held.logs.find(function (item) { return item.id === logId; });
    if (log === undefined) throw unverified("ledger");
    const bodyText = member(entry, "canonicalizedBody");
    const body = b64Bytes(bodyText);
    const record = body === null ? undefined : jsonOfBytes(body);
    const spec = member(record, "spec");
    const payloadHash = member(spec, "payloadHash");
    if (member(record, "kind") !== "dsse" || member(record, "apiVersion") !== "0.0.1" ||
        member(payloadHash, "algorithm") !== "sha256" || member(payloadHash, "value") !== hex(sha256(payload))) {
      throw unverified("entry body");
    }
    const logged = member(spec, "signatures");
    const first = Array.isArray(logged) && logged.length === 1 ? logged[0] : undefined;
    const loggedSignature = b64Bytes(member(first, "signature"));
    const verifier = b64Bytes(member(first, "verifier"));
    const verifierText = verifier === null ? null : utf8Text(verifier);
    const loggedCertificate = verifierText === null ? null : pemCertificate(verifierText);
    if (loggedSignature === null || !equal(loggedSignature, signature) || loggedCertificate === null ||
        !equal(loggedCertificate, leafDer)) {
      throw unverified("entry signature");
    }
    const logIndex = countOf(member(entry, "logIndex"));
    const timestamp = b64Bytes(member(member(entry, "inclusionPromise"), "signedEntryTimestamp"));
    const promised = logIndex === null ? null : utf8("{\"body\":\"" + bodyText + "\",\"integratedTime\":" +
      String(integratedTime) + ",\"logID\":\"" + log.id + "\",\"logIndex\":" + String(logIndex) + "}");
    if (promised === null || timestamp === null || !ecdsaSigned(log.key, "sha256", promised, timestamp)) {
      throw unverified("entry timestamp");
    }
    const inclusion = member(entry, "inclusionProof");
    const leafIndex = countOf(member(inclusion, "logIndex"));
    const treeSize = countOf(member(inclusion, "treeSize"));
    const rootHash = b64Bytes(member(inclusion, "rootHash"));
    const hashes = member(inclusion, "hashes");
    let path = Array.isArray(hashes) && hashes.length <= PROOF_PATH_HASHES ? [] : null;
    for (const item of path === null ? [] : hashes) {
      const sibling = b64Bytes(item);
      if (sibling === null || sibling.length !== 32) {
        path = null;
        break;
      }
      path.push(sibling);
    }
    const root = path === null || leafIndex === null || treeSize === null || rootHash === null || rootHash.length !== 32
      ? null : auditRoot(sha256(concat(new Uint8Array([0x00]), body)), leafIndex, treeSize, path);
    if (root === null || !equal(root, rootHash)) throw unverified("inclusion proof");
    if (!checkpointSigned(member(member(inclusion, "checkpoint"), "envelope"), treeSize, rootHash, log)) {
      throw unverified("checkpoint");
    }
    return statement;
  }

  // ---- The operator signature ----

  /** The bytes an operator signature covers for a release statement and an env. */
  function operatorApprovalBytes(statement, env) {
    const subject = statement.kind === "node" ? statement.pcr0 + "." + statement.pcr1 + "." + statement.pcr2
      : statement.kind === "program" ? String(statement.version) + "." + statement.sha256 : statement.sha256;
    return utf8("pickle.secure.v4.operator-approval\n" + env + "\n" + statement.kind + "\n" + statement.release +
      "\n" + statement.git_commit + "\n" + subject + "\n");
  }

  /** Verifies an operator signature {v, env, key, sig} for a verified release statement and the
   *  env of the verifier: its env is that env, its key is an operator signing key of this program,
   *  and its sig is the ECDSA P-256 SHA-256 signature (ASN.1 DER) of that key over the bytes made
   *  from the statement and that env. Throws unverified. */
  function verifyOperatorSignature(signature, statement, env) {
    const sig = b64uBytes(member(signature, "sig"));
    const key = trust().operatorKeys.find(function (item) { return item.key === member(signature, "key"); });
    if (!isObject(signature) || signature.v !== 4 || signature.env !== env || sig === null || key === undefined ||
        !ecdsaSigned(key.public, "sha256", operatorApprovalBytes(statement, env), sig)) {
      throw unverified("operator signature");
    }
  }

  // ---- A node ----

  // The documents this runtime verified, by the hexadecimal SHA-256 of their bytes: what verifyNode
  // returned for them. A node hands out one document while it runs. The table lives in the memory
  // of the runtime only.
  const verifiedDocuments = new Map();

  /** Verifies a node from its verification material {document, proof, operator_signature,
   *  seal_hybrid} for a verifier {env, log, format} and returns {node, sign_pk, seal_pk, role} read
   *  from the binding of its document. For a node whose binding states a hybrid sealing key the
   *  result holds seal_hybrid_pk as well (that key, the base64url of 1,216 bytes): a seal to such a
   *  node is a hybrid seal to that key and never a seal to seal_pk. The conditions, in this order:
   *  attestation (the attestation document verifies, and the material keeps the rule of the hybrid
   *  sealing key of readSealHybrid), proof (the proof is the record of a node release in the public
   *  ledger whose measurement is the one of the document), operator_signature (the operator
   *  signature approves that release for the env of the verifier), placement (the env, the log store
   *  and the log format of the binding are those of the verifier). The role of a node is no
   *  condition: a node of either role (call, reserve) takes user keys, and a binding that states
   *  another role is no binding. A verifier whose env is local takes the document of a development
   *  node instead of the first three conditions, and judges the rule of the hybrid sealing key on
   *  its binding. A verifier whose log is null compares no log store. Throws node_unverified whose
   *  message names the first condition that does not hold. */
  function verifyNodeFor(material, verifier) {
    const failed = function (condition) { return fail("node_unverified", condition); };
    const document = b64uBytes(member(material, "document"));
    if (document === null) throw failed("attestation");
    let binding = null;
    let sealHybrid = null;
    if (verifier.env === "local") {
      try {
        binding = readLocalDocument(document);
        sealHybrid = readSealHybrid(material, binding);
      } catch (error) {
        throw failed("attestation");
      }
    } else {
      let attested = null;
      try {
        attested = verifyAttestation(document);
        sealHybrid = readSealHybrid(material, attested.binding);
      } catch (error) {
        throw failed("attestation");
      }
      let statement = null;
      try {
        statement = verifyProof(member(material, "proof"), "node");
        if (statement.pcr0 !== attested.pcr0 || statement.pcr1 !== attested.pcr1 || statement.pcr2 !== attested.pcr2) {
          throw unverified("measurement");
        }
      } catch (error) {
        throw failed("proof");
      }
      try {
        verifyOperatorSignature(member(material, "operator_signature"), statement, verifier.env);
      } catch (error) {
        throw failed("operator_signature");
      }
      binding = attested.binding;
    }
    if (binding.env !== verifier.env) throw failed("placement");
    if (verifier.log !== null && (!isLogStore(binding.log) || !sameLogStore(binding.log, verifier.log) ||
        binding.format !== verifier.format)) {
      throw failed("placement");
    }
    const verified = {
      node: b64u(binding.sign), sign_pk: b64u(binding.sign), seal_pk: b64u(binding.seal), role: binding.role,
    };
    if (sealHybrid !== null) verified.seal_hybrid_pk = sealHybrid;
    return verified;
  }

  /** Verifies a node for this device: the env is the env of the device, the log store the value of
   *  that env in LOG_STORES, and the log format LOG_FORMAT. A device
   *  whose env is local gives the user key to development nodes only, and compares no log store.
   *  A document that verified once in this runtime is not verified again. The hybrid sealing key
   *  travels beside the document, so its rule is judged on every material: with a document that
   *  verified with a hybrid sealing key, seal_hybrid of the material is the text that verified (the
   *  base64url of bytes has one text), and a material without it or with another one is the material
   *  of no node. Throws node_unverified. */
  function verifyNode(material) {
    const document = b64uBytes(member(material, "document"));
    if (document === null) throw fail("node_unverified", "attestation");
    const digest = hex(sha256(document));
    const kept = verifiedDocuments.get(digest);
    if (kept !== undefined) {
      if (kept.seal_hybrid_pk !== undefined && member(material, "seal_hybrid") !== kept.seal_hybrid_pk) {
        throw fail("node_unverified", "attestation");
      }
      return kept;
    }
    const env = deviceEnv();
    const store = LOG_STORES[env];
    if (env !== "local" && store === undefined) throw fail("node_unverified", "placement");
    const verified = verifyNodeFor(material, {
      env: env, log: env === "local" ? null : store, format: LOG_FORMAT,
    });
    verifiedDocuments.set(digest, verified);
    return verified;
  }

  /** Opens a value a node signed, {body, sig}: the signature is the Ed25519 signature of signPk
   *  over the purpose line followed by the bytes of body as they were received, and the body is
   *  read as JSON only after the signature verified. Returns the object of the body when its v is
   *  4, or null. */
  function openSigned(signed, signPk, purposeLine) {
    const body = b64uBytes(member(signed, "body"));
    const sig = member(signed, "sig");
    if (body === null || typeof sig !== "string" || b64uOfLength(sig, 64) === null) return null;
    let valid = false;
    try {
      valid = native.ed25519Verify(signPk, b64u(concat(utf8(purposeLine), body)), sig) === true;
    } catch (error) {
      if (failureCode(error) === "cancelled") throw error;
      valid = false;
    }
    const value = valid ? jsonOfBytes(body) : undefined;
    return isObject(value) && value.v === 4 ? value : null;
  }
  // ---- update.js ----
  // The served program: the running program receives the source of a higher version from the
  // backend, verifies it, and hands it to the app binary.

  // When this runtime checked the served program last (null: not yet).
  let programCheckedAt = null;

  /** One element of the list of the served releases, {version, sha256}, or null. */
  function servedRelease(value) {
    return isObject(value) && Number.isSafeInteger(value.version) && value.version >= 1 && isHex(value.sha256, 64)
      ? { version: value.version, sha256: value.sha256, screens: isHex(value.screens_sha256, 64) ? value.screens_sha256 : null }
      : null;
  }

  /** Whether what the backend served for the release listed is the source of a program release that
   *  verifies: the proof is the record of a program release in the public ledger, its statement
   *  names the SHA-256 of the UTF-8 bytes of the source and the version listed, that version is
   *  higher than the running one, and the operator signature approves it for the env of the device. */
  function servedSourceVerifies(served, listed, runningVersion, env) {
    try {
      const statement = verifyProof(member(served, "proof"), "program");
      if (statement.sha256 !== hex(sha256(utf8(served.source)))) return false;
      if (statement.version !== listed.version || !(statement.version > runningVersion)) return false;
      verifyOperatorSignature(member(served, "operator_signature"), statement, env);
      return true;
    } catch (error) {
      if (failureCode(error) === "cancelled") throw error;
      return false;
    }
  }

  /** The SHA-256 a source names for the definition of its protected screens: 64 hexadecimal
   *  digits, null when the source names no definition, and undefined when the source does not state
   *  it on the line the assembly writes. */
  function namedScreens(source) {
    const found = /\n {2}const SCREENS_DIGEST = (?:null|"([0-9a-f]{64})");\n/.exec(source);
    if (found === null) return undefined;
    return found[1] === undefined ? null : found[1];
  }

  /** Looks whether the backend serves a program of a higher version and hands the first source that
   *  verifies to the app binary. The releases are looked at from the highest version down, and at
   *  most PROGRAM_CANDIDATES sources are received. A list, a source or a verification that fails
   *  ends the check without a hand-over, and the running program runs on: no answer of the backend
   *  stops it. A device whose env is local hands over the last release listed without verification
   *  whenever its SHA-256, or the SHA-256 of the definition of the protected screens the backend
   *  serves with it, differs from what the app runs and holds, at every check. A developer edits a
   *  source without raising its version, so such a device takes a release of the running version,
   *  and it takes none of a lower version. An app build that receives and replaces the program by
   *  itself has no hand-over, and the check does nothing.
   *
   *  The backend serves the definition of the protected screens of a release beside its source. A
   *  source that names a definition is handed over only together with the definition whose bytes
   *  have the SHA-256 it names. A version is handed over once, so a device that took the source
   *  without its definition would run that version without the screens of that version until the
   *  next release. Such a release is passed over as one that does not verify, and the next check
   *  receives it again. The app binary draws a definition only when its bytes have the SHA-256 the
   *  running source names. */
  async function checkProgram() {
    if (!has("programAccept")) return;
    const env = deviceEnv();
    const now = native.nowMs();
    if (env !== "local" && programCheckedAt !== null && now >= programCheckedAt &&
        now - programCheckedAt < PROGRAM_CHECK_INTERVAL_MS) {
      return;
    }
    programCheckedAt = now;
    const running = programInfo();
    const listed = await api("GET", "/api/secure/v4/program", null, { running: String(running.version) });
    const releases = [];
    for (const item of Array.isArray(listed.releases) ? listed.releases : []) {
      const release = servedRelease(item);
      if (release !== null) releases.push(release);
    }
    let candidates = [];
    if (env === "local") {
      const last = releases.length > 0 ? releases[releases.length - 1] : null;
      const held = isHex(running.screens_sha256, 64) ? running.screens_sha256 : null;
      if (last !== null && last.version >= running.version &&
          (last.sha256 !== running.sha256 || (last.screens !== null && last.screens !== held))) {
        candidates = [last];
      }
    } else {
      candidates = releases
        .filter(function (release) { return release.version > running.version; })
        .sort(function (a, b) { return b.version - a.version; })
        .slice(0, PROGRAM_CANDIDATES);
    }
    for (const candidate of candidates) {
      const served = await settled(api("GET", "/api/secure/v4/program/" + String(candidate.version)));
      if (!served.ok) {
        if (failureCode(served.error) === "cancelled") throw served.error;
        continue;
      }
      const source = served.value.source;
      if (typeof source !== "string" || source === "") continue;
      if (env !== "local" && !servedSourceVerifies(served.value, candidate, running.version, env)) continue;
      const screens = typeof served.value.screens === "string" && served.value.screens !== "" ? served.value.screens : null;
      if (env !== "local") {
        const named = namedScreens(source);
        if (typeof named === "string" && (screens === null || hex(sha256(utf8(screens))) !== named)) continue;
      }
      await native.programAccept(screens !== null
        ? { version: candidate.version, source: source, screens: screens }
        : { version: candidate.version, source: source });
      return;
    }
  }
  // ---- delegation.js ----
  // The delegation of a key: the setting the device keeps, the commands to the nodes, the renewal,
  // the change of the setting, the turning off, and the requests that need a delegation at a node.

  // ---- The kept setting ----

  /** The kept setting of a key {setting, off_pending, period_days}, or null on a device that does
   *  not know the setting of the delegation of that key. */
  function keptDelegation(keyId) {
    return readStored("delegation." + keyId);
  }

  /** Whether the device knows that the delegation of the key is on: the kept setting is on and no
   *  turning off of this device waits for its confirmation. Only such a device, and a device whose
   *  user just pressed turning on or a period, makes a command that carries the user key. */
  function knowsOn(kept) {
    return kept !== null && kept.off_pending === false && kept.setting !== null && kept.setting.state === "on";
  }

  /** Whether two settings (a setting or null: no record of a setting) are the same. */
  function sameSetting(a, b) {
    if (a === null || b === null) return a === b;
    return a.gen === b.gen && a.state === b.state && a.days === b.days;
  }

  /** Whether setting a leads setting b: the higher gen leads; with the same gen off leads on; with
   *  both on the fewer days lead. A setting leads "no record of a setting". */
  function leads(a, b) {
    if (a === null) return false;
    if (b === null) return true;
    if (a.gen !== b.gen) return a.gen > b.gen;
    if (a.state !== b.state) return a.state === "off";
    return a.state === "on" && a.days < b.days;
  }

  /** Changes the kept setting of a key to a setting the device learned from a value a verified node
   *  signed (known: a setting, or null for no record of a setting) and publishes the values anew.
   *  The program does not ask whether known is later than what it kept: a record of on turns into
   *  off of the same gen when its time passes, and the setting is gone when the records are removed.
   *  A device that never kept a setting of the key does not keep "no record" here: keepNoRecord is
   *  the one place that does. A turning off that waits for its confirmation is confirmed by a
   *  setting of off only. "No record" does not confirm it: the delegation is off then, but the off
   *  the user pressed is not recorded, and a set command that shows "no setting" (one made before
   *  the press and carried after it, or the move of what a user set before the rebuild on another
   *  device) would turn the delegation on. Such a device goes on sending the off command. */
  function follow(keyId, known) {
    const kept = keptDelegation(keyId);
    if (kept === null && known === null) return;
    const next = {
      setting: known === null ? null : { gen: known.gen, state: known.state, days: known.days },
      off_pending: kept === null ? false : kept.off_pending,
      period_days: kept === null ? FIRST_PERIOD_DAYS : kept.period_days,
    };
    if (known !== null && known.state === "on") next.period_days = known.days;
    if (known !== null && known.state === "off") next.off_pending = false;
    writeStored("delegation." + keyId, next);
    publishState();
    // The device learns that the delegation is off, and its user did not turn it off here.
    const knewOff = kept !== null && (kept.off_pending || (kept.setting !== null && kept.setting.state === "off"));
    if (known !== null && known.state === "off" && !knewOff) compatLearnedOff(keyId);
  }

  // What the runtime remembers of each key, in memory only: running (the commands in progress),
  // started (a count that rises with every command that starts), gate (the commandGate: the commands
  // of one key run one after another), renewedAt (when the last renewal came to a result), settling
  // (the work of keepNoRecord in progress) and deadlineMs (the latest end of the delegation the
  // nodes stated in their answers to the last command; 0 when none stated one).
  const commandStates = new Map();

  function commandState(keyId) {
    let state = commandStates.get(keyId);
    if (state === undefined) {
      state = { running: 0, started: 0, gate: Promise.resolve(), renewedAt: null, settling: null, deadlineMs: 0 };
      commandStates.set(keyId, state);
    }
    return state;
  }

  /** Keeps "no record of a setting" for a key on a device that never kept a setting of it, after a
   *  read by a verified node found no record (timeMs: the time that node wrote into the list). It is
   *  the one place that does, and only for the key the account uses. What the user set before the
   *  rebuilt structure is moved first (compatMigrate): nothing is kept while the earlier setting
   *  could not be read or its command was not confirmed, so the next read does this again. */
  function keepNoRecord(key, timeMs) {
    const state = commandState(key.keyId);
    if (state.settling !== null) return state.settling;
    const judged = judgedKey();
    if (judged === null || judged.keyId !== key.keyId || keptDelegation(key.keyId) !== null) return Promise.resolve();
    const work = (async function () {
      const moved = await compatMigrate(key, timeMs);
      if (moved === null || keptDelegation(key.keyId) !== null) return;
      writeStored("delegation." + key.keyId, { setting: null, off_pending: false, period_days: moved.period_days });
      publishState();
    })();
    state.settling = work.then(noop, noop).then(function () { state.settling = null; });
    return state.settling;
  }

  /** For a device that never kept a setting of a key and read setting records of it: what this
   *  device knows of the setting before the rebuild may still have to be moved (compatReconcile).
   *  One such work, or one work of keepNoRecord, runs at a time for a key. Resolves to "none",
   *  "followed" or "pending". */
  function settleEarlier(key, records, setting, timeMs) {
    const state = commandState(key.keyId);
    const outcomeOf = function () { return keptDelegation(key.keyId) === null ? "pending" : "followed"; };
    if (state.settling !== null) return state.settling.then(outcomeOf);
    let outcome = "pending";
    const work = (async function () { outcome = await compatReconcile(key, records, setting, timeMs); })();
    state.settling = work.then(noop, noop).then(function () { state.settling = null; });
    return state.settling.then(function () { return outcome; });
  }

  // ---- The commands ----

  /** A random first_gen: an integer of at least 1 and below 2^52. */
  function randomGen() {
    const bytes = bytesOf(native.randomBytes(7));
    let value = bytes[0] & 0x0f;
    for (let i = 1; i < 7; i += 1) value = value * 256 + bytes[i];
    return value === 0 ? 1 : value;
  }

  /** The members every command begins with. base is {user_id, node, challenge, nonce, hybrid}:
   *  hybrid is whether the node of the command states a hybrid sealing key (isHybridNode). */
  function commandHead(type, base, key) {
    return {
      v: 4, type: type, user_id: base.user_id, node: base.node, challenge: base.challenge, nonce: base.nonce,
      sign_pk: key.signPk,
    };
  }

  /** Whether a verified node states a hybrid sealing key: the commands to it are sealed to that key
   *  and state the hybrid log public key of the account. */
  function isHybridNode(node) {
    return node.seal_hybrid_pk !== undefined;
  }

  /** The log keys a command states: log_pk and, in a command for a node that states a hybrid sealing
   *  key, log_hybrid_pk behind it (the public key of hybridLogKey, 1,216 bytes), to which that node
   *  seals the contents of the records of the key. A node without a hybrid sealing key is told
   *  log_pk only. */
  function logKeyMembers(key, base) {
    return base.hybrid === true
      ? { log_pk: key.logPk, log_hybrid_pk: b64u(hybridLogKey(key).publicKey) } : { log_pk: key.logPk };
  }

  function renewCommand(key, base) {
    return Object.assign(commandHead("renew", base, key), logKeyMembers(key, base), { user_key: key.userKey });
  }

  function setCommand(key, base, seen, days, firstGen) {
    return Object.assign(commandHead("set", base, key), logKeyMembers(key, base), {
      user_key: key.userKey,
      seen: seen === null ? null : { gen: seen.gen, state: seen.state, days: seen.days },
      days: days, first_gen: firstGen,
    });
  }

  function offCommand(key, base, firstGen) {
    return Object.assign(commandHead("off", base, key), logKeyMembers(key, base), {
      name_key: key.nameKey, first_gen: firstGen,
    });
  }

  /** The envelope of a command for one node: the command signed with the account signing key and
   *  sealed so that only that node opens it. For a node that states a hybrid sealing key the seal is
   *  the hybrid one to that key and the envelope names its KEM; for any other node it is the seal of
   *  the bridge to the X25519 sealing key, in an envelope that names no KEM. The info and the aad
   *  are the same in both. */
  function sealCommand(key, node, command) {
    const payload = jsonBytes(command);
    const sig = native.ed25519Sign(key.signSeed, b64u(concat(utf8("pickle.secure.v4.command\n"), payload)));
    const signed = jsonBytes({ payload: b64u(payload), sig: sig });
    if (isHybridNode(node)) {
      const sealed = hybridSeal(
        bytesOf(node.seal_hybrid_pk), utf8("pickle.secure.v4.command"), utf8(node.node), signed);
      return { v: 4, node: node.node, enc: sealed.enc, ct: sealed.ciphertext, kem: HYBRID_KEM };
    }
    const sealed = native.hpkeSeal({
      kem: "x25519", kdf: "sha256", aead: "chacha20poly1305", recipientPublicKey: node.seal_pk,
      info: b64u(utf8("pickle.secure.v4.command")), aad: b64u(utf8(node.node)), plaintext: b64u(signed),
    });
    return { v: 4, node: node.node, enc: sealed.enc, ct: sealed.ciphertext };
  }

  /** The answer of a node to one command sent, or null: the signature verifies with the signing
   *  public key of the node verified, the nonce is the one of the command, the node and the key_id
   *  are those of the command, and the members have their forms. */
  function readReply(carried, one, keyId) {
    const reply = openSigned(member(carried, "reply"), one.node.sign_pk, "pickle.secure.v4.reply\n");
    if (reply === null || reply.type !== "reply" || reply.command !== one.type || reply.nonce !== one.nonce ||
        reply.node !== one.node.node || reply.key_id !== keyId) {
      return null;
    }
    if (typeof reply.ok !== "boolean" || typeof reply.code !== "string" || typeof reply.setting_read !== "boolean" ||
        !(reply.setting === null || isSetting(reply.setting)) ||
        !Number.isSafeInteger(reply.deadline_ms) || reply.deadline_ms < 0) {
      return null;
    }
    return reply;
  }

  /** The work of sendCommands inside the gate of the key. */
  async function carryCommands(key, make, turn, guard) {
    const ended = function (failure) { return { replies: [], stated: "unknown", failure: failure }; };
    if (guard !== undefined && guard !== null) {
      const refused = guard();
      if (refused !== null) return ended(refused);
    }
    let listed = null;
    try {
      listed = await api("POST", "/api/secure/v4/nodes", {}, null, NODES_TIMEOUT_MS, turn);
    } catch (error) {
      return ended(failureCode(error));
    }
    const userId = listed.user_id;
    if (typeof userId !== "string" || userId === "") return ended("unavailable");
    const sent = [];
    const taken = new Set();
    for (const item of Array.isArray(listed.nodes) ? listed.nodes : []) {
      if (!isObject(item) || typeof item.route !== "string" || typeof item.challenge !== "string") continue;
      let node = null;
      try {
        node = verifyNode(item.material);
      } catch (error) {
        node = null;
      }
      if (node === null || taken.has(node.node)) continue;
      taken.add(node.node);
      const nonce = native.randomBytes(16);
      const command = make({
        user_id: userId, node: node.node, challenge: item.challenge, nonce: nonce, hybrid: isHybridNode(node),
      });
      sent.push({ route: item.route, node: node, nonce: nonce, type: command.type, envelope: sealCommand(key, node, command) });
    }
    if (sent.length === 0) return ended("node_unverified");
    // The backend carries at most eight commands in one request.
    const groups = [];
    for (let at = 0; at < sent.length; at += 8) groups.push(sent.slice(at, at + 8));
    const outcomes = await Promise.all(groups.map(function (group) {
      return settled(api("POST", "/api/secure/v4/commands", {
        commands: group.map(function (one) { return { route: one.route, envelope: one.envelope }; }),
      }, null, COMMAND_TIMEOUT_MS, turn));
    }));
    const replies = [];
    groups.forEach(function (group, index) {
      const outcome = outcomes[index];
      const carried = outcome.ok && Array.isArray(outcome.value.replies) ? outcome.value.replies : [];
      group.forEach(function (one, at) {
        const reply = readReply(carried[at], one, key.keyId);
        if (reply !== null) replies.push(reply);
      });
    });
    let stated = "unknown";
    let deadline = 0;
    for (const reply of replies) {
      if (reply.ok === true && reply.deadline_ms > deadline) deadline = reply.deadline_ms;
      if (reply.setting_read !== true) continue;
      if (stated === "unknown" || leads(reply.setting, stated)) stated = reply.setting;
    }
    if (replies.length > 0) commandState(key.keyId).deadlineMs = deadline;
    if (stated !== "unknown") follow(key.keyId, stated);
    return { replies: replies, stated: stated, failure: null };
  }

  /** Sends one command to every node of the assignment of the account that verifies. make(base)
   *  returns the command for one node from {user_id, node, challenge, nonce, hybrid}. The work holds the
   *  gate of the key; guard, when given, is asked once the gate is held and names the failure that
   *  ends the work before a request is sent. Returns {replies, stated, failure}: replies are the
   *  answers that passed the checks, stated the setting that leads among the answers that read the
   *  setting (a setting, null for no record of a setting, or "unknown"), failure the name of what
   *  ended the work before a command was sent, or null. The kept setting follows stated. This
   *  function throws no failure. Which node answered is not kept. */
  async function sendCommands(key, make, turn, guard) {
    const state = commandState(key.keyId);
    state.started += 1;
    state.running += 1;
    const run = state.gate.then(function () { return carryCommands(key, make, turn, guard); });
    const over = function () { state.running -= 1; };
    state.gate = run.then(over, over);
    try {
      if (turn === undefined || turn === null) return await run;
      return await within(Math.max(0, turn.remaining()), run);
    } catch (error) {
      return { replies: [], stated: "unknown", failure: failureCode(error) };
    }
  }

  /** The guard of a command that carries the user key by itself (a renewal): the device knows that
   *  the delegation of the key is on at the time the command is made. */
  function renewGuard(key) {
    return function () { return knowsOn(keptDelegation(key.keyId)) ? null : "delegation_off"; };
  }

  function sendRenew(key, turn) {
    return sendCommands(key, function (base) { return renewCommand(key, base); }, turn, renewGuard(key));
  }

  function sendOff(key, turn) {
    const firstGen = randomGen();
    return sendCommands(key, function (base) { return offCommand(key, base, firstGen); }, turn);
  }

  /** A turn of limitMs that ends no later than the turn it is part of. */
  function innerTurn(limitMs, turn) {
    return newTurn(turn === undefined || turn === null ? limitMs : Math.min(limitMs, Math.max(0, turn.remaining())));
  }

  // ---- The renewal ----

  /** Whether one of the answers to a command says that its node holds the delegation of the key. */
  function delegationPlaced(sent) {
    return sent.replies.some(function (reply) { return reply.ok === true && reply.deadline_ms > 0; });
  }

  /** The renewal of the delegation of the key the account uses, at an app that came to the screen.
   *  A device on which a turning off waits for its confirmation sends the off command once, every
   *  time. A device that knows that the delegation is not on revokes the delegations of the nodes
   *  before the rebuild once more (compatKeepRevoked). A device that does not know that the
   *  delegation is on reads the setting from the list of
   *  the setting records first, with a request that carries no user key, and ends unless that
   *  setting is on. Then the renew command goes to every verified node of the assignment. A renewal
   *  after which a node holds the delegation is not repeated within RENEW_INTERVAL_MS, and neither
   *  is a read that found the setting not on. A renewal no node took (the backend or the nodes did
   *  not answer, or every answer is a failure) is tried again at the next event, so a user who
   *  opens the app once more a moment later does not wait for the interval. */
  async function renew(key) {
    if (appState().foreground !== true) return;
    const state = commandState(key.keyId);
    const kept = keptDelegation(key.keyId);
    if (kept !== null && !knowsOn(kept)) compatKeepRevoked(key);
    if (kept !== null && kept.off_pending) {
      await sendOff(key);
      return;
    }
    const now = native.nowMs();
    if (state.renewedAt !== null && now >= state.renewedAt && now - state.renewedAt < RENEW_INTERVAL_MS) return;
    if (!knowsOn(kept)) {
      const read = await readSetting(key);
      if (!read.read) return;
      const after = keptDelegation(key.keyId);
      // A setting that was just moved went out as a set command, which placed the delegation. A
      // device that still keeps nothing reads again at the next event.
      if (read.moved || read.setting === null || read.setting.state !== "on" || !knowsOn(after)) {
        if (after !== null) state.renewedAt = native.nowMs();
        return;
      }
    }
    const sent = await sendRenew(key);
    // The interval begins once a node holds the delegation, or once the answers stated a setting
    // that is not on (the device then reads the list at the next event, with the same interval).
    if (delegationPlaced(sent) || (sent.stated !== "unknown" && !knowsOn(keptDelegation(key.keyId)))) {
      state.renewedAt = native.nowMs();
    }
  }

  /** Sends the off command for every other master key of the device whose turning off waits for its
   *  confirmation. The key the account uses is the work of renew. */
  async function resendOffs(judged) {
    for (const key of deviceKeys()) {
      if (judged.key !== null && key.keyId === judged.key.keyId) continue;
      const kept = keptDelegation(key.keyId);
      if (kept !== null && kept.off_pending) await sendOff(key);
    }
  }

  // ---- The change of the setting and the turning off ----

  /** Turns the delegation of a key on for days (1 to 30), by an operation of the user. seen is the
   *  setting the screen the user operated was showing (null: no record of a setting). Returns
   *  {setting, changed: true} when the setting that leads among the answers is the one this command
   *  sets; change_unconfirmed when no answer stated a setting (the program does not send the command
   *  again by itself); setting_changed when another setting leads, which the kept setting follows. */
  async function changeSetting(key, days, seen, turn) {
    const own = innerTurn(CHANGE_DEADLINE_MS, turn);
    const kept = keptDelegation(key.keyId);
    if (kept !== null && kept.off_pending) {
      writeStored("delegation." + key.keyId, { setting: kept.setting, off_pending: false, period_days: kept.period_days });
    }
    const firstGen = randomGen();
    const sent = await sendCommands(key, function (base) { return setCommand(key, base, seen, days, firstGen); }, own);
    const target = { gen: seen === null ? firstGen : seen.gen + 1, state: "on", days: days };
    if (sent.stated === "unknown") throw fail("change_unconfirmed", sent.failure === null ? "" : sent.failure);
    if (sameSetting(sent.stated, target)) return { setting: target, changed: true };
    // The answers state the setting the screen showed: no one changed it, and no node recorded the
    // change (a node that read that setting records the change unless it cannot).
    if (sameSetting(sent.stated, seen)) throw fail("change_unconfirmed", "not recorded");
    throw fail("setting_changed");
  }

  /** Turns the delegation of a key off. The device keeps that the user pressed it before a command
   *  leaves, and from then on makes no command that carries the user key of that key. Returns
   *  {confirmed}: whether the setting the answers state is a setting of off. An answer that states
   *  "no record" does not confirm it: its node could not record the off. The delegations the nodes
   *  of the structure before the rebuild hold are revoked as well (compatRevokeEarlier). */
  async function turnOff(key, turn) {
    const own = innerTurn(CHANGE_DEADLINE_MS, turn);
    const kept = keptDelegation(key.keyId);
    writeStored("delegation." + key.keyId, {
      setting: kept === null ? null : kept.setting, off_pending: true,
      period_days: kept === null ? FIRST_PERIOD_DAYS : kept.period_days,
    });
    publishState();
    compatRevokeEarlier(key).then(noop, noop);
    const sent = await sendOff(key, own);
    return { confirmed: sent.stated !== "unknown" && sent.stated !== null && sent.stated.state === "off" };
  }

  // ---- The requests that need a delegation at a node ----

  /** Passes when the device knows that the delegation of the key is on, after reading the setting
   *  when it does not. Otherwise delegation_off when the device knows a setting that is not on (or
   *  that no setting is recorded), unavailable when it could not learn the setting, and the failure
   *  of the read when the list could not be read. So a user who turned the delegation off learns it
   *  before entering a value. */
  async function ensureOn(key, turn) {
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const kept = keptDelegation(key.keyId);
      if (knowsOn(kept)) return;
      if (kept !== null && kept.off_pending) throw fail("delegation_off");
      const read = await readSetting(key, turn);
      if (!read.read) throw fail(read.failure);
      // A read a command overlapped is not followed; the setting is read once more.
      if (read.followed) break;
    }
    const kept = keptDelegation(key.keyId);
    if (knowsOn(kept)) return;
    // A device that still keeps nothing did not learn the setting (what the user set before the
    // rebuild could not be moved yet): that is no delegation the user turned off.
    throw fail(kept === null ? "unavailable" : "delegation_off");
  }

  /** Sends a request that a node handles only with a delegation of the key. When the backend
   *  answers 409 grant_required, the renew command goes out once (the interval of renew does not
   *  apply) and the request is sent once more. */
  async function withGrant(key, request, turn) {
    try {
      return await request();
    } catch (error) {
      if (!(failureCode(error) === "grant_required" && error.status === 409)) throw error;
    }
    const sent = await sendRenew(key, turn);
    if (!knowsOn(keptDelegation(key.keyId))) throw fail("delegation_off");
    if (sent.failure !== null) throw fail(sent.failure);
    if (delegationPlaced(sent)) commandState(key.keyId).renewedAt = native.nowMs();
    return await request();
  }
  // ---- log.js ----
  // The reading of the credential log: one page of the list of the record names a verified node
  // signed, the names that are records, the setting of the delegation of a key, the first content of
  // the access log with the older pages, and the uses of the last seven days.

  const DAY_MS = 86400000;
  // A record of on counts as on for this long after the node made it.
  const ON_COUNTS_MS = 364 * DAY_MS;
  const RTIME_TOP = 9999999999999;
  // The kinds of events that count as a use of a credential: the requests to a provider and to a
  // mail service, and the uses of a vault value.
  const USE_KINDS = ["mail_request", "provider_request", "secret_release", "totp_code"];

  /** The request for a list of record names of a key, signed with its account signing key: {body,
   *  sig}. nonce is the random value of the device the list must state. sift asks a node that holds
   *  the delegation of the key to leave out the names that are no record of the key. */
  function listRequest(key, nonce, family, after, untilMs, maxNames, sift) {
    const body = jsonBytes({
      v: 4, type: "list_request", nonce: nonce, sign_pk: key.signPk, family: family, after: after,
      until_ms: untilMs, max_names: maxNames, sift: sift,
    });
    return {
      body: b64u(body),
      sig: native.ed25519Sign(key.signSeed, b64u(concat(utf8("pickle.secure.v4.list-request\n"), body))),
    };
  }

  /** Reads one page of the list of the record names of a key. family is s (the setting records) or
   *  e (the event records). The request is signed with the account signing key of the key and is a
   *  request for the key_id, not for an account. The list counts only when the node that signed it
   *  verifies and when it states the nonce, the key_id and the range of the request. Returns
   *  {names, complete, time_ms, scanned}; any step that does not hold is a page that was not read,
   *  and the failure thrown does not say why to a screen. time_ms is the time of the node, signed:
   *  what falls into which period is judged by it and never by the clock of the device. scanned is
   *  the tail the reading of the node came to: the next page is asked for behind it. A node that
   *  does not state it came to the last of its names. */
  async function listPage(key, family, after, untilMs, maxNames, turn) {
    const nonce = native.randomBytes(32);
    const response = await api("POST", "/api/secure/v4/log/list", {
      request: listRequest(key, nonce, family, after, untilMs, maxNames, true),
    }, null, LIST_TIMEOUT_MS, turn);
    const node = verifyNode(response.node);
    const list = openSigned(response.statement, node.sign_pk, "pickle.secure.v4.statement\n");
    if (list === null || list.type !== "list" || list.nonce !== nonce || list.key_id !== key.keyId ||
        list.family !== family || list.after !== after || list.until_ms !== untilMs || list.node !== node.node ||
        !Array.isArray(list.names) || typeof list.complete !== "boolean" ||
        !Number.isSafeInteger(list.time_ms) || list.time_ms <= 0) {
      throw fail("unavailable", "list");
    }
    for (const name of list.names) {
      if (typeof name !== "string") throw fail("unavailable", "list");
    }
    const scanned = typeof list.scanned === "string" ? list.scanned
      : list.names.length > 0 ? list.names[list.names.length - 1] : after;
    return { names: list.names, complete: list.complete, time_ms: list.time_ms, scanned: scanned };
  }

  // The beginning P of the record names of each key of this runtime.
  const logPrefixes = new Map();

  function logPrefix(keyId) {
    let prefix = logPrefixes.get(keyId);
    if (prefix === undefined) {
      prefix = hex(sha256(utf8("pickle.secure.v4.log-prefix\n" + keyId))).slice(0, 32);
      logPrefixes.set(keyId, prefix);
    }
    return prefix;
  }

  /** A decimal count without a leading zero from least to most, or null. */
  function decimalWithin(written, least, most) {
    if (!/^[1-9][0-9]{0,15}$/.test(written)) return null;
    const value = Number(written);
    return Number.isSafeInteger(value) && value >= least && value <= most ? value : null;
  }

  /** Reads the tail of a record name of a key (the name without P, the family and the slashes). The
   *  name is a record when it has the form of its family and when its tag is the one the record
   *  name authentication key of the key gives for the rest of the whole name. Returns the values of
   *  the name: {tail, rtime, time_ms, body_hash} and, for a setting record, {gen, state, days}, for
   *  an event record, kinds as [{kind, count}]. Any other name is no record: null. It is not
   *  counted, not shown and no problem: an object the operator wrote into the bucket has such a name. */
  function parseName(key, family, tail) {
    if (typeof tail !== "string" || tail.length > 400) return null;
    const parts = tail.split(".");
    if (parts.length !== (family === "s" ? 6 : 4)) return null;
    const rtime = parts[0];
    const bodyHash = parts[parts.length - 2];
    const tag = parts[parts.length - 1];
    if (!/^[0-9]{13}$/.test(rtime) || b64uOfLength(bodyHash, 32) === null || tag.length !== 43) return null;
    const record = { tail: tail, rtime: rtime, time_ms: RTIME_TOP - Number(rtime), body_hash: bodyHash };
    if (family === "s") {
      const gen = decimalWithin(parts[1], 1, Number.MAX_SAFE_INTEGER);
      const on = parts[2] === "on";
      const days = on ? decimalWithin(parts[3], 1, 30) : parts[3] === "0" ? 0 : null;
      if (gen === null || (!on && parts[2] !== "off") || days === null) return null;
      record.gen = gen;
      record.state = on ? "on" : "off";
      record.days = days;
    } else {
      record.kinds = [];
      let before = "";
      let events = 0;
      for (const item of parts[1].split("~")) {
        const pair = item.split("-");
        const count = pair.length === 2 ? decimalWithin(pair[1], 1, 128) : null;
        if (count === null || !/^[a-z0-9_]{1,32}$/.test(pair[0]) || !(pair[0] > before)) return null;
        before = pair[0];
        events += count;
        record.kinds.push({ kind: pair[0], count: count });
      }
      // One record writes at most 128 events.
      if (events > 128) return null;
    }
    const front = logPrefix(key.keyId) + "/" + family + "/" + tail.slice(0, tail.length - 44);
    const expected = native.hmac("sha256", key.nameKey, b64u(utf8("pickle.secure.v4.log-name\n" + front)));
    return expected === tag ? record : null;
  }

  /** The setting of the delegation of a key from its setting records and the time of the reader
   *  (the time the node wrote into the list): the setting that leads; when that is on and the
   *  latest record that states it lies ON_COUNTS_MS or more before the time, off of the same gen.
   *  Returns {gen, state, days, last_ms} (last_ms: the time of the latest record that states the
   *  setting that leads), or null when there is no record. */
  function currentSetting(records, nowMs) {
    let top = null;
    for (const record of records) {
      if (top === null || leads(record, top)) top = { gen: record.gen, state: record.state, days: record.days };
    }
    if (top === null) return null;
    let last = 0;
    for (const record of records) {
      if (sameSetting(record, top) && record.time_ms > last) last = record.time_ms;
    }
    if (top.state === "on" && nowMs - last >= ON_COUNTS_MS) return { gen: top.gen, state: "off", days: 0, last_ms: last };
    return { gen: top.gen, state: top.state, days: top.days, last_ms: last };
  }

  /** Reads the list of the setting records of a key to its end (SETTING_READ_PAGES pages at most)
   *  and finds the setting of the delegation of the key. Returns {read, setting, names, time_ms,
   *  followed, moved, failure}: read is whether the setting was found (a list that was not read to
   *  its end finds none), names the records, followed whether the kept setting followed the setting,
   *  moved whether the read was that of a device that never kept a setting and went through the
   *  move of the setting before the rebuild (keepNoRecord, or settleEarlier with a command). A
   *  read that a command of the key overlapped is not followed: its list may be older than the
   *  record that command stored. */
  async function readSetting(key, turn) {
    const state = commandState(key.keyId);
    const running = state.running;
    const started = state.started;
    const records = [];
    let after = "";
    let timeMs = 0;
    let complete = false;
    let failure = "unavailable";
    for (let page = 0; page < SETTING_READ_PAGES && !complete; page += 1) {
      const read = await settled(listPage(key, "s", after, 0, 5000, turn));
      if (!read.ok) {
        failure = failureCode(read.error);
        break;
      }
      for (const tail of read.value.names) {
        const record = parseName(key, "s", tail);
        if (record !== null) records.push(record);
      }
      timeMs = read.value.time_ms;
      complete = read.value.complete;
      if (!complete) {
        if (!pageRead(read.value, after)) break;
        after = read.value.scanned;
      }
    }
    if (!complete) {
      return { read: false, setting: null, names: [], time_ms: 0, followed: false, moved: false, failure: failure };
    }
    const current = currentSetting(records, timeMs);
    let setting = current === null ? null : { gen: current.gen, state: current.state, days: current.days };
    const followed = running === 0 && state.started === started;
    let moved = false;
    if (followed) {
      if (setting === null && keptDelegation(key.keyId) === null) {
        moved = true;
        await keepNoRecord(key, timeMs);
        const kept = keptDelegation(key.keyId);
        if (kept !== null && kept.setting !== null) setting = kept.setting;
      } else if (keptDelegation(key.keyId) === null) {
        // Another device moved what the user set before the rebuild. What this device knows of that
        // setting is moved before the device follows the records (settleEarlier).
        const outcome = await settleEarlier(key, records, setting, timeMs);
        if (outcome === "none") {
          follow(key.keyId, setting);
        } else {
          moved = true;
          const kept = keptDelegation(key.keyId);
          if (kept !== null && kept.setting !== null) setting = kept.setting;
        }
      } else {
        follow(key.keyId, setting);
      }
    }
    return {
      read: true, setting: setting, names: records, time_ms: timeMs, followed: followed, moved: moved, failure: null,
    };
  }

  // ---- The first content and the older pages ----

  // Where the reading of the access log of each key stands, in the memory of the runtime only. A new
  // first read replaces it. rest: the tails of the last page that were not looked at; after: the
  // tail the reading of the node came to; complete: whether the list reached its end; nowMs: the
  // time of the node at the first page; settings: the rows of the setting records not shown yet,
  // latest first; unused: the tails of the records whose events a later record of a node says did
  // not take place; earlier: the place of the records of the nodes before the rebuild (compat_log.js).
  const logPlaces = new Map();

  /** Whether a page of a list {names, complete, scanned} that was asked for behind after was read: a
   *  page that holds no name, does not say that the list ended and did not come further than after
   *  tells nothing of the list, and counts as a page that was not read. */
  function pageRead(page, after) {
    return page.complete === true || page.names.length > 0 || page.scanned !== after;
  }

  /** Takes up to PAGE_ITEMS records from the names kept in memory. With more true, further pages of
   *  the list are read while the names run out before that: at most OLDER_PAGES of them, within the
   *  deadline of the turn. Whoever can write to the buckets can put objects among the records of a
   *  key; a page then holds few records or none, and the reading goes on by itself instead of
   *  leaving the user to ask for one page after another. When the first of those pages is not read,
   *  the names taken go back to where they were and the failure is thrown. When a later one is not
   *  read, what was taken up to there is the result, and the list has not ended. */
  async function takeRecords(key, place, more, turn) {
    const taken = [];
    const before = place.rest;
    const pull = function () {
      let at = 0;
      while (taken.length < PAGE_ITEMS && at < place.rest.length) {
        const record = parseName(key, "e", place.rest[at]);
        at += 1;
        if (record !== null) taken.push(record);
      }
      place.rest = place.rest.slice(at);
    };
    pull();
    for (let pages = 0; more && pages < OLDER_PAGES && taken.length < PAGE_ITEMS && !place.complete; pages += 1) {
      let page = null;
      try {
        page = await listPage(key, "e", place.after, 0, 1000, turn);
        if (!pageRead(page, place.after)) throw fail("unavailable", "list");
      } catch (error) {
        if (pages > 0) break;
        place.rest = before;
        throw error;
      }
      place.rest = page.names;
      place.complete = page.complete;
      place.after = page.scanned;
      pull();
    }
    return taken;
  }

  // The parts of a hybrid content of a record behind its 32 zero bytes: the enc of the sealer of the
  // node (HYBRID_ENC_BYTES), the salt of the record, and the ciphertext, which ends with its tag.
  const LOG_BODY_SALT_BYTES = 16;
  const LOG_BODY_TAG_BYTES = 16;
  // The nonce of the ciphertext of a hybrid content: the key of a record seals exactly once.
  const LOG_BODY_NONCE = b64u(new Uint8Array(12));

  // The body secrets this runtime exported, by the key_id and the SHA-256 of the enc of their sealer.
  // A node seals the contents of many records with one sealer, so a run pays the decapsulation of
  // ML-KEM-768 once for all of them. The table lives in the memory of the runtime only, until the
  // session ends.
  const logBodySecrets = new Map();

  /** Drops the body secrets this runtime exported. */
  function forgetLogBodySecrets() {
    logBodySecrets.clear();
  }

  /** The body secret (32 bytes, base64url) of the sealer whose encapsulation to the hybrid log key
   *  of a key is enc: Export("pickle.secure.v4.log-body-secret", 32) of the HPKE receiver context of
   *  enc with the info pickle.secure.v4.log-body. */
  function logBodySecret(key, enc) {
    const name = key.keyId + "." + b64u(sha256(enc));
    let secret = logBodySecrets.get(name);
    if (secret === undefined) {
      secret = hybridExport(
        hybridLogKey(key), enc, utf8("pickle.secure.v4.log-body"), utf8("pickle.secure.v4.log-body-secret"));
      logBodySecrets.set(name, secret);
    }
    return secret;
  }

  /** Whether the content of a record is a hybrid one: it begins with 32 zero bytes. A content sealed
   *  with X25519 alone begins with the X25519 public key of its seal, which is not zero. */
  function isHybridBody(body) {
    let mark = 0;
    for (let i = 0; i < 32; i += 1) mark |= body[i];
    return mark === 0;
  }

  /** The plaintext of a hybrid content of a record. The key of the record is HKDF-SHA256 of the body
   *  secret of the sealer with the salt of the record and the info pickle.secure.v4.log-body-key,
   *  and the ciphertext is ChaCha20-Poly1305 under that key with a nonce of 12 zero bytes and no
   *  aad. Throws for a content that ends before the tag of its ciphertext or does not open. */
  function openHybridBody(key, body) {
    const saltAt = 32 + HYBRID_ENC_BYTES;
    const sealedAt = saltAt + LOG_BODY_SALT_BYTES;
    if (body.length < sealedAt + LOG_BODY_TAG_BYTES) throw fail("crypto_failed", "log body");
    const recordKey = native.hkdf(
      "sha256", logBodySecret(key, body.subarray(32, saltAt)), b64u(body.subarray(saltAt, sealedAt)),
      b64u(utf8("pickle.secure.v4.log-body-key")), 32);
    return bytesOf(native.aeadOpen({
      alg: "chacha20poly1305", key: recordKey, nonce: LOG_BODY_NONCE, ciphertext: b64u(body.subarray(sealedAt)),
    }));
  }

  /** The events of one record from the content the backend gave (standard base64), or null: the
   *  SHA-256 of the bytes is the body_hash of the name, and the bytes open into
   *  {"v":4,"events":[...]}: a hybrid content with the hybrid log key of the key (openHybridBody),
   *  any other content with the log decryption private key of the key. */
  function openBody(key, record, encoded) {
    const body = b64Bytes(encoded);
    if (body === null || body.length <= 32 || b64u(sha256(body)) !== record.body_hash) return null;
    try {
      const plain = isHybridBody(body) ? openHybridBody(key, body) : bytesOf(native.hpkeOpen({
        kem: "x25519", kdf: "sha256", aead: "chacha20poly1305", recipientPrivateKey: key.logSk,
        enc: b64u(body.subarray(0, 32)), info: b64u(utf8("pickle.secure.v4.log-body")),
        ciphertext: b64u(body.subarray(32)),
      }));
      const decoded = utf8Text(plain);
      const value = decoded === null ? undefined : parseJson(decoded);
      const events = member(value, "events");
      if (!isObject(value) || value.v !== 4 || !Array.isArray(events) || events.length === 0) return null;
      for (const event of events) {
        if (!isObject(event) || typeof event.t !== "string") return null;
      }
      return events;
    } catch (error) {
      return null;
    }
  }

  /** The rows of one page: the records taken with their contents, the rows of the setting records
   *  and the rows of the records of the nodes before the rebuild that fall into the span of the
   *  page, latest first. A record whose content was not given, has another SHA-256 or does not open
   *  becomes rows from the values of its name, so the operator domain cannot take a record off the
   *  screen by withholding its content. */
  async function pageRows(key, place, records, turn) {
    let bodies = [];
    const opening = records.length === 0 ? Promise.resolve(null) : settled(api("POST", "/api/secure/v4/log/bodies", {
      key_id: key.keyId, family: "e", names: records.map(function (record) { return record.tail; }),
    }, null, null, turn));
    const more = place.rest.length > 0 || !place.complete;
    const floor = more && records.length > 0 ? records[records.length - 1].time_ms : 0;
    const earlier = await compatEarlierRows(key, place, floor, records.length, turn);
    const opened = await opening;
    if (opened !== null && opened.ok && Array.isArray(opened.value.bodies)) bodies = opened.value.bodies;
    let items = earlier.items;
    records.forEach(function (record, index) {
      const events = openBody(key, record, bodies[index]);
      noteUnused(place, events);
      // The record of a call that used no credential: a later record of the node says so.
      if (place.unused.has(record.tail)) return;
      items = items.concat(eventRows(record, events));
    });
    const hasMore = more || earlier.more;
    let oldest = 0;
    if (hasMore) {
      oldest = RTIME_TOP;
      for (const item of items) oldest = Math.min(oldest, item.time_ms);
    }
    while (place.settings.length > 0 && place.settings[0].time_ms >= oldest) items.push(place.settings.shift());
    return { rows: groupRows(mergeDiscards(items), place.nowMs), has_more: hasMore };
  }

  /** Reads the first content of the access log of a key: the setting and the first page of the event
   *  records together, then the contents of the first PAGE_ITEMS records. The whole has
   *  FIRST_CONTENT_DEADLINE_MS; only what ended in time is in the result. onListed, when given, is
   *  called with the first page {names, complete, time_ms} as soon as it was read. Returns
   *  {setting, setting_read, events_read, read_ms, rows, has_more, first}. */
  async function readFirst(key, onListed) {
    const turn = newTurn(FIRST_CONTENT_DEADLINE_MS);
    const settingWork = settled(within(FIRST_CONTENT_DEADLINE_MS, readSetting(key, turn)));
    let listed = await settled(listPage(key, "e", "", 0, 1000, turn));
    if (listed.ok && !pageRead(listed.value, "")) listed = { ok: false, error: fail("unavailable", "list") };
    const place = {
      rest: [], after: "", complete: true, nowMs: 0, settings: [], unused: new Set(), earlier: null, grantCutMs: 1,
    };
    let first = null;
    let records = [];
    if (listed.ok) {
      first = listed.value;
      place.rest = first.names;
      place.complete = first.complete;
      place.after = first.scanned;
      place.nowMs = first.time_ms;
      writeStored("log." + key.keyId, { read_ms: first.time_ms });
      if (typeof onListed === "function") onListed(first);
      // The first page of a key among whose records other objects were put may hold few records
      // or none: the reading goes on within the deadline of the first content. A page that is not
      // read then leaves the first content with what was read.
      const taken = await settled(takeRecords(key, place, true, turn));
      records = taken.ok ? taken.value : await takeRecords(key, place, false, turn);
    }
    const settingRead = await settingWork;
    const setting = settingRead.ok && settingRead.value.read ? settingRead.value : null;
    if (setting !== null) {
      if (place.nowMs === 0) place.nowMs = setting.time_ms;
      place.settings = settingRows(setting.names);
    }
    place.grantCutMs = compatGrantCut(setting === null ? null : setting.names);
    let page = { rows: [], has_more: false };
    if (listed.ok) {
      page = await pageRows(key, place, records, turn);
      logPlaces.set(key.keyId, place);
    } else {
      logPlaces.delete(key.keyId);
      page.rows = groupRows(place.settings.splice(0), place.nowMs);
    }
    const kept = keptDelegation(key.keyId);
    const read = readStored("log." + key.keyId);
    return {
      setting: setting !== null ? setting.setting : kept === null ? null : kept.setting,
      setting_read: setting !== null,
      events_read: listed.ok,
      read_ms: read === null ? 0 : read.read_ms,
      rows: page.rows,
      has_more: page.has_more,
      first: first,
    };
  }

  /** Reads one older page of the access log of a key from where the reading stands. Returns
   *  {rows, has_more}; a page of the list that was not read is a failure, and the reading stands
   *  where it stood. The requests of the page end within OLDER_DEADLINE_MS. The result is not
   *  compared with what was read before: a record whose retention ended is gone from the list, and
   *  that is no signal of a problem. */
  async function readOlder(key) {
    const place = logPlaces.get(key.keyId);
    if (place === undefined) throw fail("invalid_state", "no first content");
    const turn = newTurn(OLDER_DEADLINE_MS);
    const records = await takeRecords(key, place, true, turn);
    return pageRows(key, place, records, turn);
  }

  // ---- The uses of the last seven days ----

  /** Begins the count of the uses of the last seven days from the first page of the event records
   *  {names, complete, time_ms}: the names are counted from the front until one lies before the
   *  period, which ends at the time of the node of that page and is SUMMARY_DAYS long. Returns the
   *  count {uses, truncated, done, after, sinceMs, requests}; done is false when the page ended
   *  inside the period and the list goes on. */
  function beginSummary(key, first) {
    const summary = {
      uses: 0, truncated: false, done: true, after: "", sinceMs: first.time_ms - SUMMARY_DAYS * DAY_MS, requests: 0,
    };
    for (const tail of first.names) {
      const record = parseName(key, "e", tail);
      if (record === null) continue;
      if (record.time_ms < summary.sinceMs) return summary;
      countUses(summary, record);
    }
    if (!first.complete) {
      summary.done = false;
      summary.truncated = true;
      summary.after = first.scanned;
    }
    return summary;
  }

  /** Adds the uses the name of a record states to the count. The events `no_<kind>` of a record say
   *  that as many events of that kind of an earlier record did not take place: they are taken off
   *  the count. Such a record is made within a moment of the record it names, so the two fall into
   *  the same period. */
  function countUses(summary, record) {
    for (const item of record.kinds) {
      if (USE_KINDS.indexOf(item.kind) >= 0) summary.uses += item.count;
      else if (isUnusedKind(item.kind) && USE_KINDS.indexOf(item.kind.slice(UNUSED_PREFIX.length)) >= 0) {
        summary.uses -= item.count;
      }
    }
  }

  /** Reads one more page of the period and adds its uses to the count. At most SUMMARY_REQUESTS
   *  pages are read; a count that did not reach the end of the period stays truncated. */
  async function stepSummary(key, summary, turn) {
    if (summary.done) return summary;
    summary.requests += 1;
    const read = await settled(listPage(key, "e", summary.after, summary.sinceMs, 5000, turn));
    if (!read.ok) {
      summary.done = true;
      return summary;
    }
    for (const tail of read.value.names) {
      const record = parseName(key, "e", tail);
      if (record !== null && record.time_ms >= summary.sinceMs) countUses(summary, record);
    }
    if (read.value.complete || !pageRead(read.value, summary.after)) {
      summary.done = true;
      summary.truncated = !read.value.complete;
    } else {
      summary.after = read.value.scanned;
      if (summary.requests >= SUMMARY_REQUESTS) summary.done = true;
    }
    return summary;
  }

  /** Counts the uses of the last seven days of a key from the first page on, one page of the list
   *  after another on the read line, and calls onStep with {uses, truncated} after every page.
   *  Returns the last {uses, truncated}. Nothing of the count is kept on the device. */
  async function fillSummary(key, first, onStep) {
    const summary = beginSummary(key, first);
    const shown = function () { return { uses: Math.max(0, summary.uses), truncated: summary.truncated }; };
    if (typeof onStep === "function") onStep(shown());
    while (!summary.done) {
      await onLine("read", function () { return stepSummary(key, summary, null); });
      if (typeof onStep === "function") onStep(shown());
    }
    return shown();
  }
  // ---- rows.js ----
  // The rows of the access log: what an event of a record shows, the names and the images of the
  // providers and their services, and the grouping of the requests.

  // Display values only. An event of a provider outside the two tables shows the id of the provider
  // as its name and no image, so a row here is no condition of adding a provider.
  const PROVIDER_NAMES = new Map([
    ["google_workspace", "Google"], ["microsoft", "Microsoft"], ["slack", "Slack"],
    ["notion", "Notion"], ["x", "X"], ["link", "Link"], ["granola", "Granola"],
    ["mercury", "Mercury"], ["naver_mail", "NAVER Mail"], ["github", "GitHub"],
    ["paysign", "PaySign"], ["paysign_test", "PaySign"],
  ]);

  // For every service (a product inside a provider): the display name and the image (glyph: a glyph
  // on a tile; otherwise an image that fills the tile).
  const SERVICES = new Map([
    ["gmail", { name: "Gmail", image: "product-gmail", glyph: true }],
    ["google_calendar", { name: "Google Calendar", image: "product-google-calendar", glyph: true }],
    ["google_drive", { name: "Google Drive", image: "product-google-drive", glyph: true }],
    ["google_workspace", { name: "Google", image: "connection-icon-google-workspace-mail", glyph: false }],
    ["outlook_mail", { name: "Outlook", image: "connection-icon-microsoft", glyph: false }],
    ["outlook_calendar", { name: "Outlook Calendar", image: "connection-icon-microsoft", glyph: false }],
    ["teams", { name: "Microsoft Teams", image: "connection-icon-microsoft", glyph: false }],
    ["microsoft", { name: "Microsoft", image: "connection-icon-microsoft", glyph: false }],
    ["slack", { name: "Slack", image: "connection-icon-slack", glyph: false }],
    ["notion", { name: "Notion", image: "connection-icon-notion", glyph: false }],
    ["x", { name: "X", image: "connection-icon-x", glyph: false }],
    ["link", { name: "Link", image: "connection-icon-link", glyph: false }],
    ["granola", { name: "Granola", image: "connection-icon-granola", glyph: false }],
    ["mercury", { name: "Mercury", image: "connection-icon-mercury", glyph: false }],
    ["naver_mail", { name: "NAVER Mail", image: "connection-icon-naver-mail", glyph: false }],
    ["github", { name: "GitHub", image: "connection-icon-github", glyph: false }],
    ["paysign", { name: "PaySign", image: "connection-icon-paysign", glyph: false }],
    ["paysign_test", { name: "PaySign", image: "connection-icon-paysign", glyph: false }],
  ]);

  /** The service id of a provider request: google_workspace is split by host and path into Gmail,
   *  Calendar and Drive, microsoft by path into Teams, mail and calendar, and every other provider
   *  is the provider itself. */
  function serviceOf(provider, host, path) {
    if (provider === "google_workspace") {
      if (host === "gmail.googleapis.com") return "gmail";
      if (path.indexOf("/calendar/") === 0) return "google_calendar";
      if (path.indexOf("/drive/") === 0 || path.indexOf("/upload/drive/") === 0) return "google_drive";
      return "google_workspace";
    }
    if (provider === "microsoft") {
      if (path.indexOf("/chats/") >= 0 || path.indexOf("/teams/") >= 0 || path.indexOf("/joinedTeams") >= 0) {
        return "teams";
      }
      if (path.indexOf("/messages") >= 0 || path.indexOf("/mailFolders") >= 0 || path.indexOf("/sendMail") >= 0) {
        return "outlook_mail";
      }
      if (path.indexOf("/events") >= 0 || path.indexOf("/calendar") >= 0) return "outlook_calendar";
      return "microsoft";
    }
    return provider;
  }

  function providerName(provider) {
    const name = PROVIDER_NAMES.get(provider);
    return name === undefined ? String(provider) : name;
  }

  function serviceName(service) {
    const entry = SERVICES.get(service);
    return entry === undefined ? providerName(service) : entry.name;
  }

  // The kinds of the text the caller (the operator domain) declared. The definition chooses its
  // wording by the kind.
  const CONTEXT_KINDS = new Map([
    ["connect:naver_mail", "connect"], ["connect:installation", "repositories"],
    ["link:spend_watch", "payment_check"], ["browser:link_card", "checkout_card"],
    ["browser:fill", "web_fill"], ["context:today_calendar", "today_calendar"],
    ["profile:connected_profiles", "profiles"], ["profile:x_bio", "x_bio"],
    ["connect", "connect"], ["connect:identity", "identity"], ["connect:rejected", "undo_connect"],
    ["refresh", "signed_in"], ["refresh:auth_failure", "signed_in"], ["refresh:scheduled", "signed_in"],
    ["disconnect", "disconnect"], ["account:delete", "account_delete"],
    ["operator:connection_smoke", "smoke"],
    ["browser:scrub_rebuild", "web_fill"], ["tool:naver-mail-setup", "connect"],
  ]);

  /** The kind of a declared text: the value of the table; a text that begins with vault:, phone:
   *  or shell: has none (the row of such a use says what was done by its own kind: a value shown
   *  in the vault, a value pressed on the keypad of a call, a value handed to a command); cli:* is
   *  task; everything else is memo (the definition shows the text as it is). An absent text has no
   *  kind. */
  function contextKind(context) {
    if (typeof context !== "string" || context === "") return "";
    const kind = CONTEXT_KINDS.get(context);
    if (kind !== undefined) return kind;
    if (context.indexOf("vault:") === 0 || context.indexOf("phone:") === 0 || context.indexOf("shell:") === 0) return "";
    return context.indexOf("cli:") === 0 ? "task" : "memo";
  }

  // The GitHub memos of read requests: a GraphQL read is a POST, so without the memo it would show
  // as a change.
  function readMemo(context) {
    if (typeof context !== "string") return false;
    return context.indexOf("git fetch ") === 0 || context.indexOf("gh GET ") === 0 ||
      context.indexOf("gh HEAD ") === 0 || context.indexOf("gh graphql read ") === 0;
  }

  function endsWith(value, tail) {
    return value.length >= tail.length && value.slice(value.length - tail.length) === tail;
  }

  /** The action of one provider request: read (GET or a read memo), send_mail (a mail sending path),
   *  send_message (a Slack message, a Teams chat or channel message), payment (a Link payment
   *  request), delete (DELETE), and change for everything else. */
  function requestAction(method, host, path, context) {
    if (endsWith(path, "/send") || endsWith(path, "/sendMail")) return "send_mail";
    if (path === "/api/chat.postMessage") return "send_message";
    if (method === "POST" && endsWith(path, "/messages") &&
        (path.indexOf("/chats/") >= 0 || path.indexOf("/channels/") >= 0)) {
      return "send_message";
    }
    if (host === "api.link.com" && method === "POST" && path.indexOf("/spend_requests") === 0) return "payment";
    if (method === "GET" || readMemo(context)) return "read";
    if (method === "DELETE") return "delete";
    return "change";
  }

  let timeFormats = null;

  /** A time in the language and the time zone of the device: date (medium), time (short), seconds
   *  (the time with seconds), stamp (the date and the time). */
  function formatTime(ms, style) {
    if (timeFormats === null) {
      timeFormats = {
        date: new Intl.DateTimeFormat(undefined, { dateStyle: "medium" }),
        time: new Intl.DateTimeFormat(undefined, { timeStyle: "short" }),
        seconds: new Intl.DateTimeFormat(undefined, { timeStyle: "medium" }),
        stamp: new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" }),
      };
    }
    return timeFormats[style].format(new Date(ms));
  }

  /** The host of an origin (https://host or https://host:port) as its event wrote it: what stands
   *  between the scheme and the port. A port is a colon with 1 to 5 digits at the end, behind a
   *  text without a colon or behind an address in brackets, which keeps its brackets. Where no such
   *  port ends the text, all of it is shown. The origin is a text the caller of the node stated, so
   *  the host is shown as it is, whatever characters it holds (a host is not asked for the grammar
   *  of a host name), without line breaks and control characters and within DECLARED_CONTEXT_CHARS. */
  function originHost(origin) {
    const value = typeof origin === "string" ? origin : "";
    const start = value.indexOf("://");
    let rest = start < 0 ? value : value.slice(start + 3);
    const end = rest.search(/[\/?#]/);
    if (end >= 0) rest = rest.slice(0, end);
    const ported = /^(\[[^\]]*\]|[^:]+):[0-9]{1,5}$/.exec(rest);
    return declaredText(ported === null ? rest : ported[1], DECLARED_CONTEXT_CHARS);
  }

  /** The phone number of an origin that is the phone number of a call ("tel:+" and digits), without
   *  "tel:", or null for every other origin. The origin is a text the caller of the node stated. */
  function originPhone(origin) {
    return typeof origin === "string" && /^tel:\+[0-9]{1,15}$/.test(origin) ? origin.slice(4) : null;
  }

  function textOf(value) {
    return typeof value === "string" ? value : "";
  }

  /** The kind of row of a kind of event, for the rows made from a name alone. */
  const ROW_KINDS = new Map([
    ["provider_request", "request"], ["mail_request", "request"], ["token_exchange", "connected"],
    ["token_revoke", "disconnected"], ["token_refresh", "signed_in"], ["token_merge", "signed_in"],
    ["secret_release", "filled"], ["totp_code", "code"],
    ["secret_store", "secret_saved"], ["one_time_deposit", "one_time_kept"],
    ["one_time_discard", "one_time_discarded"],
  ]);

  // The beginning of the kind of an event that says that an event of the kind behind it, of the
  // record its `of` names, did not take place. A node writes such a record when a call ends without
  // using the credential after the record of the use was stored: the setting it read at the same
  // time had ended the delegation.
  const UNUSED_PREFIX = "no_";

  function isUnusedKind(kind) {
    return typeof kind === "string" && kind.length > UNUSED_PREFIX.length && kind.indexOf(UNUSED_PREFIX) === 0;
  }

  /** Notes the records the events of an opened record say were not used: place.unused gets the tail
   *  each such event names. The record that says so is listed in front of the record it names. */
  function noteUnused(place, events) {
    if (events === null) return;
    for (const event of events) {
      if (isUnusedKind(event.t) && typeof event.of === "string") place.unused.add(event.of);
    }
  }

  /** An item: what one row shows before the rows of a page are grouped. method and target describe
   *  the one request of a request item; merge names the items that are one row (the discards of one
   *  value several nodes wrote). */
  function newItem(id, timeMs, kind) {
    return {
      id: id, time_ms: timeMs, kind: kind, action: "", provider: "", service: "", context: "", name: "",
      field: "", detail: "", count: 1, opened: true, definitions: "", method: "", target: "", request: false,
      merge: "",
    };
  }

  /** The item of one event of an opened record. Every value but context (and the origin of a vault
   *  use) is one the node established itself; context is what the caller declared, and the
   *  definition draws it apart from the title. An event of a kind this program does not know shows
   *  its kind and its time only. */
  function eventItem(id, timeMs, event) {
    const kind = event.t;
    const provider = textOf(event.provider);
    const item = newItem(id, timeMs, "other");
    item.context = declaredText(event.context, DECLARED_CONTEXT_CHARS);
    item.definitions = isHex(event.definitions_sha256, 64) ? event.definitions_sha256 : "";
    item.provider = provider;
    item.service = provider;
    if (kind === "setting") {
      item.kind = event.state === "on" ? "access_on" : "access_off";
      item.detail = event.state === "on" && isPeriod(event.days) ? String(event.days) : "";
    } else if (kind === "provider_request") {
      const method = textOf(event.method);
      const host = textOf(event.host);
      const path = textOf(event.path);
      item.kind = "request";
      item.service = serviceOf(provider, host, path);
      item.action = requestAction(method, host, path, event.context);
      item.method = method;
      item.target = host + path;
      item.request = true;
    } else if (kind === "mail_request") {
      item.kind = "request";
      item.action = event.action === "submit" ? "send_mail" : event.action === "verify" ? "verify" : "read";
      item.method = textOf(event.action);
      item.target = textOf(event.host);
      item.request = true;
    } else if (kind === "token_exchange") {
      item.kind = "connected";
    } else if (kind === "token_revoke") {
      item.kind = "disconnected";
    } else if (kind === "token_refresh" || kind === "token_merge") {
      item.kind = "signed_in";
    } else if (kind === "secret_release") {
      // A value that was handed out for the keypad of a call names the number of the call, and one
      // that was handed to a command of the user's shell names no place.
      const phone = originPhone(event.origin);
      const shell = event.origin === "shell";
      item.kind = shell ? "handed" : phone === null ? "filled" : "pressed";
      item.name = textOf(event.name);
      item.field = textOf(event.field);
      item.detail = shell ? "" : phone === null ? originHost(event.origin) : phone;
    } else if (kind === "totp_code") {
      item.kind = "code";
      item.detail = originHost(event.origin);
    } else if (kind === "secret_store") {
      item.kind = "secret_saved";
      item.name = textOf(event.name);
      item.field = textOf(event.kind);
    } else if (kind === "one_time_deposit") {
      item.kind = "one_time_kept";
      item.name = textOf(event.name);
      item.merge = typeof event.one_time_id === "string" && event.one_time_id !== "" ? "deposit:" + event.one_time_id : "";
    } else if (kind === "one_time_discard") {
      item.kind = "one_time_discarded";
      item.name = textOf(event.name);
      item.merge = typeof event.one_time_id === "string" && event.one_time_id !== "" ? "discard:" + event.one_time_id : "";
    } else {
      item.detail = declaredText(kind, DECLARED_TEXT_CHARS);
    }
    return item;
  }

  /** The items of one event record. events is the content opened, or null: then the items are made
   *  from the values of the name (the time, and for every kind of event its kind and its count),
   *  with no provider and nothing after it. */
  function eventRows(record, events) {
    const base = record.rtime + "." + record.body_hash.slice(0, 8) + ".";
    // An event that says that another event did not take place is no row.
    if (events === null) {
      return record.kinds.filter(function (entry) { return !isUnusedKind(entry.kind); }).map(function (entry) {
        const known = ROW_KINDS.get(entry.kind);
        const item = newItem(base + entry.kind, record.time_ms, known === undefined ? "other" : known);
        item.count = entry.count;
        item.opened = false;
        if (known === undefined) item.detail = entry.kind;
        return item;
      });
    }
    const items = [];
    events.forEach(function (event, index) {
      if (isUnusedKind(event.t)) return;
      const time = Number.isSafeInteger(event.time_ms) && event.time_ms > 0 ? event.time_ms : record.time_ms;
      items.push(eventItem(base + String(index), time, event));
    });
    return items;
  }

  /** The items of the setting records of a key, latest first: the records that state the same gen,
   *  state and days are one item at the earliest of their times. Several nodes store the record of
   *  one operation each, and a node that handles a renewal stores the same on anew every seven days;
   *  so one setting is one row for as long as it lasts. */
  function settingRows(records) {
    const groups = new Map();
    for (const record of records) {
      const name = String(record.gen) + "." + record.state + "." + String(record.days);
      const first = groups.get(name);
      if (first === undefined || record.time_ms < first.time_ms) groups.set(name, record);
    }
    const items = [];
    groups.forEach(function (record) {
      const item = newItem(record.tail, record.time_ms, record.state === "on" ? "access_on" : "access_off");
      item.detail = record.state === "on" ? String(record.days) : "";
      items.push(item);
    });
    items.sort(function (a, b) { return b.time_ms - a.time_ms; });
    return items;
  }

  /** Makes one item of the items that name the same merge, at the earliest of their times: the
   *  nodes of an account each record the deposit and the discard of a one-time value, and the user
   *  deposited it once and it was discarded once. */
  function mergeDiscards(items) {
    const merged = new Map();
    const out = [];
    for (const item of items) {
      if (item.merge === "") {
        out.push(item);
        continue;
      }
      const first = merged.get(item.merge);
      if (first === undefined) {
        merged.set(item.merge, item);
        out.push(item);
      } else if (item.time_ms < first.time_ms) {
        first.time_ms = item.time_ms;
      }
    }
    out.sort(function (a, b) { return b.time_ms - a.time_ms; });
    return out;
  }

  /** One request of a row. */
  function requestOf(item) {
    return {
      id: item.id, method: item.method, target: item.target, target_short: item.target, time_ms: item.time_ms,
      time_text: formatTime(item.time_ms, "seconds"),
    };
  }

  /** The short form of the requests of a row that share the host of the first request but have
   *  another path: an ellipsis, a slash and the last two segments of the path. */
  function shortenTargets(requests) {
    if (requests.length < 2) return;
    const first = requests[0].target;
    const slash = first.indexOf("/");
    const host = slash < 0 ? first : first.slice(0, slash);
    for (let at = 1; at < requests.length; at += 1) {
      const target = requests[at].target;
      if (target === first || target.indexOf(host + "/") !== 0) continue;
      const segments = target.slice(host.length + 1).split("/").filter(function (part) { return part !== ""; });
      if (segments.length < 2) continue;
      requests[at].target_short = String.fromCharCode(0x2026) + "/" + segments.slice(-2).join("/");
    }
  }

  /** The day key of yesterday: the date 23 hours before now when it differs from today, otherwise
   *  the date 25 hours before now (a day of a daylight saving change has 23 or 25 hours). */
  function yesterdayKey(now, today) {
    const near = formatTime(now - 23 * 3600000, "date");
    return near === today ? formatTime(now - 25 * 3600000, "date") : near;
  }

  /** Turns items (latest first) into rows. Request items of opened records that follow one another
   *  and share the day, the provider, the service, the action, the declared text and the
   *  definitions are one row: count is their number and requests are their requests, earliest
   *  first. Every other item is a row of its own. nowMs is the time of the node at the read; today
   *  and yesterday are judged by it and not by the clock of the device. */
  function groupRows(items, nowMs) {
    const today = formatTime(nowMs, "date");
    const yesterday = yesterdayKey(nowMs, today);
    const rows = [];
    for (const item of items) {
      const last = rows.length === 0 ? null : rows[rows.length - 1];
      const dayKey = formatTime(item.time_ms, "date");
      if (last !== null && item.kind === "request" && last.kind === "request" && item.opened && last.opened &&
          last.day_key === dayKey && last.provider === item.provider && last.service === item.service &&
          last.action === item.action && last.context === item.context && last.definitions === item.definitions) {
        last.count += 1;
        last.requests.unshift(requestOf(item));
        continue;
      }
      const service = SERVICES.get(item.service);
      const drawn = item.kind === "request" && service !== undefined;
      rows.push({
        id: item.id, time_ms: item.time_ms, time_text: formatTime(item.time_ms, "time"),
        day_key: dayKey, day_offset: dayKey === today ? 0 : dayKey === yesterday ? 1 : 2,
        kind: item.kind, action: item.action,
        provider: item.provider, provider_name: item.provider === "" ? "" : providerName(item.provider),
        service: item.service, service_name: item.service === "" ? "" : serviceName(item.service),
        icon_image: drawn ? "definition_image/" + service.image : "", icon_glyph: drawn && service.glyph,
        context: item.context, context_kind: contextKind(item.context),
        name: item.name, field: item.field, detail: item.detail, count: item.count,
        requests: item.request ? [requestOf(item)] : [],
        opened: item.opened, definitions: item.definitions,
      });
    }
    for (const row of rows) shortenTargets(row.requests);
    return rows;
  }

  /** Splits rows (latest first) into days {key, offset, rows}. */
  function rowDays(rows) {
    const days = [];
    for (const row of rows) {
      const last = days.length === 0 ? null : days[days.length - 1];
      if (last !== null && last.key === row.day_key) last.rows.push(row);
      else days.push({ key: row.day_key, offset: row.day_offset, rows: [row] });
    }
    return days;
  }
  // ---- connections.js ----
  // The connections: an OAuth connection a node starts, the repositories of github, the write
  // switches of a connection, and the mail app password.

  /** Reads the query of an address as a table from name to value. */
  function parseQuery(url) {
    const out = Object.create(null);
    const start = url.indexOf("?");
    if (start < 0) return out;
    const end = url.indexOf("#", start);
    const query = url.slice(start + 1, end < 0 ? url.length : end);
    const component = function (value) {
      try {
        return decodeURIComponent(value.replace(/\+/g, " "));
      } catch (error) {
        return value;
      }
    };
    for (const pair of query.split("&")) {
      if (pair === "") continue;
      const at = pair.indexOf("=");
      out[component(at < 0 ? pair : pair.slice(0, at))] = at < 0 ? "" : component(pair.slice(at + 1));
    }
    return out;
  }

  /** The address the authorization of a begun connection opens: the one a verified node signed, when
   *  the statement is of type oauth_begin, names that node, names the whole account signing public
   *  key of the key the account uses, and ends later than it was made. null otherwise. Without the
   *  check of the key the operator domain could have the authorization begun for a key it knows and
   *  open the record of the token issued. */
  function signedAuthorization(begin, key) {
    try {
      const node = verifyNode(begin.node);
      const statement = openSigned(begin.statement, node.sign_pk, "pickle.secure.v4.statement\n");
      const signPk = statement === null ? null : b64uOfLength(statement.sign_pk, 32);
      if (statement === null || statement.type !== "oauth_begin" || statement.node !== node.node ||
          signPk === null || !equal(signPk, bytesOf(key.signPk)) ||
          !Number.isSafeInteger(statement.expires_ms) || !Number.isSafeInteger(statement.time_ms) ||
          !(statement.expires_ms > statement.time_ms) || typeof statement.authorization_url !== "string" ||
          statement.authorization_url.indexOf("https://") !== 0) {
        return null;
      }
      return statement.authorization_url;
    } catch (error) {
      return null;
    }
  }

  /** Where the backend sends the authentication window back. An app build without
   *  webAuthCapability takes an address of the host oauth only; an app build with it takes the
   *  address the program reads the outcome from. The backend is told which, in every request that
   *  ends in the authentication window. */
  function returnPlace(body) {
    body["return"] = has("webAuthCapability") ? "secure" : "oauth";
    return body;
  }

  /** Makes an OAuth connection. The provider issues the token to the node; what the program does is
   *  to check that the authorization the node began is bound to the key the account uses, and then
   *  to open the signed address in the authentication window. */
  async function connect(args, turn) {
    const target = textOf(args.target).trim();
    if (target === "") throw fail("invalid_input", "target");
    const judged = await presentKey(turn);
    const key = judged.key;
    await ensureOn(key, turn);
    const request = { target: target };
    if (typeof args.login_hint === "string") request.login_hint = args.login_hint;
    if (typeof args.new_account === "boolean") request.new_account = args.new_account;
    if (typeof args.request_id === "string") request.request_id = args.request_id;
    returnPlace(request);
    const begin = await withGrant(key, function () {
      return api("POST", "/api/secure/v4/connections/begin", request, null, null, turn);
    }, turn);
    const address = signedAuthorization(begin, key);
    const state = begin.state;
    if (address === null || typeof state !== "string" || state === "") throw fail("unverified_authorization", "begin");
    const returned = await turn.user(native.webAuth({
      url: address, callbackScheme: "pickle", ephemeral: begin.ephemeral_session === true,
    }));
    // An address with another state is not the result of this authorization.
    let query = typeof returned === "string" ? parseQuery(returned) : null;
    if (query !== null && query.state !== state) query = null;
    if (query === null) {
      // The window was closed without an address: the authorization may have ended all the same.
      const read = await settled(api("GET", "/api/secure/v4/connections/completion", null, { state: state }, null, turn));
      const completion = read.ok ? read.value.completion : null;
      if (!isObject(completion) || completion.status !== "connected") throw fail("cancelled", "web session closed");
      return { connection_id: textOf(completion.connection_id), provider: textOf(completion.provider) };
    }
    if (query.status !== "connected") {
      throw fail(query.error === "access_denied" ? "cancelled" : "connect_failed", "authorization");
    }
    return { connection_id: textOf(query.connection_id), provider: textOf(query.provider) };
  }

  /** Whether an address is one of github.com over https. */
  function githubAddress(url) {
    return /^https:\/\/github\.com(\/|\?|#|$)/.test(url);
  }

  /** Opens the page of github on which the user chooses the repositories of a connection. The
   *  address comes from the backend and is opened only when it is one of github.com over https. A
   *  window the user closed changes nothing: the result is an empty object. */
  async function manageRepositories(args, turn) {
    const provider = textOf(args.provider).trim();
    if (provider === "") throw fail("invalid_input", "provider");
    const minted = await api("POST", "/api/integrations/" + encodeURIComponent(provider) + "/installation-url",
      returnPlace({}), null, null, turn);
    if (typeof minted.url !== "string" || !githubAddress(minted.url)) throw fail("connect_failed", "installation address");
    const returned = await turn.user(native.webAuth({ url: minted.url, callbackScheme: "pickle", ephemeral: false }));
    if (typeof returned !== "string") return {};
    if (parseQuery(returned).status !== "connected") throw fail("connect_failed", "installation return");
    return { provider: provider };
  }

  /** Turns a kind of write of a connection on or off. Nothing of a credential or a key is handled
   *  on the device: the program sends the request because no action of the ordinary screens does. */
  async function setConnectionWrites(args, turn) {
    const provider = textOf(args.provider).trim();
    const connectionId = textOf(args.connection_id).trim();
    const kind = textOf(args.kind).trim();
    if (provider === "" || connectionId === "" || kind === "") throw fail("invalid_input", "writes");
    const enabled = args.enabled === true;
    await api("PUT", "/api/integrations/" + encodeURIComponent(provider) + "/" + encodeURIComponent(connectionId) +
      "/writes", { kind: kind, enabled: enabled }, null, null, turn);
    return { provider: provider, connection_id: connectionId, kind: kind, enabled: enabled };
  }

  /** The account name of a mail connection as the user entered it: the NAVER ID, with or without
   *  @naver.com behind it, in any case and with spaces around it. Returns the name without the
   *  domain in lower case, or null for any other text: an address of another mail service is no
   *  account of this one. A node reads the name of a record by the same rule. */
  function mailAccountName(entered) {
    const lower = textOf(entered).trim().toLowerCase();
    const name = lower.endsWith("@naver.com") ? lower.slice(0, lower.length - "@naver.com".length) : lower;
    return /^[a-z0-9_.-]{1,64}$/.test(name) ? name : null;
  }

  /** Whether a text can be a mail app password of a record: 8 to 256 bytes of UTF-8 without a
   *  control character. A node reads the password of a record by the same rule. */
  function isMailAppPassword(password) {
    const bytes = utf8(password).length;
    return bytes >= 8 && bytes <= 256 && !/[\u0000-\u001f\u007f-\u009f]/.test(password);
  }

  /** Encrypts a mail app password the user entered on the device and has the backend connect the
   *  mail service with it. The record is of kind app_password and provider naver_mail; the backend
   *  has a node try the login and answers authentication_failed when the mail service refused it.
   *  The plaintext goes into the record only: the account as the user entered it, without spaces
   *  around it and in lower case, and the password. An account that is no NAVER ID and a password
   *  of another form than a node takes are invalid_input here: no record is made of them, and the
   *  screen tells the user to check what was entered. */
  async function saveAppPassword(judged, entered, turn) {
    const username = textOf(entered.username).trim().toLowerCase();
    const password = textOf(entered.password);
    if (mailAccountName(username) === null || !isMailAppPassword(password)) throw fail("invalid_input", "mail connection");
    const record = sealRecord(judged.key, judged.userId, "app_password", "naver_mail",
      jsonBytes({ username: username, password: password }));
    const body = { record: record, request_id: textOf(entered.request_id) };
    const saved = await withGrant(judged.key, function () {
      return api("PUT", "/api/secure/v4/connections/naver_mail/app-password", body, null, null, turn);
    }, turn);
    return { provider: "naver_mail", connection_id: textOf(saved.connection_id), identity: textOf(saved.identity) };
  }

  /** Registers the request that leaves the setting up of the mail to the character agent. The value
   *  the agent obtains does not pass the device: the operator domain hands it to a node, which
   *  encrypts it only with a delegation; so a user whose delegation is off learns it here. */
  async function beginAppPasswordSetup(args, turn) {
    let identity = textOf(args.identity).trim().toLowerCase();
    if (identity !== "" && identity.indexOf("@") < 0) identity += "@naver.com";
    if (identity !== "" && !/^[a-z0-9_.-]{1,64}@naver\.com$/.test(identity)) throw fail("invalid_input", "identity");
    const judged = await presentKey(turn);
    await ensureOn(judged.key, turn);
    const body = { identity: identity, request_id: textOf(args.request_id) };
    const saved = await withGrant(judged.key, function () {
      return api("POST", "/api/secure/v4/connections/naver_mail/setup", body, null, null, turn);
    }, turn);
    return { setup_id: textOf(saved.setup_id) };
  }

  /** Cancels the request that leaves the setting up of the mail to the character agent. */
  async function cancelAppPasswordSetup(turn) {
    await api("DELETE", "/api/secure/v4/connections/naver_mail/setup", null, null, null, turn);
    return {};
  }
  // ---- transfer.js ----
  // The transfer of a master key between two devices of one account. The device without the key the
  // account uses (the requesting device) receives it from a device that holds it (the approving
  // device). The user enters the 6-digit code the approving device shows into the requesting
  // device; the two devices agree on a session key with CPace (a PAKE over X25519: the generator is
  // the hash of the account, the request and the code, mapped with Elligator 2), and the approving
  // device seals the master key with that key. The requesting device also offers a one-time
  // ML-KEM-768 encapsulation key (ek) with its request, and an approving device that reads one
  // answers with an encapsulation to it (kem_ct) in its approval: the session key is then made from
  // the X25519 shared secret and the ML-KEM-768 shared secret together. A transfer in which either
  // value is missing (the other device runs a program that knows neither) agrees on the session key
  // with CPace alone. The backend carries the public messages (ya, yb, ek, kem_ct), the confirmation
  // tags (ta, tb) and the ciphertext; the code, the PAKE secrets, the ML-KEM-768 secrets, the
  // session key and the master key exist on the two devices only. The secrets of a transfer in
  // progress live in the variable transferRun of the runtime only.

  const TRANSFER_PATH = "/api/secure/v4/transfers";
  // How long the entry of the code waits inside itself for the sealed master key.
  const TRANSFER_INLINE_WAIT_MS = 60000;
  const TRANSFER_CODE_MODULUS = 1000000;
  // The phases that end a transfer: done, failed (a confirmation tag or the envelope did not fit),
  // expired, cancelled (by the requesting device), declined (by the approving device), taken
  // (another device approved first).
  const TRANSFER_TERMINAL = ["done", "failed", "expired", "cancelled", "declined", "taken"];
  // The field of X25519 (2^255 - 19), the Montgomery coefficient A, and the non-square Z of
  // Elligator 2 (RFC 9380 8.5).
  const FIELD_P = (1n << 255n) - 19n;
  const CURVE_A = 486662n;
  const ELLIGATOR_Z = 2n;
  // The sealing nonce: a session key seals exactly once.
  const TRANSFER_NONCE = b64u(new Uint8Array(12));

  let transferRun = null;
  let transferLoopActive = false;

  function fieldMod(x) {
    const r = x % FIELD_P;
    return r < 0n ? r + FIELD_P : r;
  }

  function fieldPow(base, exponent) {
    let result = 1n;
    let b = fieldMod(base);
    let e = exponent;
    while (e > 0n) {
      if (e & 1n) result = (result * b) % FIELD_P;
      b = (b * b) % FIELD_P;
      e >>= 1n;
    }
    return result;
  }

  function fieldIsSquare(x) {
    const v = fieldMod(x);
    return v === 0n || fieldPow(v, (FIELD_P - 1n) / 2n) === 1n;
  }

  /** The u coordinate of Elligator 2 (RFC 9380 F.3) for curve25519 (A = 486662, B = 1, Z = 2). */
  function elligator2(u) {
    let tv1 = fieldMod(ELLIGATOR_Z * u * u);
    if (tv1 === FIELD_P - 1n) tv1 = 0n;
    const x1 = fieldMod(-CURVE_A * fieldPow(tv1 + 1n, FIELD_P - 2n));
    const gx1 = fieldMod(((x1 + CURVE_A) * x1 + 1n) * x1);
    const x2 = fieldMod(-x1 - CURVE_A);
    return fieldIsSquare(gx1) ? x1 : x2;
  }

  function fieldFromBytes(bytes) {
    let v = 0n;
    for (let i = 0; i < bytes.length; i += 1) v = (v << 8n) | BigInt(bytes[i]);
    return fieldMod(v);
  }

  /** A field element as an X25519 u coordinate (32 bytes, little-endian). */
  function fieldToBytes(x) {
    const out = new Uint8Array(32);
    let v = x;
    for (let i = 0; i < 32; i += 1) {
      out[i] = Number(v & 255n);
      v >>= 8n;
    }
    return out;
  }

  /** The PAKE generator (an X25519 public key): the SHA-512 of the account, the request and the
   *  code, reduced to a field element and mapped with Elligator 2. */
  function transferGenerator(run, code) {
    const seed = utf8("pickle.secure.v1.transfer.pake\n" + run.userId + "\n" + run.requestId + "\n" + code);
    return b64u(fieldToBytes(elligator2(fieldFromBytes(bytesOf(native.sha512(b64u(seed)))))));
  }

  function transferTranscript(run, ya, yb) {
    return concat(utf8(run.userId), utf8(run.requestId), bytesOf(ya), bytesOf(yb));
  }

  /** The session key: from the X25519 shared secret, with the account, the request, ya and yb
   *  bound into the info. On a device whose env is not prod the info ends with the byte 0A and the
   *  name of the env, so a master key sealed between two devices of different envs does not open.
   *  In a transfer with an ML-KEM-768 shared secret (run.kem) the input is the X25519 shared secret
   *  followed by that secret, and the info has a label of its own and binds the SHA-256 of ek and
   *  the SHA-256 of kem_ct behind yb. */
  function transferSessionKey(shared, run, ya, yb) {
    const env = deviceEnv();
    const transcript = transferTranscript(run, ya, yb);
    const suffix = env === "prod" ? new Uint8Array(0) : concat(new Uint8Array([0x0a]), utf8(env));
    if (run.kem === null) {
      const info = concat(utf8("pickle.secure.v1.transfer.session"), transcript, suffix);
      return native.hkdf("sha256", shared, null, b64u(info), 32);
    }
    const input = concat(bytesOf(shared), run.kem.secret);
    const info = concat(utf8("pickle.secure.v1.transfer.session-hybrid"), transcript, run.kem.bound, suffix);
    const sessionKey = native.hkdf("sha256", b64u(input), null, b64u(info), 32);
    wipe(input);
    return sessionKey;
  }

  /** The one-time ML-KEM-768 key pair of a requesting device {ek, dk}, from 64 new random bytes. */
  function transferKemPair() {
    const seeds = bytesOf(native.randomBytes(64));
    const pair = mlkemKeyPair(seeds.subarray(0, 32), seeds.subarray(32, 64));
    wipe(seeds);
    return pair;
  }

  /** The ML-KEM-768 encapsulation key a request offers, or null: the base64url of 1,184 bytes that
   *  pass the check of an encapsulation key (FIPS 203, 7.2). A request without one, or with any
   *  other value, is answered as the request of a device that offers none. */
  function transferOfferedKey(carried) {
    const ek = b64uOfLength(carried, MLKEM_EK_BYTES);
    return ek !== null && mlkemKeyChecked(ek) ? ek : null;
  }

  /** The ML-KEM-768 part of a session key {secret, bound}: the shared secret, and the SHA-256 of ek
   *  followed by the SHA-256 of kem_ct, which the info of the session key binds. */
  function transferKem(secret, ek, ciphertext) {
    return { secret: secret, bound: concat(sha256(ek), sha256(ciphertext)) };
  }

  /** Drops the ML-KEM-768 secrets of a transfer: the one-time decapsulation key of a requesting
   *  device and the shared secret. */
  function transferForgetKem(run) {
    if (run.kemKey !== null) wipe(run.kemKey);
    if (run.kem !== null) wipe(run.kem.secret);
    run.kemKey = null;
    run.kem = null;
  }

  /** The requesting device: reads kem_ct of an approval. With the base64url of 1,088 bytes, the
   *  ML-KEM-768 shared secret of the transfer is its decapsulation with the one-time key. Without
   *  one (the approving device runs a program that makes none) the session key is the one of CPace
   *  alone. The one-time key is dropped either way. Returns false for any other value. */
  function transferReadKem(run, carried) {
    if (carried === undefined || carried === null) {
      transferForgetKem(run);
      return true;
    }
    const ciphertext = b64uOfLength(carried, MLKEM_CT_BYTES);
    if (ciphertext === null) return false;
    const secret = mlkemDecapsulate(run.kemKey, ciphertext);
    transferForgetKem(run);
    run.kem = transferKem(secret, run.ek, ciphertext);
    return true;
  }

  function transferTag(sessionKey, side) {
    return native.hmac("sha256", sessionKey, b64u(utf8("pickle.secure.v1.transfer.confirm." + side)));
  }

  function transferEnvelope(sessionKey, run, ya, yb) {
    return {
      alg: "chacha20poly1305",
      key: native.hkdf("sha256", sessionKey, null, b64u(utf8("pickle.secure.v1.transfer.envelope")), 32),
      nonce: TRANSFER_NONCE,
      aad: b64u(transferTranscript(run, ya, yb)),
    };
  }

  /** The 6-digit code, drawn without bias from 4 random bytes. */
  function transferCode() {
    for (;;) {
      const bytes = bytesOf(native.randomBytes(4));
      const value = bytes[0] * 16777216 + bytes[1] * 65536 + bytes[2] * 256 + bytes[3];
      if (value < 4294000000) {
        const digits = String(value % TRANSFER_CODE_MODULUS);
        return "000000".slice(digits.length) + digits;
      }
    }
  }

  /** What this device says of itself in a transfer: the platform, the model and the app version of
   *  deviceInfo, each at most 64 characters. A value the app build does not give is the empty text. */
  function transferDevice() {
    const device = native.deviceInfo();
    const field = function (name) { return declaredText(device[name], DECLARED_TEXT_CHARS); };
    return { platform: field("platform"), model: field("model"), app_version: field("app_version") };
  }

  /** What the operator domain says of a device in a transfer, as a screen may show it. */
  function declaredDevice(value) {
    const field = function (name) { return declaredText(member(value, name), DECLARED_TEXT_CHARS); };
    return { platform: field("platform"), model: field("model"), app_version: field("app_version") };
  }

  function transferTerminal(phase) {
    return TRANSFER_TERMINAL.indexOf(phase) >= 0;
  }

  function transferActive() {
    return transferRun !== null && !transferTerminal(transferRun.phase);
  }

  /** The transfer of this runtime without its secrets, or null. */
  function transferView() {
    if (transferRun === null) return null;
    return {
      role: transferRun.role, phase: transferRun.phase, request_id: transferRun.requestId,
      device: transferRun.device, approver: transferRun.approver, expires_ms: transferRun.expiresMs,
      failure: transferRun.failure,
    };
  }

  /** The code the approving device shows, while it shows it; otherwise null. */
  function transferShownCode() {
    return transferRun !== null && transferRun.role === "approving" && transferRun.phase === "approved"
      ? transferRun.code : null;
  }

  /** Shows the transfer as it stands now: on its protected screen, and on an app build without
   *  protected screens as the values its own transfer screen reads. */
  function showTransfer() {
    if (has("screenOpen")) transferScreenShow();
    else compatPublishTransfer();
  }

  /** A transfer of this runtime. ek is the ML-KEM-768 encapsulation key of the request (on an
   *  approving device null when the request offers none), kemKey the one-time decapsulation key of a
   *  requesting device until it read the approval, and kem the ML-KEM-768 part of the session key
   *  (transferKem), null in a transfer whose session key is the one of CPace alone. */
  function newTransferRun(role, judged, request, device, approver, ek, kemKey) {
    return {
      role: role, userId: judged.userId, keyId: judged.keyId, requestId: String(request.request_id),
      phase: role === "requesting" ? "requested" : "pending_approval", device: device, approver: approver,
      expiresMs: Number(request.expires_ms), failure: null, yb: null, ya: null, scalar: null, sessionKey: null,
      code: null, ek: ek, kemKey: kemKey, kem: null,
    };
  }

  /** Whether a value the backend gave is a transfer the program can take up. */
  function isTransfer(value) {
    return isObject(value) && typeof value.request_id === "string" && /^[A-Za-z0-9_-]{22}$/.test(value.request_id) &&
      Number.isFinite(Number(value.expires_ms));
  }

  /** Drops the transfer of this runtime from memory. */
  function forgetTransfer() {
    if (transferRun !== null) transferForgetKem(transferRun);
    transferRun = null;
  }

  function resetTransfer() {
    forgetTransfer();
    showTransfer();
  }

  /** Ends the transfer in this runtime: keeps the phase and the cause, and drops the secrets (the
   *  PAKE scalar, the ML-KEM-768 secrets, the session key, the code). */
  function transferSettle(run, phase, failure) {
    if (transferRun !== run) return;
    run.phase = phase;
    run.failure = failure === undefined ? null : failure;
    run.scalar = null;
    run.sessionKey = null;
    run.code = null;
    transferForgetKem(run);
    showTransfer();
  }

  /** One step: reads the state of the transfer at the backend and does what the role of this device
   *  does next. A transfer that is gone (404) is an expiry, or the cleaning up of the other device. */
  async function transferStep() {
    const run = transferRun;
    if (run === null || transferTerminal(run.phase)) return;
    let remote = null;
    try {
      remote = (await api("GET", TRANSFER_PATH + "/" + run.requestId)).transfer;
    } catch (error) {
      if (failureCode(error) !== "not_found") throw error;
      remote = null;
    }
    if (transferRun !== run || transferTerminal(run.phase)) return;
    if (!isObject(remote)) {
      // A transfer that is gone after this device handed the sealed key over was received.
      transferSettle(run, run.role === "approving" && run.phase === "sealed" ? "done" : "expired");
      return;
    }
    const phase = remote.phase;
    if (phase === "failed" || phase === "cancelled" || phase === "declined") {
      transferSettle(run, phase, typeof remote.failure === "string" && remote.failure !== "" ? remote.failure : phase);
      return;
    }
    if (run.role === "requesting") {
      if (phase === "approved" && run.phase === "requested") {
        if (b64uOfLength(remote.yb, 32) === null || !transferReadKem(run, remote.kem_ct)) {
          transferSettle(run, "failed", "bad_message");
          return;
        }
        run.yb = remote.yb;
        run.approver = declaredDevice(remote.approver);
        run.phase = "code_entry";
        showTransfer();
      } else if (phase === "sealed" && run.phase === "replied") {
        await transferReceive(run, remote);
      }
    } else if (phase === "replied" && run.phase === "approved") {
      await transferSeal(run, remote);
    }
  }

  /** Reads the state of the transfer in progress every TRANSFER_POLL_MS until it ends. A read that
   *  ended with a failure of the transport, with its time limit or with a status of 500 or more is
   *  left to the next read; any other failure ends the transfer with it. */
  async function transferLoop() {
    if (transferLoopActive) return;
    transferLoopActive = true;
    try {
      while (transferActive()) {
        const run = transferRun;
        if (native.nowMs() > run.expiresMs) {
          transferSettle(run, "expired");
          break;
        }
        await native.sleep(TRANSFER_POLL_MS);
        try {
          await onLine("user", transferStep);
        } catch (error) {
          const code = failureCode(error);
          if (code === "transport" || code === "timeout" || (Number.isInteger(error.status) && error.status >= 500)) continue;
          transferSettle(run, "failed", code);
        }
      }
    } finally {
      transferLoopActive = false;
    }
  }

  /** The requesting device: asks for a transfer and waits for the approval. It holds only while the
   *  key the account uses is not on this device. The request offers the encapsulation key of a
   *  one-time ML-KEM-768 key pair made for it. */
  async function beginTransfer(turn) {
    if (transferActive()) return transferView();
    const judged = await judgeKey(turn);
    if (judged.keyState !== "waiting") throw fail("invalid_state", judged.keyState);
    const device = transferDevice();
    const pair = transferKemPair();
    let created = null;
    try {
      created = (await api("POST", TRANSFER_PATH, { device: device, ek: b64u(pair.ek) }, null, null, turn)).transfer;
      if (!isTransfer(created)) throw fail("unavailable", "transfer");
    } catch (error) {
      wipe(pair.dk);
      throw error;
    }
    transferRun = newTransferRun("requesting", judged, created, device, null, pair.ek, pair.dk);
    showTransfer();
    transferLoop().then(noop, noop);
    return transferView();
  }

  /** The requesting device: makes the PAKE message and the confirmation tag from the code the
   *  approving device shows, sends them, and waits a while for the sealed master key. */
  async function enterTransferCode(entered, turn) {
    const code = typeof entered === "string" ? entered.replace(/[^0-9]/g, "") : "";
    if (code.length !== 6) throw fail("invalid_input", "code");
    const run = transferRun;
    if (run === null || run.role !== "requesting" || run.phase !== "code_entry") {
      throw fail("invalid_state", run === null ? "none" : run.phase);
    }
    const scalar = native.randomBytes(32);
    const ya = native.x25519(scalar, transferGenerator(run, code));
    const sessionKey = transferSessionKey(native.x25519(scalar, run.yb), run, ya, run.yb);
    await api("PUT", TRANSFER_PATH + "/" + run.requestId + "/reply", { ya: ya, ta: transferTag(sessionKey, "request") },
      null, null, turn);
    if (transferRun !== run) return transferView();
    run.ya = ya;
    run.sessionKey = sessionKey;
    run.phase = "replied";
    transferForgetKem(run);
    showTransfer();
    // The sealed key of the approving device comes within seconds of the reply, so the entry waits
    // for it inside itself and the screen shows the result at once. The loop takes over after that.
    const until = native.nowMs() + Math.min(TRANSFER_INLINE_WAIT_MS, Math.max(0, turn.remaining() - 10000));
    while (transferRun === run && !transferTerminal(run.phase) && native.nowMs() < until) {
      await native.sleep(TRANSFER_POLL_MS);
      try {
        await transferStep();
      } catch (error) {
        const failed = failureCode(error);
        if (failed !== "transport" && failed !== "timeout" && !(Number.isInteger(error.status) && error.status >= 500)) {
          throw error;
        }
      }
    }
    if (transferRun === run && !transferTerminal(run.phase)) transferLoop().then(noop, noop);
    return transferView();
  }

  /** The requesting device: receives the sealed master key. The confirmation tag of the approving
   *  device is compared and the ciphertext opened; the item of the key is made only when the key_id
   *  computed from the key is the one registered on the account. Any other key is dropped and the
   *  transfer ends as failed. */
  async function transferReceive(run, remote) {
    const tb = b64uOfLength(remote.tb, 32);
    if (tb === null || !equal(bytesOf(transferTag(run.sessionKey, "approve")), tb)) {
      transferSettle(run, "failed", "bad_tag");
      return;
    }
    let masterKey = null;
    try {
      const envelope = transferEnvelope(run.sessionKey, run, run.ya, run.yb);
      masterKey = native.aeadOpen({
        alg: envelope.alg, key: envelope.key, nonce: envelope.nonce, aad: envelope.aad,
        ciphertext: String(remote.ciphertext),
      });
    } catch (error) {
      transferSettle(run, "failed", "bad_envelope");
      return;
    }
    if (b64uOfLength(masterKey, 32) === null) {
      transferSettle(run, "failed", "bad_envelope");
      return;
    }
    const key = deriveKeys(masterKey);
    const account = await api("GET", "/api/secure/v4/account");
    if (account.key_id !== key.keyId) {
      transferSettle(run, "failed", "key_mismatch");
      return;
    }
    if (deviceKey(key.keyId) === null) keyStoreAdd("k." + key.keyId, masterKey);
    forgetJudgedKey();
    await settled(api("POST", TRANSFER_PATH + "/" + run.requestId + "/ack", {}));
    transferSettle(run, "done");
    // The device does not know the setting of the delegation of the key: the renewal of wake reads
    // the list of the setting records first.
    await settled(judgeKey());
    wake();
  }

  /** The approving device: when the key the account uses is on this device and no transfer is in
   *  progress, takes up the oldest transfer another device of the account asked for. */
  async function readTransferRequests(judged) {
    if (judged.keyState !== "present" || transferActive()) return;
    const listed = await api("GET", TRANSFER_PATH);
    const asked = (Array.isArray(listed.transfers) ? listed.transfers : []).find(isTransfer);
    if (asked === undefined || transferActive()) return;
    if (transferRun !== null && transferRun.requestId === asked.request_id) return;
    transferRun = newTransferRun(
      "approving", judged, asked, declaredDevice(asked.device), transferDevice(), transferOfferedKey(asked.ek), null);
    showTransfer();
  }

  /** The text of the device owner authentication of an approval, in the language of the device (en,
   *  ko, ja). It names the requesting device, so the prompt itself says what is approved. */
  function transferAuthReason(device) {
    const model = device.model !== "" ? device.model : null;
    const info = native.deviceInfo();
    const language = String(info.language || info.locale || "");
    if (language.indexOf("ko") === 0) return (model === null ? "이 기기" : model) + "에 암호화 키 공유 승인";
    if (language.indexOf("ja") === 0) return (model === null ? "このデバイス" : model) + "への暗号化キー共有の承認";
    return "Approve sharing your encryption key with " + (model === null ? "this device" : model);
  }

  /** The approving device: after the device owner authentication, makes the code and the PAKE
   *  message, sends the approval and shows the code. The code is made here only. For a request that
   *  offers an ML-KEM-768 encapsulation key the approval carries an encapsulation to it (kem_ct),
   *  made with 32 new random bytes; an approval of any other request carries none. The shared
   *  secret of that encapsulation joins the transfer once the backend took the approval, and is
   *  dropped when it did not. */
  async function approveTransfer(turn) {
    const run = transferRun;
    if (run === null || run.role !== "approving" || run.phase !== "pending_approval") {
      throw fail("invalid_state", run === null ? "none" : run.phase);
    }
    await presentKey(turn);
    const passed = await turn.user(native.deviceOwnerAuth(transferAuthReason(run.device)));
    if (passed !== true) throw fail("auth_failed", "device owner authentication");
    if (transferRun !== run || run.phase !== "pending_approval") throw fail("invalid_state", run.phase);
    const code = transferCode();
    const scalar = native.randomBytes(32);
    const yb = native.x25519(scalar, transferGenerator(run, code));
    const approval = { yb: yb, device: run.approver };
    transferForgetKem(run);
    let kem = null;
    if (run.ek !== null) {
      const randomness = bytesOf(native.randomBytes(32));
      const made = mlkemEncapsulate(run.ek, randomness);
      wipe(randomness);
      approval.kem_ct = b64u(made.ciphertext);
      kem = transferKem(made.secret, run.ek, made.ciphertext);
    }
    try {
      await api("PUT", TRANSFER_PATH + "/" + run.requestId + "/approval", approval, null, null, turn);
    } catch (error) {
      if (kem !== null) wipe(kem.secret);
      const failed = failureCode(error);
      if (failed !== "invalid_phase" && failed !== "not_found") throw error;
      transferSettle(run, failed === "invalid_phase" ? "taken" : "expired");
      return transferView();
    }
    if (transferRun !== run) {
      if (kem !== null) wipe(kem.secret);
      return transferView();
    }
    run.kem = kem;
    run.code = code;
    run.scalar = scalar;
    run.yb = yb;
    run.phase = "approved";
    showTransfer();
    transferLoop().then(noop, noop);
    return transferView();
  }

  /** The approving device: takes the one reply of the requesting device for the code. A reply that
   *  does not fit what the code gives ends the transfer and drops the code, so one approval of the
   *  user is one try at the code. A reply that fits is answered with the master key sealed with the
   *  session key. */
  async function transferSeal(run, remote) {
    const ya = remote.ya;
    const ta = b64uOfLength(remote.ta, 32);
    const sessionKey = b64uOfLength(ya, 32) === null ? null
      : transferSessionKey(native.x25519(run.scalar, ya), run, ya, run.yb);
    if (sessionKey === null || ta === null || !equal(bytesOf(transferTag(sessionKey, "request")), ta)) {
      await settled(api("POST", TRANSFER_PATH + "/" + run.requestId + "/fail", {}));
      transferSettle(run, "failed", "code_mismatch");
      return;
    }
    const key = deviceKey(run.keyId);
    if (key === null) {
      transferSettle(run, "failed", "key_required");
      return;
    }
    const envelope = transferEnvelope(sessionKey, run, ya, run.yb);
    const ciphertext = native.aeadSeal({
      alg: envelope.alg, key: envelope.key, nonce: envelope.nonce, aad: envelope.aad, plaintext: key.masterKey,
    });
    await api("PUT", TRANSFER_PATH + "/" + run.requestId + "/envelope", {
      ciphertext: ciphertext, tb: transferTag(sessionKey, "approve"),
    });
    if (transferRun !== run) return;
    run.scalar = null;
    run.code = null;
    run.phase = "sealed";
    transferForgetKem(run);
    showTransfer();
  }

  /** Both devices: ends the transfer in progress at the backend (declined on an approving device
   *  that waits for the approval, cancelled otherwise) and clears it here. A transfer that ended is
   *  cleared only. */
  async function cancelTransfer(turn) {
    const run = transferRun;
    if (run === null) return;
    if (!transferTerminal(run.phase)) {
      const declined = run.role === "approving" && run.phase === "pending_approval";
      try {
        await api("DELETE", TRANSFER_PATH + "/" + run.requestId, null, declined ? { reason: "declined" } : null, null, turn);
      } catch (error) {
        const failed = failureCode(error);
        if (failed !== "not_found" && failed !== "invalid_phase") throw error;
      }
    }
    if (transferRun === run) resetTransfer();
  }

  /** Both devices: reads the state now and keeps reading while the transfer goes on. */
  async function pollTransfer() {
    if (transferActive()) {
      await transferStep();
      if (transferActive()) transferLoop().then(noop, noop);
    }
    return transferView();
  }
  // ---- screens.js ----
  // The protected screens: the SHA-256 of the definition the app binary draws them from, the one
  // screen this runtime has open, and the panels it has open.

  // The SHA-256 (64 hexadecimal digits) of the definition of the protected screens this program was
  // released with, or null for a program released without one. The definition is no part of this
  // source: an app binary draws the definition whose bytes have this SHA-256, and no other. The
  // assembly puts the value into the line below from secure-program/SCREENS_SHA256.
  const SCREENS_DIGEST = "b6412b74868e5717f534dc3728b70737208b3085b4e8abd712a5b1235afcc372";

  // The protected screen this runtime opened and did not close (a session of showScreen), or null.
  let openScreen = null;

  // The panels this runtime opened and the app did not take away (sessions of showPanel), by their
  // place. A panel is a protected screen that stands at a place of an ordinary screen instead of
  // taking the whole display: the ordinary screen names the place (anchor), and the app binary
  // draws the panel there. One place holds one panel, and panels of several places stand together.
  const openPanels = new Map();

  /** Whether the app build draws panels. A build with protected screens and without panels opens
   *  every protected screen over the whole display. */
  function hasPanels() {
    return has("screenOpen") && native.deviceInfo().panels === true;
  }

  /** A procedure that opens a protected screen. The opening runs on the user line within
   *  PROCEDURE_DEADLINE_MS; the procedure ends when its screen closed, and the time the screen is
   *  open holds the user line for no one: every action of the screen is a piece of work of that
   *  line by itself. open(args, turn) returns the session of the screen it opened. */
  function screenProcedure(open) {
    return function (args) {
      const given = isObject(args) ? args : {};
      return onLine("user", function () { return open(given, newTurn(PROCEDURE_DEADLINE_MS)); })
        .then(function (session) { return session.finished; });
    };
  }

  /** A text of the operator domain as a protected screen shows it in the place its definition sets:
   *  at most DECLARED_TEXT_CHARS characters, no line break, no control character. */
  function declaredName(value) {
    return declaredText(value, DECLARED_TEXT_CHARS);
  }

  /** Opens the protected screen name with values and returns its session once the screen is on the
   *  display. Every key a later update changes is among values. actions: {name: {confirm, run}}.
   *  run(args, turn) is one piece of work of the user line; an action marked confirm that arrives
   *  within SCREEN_ARM_MS of the moment the screen came to the display (or the app came back to it)
   *  does nothing and fails with too_early: a press the user began on an ordinary screen confirms
   *  nothing. The session: {values, finished, ended}. finished is the outcome of the procedure that
   *  opened the screen: the result endScreen gave, or the failure cancelled when the screen was
   *  closed without one or went away without the program closing it.
   *
   *  The failure screen_busy says the screen cannot come to the display now: another protected
   *  screen is open, or the app is not on the display (the user left it, or a window of the system
   *  covers it, while the procedure waited for the backend and the nodes). An ordinary screen shows
   *  nothing for it and the user presses again. Without the second case the app binary would refuse
   *  the opening with screen_unavailable, the failure of an app build that cannot draw the screen,
   *  and the ordinary screen would tell the user of an up-to-date app to update it. */
  function showScreen(name, values, actions) {
    return openSession(name, null, values, actions);
  }

  /** Opens the protected screen name as a panel at the place anchor of an ordinary screen and
   *  returns its session once the panel is on the display. The session is the one of showScreen.
   *  A panel takes no closing action: the user leaves it by pressing outside of it, and the app
   *  takes it away when its place is gone. An action marked confirm waits SCREEN_ARM_MS from the
   *  moment the panel came to the display like the one of a screen: the press that opened the panel
   *  began on an ordinary screen.
   *
   *  A panel whose procedure ended with a result (settleScreen) stays at its place until the app
   *  takes it away. An opening at that place takes it away first. */
  async function showPanel(name, anchor, values, actions) {
    const standing = openPanels.get(anchor);
    if (standing !== undefined) {
      if (!standing.settled) throw fail("screen_busy", name);
      await Promise.resolve(standing.id === null ? null : native.screenClose({ id: standing.id })).then(noop, noop);
      screenEnded(standing, true);
    }
    return openSession(name, anchor, values, actions);
  }

  /** close_panel: takes the panel of a place away. An ordinary screen calls it when it leaves the
   *  form of that place for good (a card that turns to another way of signing in): what the user
   *  entered on that panel is gone, and the procedure that opened the panel ends with cancelled when
   *  it had not ended. A place without a panel is passed over. */
  async function closePanelProcedure(args) {
    const session = openPanels.get(textOf(args.anchor));
    if (session === undefined) return {};
    if (!session.settled) {
      cancelScreen(session);
      return {};
    }
    await Promise.resolve(session.id === null ? null : native.screenClose({ id: session.id })).then(noop, noop);
    screenEnded(session, true);
    return {};
  }

  async function openSession(name, anchor, values, actions) {
    if (openScreen !== null || appState().foreground !== true) throw fail("screen_busy", name);
    if (anchor !== null && openPanels.has(anchor)) throw fail("screen_busy", name);
    const session = {
      name: name, anchor: anchor, id: null, armedAt: null, values: values, ended: false, outcome: null, settled: false,
    };
    session.finished = new Promise(function (resolve, reject) {
      session.resolve = resolve;
      session.reject = reject;
    });
    session.finished.then(noop, noop);
    const handlers = {};
    Object.keys(actions).forEach(function (action) {
      const entry = actions[action];
      handlers[action] = function (args) {
        const given = isObject(args) ? args : {};
        if (entry.confirm === true && (session.armedAt === null || !(native.nowMs() - session.armedAt >= SCREEN_ARM_MS))) {
          return Promise.reject(fail("too_early", action));
        }
        return onLine("user", function () {
          // An action that waited behind the one that closed the screen does nothing.
          if (session.ended || session.outcome !== null) throw fail("screen_closed", action);
          return entry.run(given, newTurn(PROCEDURE_DEADLINE_MS));
        });
      };
    });
    const request = {
      screen: name, values: values, actions: handlers,
      onClose: function (told) { screenEnded(session, member(told, "reason") === "closed"); },
    };
    if (anchor === null) {
      openScreen = session;
    } else {
      openPanels.set(anchor, session);
      request.anchor = anchor;
    }
    let opened = null;
    try {
      opened = await native.screenOpen(request);
    } catch (error) {
      forgetSession(session);
      session.ended = true;
      throw error;
    }
    session.id = opened.id;
    if (session.ended) {
      // The session of the account ended while the screen came to the display.
      Promise.resolve(native.screenClose({ id: opened.id })).then(noop, noop);
      throw fail("cancelled", name);
    }
    session.armedAt = native.nowMs();
    return session;
  }

  function forgetSession(session) {
    if (openScreen === session) openScreen = null;
    if (session.anchor !== null && openPanels.get(session.anchor) === session) openPanels.delete(session.anchor);
  }

  /** The screen of a session is gone. byProgram is whether the program closed it. */
  function screenEnded(session, byProgram) {
    forgetSession(session);
    if (session.ended) return;
    session.ended = true;
    if (byProgram && session.outcome !== null && session.outcome.failure === null) session.resolve(session.outcome.result);
    else session.reject(byProgram && session.outcome !== null ? session.outcome.failure : fail("cancelled", session.name));
  }

  /** Hands new values to the screen of a session. Only keys the screen was opened with change. */
  function updateScreen(session, values) {
    if (session.ended || session.id === null) return;
    Object.keys(values).forEach(function (key) { session.values[key] = values[key]; });
    Promise.resolve(native.screenUpdate({ id: session.id, values: values })).then(noop, noop);
  }

  /** Changes the values of a screen so that what a confirmation on it means is no more what it was
   *  (the places a value is bound to). An action marked confirm waits SCREEN_ARM_MS from this
   *  moment: the user confirms what the screen shows now, not what it showed at the press. */
  function reshowScreen(session, values) {
    updateScreen(session, values);
    if (session.armedAt !== null) session.armedAt = native.nowMs();
  }

  /** Closes the screen of a session and ends the procedure that opened it with result. */
  function endScreen(session, result) {
    closeSession(session, { result: result, failure: null });
  }

  /** Closes the screen of a session and ends the procedure that opened it with a failure (cancelled
   *  without one). */
  function cancelScreen(session, failure) {
    closeSession(session, { result: null, failure: failure === undefined ? fail("cancelled", session.name) : failure });
  }

  /** Ends the procedure that opened the screen of a session with result and leaves the screen on the
   *  display with the values given: what the user entered stays where it was while the ordinary
   *  screen acts on the result. No action of the screen is taken after it. */
  function settleScreen(session, result, values) {
    if (session.ended || session.outcome !== null) return;
    updateScreen(session, values);
    session.outcome = { result: result, failure: null };
    session.settled = true;
    session.resolve(result);
  }

  /** Closes the screen of a session with an outcome. The first outcome stands: a screen that is
   *  being closed is not closed with another one. */
  function closeSession(session, outcome) {
    if (session.ended || session.outcome !== null) return;
    session.outcome = outcome;
    const done = function () { screenEnded(session, true); };
    Promise.resolve(session.id === null ? null : native.screenClose({ id: session.id })).then(done, done);
  }

  /** The two actions every screen takes: close, and back (what the back gesture of Android sends).
   *  Both are the same function. */
  function closingActions(close) {
    const entry = { confirm: false, run: async function () { close(); return {}; } };
    return { close: entry, back: entry };
  }

  /** The app came to the screen while a protected screen is open: the short time in which a
   *  confirming action is not taken is counted anew. */
  function screenForegrounded() {
    if (openScreen !== null && openScreen.armedAt !== null) openScreen.armedAt = native.nowMs();
    openPanels.forEach(function (session) {
      if (session.armedAt !== null) session.armedAt = native.nowMs();
    });
  }

  /** Closes the protected screen and the panels this runtime has open, when the session of the
   *  account ended. */
  function closeOpenScreen() {
    if (openScreen !== null) cancelScreen(openScreen);
    Array.from(openPanels.values()).forEach(function (session) {
      if (!session.settled) {
        cancelScreen(session);
        return;
      }
      Promise.resolve(session.id === null ? null : native.screenClose({ id: session.id })).then(noop, noop);
      screenEnded(session, true);
    });
  }

  /** The device owner authentication before a saved value is shown: auth_failed when it does not
   *  pass. The time of it is time of the user. */
  async function ownerAuthentication(turn) {
    const passed = await turn.user(native.deviceOwnerAuth(""));
    if (passed !== true) throw fail("auth_failed", "device owner authentication");
  }

  /** Shows a saved value on the screen of a session as its value revealed, and takes it back after
   *  REVEAL_MS. */
  function revealOn(session, value) {
    const shown = {};
    session.revealed = shown;
    updateScreen(session, { revealed: value });
    sleepFor(REVEAL_MS).then(function () {
      if (session.revealed === shown) hideOn(session);
    }, noop);
  }

  function hideOn(session) {
    session.revealed = null;
    updateScreen(session, { revealed: null });
  }
  // ---- screen_flows.js ----
  // What each protected screen does: the values the program hands it, its actions, and the procedure
  // that opens it. The screens of the vault are in vault.js.

  // ---- access_log ----

  /** The setting a screen shows for a key: {state, days}. No record of a setting, a setting the
   *  device does not know and a turning off that waits for its confirmation show as off, with the
   *  period the next turning on offers. */
  function shownSetting(setting, kept) {
    if (setting !== null && setting.state === "on" && !(kept !== null && kept.off_pending)) {
      return { state: "on", days: setting.days };
    }
    return { state: "off", days: kept === null ? FIRST_PERIOD_DAYS : kept.period_days };
  }

  /** The delegation period an action of a screen gave, or null: an integer from 1 to 30, or the
   *  decimal digits of one. The arguments a screen definition sends are templates and booleans, so a
   *  period chosen on a screen arrives as a string. */
  function givenPeriod(value) {
    const days = typeof value === "string" && /^[1-9][0-9]?$/.test(value) ? Number(value) : value;
    return isPeriod(days) ? days : null;
  }

  /** A flag an action of a screen gave: true, or the string "true". Any other value is false. */
  function givenFlag(value) {
    return value === true || value === "true";
  }

  /** A whole number an action of a screen gave: an integer from 0 to 9999, or the decimal digits of
   *  one without a leading zero. Any other value is null. */
  function givenInteger(value) {
    const number = typeof value === "string" && /^(0|[1-9][0-9]{0,3})$/.test(value) ? Number(value) : value;
    return Number.isInteger(number) && number >= 0 && number <= 9999 ? number : null;
  }

  /** The values of the access log screen for one key, from what the device keeps: nothing is read
   *  yet. */
  function keptLogValues(view) {
    const keyId = view.selected;
    const kept = keyId === null ? null : keptDelegation(keyId);
    const read = keyId === null ? null : readStored("log." + keyId);
    view.seen = kept === null ? null : kept.setting;
    view.confirmed = false;
    view.rows = [];
    return {
      selected: keyId, selected_current: keyId !== null && keyId === view.accountKeyId,
      read_state: keyId === null ? "read" : "reading",
      read_text: read === null || read.read_ms === 0 ? null : formatTime(read.read_ms, "stamp"),
      setting: shownSetting(view.seen, kept), setting_read: false, off_pending: kept !== null && kept.off_pending,
      days: [], has_more: false, older_state: "idle", summary: null,
    };
  }

  /** Hands the setting of the selected key to the screen as the device knows it now. read is
   *  whether a node stated it in this screen. */
  function showLogSetting(view, setting, read) {
    const kept = keptDelegation(view.selected);
    view.seen = setting;
    if (read) view.confirmed = true;
    updateScreen(view.session, {
      setting: shownSetting(setting, kept), setting_read: view.confirmed, off_pending: kept !== null && kept.off_pending,
    });
  }

  /** Reads the first content of the selected key on the read line and hands it to the screen, then
   *  counts the uses of the last seven days page by page. A read the user left behind (another key,
   *  a closed screen) hands nothing. A read a newer read of the same key waits behind hands nothing
   *  it read; when it could not read, it says so, so the screen does not go on saying that it reads
   *  for the time of two reads. */
  function startLogRead(view) {
    const keyId = view.selected;
    const key = view.keys.get(keyId);
    if (key === undefined) return;
    view.reads += 1;
    const mine = view.reads;
    const wanted = function () { return !view.session.ended && view.selected === keyId; };
    const current = function () { return wanted() && view.reads === mine; };
    onLine("read", async function () {
      if (!current()) return;
      const first = await readFirst(key);
      if (!current()) {
        if (wanted() && !first.events_read) updateScreen(view.session, { read_state: "unread" });
        return;
      }
      view.rows = first.rows;
      const kept = keptDelegation(keyId);
      view.seen = first.setting_read ? first.setting : kept === null ? null : kept.setting;
      if (first.setting_read) view.confirmed = true;
      updateScreen(view.session, {
        read_state: first.events_read ? "read" : "unread",
        read_text: first.read_ms === 0 ? null : formatTime(first.read_ms, "stamp"),
        setting: shownSetting(view.seen, kept), setting_read: view.confirmed, off_pending: kept !== null && kept.off_pending,
        days: rowDays(view.rows), has_more: first.has_more, older_state: "idle",
      });
      if (first.first !== null) {
        fillSummary(key, first.first, function (counted) {
          if (current()) updateScreen(view.session, { summary: counted });
        }).then(noop, noop);
      }
    }).then(noop, noop);
  }

  /** The key of the selected key when it is the key the account uses; invalid_state otherwise: the
   *  delegation of a key the account does not use is not turned on. */
  function currentLogKey(view) {
    const key = view.keys.get(view.selected);
    if (key === undefined || view.selected !== view.accountKeyId) throw fail("invalid_state", "not the key of the account");
    return key;
  }

  /** One operation on the setting of the selected key. operation returns whether a node confirmed
   *  that the setting is recorded. The screen follows what the device keeps afterwards, whatever the
   *  operation came to, and the first content is read anew: the rows of the setting records changed. */
  async function logOperation(view, operation) {
    const keyId = view.selected;
    try {
      const confirmed = await operation();
      if (view.selected === keyId) {
        const kept = keptDelegation(keyId);
        showLogSetting(view, kept === null ? null : kept.setting, confirmed);
      }
    } catch (error) {
      if (view.selected === keyId) {
        const kept = keptDelegation(keyId);
        showLogSetting(view, kept === null ? null : kept.setting, failureCode(error) === "setting_changed");
      }
      throw error;
    } finally {
      if (view.selected === keyId) startLogRead(view);
    }
    return {};
  }

  /** open_access_log: shows the records and the setting of the delegation of every master key of
   *  the device. Which keys it reads does not follow what the backend says: the backend names the
   *  key the account uses, and no more. The screen is drawn at once from what the device keeps and
   *  filled as the reads come. */
  async function openAccessLogProcedure(args, turn) {
    const keys = new Map();
    for (const key of deviceKeys()) keys.set(key.keyId, key);
    const judged = await settled(judgeKey(turn));
    const account = readStored("account");
    const accountKeyId = judged.ok ? judged.value.keyId : account === null ? null : account.key_id;
    const order = Array.from(keys.keys()).sort(function (a, b) {
      return a === accountKeyId ? -1 : b === accountKeyId ? 1 : a < b ? -1 : 1;
    });
    const view = {
      session: null, keys: keys, accountKeyId: accountKeyId, selected: order.length === 0 ? null : order[0],
      seen: null, confirmed: false, rows: [], reads: 0,
    };
    const values = Object.assign({
      keys: order.map(function (keyId) { return { key_id: keyId, short: keyId.slice(0, 4), current: keyId === accountKeyId }; }),
      character_name: declaredName(args.character_name), character_name_subject: declaredName(args.character_name_subject),
    }, keptLogValues(view));
    const actions = {
      refresh: { confirm: false, run: async function () {
        if (view.selected === null) return {};
        updateScreen(view.session, { read_state: "reading" });
        startLogRead(view);
        return {};
      } },
      load_older: { confirm: false, run: async function () {
        const keyId = view.selected;
        const key = view.keys.get(keyId);
        if (key === undefined) return {};
        updateScreen(view.session, { older_state: "reading" });
        const mine = view.reads;
        onLine("read", async function () {
          const page = await settled(readOlder(key));
          if (view.session.ended || view.selected !== keyId || view.reads !== mine) return;
          if (!page.ok) {
            updateScreen(view.session, { older_state: "unread" });
            return;
          }
          view.rows = view.rows.concat(page.value.rows);
          updateScreen(view.session, { days: rowDays(view.rows), has_more: page.value.has_more, older_state: "idle" });
        }).then(noop, noop);
        return {};
      } },
      select_key: { confirm: false, run: async function (given) {
        if (!view.keys.has(given.key_id)) throw fail("invalid_input", "key_id");
        view.selected = given.key_id;
        updateScreen(view.session, keptLogValues(view));
        startLogRead(view);
        return {};
      } },
      set_delegation: { confirm: true, run: async function (given, actionTurn) {
        if (typeof given.enabled !== "boolean") throw fail("invalid_input", "enabled");
        if (given.enabled) {
          const key = currentLogKey(view);
          const days = view.session.values.setting.days;
          const seen = view.seen;
          return logOperation(view, async function () { return (await changeSetting(key, days, seen, actionTurn)).changed; });
        }
        const key = view.keys.get(view.selected);
        if (key === undefined) throw fail("invalid_state", "no key");
        return logOperation(view, async function () { return (await turnOff(key, actionTurn)).confirmed; });
      } },
      set_days: { confirm: true, run: async function (given, actionTurn) {
        const days = givenPeriod(given.days);
        if (days === null) throw fail("invalid_input", "days");
        const key = currentLogKey(view);
        if (view.session.values.setting.state !== "on") throw fail("invalid_state", "the delegation is off");
        const seen = view.seen;
        return logOperation(view, async function () { return (await changeSetting(key, days, seen, actionTurn)).changed; });
      } },
    };
    let session = null;
    session = await showScreen("access_log", values, Object.assign(actions, closingActions(function () { endScreen(session, {}); })));
    view.session = session;
    if (view.selected !== null) startLogRead(view);
    // The procedure ends with {} however the screen closed.
    return { finished: session.finished.then(function () { return {}; }, function () { return {}; }) };
  }

  // ---- key_create ----

  /** create_key: the screen on which the user confirms the making of the master key. The
   *  confirmation of that screen is the operation of the user that turns the delegation of the key
   *  on for the first time. */
  async function createKeyProcedure(args, turn) {
    const judged = await judgeKey(turn);
    if (judged.keyState === "present") throw fail("invalid_state", judged.keyState);
    const replace = judged.keyState === "waiting";
    let session = null;
    session = await showScreen("key_create", {
      mode: replace ? "replace" : "first", period_days: FIRST_PERIOD_DAYS,
      character_name: declaredName(args.character_name), character_name_subject: declaredName(args.character_name_subject),
    }, Object.assign({
      confirm: { confirm: true, run: async function (given, actionTurn) {
        endScreen(session, await makeKey(judged, replace, actionTurn));
        return {};
      } },
    }, closingActions(function () { cancelScreen(session); })));
    return session;
  }

  // ---- mail_app_password ----

  /** The mail account name an ordinary screen gave, as the screen may show it: a value that is no
   *  text, is longer than DECLARED_IDENTITY_CHARS or holds a line break or a control character is
   *  the empty text. The value is not cut: a cut value would be another account name. */
  function declaredIdentity(value) {
    return typeof value === "string" && Array.from(value).length <= DECLARED_IDENTITY_CHARS && !hasControl(value) ? value : "";
  }

  /** enter_app_password: the screen on which the user enters the mail app password. The value comes
   *  to the program as the argument of the action of that screen only, and goes into the record. */
  async function enterAppPasswordProcedure(args, turn) {
    const judged = await presentKey(turn);
    await ensureOn(judged.key, turn);
    let session = null;
    session = await showScreen("mail_app_password", { identity: declaredIdentity(args.identity) }, Object.assign({
      submit: { confirm: true, run: async function (given, actionTurn) {
        endScreen(session, await saveAppPassword(judged, { username: given.username, password: given.password, request_id: "" }, actionTurn));
        return {};
      } },
    }, closingActions(function () { cancelScreen(session); })));
    return session;
  }

  // ---- key_transfer ----

  // The screen of the transfer of this runtime, or null.
  let transferScreen = null;
  // Whether the screen of the transfer is being opened.
  let transferOpening = false;

  const TRANSFER_SHOWN_FAILURES = ["code_mismatch", "expired", "taken", "declined", "cancelled"];

  /** The values of the transfer screen for the transfer as it stands. A device that asks for the key
   *  shows the stage requested from the moment its screen opens, while its request goes out. */
  function transferValues() {
    const run = transferRun;
    const approving = run !== null && run.role === "approving";
    let failure = null;
    if (run !== null && transferTerminal(run.phase)) {
      failure = TRANSFER_SHOWN_FAILURES.indexOf(run.failure) >= 0 ? run.failure
        : TRANSFER_SHOWN_FAILURES.indexOf(run.phase) >= 0 ? run.phase : null;
    }
    return {
      role: approving ? "approving" : "requesting", stage: run === null ? "requested" : run.phase,
      code: transferShownCode(), failure: failure,
      device: approving ? declaredName(run.device.model) : null,
    };
  }

  /** Opens the screen of the transfer of this runtime. A transfer in progress that the user leaves
   *  is cancelled (declined on the device that was asked to approve it); a transfer that ended is
   *  closed. The screen closes also when the backend could not be told: the transfer then ends at
   *  the backend when its time is over. */
  async function openTransferScreen() {
    let session = null;
    const leave = async function (actionTurn) {
      const told = await settled(cancelTransfer(actionTurn));
      if (!told.ok) resetTransfer();
      if (!session.ended) endScreen(session, {});
      return {};
    };
    transferOpening = true;
    try {
      session = await showScreen("key_transfer", transferValues(), {
        approve: { confirm: true, run: async function (given, actionTurn) {
          await approveTransfer(actionTurn);
          return {};
        } },
        decline: { confirm: false, run: function (given, actionTurn) { return leave(actionTurn); } },
        submit_code: { confirm: true, run: async function (given, actionTurn) {
          await enterTransferCode(given.code, actionTurn);
          return {};
        } },
        cancel: { confirm: false, run: function (given, actionTurn) { return leave(actionTurn); } },
        close: { confirm: false, run: function (given, actionTurn) { return leave(actionTurn); } },
        back: { confirm: false, run: function (given, actionTurn) { return leave(actionTurn); } },
      });
    } finally {
      transferOpening = false;
    }
    transferScreen = session;
    session.finished.then(function () { return true; }, function () { return false; }).then(function (left) {
      if (transferScreen === session) transferScreen = null;
      // The screen went away without the user leaving it there. A transfer in progress has no screen
      // any more: a request that waits for the approval is taken up again at the next wake, and any
      // other transfer is cancelled.
      const run = transferRun;
      if (left || run === null || !transferActive()) return;
      if (run.role === "approving" && run.phase === "pending_approval") {
        forgetTransfer();
        return;
      }
      onLine("user", async function () {
        if (transferRun !== run) return;
        const told = await settled(cancelTransfer(newTurn(REQUEST_TIMEOUT_MS)));
        if (!told.ok && transferRun === run) resetTransfer();
      }).then(noop, noop);
    });
    updateScreen(session, transferValues());
    return session;
  }

  /** Shows the transfer of a master key on its protected screen: the open screen follows the
   *  transfer, and a request another device of the account made opens the screen on which the user
   *  approves it. When another protected screen is open the request is left for the next wake. */
  function transferScreenShow() {
    if (transferScreen !== null) {
      if (transferRun !== null) updateScreen(transferScreen, transferValues());
      return;
    }
    const run = transferRun;
    if (transferOpening || run === null || run.role !== "approving" || run.phase !== "pending_approval") return;
    onLine("user", openTransferScreen).then(noop, function () {
      if (transferRun === run && run.phase === "pending_approval") forgetTransfer();
    });
  }

  /** begin_transfer: the device without the key the account uses opens the screen of the transfer
   *  and asks for the key; the user enters the code the other device shows on that screen. No
   *  request goes out on an app build that cannot show the screen. The procedure ends when the
   *  screen closed: with the key state, or with cancelled when the key did not arrive. */
  async function beginTransferProcedure(args, turn) {
    const judged = await judgeKey(turn);
    if (judged.keyState !== "waiting") throw fail("invalid_state", judged.keyState);
    if (transferRun !== null && !transferActive()) forgetTransfer();
    const session = await openTransferScreen();
    try {
      await beginTransfer(turn);
    } catch (error) {
      cancelScreen(session, error);
      await session.finished.then(noop, noop);
      throw error;
    }
    return {
      finished: session.finished.then(noop, noop).then(function () {
        const now = judgedKey();
        const kept = readStored("account");
        const held = kept !== null && deviceKey(kept.key_id) !== null;
        if (!held) throw fail("cancelled", "key_transfer");
        return { key_state: now !== null ? now.keyState : "present" };
      }),
    };
  }
  // ---- vault.js ----
  // The vault: the form of a named secret and of the places its value may be used, the records of
  // the vault values, the deposit of a one-time value with the nodes, and the saving of a login and
  // of a card. A vault value goes into the record this device seals and nowhere else: not into a
  // published value, a result of a procedure, a log line, a kept value or the plaintext of a request.

  const VAULT_PATH = "/api/secure/v4/vault";
  const VAULT_KINDS = ["vault_password", "vault_totp", "vault_card", "vault_secret"];
  const SECRET_NAME = /^[A-Z][A-Z0-9_]{0,63}$/;
  // The names of the items of the logins and of the payment cards.
  const VAULT_ITEM_NAME = /^[a-z0-9][a-z0-9.-]*$/;
  // The lengths a plaintext of kind vault_secret is padded to: the length of a record tells one of
  // seven steps and not the length of its value.
  const VAULT_PADDED_BYTES = [256, 512, 1024, 2048, 4096, 8192, 12272];
  const VAULT_VALUE_BYTES = 12000;
  const ONE_TIME_VALUE_BYTES = 1024;
  // How often the id of a one-time value the nodes took is registered at the backend before the
  // deposit ends with the failure of the registration.
  const ONE_TIME_REGISTER_TRIES = 3;
  const VAULT_SITES_MAX = 8;

  // ---- The form of a named secret ----

  /** Whether host is a host: a DNS name in lower case of at most 253 bytes with two or more labels,
   *  each 1 to 63 characters of a to z, 0 to 9 and "-" that neither begins nor ends with "-", whose
   *  last label begins with a letter. A text with a scheme, a port, a path, a final dot, an upper
   *  case letter or a character outside ASCII is no host, and is not mended into one. */
  function isSiteHost(host) {
    if (typeof host !== "string" || host.length > 253) return false;
    const labels = host.split(".");
    if (labels.length < 2) return false;
    for (const label of labels) {
      if (!/^[a-z0-9-]{1,63}$/.test(label) || label[0] === "-" || label[label.length - 1] === "-") return false;
    }
    return /^[a-z]/.test(labels[labels.length - 1]);
  }

  /** Whether text is a phone number as the places of a value and the origin of a call write it:
   *  "tel:+" and 7 to 15 digits, the first of them not 0 (the international form, without spaces and
   *  signs). No host has this form. */
  function isSitePhone(text) {
    return typeof text === "string" && /^tel:\+[1-9][0-9]{6,14}$/.test(text);
  }

  /** Reads the places a value may be used at: the text "any" (every place: every web page, every
   *  phone call and every command of the user's shell), or 1 to VAULT_SITES_MAX places, none twice.
   *  A place is a host or a phone number. A value that names its places is typed into the pages of
   *  its hosts and of the hosts below them and pressed on the keypad of the calls to its numbers,
   *  and it is handed to no command. Returns "any", the places, or null for any other form. */
  function readSites(sites) {
    if (sites === "any") return "any";
    if (!Array.isArray(sites) || sites.length < 1 || sites.length > VAULT_SITES_MAX) return null;
    const places = [];
    for (const place of sites) {
      if (!(isSiteHost(place) || isSitePhone(place)) || places.indexOf(place) >= 0) return null;
      places.push(place);
    }
    return places;
  }

  /** Whether two lists of places name the same members in whatever order; the text "any" equals
   *  itself alone. */
  function sameMembers(one, other) {
    if (!Array.isArray(one) || !Array.isArray(other)) return one === "any" && other === "any";
    return one.every(function (item) { return other.indexOf(item) >= 0; }) &&
      other.every(function (item) { return one.indexOf(item) >= 0; });
  }

  /** The plaintext of a record of kind vault_secret: value, name, sites, source and pad, in this
   *  order. pad is a text of "." that brings the plaintext to the shortest step of
   *  VAULT_PADDED_BYTES it fits. sites is the places of the value: a list, or "any". A value that
   *  is empty or holds U+0000 is invalid_input; one beyond the limit of a value, and a plaintext
   *  beyond the longest step, is too_large. */
  function secretPlaintext(value, name, sites, source) {
    if (typeof value !== "string" || value === "" || value.indexOf(String.fromCharCode(0)) >= 0) {
      throw fail("invalid_input", "value");
    }
    if (utf8(value).length > VAULT_VALUE_BYTES) throw fail("too_large", "value");
    const written = function (pad) {
      return jsonBytes({ value: value, name: name, sites: sites, source: source, pad: pad });
    };
    const bare = written("").length;
    let padded = -1;
    for (const step of VAULT_PADDED_BYTES) {
      if (padded < 0 && step >= bare) padded = step;
    }
    if (padded < 0) throw fail("too_large", "value");
    let pad = "";
    for (let i = bare; i < padded; i += 1) pad += ".";
    return written(pad);
  }

  // ---- The records ----

  /** Makes the record of a vault value under the key the account uses. judged is the judgement of
   *  that key ({userId, key}); plaintext the bytes of the kind (secretPlaintext for vault_secret).
   *  id, when given, is the id of the record this one replaces. */
  function sealVaultRecord(judged, kind, plaintext, id) {
    return sealRecord(judged.key, judged.userId, kind, "vault", plaintext, id);
  }

  /** Opens a record of the vault with a key and returns its plaintext object. The record is one of
   *  the key, of custody enclave, of provider vault and of a vault kind (of kind, when given). A
   *  plaintext of kind vault_secret has the form of a named secret: a value, a name, the places it
   *  may be used and where it came from (device or operator). Anything else is record_invalid. */
  function openVaultRecord(key, record, kind) {
    const bytes = isObject(record) && record.provider === "vault" && VAULT_KINDS.indexOf(record.kind) >= 0 &&
      (kind === undefined || record.kind === kind) ? openRecord(key, record) : null;
    const decoded = bytes === null ? null : utf8Text(bytes);
    const plain = decoded === null ? undefined : parseJson(decoded);
    if (!isObject(plain)) throw fail("record_invalid", "vault");
    if (record.kind !== "vault_secret") return plain;
    const read = readSecretPlaintext(plain);
    if (read === null) throw fail("record_invalid", "vault_secret");
    return read;
  }

  /** Reads the plaintext object of a record of kind vault_secret: {value, name, sites, source}, or
   *  null when it has not the form of a named secret: a value that is a text, a name, the places
   *  the value may be used at (a list, or "any"), and where the value came from (device or
   *  operator). Members this program does not know are passed over: a record made before this
   *  grammar holds a member slots, which is not read. */
  function readSecretPlaintext(plain) {
    if (!isObject(plain)) return null;
    const sites = readSites(plain.sites);
    if (typeof plain.value !== "string" || typeof plain.name !== "string" || !SECRET_NAME.test(plain.name) ||
        sites === null || (plain.source !== "device" && plain.source !== "operator")) {
      return null;
    }
    return { value: plain.value, name: plain.name, sites: sites, source: plain.source };
  }

  // ---- The one-time values ----

  /** Reads a one-time value {id, name, sites, value} as a deposit command carries it: an id of 16
   *  bytes, a name, the places it may be used at (a list, or "any") and a value of 1 to
   *  ONE_TIME_VALUE_BYTES bytes without a control character. Returns the value with its places as
   *  they are written, or null. */
  function readOneTime(oneTime) {
    if (!isObject(oneTime) || b64uOfLength(oneTime.id, 16) === null || typeof oneTime.name !== "string" ||
        !SECRET_NAME.test(oneTime.name)) {
      return null;
    }
    const sites = readSites(oneTime.sites);
    const value = oneTime.value;
    if (sites === null || typeof value !== "string" || value === "" || hasControl(value) ||
        utf8(value).length > ONE_TIME_VALUE_BYTES) {
      return null;
    }
    return { id: oneTime.id, name: oneTime.name, sites: sites, value: value };
  }

  /** The deposit command of a one-time value for one node. It carries no user key. */
  function depositCommand(key, base, one) {
    const command = commandHead("deposit", base, key);
    command.one_time = { id: one.id, name: one.name, sites: one.sites, value: one.value };
    return command;
  }

  /** Deposits a one-time value with the nodes of the assignment of the account that verify, and
   *  registers its id on the item. oneTime is {name, sites, value}: the name and the places
   *  are what the screen showed the user. The value is sealed to the nodes as a command signed with
   *  the account signing key, and is taken by a node only while it holds a delegation of the key.
   *  When no node took it and one answered that it holds no delegation, the renew command goes out
   *  once and the deposit once more. operator is true on an app build whose screens are of the
   *  operator domain: the backend then notes that the value came through such a screen. A
   *  registration that got no answer, or an answer of a status of 500 or more, is sent again with
   *  the same id, ONE_TIME_REGISTER_TRIES times in all and within the time of the work. Neither the
   *  value nor its id is kept on the device. Returns the answer of the backend {name, state}. */
  async function depositOneTime(judged, oneTime, turn, operator) {
    const key = judged.key;
    const id = native.randomBytes(16);
    const one = readOneTime({ id: id, name: oneTime.name, sites: oneTime.sites, value: oneTime.value });
    if (one === null) {
      const long = typeof oneTime.value === "string" && utf8(oneTime.value).length > ONE_TIME_VALUE_BYTES;
      throw fail(long ? "too_large" : "invalid_input", "one-time value");
    }
    await ensureOn(key, turn);
    const make = function (base) { return depositCommand(key, base, one); };
    const taken = function (sent) { return sent.replies.some(function (reply) { return reply.ok === true; }); };
    let sent = await sendCommands(key, make, turn);
    if (!taken(sent) && sent.replies.some(function (reply) { return reply.code === "delegation_absent"; })) {
      await sendRenew(key, turn);
      if (!knowsOn(keptDelegation(key.keyId))) throw fail("delegation_off");
      sent = await sendCommands(key, make, turn);
      if (!taken(sent)) throw fail("grant_required");
    }
    if (!taken(sent)) throw fail(sent.failure === null ? "unavailable" : sent.failure);
    const body = { one_time_id: id, sites: one.sites };
    if (operator === true) body.source = "operator";
    // The value is with the nodes now. A value whose id did not reach the backend could not be used,
    // and would hold one of the places of the account at the nodes until they erase it. The backend
    // takes the registration of one value twice, and has the nodes discard the value of a
    // registration it refuses: such a registration is not sent again.
    let failure = null;
    for (let attempt = 0; attempt < ONE_TIME_REGISTER_TRIES; attempt += 1) {
      if (attempt > 0) {
        // Not within the time that is left of the work.
        if (turn !== undefined && turn !== null && turn.remaining() <= 1000 * attempt) break;
        await sleepFor(1000 * attempt);
      }
      const registered = await settled(api("PUT", VAULT_PATH + "/secret/" + oneTime.name, body, null, null, turn));
      if (registered.ok) return registered.value;
      failure = registered.error;
      const code = failureCode(failure);
      const status = failure !== null && typeof failure === "object" ? failure.status : undefined;
      if (!(code === "transport" || code === "timeout" || (Number.isInteger(status) && status >= 500))) break;
    }
    throw failure;
  }

  // ---- The logins and the cards ----

  /** A TOTP seed as the record holds it: base32 in upper case without white space. null for a text
   *  that is no such seed. */
  function totpSeed(entered) {
    const seed = entered.replace(/\s/g, "").toUpperCase();
    return /^[A-Z2-7]+=*$/.test(seed) ? seed : null;
  }

  /** Saves a login: the password and the TOTP seed each become a record of the vault. An empty one
   *  is not sent, and the backend keeps the record it has. */
  async function saveLogin(judged, fields, turn) {
    const username = fields.username.trim();
    const totp = fields.totp === "" ? "" : totpSeed(fields.totp);
    if (username === "" || typeof fields.name !== "string") throw fail("invalid_input", "login");
    if (totp === null) throw fail("invalid_input", "totp");
    const body = { name: fields.name, username: username };
    if (fields.password !== "") {
      body.password = sealVaultRecord(judged, "vault_password", jsonBytes({ value: fields.password }));
    }
    if (totp !== "") body.totp = sealVaultRecord(judged, "vault_totp", jsonBytes({ value: totp }));
    const saved = await api("PUT", VAULT_PATH + "/login", body, null, null, turn);
    return { name: typeof saved.name === "string" ? saved.name : fields.name };
  }

  /** The Luhn check of a card number. */
  function luhnValid(digits) {
    let sum = 0;
    for (let i = 0; i < digits.length; i += 1) {
      let digit = digits.charCodeAt(digits.length - 1 - i) - 48;
      if (i % 2 === 1) {
        digit *= 2;
        if (digit > 9) digit -= 9;
      }
      sum += digit;
    }
    return sum % 10 === 0;
  }

  function cardBrand(number) {
    const two = Number(number.slice(0, 2));
    const four = Number(number.slice(0, 4));
    if (number[0] === "4") return "visa";
    if ((two >= 51 && two <= 55) || (four >= 2221 && four <= 2720)) return "mastercard";
    if (two === 34 || two === 37) return "amex";
    return "card";
  }

  /** Saves a card: the number and the CVC become one record of the vault. When both are empty,
   *  neither the record nor the brand and the last four digits are sent, and the backend keeps what
   *  it has. fields: name, cardholder, number, expiry (MMYY or MMYYYY), cvc, postal, request_id. */
  async function saveCard(judged, fields, turn) {
    const number = fields.number.replace(/[\s-]/g, "");
    const cvc = fields.cvc.trim();
    const expiry = fields.expiry.replace(/[^0-9]/g, "");
    if (number !== "" && (!/^[0-9]{12,19}$/.test(number) || !luhnValid(number))) throw fail("invalid_input", "number");
    if (cvc !== "" && !/^[0-9]{3,4}$/.test(cvc)) throw fail("invalid_input", "cvc");
    if ((number === "") !== (cvc === "")) throw fail("invalid_input", "number and cvc");
    if (expiry.length !== 4 && expiry.length !== 6) throw fail("invalid_input", "expiry");
    const month = Number(expiry.slice(0, 2));
    const year = expiry.length === 4 ? 2000 + Number(expiry.slice(2)) : Number(expiry.slice(2));
    if (month < 1 || month > 12 || year < 2000 || year > 2099) throw fail("invalid_input", "expiry");
    const body = { name: fields.name, cardholder: fields.cardholder };
    if (number !== "") {
      body.brand = cardBrand(number);
      body.last4 = number.slice(-4);
    }
    body.exp_month = month;
    body.exp_year = year;
    body.postal = fields.postal;
    if (number !== "") body.value = sealVaultRecord(judged, "vault_card", jsonBytes({ number: number, cvc: cvc }));
    body.request_id = fields.request_id;
    const saved = await api("PUT", VAULT_PATH + "/card", body, null, null, turn);
    return { name: typeof saved.name === "string" ? saved.name : fields.name };
  }

  // ---- The protected screens of the vault ----
  //
  // On an app build with protected screens a vault value the user enters comes to the program as an
  // argument of an action of a protected screen only, and a saved value goes to such a screen as
  // its value revealed only. No procedure of such a build takes a vault value or returns one.

  /** Whether a text is the name of an item of a login or of a payment card. */
  function isVaultItemName(name) {
    return typeof name === "string" && name.length <= 255 && VAULT_ITEM_NAME.test(name) && name.indexOf("..") < 0;
  }

  /** The place of an ordinary screen a procedure was asked to open its panel at: the argument anchor
   *  on an app build that draws panels, or null. Without one the procedure opens its screen over
   *  the whole display. */
  function panelAnchor(args) {
    const anchor = textOf(args.anchor);
    return anchor !== "" && anchor.length <= 255 && hasPanels() ? anchor : null;
  }

  /** The way of signing in a login card names (kakao, naver, google, apple and the like), or "" for
   *  a card that names none. The panel picks the label of its user name field by it; a name the
   *  definition does not know shows the label of the other ways. */
  function loginMethod(value) {
    const method = textOf(value);
    return /^[a-z0-9_]{1,32}$/.test(method) ? method : "";
  }

  /** open_login with a place: the panel of a login card, on which the user enters the user name and
   *  the password of a site where the card stands. It ends with {name} once it saved, and the panel
   *  stays at its place, shown as saved, until the app takes it away. asks_password false is a card
   *  of a site that takes no password: the panel shows the user name alone. The key of the account
   *  is judged when the panel saves. */
  async function openLoginPanel(anchor, args, name, username) {
    const asksPassword = !(args.asks_password === false || args.asks_password === "false");
    let session = null;
    const actions = {
      save: { confirm: true, run: async function (given, actionTurn) {
        const entered = textOf(given.username).trim();
        const password = asksPassword ? textOf(given.password) : "";
        if (entered === "" || (asksPassword && password === "")) throw fail("invalid_input", "login");
        let judged = null;
        try {
          judged = await presentKey(actionTurn);
        } catch (error) {
          // The key of the account is not on this device any more: the procedure ends with that
          // failure, and the ordinary screen leads the user to the key.
          if (failureCode(error) === "key_required") cancelScreen(session, error);
          throw error;
        }
        const saved = await saveLogin(judged, { name: name, username: entered, password: password, totp: "" }, actionTurn);
        settleScreen(session, { name: saved.name }, { saved: true });
        return {};
      } },
    };
    session = await showPanel("login_card_panel", anchor, {
      username: username, focus: args.focus === "username" || args.focus === "password" ? args.focus : "none",
      reveal: givenFlag(args.reveal), asks_password: asksPassword, elevated: givenFlag(args.elevated),
      method: loginMethod(args.method), saved: false,
    }, actions);
    return session;
  }

  /** open_login: the screen on which the user enters the user name, the password and the TOTP seed
   *  of a site, and sees a password the vault made. It ends with {name} once it saved. */
  async function openLoginProcedure(args, turn) {
    const anchor = panelAnchor(args);
    // A panel opens without a request to the backend when the device holds the key it judged last.
    const judged = anchor !== null && holdsJudgedKey() ? null : await presentKey(turn);
    const name = textOf(args.name);
    if (!isVaultItemName(name)) throw fail("invalid_input", "name");
    const username = declaredText(args.username, 320);
    if (anchor !== null) return openLoginPanel(anchor, args, name, username);
    let session = null;
    const actions = {
      save: { confirm: true, run: async function (given, actionTurn) {
        const entered = textOf(given.username).trim();
        const password = textOf(given.password);
        const totp = textOf(given.totp).replace(/\s/g, "");
        // Nothing changed: the screen closes, and nothing is saved.
        if (password === "" && totp === "" && entered === username.trim()) {
          cancelScreen(session);
          return {};
        }
        const saved = await saveLogin(judged, { name: name, username: entered, password: password, totp: totp }, actionTurn);
        endScreen(session, { name: saved.name });
        return {};
      } },
      show_password: { confirm: false, run: async function (given, actionTurn) {
        await ownerAuthentication(actionTurn);
        const listed = await api("GET", VAULT_PATH + "/login/" + name + "/passwords", null, null, null, actionTurn);
        const current = listed.current;
        if (!isObject(current) || !isObject(current.record)) throw fail("record_invalid", "vault_password");
        const plain = openVaultRecord(judged.key, current.record, "vault_password");
        if (typeof plain.value !== "string" || plain.value === "") throw fail("record_invalid", "vault_password");
        revealOn(session, plain.value);
        return {};
      } },
      hide: { confirm: false, run: async function () {
        hideOn(session);
        return {};
      } },
    };
    session = await showScreen("vault_login", {
      site: name, username: username, has_password: givenFlag(args.has_password), has_totp: givenFlag(args.has_totp),
      made_by_vault: givenFlag(args.made_by_vault), revealed: null,
      character_name: declaredName(args.character_name), character_name_subject: declaredName(args.character_name_subject),
    }, Object.assign(actions, closingActions(function () { cancelScreen(session); })));
    return session;
  }

  /** open_card: the screen on which the user enters a payment card or deletes a saved one. It ends
   *  with {name} once it saved, and with {name, deleted: true} once it deleted. */
  async function openCardProcedure(args, turn) {
    const judged = await presentKey(turn);
    const name = textOf(args.name);
    const requestId = textOf(args.request_id);
    if ((name !== "" && !isVaultItemName(name)) || requestId.length > 255) throw fail("invalid_input", "card");
    const givenMonth = givenInteger(args.exp_month);
    const givenYear = givenInteger(args.exp_year);
    const month = givenMonth !== null && givenMonth >= 1 && givenMonth <= 12 ? givenMonth : 0;
    const year = givenYear !== null && givenYear >= 2000 && givenYear <= 2999 ? givenYear : 0;
    const two = function (value) { return (value < 10 ? "0" : "") + String(value); };
    let session = null;
    const actions = {
      save: { confirm: true, run: async function (given, actionTurn) {
        const number = textOf(given.number);
        // A new card has a number.
        if (name === "" && number.replace(/[\s-]/g, "") === "") throw fail("invalid_input", "number");
        const saved = await saveCard(judged, {
          name: name, cardholder: textOf(given.cardholder), number: number, expiry: textOf(given.expiry),
          cvc: textOf(given.cvc), postal: textOf(given.postal), request_id: requestId,
        }, actionTurn);
        endScreen(session, { name: saved.name });
        return {};
      } },
      delete: { confirm: true, run: async function (given, actionTurn) {
        if (name === "") throw fail("invalid_state", "no saved card");
        await api("DELETE", "/api/vault/payment_card/" + name, null, null, null, actionTurn);
        endScreen(session, { name: name, deleted: true });
        return {};
      } },
    };
    session = await showScreen("vault_card", {
      existing: name !== "",
      brand: ["visa", "mastercard", "amex", "card"].indexOf(args.brand) >= 0 ? args.brand : "",
      last4: typeof args.last4 === "string" && /^[0-9]{4}$/.test(args.last4) ? args.last4 : "",
      cardholder: declaredText(args.cardholder, 128), postal: declaredText(args.postal, 16),
      expiry: month === 0 || year === 0 ? "" : two(month) + two(year % 100), has_value: givenFlag(args.has_value),
      character_name: declaredName(args.character_name), character_name_subject: declaredName(args.character_name_subject),
    }, Object.assign(actions, closingActions(function () { cancelScreen(session); })));
    return session;
  }

  /** The places a value may be used at as a screen shows them: {sites, site_items, any_site}.
   *  any_site says that the value is used at every place. sites is the list of the places, empty
   *  for a value of every place and for a value whose places the device does not know. site_items
   *  [{site, kind, text}] names the same places with what a screen writes of each: kind is host or
   *  phone, and text the host, or the phone number without "tel:". */
  function shownSites(sites) {
    const places = Array.isArray(sites) ? sites : [];
    return {
      sites: places, any_site: sites === "any",
      site_items: places.map(function (site) {
        return isSitePhone(site) ? { site: site, kind: "phone", text: site.slice(4) } : { site: site, kind: "host", text: site };
      }),
    };
  }

  /** Whether a failure is the answer of the backend that it has no such item. */
  function isNotFound(error) {
    return error !== null && typeof error === "object" && error.status === 404;
  }

  /** Reads the item of a named secret for its screen: {state, one_time, label, sites, plain}. state
   *  is absent when the backend has no such item. sites is the places the screen shows, or null:
   *  those of the opened record for an item that holds a record (plain is its plaintext, and null
   *  when the record does not open with the key of this device), those the backend names for an
   *  item without a value (null when they have not the form of places), and none for a one-time
   *  value that is deposited: the nodes hold it, and the device keeps nothing of it. */
  async function readSecretItem(judged, name, turn) {
    const answered = await settled(api("GET", VAULT_PATH + "/secret/" + name, null, null, null, turn));
    if (!answered.ok) {
      if (!isNotFound(answered.error)) throw answered.error;
      return { state: "absent", one_time: false, label: "", sites: null, plain: null };
    }
    const item = answered.value;
    const read = {
      state: item.state === "ready" ? "ready" : "empty", one_time: item.one_time === true,
      label: declaredText(item.label, 80), sites: null, plain: null,
    };
    if (read.state === "empty") {
      read.sites = readSites(item.sites);
    } else if (!read.one_time && isObject(item.record)) {
      try {
        const plain = openVaultRecord(judged.key, item.record, "vault_secret");
        if (plain.name === name) read.plain = plain;
      } catch (error) {
        read.plain = null;
      }
      if (read.plain !== null) read.sites = read.plain.sites;
    }
    return read;
  }

  /** The places a card of an ordinary screen showed, as that screen gives them in one text: "any",
   *  or the places separated by commas and white space. null for any other value. */
  function cardSites(value) {
    if (typeof value !== "string") return null;
    const text = value.trim();
    return readSites(text === "any" ? "any" : text.split(/[\s,]+/).filter(function (part) { return part !== ""; }));
  }

  /** The places a value may be used at as the panel of a value card shows them: {site_items,
   *  any_site} of shownSites. */
  function panelSites(sites) {
    const shown = shownSites(sites);
    return { site_items: shown.site_items, any_site: shown.any_site };
  }

  /** open_secret with a place: the panel of a value card, on which the user enters the value of an
   *  item that holds none where the card stands. The panel shows the places the card showed (the
   *  argument sites) and whether the value is a one-time value (the argument once), and the value
   *  is bound to what the panel showed: the action that saves reads the item, and when its places
   *  or its kind are not the ones shown, the panel shows the item as it is and the action fails with
   *  binding_changed, so that the user enters the value once more for what the panel shows then.
   *  An item that has a value by then, or is gone, ends the procedure with invalid_state. It ends
   *  with {name, state} once it saved, and the panel stays at its place, shown as saved, until the
   *  app takes it away. The key of the account is judged when the panel saves. */
  async function openSecretPanel(anchor, args, name) {
    let sites = cardSites(args.sites);
    if (sites === null) throw fail("invalid_input", "sites");
    let oneTime = givenFlag(args.once);
    let session = null;
    const actions = {
      save: { confirm: true, run: async function (given, actionTurn) {
        let judged = null;
        try {
          judged = await presentKey(actionTurn);
        } catch (error) {
          // The key of the account is not on this device any more: the procedure ends with that
          // failure, and the ordinary screen leads the user to the key.
          if (failureCode(error) === "key_required") cancelScreen(session, error);
          throw error;
        }
        const read = await readSecretItem(judged, name, actionTurn);
        if (read.state !== "empty" || read.sites === null) {
          // The card is of an item as it was: the ordinary screen reads the item anew.
          const stale = fail("invalid_state", read.state);
          cancelScreen(session, stale);
          throw stale;
        }
        if (!sameMembers(read.sites, sites) || read.one_time !== oneTime) {
          sites = read.sites;
          oneTime = read.one_time;
          reshowScreen(session, Object.assign({ one_time: oneTime }, panelSites(sites)));
          throw fail("binding_changed", "secret");
        }
        // The name and the places bound to the value are the ones this panel showed.
        if (oneTime) {
          await depositOneTime(judged, { name: name, sites: sites, value: given.value }, actionTurn, false);
        } else {
          await api("PUT", VAULT_PATH + "/secret/" + name, {
            record: sealVaultRecord(judged, "vault_secret", secretPlaintext(given.value, name, sites, "device")), sites: sites,
          }, null, null, actionTurn);
        }
        settleScreen(session, { name: name, state: "ready" }, { saved: true });
        return {};
      } },
    };
    session = await showPanel("secret_card_panel", anchor, Object.assign({
      one_time: oneTime, focus: args.focus === "value" ? "value" : "none", reveal: givenFlag(args.reveal),
      elevated: givenFlag(args.elevated), saved: false,
    }, panelSites(sites)), actions);
    return session;
  }

  /** open_secret: the screen of one named secret. An item without a value takes one there; an item
   *  with a value shows it and the places it may be used at, and has those places changed: a place
   *  is added (add_site), a place is removed (remove_site), and the value is set to be used at every
   *  place (use_anywhere). The procedure ends when the screen closed, with {name, state, deleted}:
   *  state is the state of the item then. */
  async function openSecretProcedure(args, turn) {
    const anchor = panelAnchor(args);
    // A panel opens without a request to the backend when the device holds the key it judged last.
    const judged = anchor !== null && holdsJudgedKey() ? null : await presentKey(turn);
    const name = textOf(args.name);
    if (!SECRET_NAME.test(name)) throw fail("invalid_input", "name");
    if (anchor !== null) return openSecretPanel(anchor, args, name);
    let read = await readSecretItem(judged, name, turn);
    if (read.state === "empty" && read.sites === null) throw fail("invalid_state", "places");
    // A one-time value is deposited with nodes that hold a delegation. The user learns that the
    // delegation is off before entering a value, not after.
    if (read.one_time && read.state === "empty") await ensureOn(judged.key, turn);
    let session = null;
    const shownItem = function () {
      return Object.assign({
        label: read.label === "" ? name : read.label, state: read.state, one_time: read.one_time,
        source: read.plain === null ? "" : read.plain.source, openable: read.plain !== null,
      }, shownSites(read.sites));
    };
    const closed = function (deleted) {
      return { name: name, state: deleted ? "absent" : read.state, deleted: deleted };
    };
    // Seals the value of the item anew with other places. The value, the name and where the value
    // came from stay; the record gets a new id and a new nonce.
    const rebind = async function (places, actionTurn) {
      const plain = read.plain;
      const sites = readSites(places);
      if (sites === null) throw fail("invalid_input", "place");
      const record = sealVaultRecord(judged, "vault_secret", secretPlaintext(plain.value, name, sites, plain.source));
      await api("POST", VAULT_PATH + "/secret/" + name + "/binding", { record: record, sites: sites }, null, null, actionTurn);
      read.plain = { value: plain.value, name: name, sites: sites, source: plain.source };
      read.sites = sites;
      updateScreen(session, shownSites(sites));
      return {};
    };
    const actions = {
      save: { confirm: true, run: async function (given, actionTurn) {
        const sites = read.sites;
        if (read.state !== "empty" || sites === null) throw fail("invalid_state", read.state);
        // The name and the places bound to the value are the ones this screen showed.
        try {
          if (read.one_time) {
            await depositOneTime(judged, { name: name, sites: sites, value: given.value }, actionTurn, false);
          } else {
            await api("PUT", VAULT_PATH + "/secret/" + name, {
              record: sealVaultRecord(judged, "vault_secret", secretPlaintext(given.value, name, sites, "device")), sites: sites,
            }, null, null, actionTurn);
          }
        } catch (error) {
          // The places of the item are no more the ones the screen showed: the screen shows the item
          // as it is now, and the user enters the value once more.
          if (failureCode(error) === "binding_changed") {
            const anew = await settled(readSecretItem(judged, name, actionTurn));
            if (anew.ok) {
              read = anew.value;
              reshowScreen(session, shownItem());
            }
          }
          throw error;
        }
        read.state = "ready";
        endScreen(session, closed(false));
        return {};
      } },
      show: { confirm: false, run: async function (given, actionTurn) {
        if (read.plain === null) throw fail("record_invalid", "vault_secret");
        await ownerAuthentication(actionTurn);
        revealOn(session, read.plain.value);
        return {};
      } },
      hide: { confirm: false, run: async function () {
        hideOn(session);
        return {};
      } },
      add_site: { confirm: true, run: async function (given, actionTurn) {
        if (read.plain === null) throw fail("invalid_state", "no record of this device");
        const host = textOf(given.host);
        // A place is not mended: an upper case letter of a host is not made a lower case one. A
        // value that was used at every place is used at this place alone from here on.
        const held = Array.isArray(read.plain.sites) ? read.plain.sites : [];
        if (!(isSiteHost(host) || isSitePhone(host)) || held.indexOf(host) >= 0 || held.length >= VAULT_SITES_MAX) {
          throw fail("invalid_input", "host");
        }
        return rebind(held.concat([host]), actionTurn);
      } },
      remove_site: { confirm: true, run: async function (given, actionTurn) {
        if (read.plain === null || !Array.isArray(read.plain.sites)) throw fail("invalid_state", "no place to remove");
        // The last place stays: a value is used at the places it names, or at every place.
        const left = read.plain.sites.filter(function (host) { return host !== given.host; });
        if (left.length === read.plain.sites.length || left.length === 0) throw fail("invalid_input", "host");
        return rebind(left, actionTurn);
      } },
      use_anywhere: { confirm: true, run: async function (given, actionTurn) {
        if (read.plain === null) throw fail("invalid_state", "no record of this device");
        return rebind("any", actionTurn);
      } },
      delete: { confirm: true, run: async function (given, actionTurn) {
        // An item the backend has no more is deleted already, which is what the user asked for.
        const answered = await settled(api("DELETE", VAULT_PATH + "/secret/" + name, null, null, null, actionTurn));
        if (!answered.ok && !isNotFound(answered.error)) throw answered.error;
        endScreen(session, closed(true));
        return {};
      } },
    };
    session = await showScreen("vault_secret", Object.assign({
      name: name, revealed: null,
      character_name: declaredName(args.character_name), character_name_subject: declaredName(args.character_name_subject),
    }, shownItem()), Object.assign(actions, closingActions(function () { endScreen(session, closed(false)); })));
    // The screen shows and changes a value: however it closed, the procedure ends with its result.
    return { finished: session.finished.then(function (result) { return result; }, function () { return closed(false); }) };
  }

  /** open_secret_add: the screen on which the user makes a named secret: its label and its value,
   *  and a site when the user wants the value used at that site alone. It ends with {name, state}
   *  once it saved. Without a site the value is used at every place, and with one at that site.
   *  The screen names the character with the text the ordinary screen declared (character_name). */
  async function openSecretAddProcedure(args, turn) {
    const judged = await presentKey(turn);
    let session = null;
    const actions = {
      save: { confirm: true, run: async function (given, actionTurn) {
        const label = textOf(given.label).trim();
        const host = textOf(given.host);
        const sites = host === "" ? "any" : readSites([host]);
        if (label === "" || Array.from(label).length > 80 || hasControl(label) || sites === null) {
          throw fail("invalid_input", "secret");
        }
        // The value is checked before the item is made, whatever name the item gets.
        secretPlaintext(given.value, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", sites, "device");
        const made = await api("POST", VAULT_PATH + "/secret", { label: label, sites: sites }, null, null, actionTurn);
        const name = textOf(made.name);
        const named = SECRET_NAME.test(name);
        try {
          if (!named) throw fail("unavailable", "name");
          await api("PUT", VAULT_PATH + "/secret/" + name, {
            record: sealVaultRecord(judged, "vault_secret", secretPlaintext(given.value, name, sites, "device")), sites: sites,
          }, null, null, actionTurn);
        } catch (failure) {
          // The item this action made holds no value: it is removed again.
          if (named) await settled(api("DELETE", VAULT_PATH + "/secret/" + name));
          throw failure;
        }
        endScreen(session, { name: name, state: "ready" });
        return {};
      } },
    };
    session = await showScreen("vault_secret_add", { character_name: declaredName(args.character_name) },
      Object.assign(actions, closingActions(function () { cancelScreen(session); })));
    return session;
  }
  // ---- compat_bridge.js ----
  // The app builds whose secure executor has no operation appState: what such a build lacks is made
  // from the operations and the events it has. Every function here runs in such a runtime only.

  const COMPAT_KEY_SERVICE = "com.pickle.client.secure.master-key";
  const COMPAT_KEY_NAMES = "compat.key_names";
  const COMPAT_KEY_NAMES_MAX = 32;

  // Whether the app is on the screen and whether an account is logged in, as the events told. Such
  // a build does not say whether the app is on the screen when the executor starts: the work of
  // start is done as if it were.
  let compatForeground = true;
  let compatSignedIn = true;

  /** The env of the device: local for a debug build, otherwise the server target of the build. */
  function compatDeviceEnv() {
    const info = native.deviceInfo();
    return info.debug_build === true ? "local" : String(info.server_target);
  }

  function compatAppState() {
    return { foreground: compatForeground, signed_in: compatSignedIn };
  }

  /** The running program: the version the assembly wrote, and no SHA-256 of the source (such a
   *  build receives, verifies and replaces the program by itself). */
  function compatProgramInfo() {
    return { version: VERSION, sha256: "" };
  }

  /** The account the app is bound to. */
  function compatUserId() {
    const user = native.deviceInfo().user_id;
    return typeof user === "string" ? user : "";
  }

  /** Whether a kept value of this module has its form. */
  function compatStoredForm(key, value) {
    if (key === COMPAT_KEY_NAMES) {
      return Array.isArray(value.names) && value.names.length <= COMPAT_KEY_NAMES_MAX &&
        value.names.every(function (name) { return typeof name === "string" && KEY_ITEM_NAME.test(name); });
    }
    return false;
  }

  function compatKeyItem(name) {
    return { service: COMPAT_KEY_SERVICE, account: name, synchronizable: true };
  }

  /** The names of the items this module knows: the ones it noted, in the order it noted them. */
  function compatNotedNames() {
    const kept = readStored(COMPAT_KEY_NAMES);
    return kept === null ? [] : kept.names;
  }

  function compatNoteName(name) {
    const names = compatNotedNames().filter(function (noted) { return noted !== name; });
    names.push(name);
    writeStored(COMPAT_KEY_NAMES, { names: names.slice(-COMPAT_KEY_NAMES_MAX) });
  }

  /** The names of the master key items: such a build cannot list the items of the platform secret
   *  store, so the names are the ones this module noted and the name of the item of the programs
   *  before the rebuild (the account id). */
  function compatKeyStoreNames() {
    const names = compatNotedNames().slice();
    const earlier = compatUserId();
    if (earlier !== "" && names.indexOf(earlier) < 0) names.push(earlier);
    return names;
  }

  function compatKeyStoreRead(name) {
    return native.keychainGet(compatKeyItem(name));
  }

  /** Makes the item of a master key. An item of that name that exists stays as it is: key_exists.
   *  No item is ever removed. */
  function compatKeyStoreAdd(name, value) {
    const item = compatKeyItem(name);
    if (native.keychainGet(item) !== null) throw fail("key_exists", name);
    native.keychainSet({
      service: item.service, account: item.account, value: value, synchronizable: true,
      accessible: "after_first_unlock",
    });
    compatNoteName(name);
    return null;
  }

  /** Looks for the item of the key the backend says the account uses. A device that received the
   *  item through the platform account store (a second device, a device on which the app was
   *  installed anew) does not know its name; such a build reads an item whose name is given. The
   *  item counts only when its value is a master key of that key_id. */
  function compatLearnKey(keyId) {
    const name = "k." + keyId;
    if (compatNotedNames().indexOf(name) >= 0) return;
    try {
      const value = native.keychainGet(compatKeyItem(name));
      const bytes = typeof value === "string" ? b64uBytes(value) : null;
      if (bytes !== null && bytes.length === 32 && deriveKeys(b64u(bytes)).keyId === keyId) compatNoteName(name);
    } catch (error) {
      if (failureCode(error) === "cancelled") throw error;
    }
  }

  /** An event of such a build as the events of the structure: session_ready is start, foreground is
   *  foreground, push is push, account_end is the end of the session. At a push no command that
   *  carries the user key is made. */
  function compatEvent(name, payload) {
    if (name === "session_ready") {
      compatForeground = true;
      compatSignedIn = true;
      compatStart();
      handleEvent("start", null);
    } else if (name === "foreground") {
      compatForeground = true;
      handleEvent("foreground", null);
    } else if (name === "background") {
      compatForeground = false;
    } else if (name === "push") {
      handleEvent("push", payload);
    } else if (name === "account_end") {
      compatSignedIn = false;
      handleEvent("session", { signed_in: false });
    }
  }
  // ---- compat_keys.js ----
  // The master key items the programs before the rebuild made.

  /** The keys of an item whose name is not "k." and a key_id: a value of 32 bytes is a master key,
   *  and its key_id is computed from it. The keys are computed from a master key as before the
   *  rebuild, so the credential records encrypted under that key open as they are. */
  function compatDeviceKey(name, masterKey) {
    return deriveKeys(masterKey);
  }
  // ---- compat_migrate.js ----
  // What the user set before the rebuild: the setting of the delegation becomes the first setting of
  // the key, and the delegations the nodes of the structure before the rebuild hold are revoked.

  // The time of a node after which nothing is moved: 2027-11-01T00:00:00Z. A setting record of the
  // rebuilt structure is removed a year after it was written, and a move after that could turn on a
  // delegation the user turned off since.
  const MIGRATE_UNTIL_MS = 1825027200000;
  const COMPAT_LEDGER_SERVICE = "com.pickle.client.secure.ledger";
  const COMPAT_LEDGER_STORE_KEY = "ledger";

  function compatWhole(value) {
    return Number.isSafeInteger(value) && value >= 0 ? value : 0;
  }

  /** Reads the ledger a program before the rebuild kept (a JSON text) for what the user set: when
   *  the delegation was last turned off and on, the period in days with the time it was set, and
   *  whether a grant command ever succeeded. null for a text that is no such ledger. */
  function compatReadLedger(json) {
    const raw = parseJson(json);
    if (!isObject(raw) || raw.v !== 1) return null;
    const nodes = isObject(raw.nodes) ? raw.nodes : {};
    let granted = false;
    for (const id of Object.keys(nodes)) {
      if (isObject(nodes[id]) && compatWhole(nodes[id].granted_ms) > 0) granted = true;
    }
    return {
      revoked_ms: compatWhole(raw.revoked_ms), resumed_ms: compatWhole(raw.resumed_ms),
      ttl_days: isPeriod(raw.ttl_days) ? raw.ttl_days : FIRST_PERIOD_DAYS, ttl_set_ms: compatWhole(raw.ttl_set_ms),
      granted: granted,
    };
  }

  /** The merge of two such ledgers: the later turning off, the later turning on, the period that was
   *  set later. */
  function compatMergeLedger(a, b) {
    const later = b.ttl_set_ms > a.ttl_set_ms ? b : a;
    return {
      revoked_ms: Math.max(a.revoked_ms, b.revoked_ms), resumed_ms: Math.max(a.resumed_ms, b.resumed_ms),
      ttl_days: later.ttl_days, ttl_set_ms: later.ttl_set_ms, granted: a.granted || b.granted,
    };
  }

  /** The ledgers on the device: the value kept in the device store and the item of the platform
   *  secret store. An app build without those operations has neither. */
  function compatLocalLedgers() {
    const found = [];
    try {
      const kept = compatReadLedger(native.storeGet(COMPAT_LEDGER_STORE_KEY));
      if (kept !== null) found.push(kept);
    } catch (error) {
      if (failureCode(error) === "cancelled") throw error;
    }
    if (!has("keychainGet")) return found;
    try {
      const item = native.keychainGet({ service: COMPAT_LEDGER_SERVICE, account: compatUserId(), synchronizable: true });
      const bytes = typeof item === "string" ? b64uBytes(item) : null;
      const decoded = bytes === null ? null : utf8Text(bytes);
      const kept = decoded === null ? null : compatReadLedger(decoded);
      if (kept !== null) found.push(kept);
    } catch (error) {
      if (failureCode(error) === "cancelled") throw error;
    }
    return found;
  }

  // What the ledgers on the device say (compatLocalSetting), read once in a runtime.
  let compatLocalRead = false;
  let compatLocalFound = null;

  /** What the ledgers on the device say the user set, {off, days}, or null when there is none. It is
   *  what an ordinary screen shows of a key whose setting the device does not know yet. */
  function compatLocalSetting() {
    if (!compatLocalRead) {
      compatLocalRead = true;
      let merged = null;
      for (const ledger of compatLocalLedgers()) merged = merged === null ? ledger : compatMergeLedger(merged, ledger);
      compatLocalFound = merged === null ? null : { off: merged.revoked_ms > merged.resumed_ms, days: merged.ttl_days };
    }
    return compatLocalFound;
  }

  /** Opens the ledger the devices of the account shared through the backend, sealed under a key
   *  derived from the master key and bound to the account and the key_id. null when there is none,
   *  when it is of another key or when it does not open. */
  function compatOpenLedger(key, userId, shared) {
    if (!isObject(shared) || shared.key_id !== key.keyId || typeof shared.nonce !== "string" ||
        typeof shared.ct !== "string") {
      return null;
    }
    try {
      const ledgerKey = native.hkdf("sha256", key.masterKey, null, b64u(utf8("pickle.secure.v1.ledger")), 32);
      const plain = bytesOf(native.aeadOpen({
        alg: "chacha20poly1305", key: ledgerKey, nonce: shared.nonce,
        aad: b64u(utf8("pickle.secure.v1.ledger\n" + userId + "\n" + key.keyId)), ciphertext: shared.ct,
      }));
      const decoded = utf8Text(plain);
      return decoded === null ? null : compatReadLedger(decoded);
    } catch (error) {
      return null;
    }
  }

  /** Moves what the user set before the rebuild to the key the account uses, for a device that
   *  never kept a setting of the key, right after a verified node listed no setting record of it
   *  (timeMs: the time of that node). Returns what keepNoRecord keeps: {period_days} when "no
   *  record" may be kept (nothing to move, or a time after MIGRATE_UNTIL_MS), and null when
   *  keepNoRecord keeps nothing: the app is not on the screen, the backend did not answer the
   *  request of the shared ledger with 200 or 404 (a move from the device alone would miss a
   *  turning off of another device), the command of the move was not confirmed, or its answer was
   *  followed already.
   *
   *  A setting of on goes out as a set command that shows "no setting": a node records it only
   *  while the key has no setting record, so in whatever order the devices of an account do this,
   *  the setting is recorded once. A setting of off goes out as an off command, which carries no
   *  user key: off becomes the first setting record of the key, and the move of another device
   *  that could not read the off from the shared ledger finds a setting and is refused. A node
   *  records off whatever it reads, so that command leaves only here, right after a node listed no
   *  record; an off no node confirmed keeps nothing, and the next read that finds no record sends
   *  it again.
   *
   *  Where no delegation is moved to the rebuilt structure, the delegations the nodes before the
   *  rebuild may hold for the account are revoked. The backend learns from it that the delegation
   *  of the account is off. */
  async function compatMigrate(key, timeMs) {
    const unmoved = function (days) {
      compatRevokeEarlier(key).then(noop, noop);
      return { period_days: days };
    };
    if (timeMs > MIGRATE_UNTIL_MS) return unmoved(FIRST_PERIOD_DAYS);
    if (appState().foreground !== true) return null;
    const judged = judgedKey();
    if (judged === null) return null;
    const answered = await settled(api("GET", "/api/secure/ledger"));
    let merged = null;
    if (answered.ok) merged = compatOpenLedger(key, judged.userId, answered.value.ledger);
    else if (answered.error === null || typeof answered.error !== "object" || answered.error.status !== 404) return null;
    for (const ledger of compatLocalLedgers()) merged = merged === null ? ledger : compatMergeLedger(merged, ledger);
    if (merged === null || !(merged.granted || merged.revoked_ms > 0 || merged.resumed_ms > 0 || merged.ttl_set_ms > 0)) {
      return unmoved(FIRST_PERIOD_DAYS);
    }
    const firstGen = randomGen();
    const guard = function () {
      return keptDelegation(key.keyId) === null && appState().foreground === true ? null : "invalid_state";
    };
    if (merged.revoked_ms > merged.resumed_ms) {
      compatRevokeEarlier(key).then(noop, noop);
      await sendCommands(key, function (base) { return offCommand(key, base, firstGen); }, null, guard);
      // An answer that stated a setting was followed: the device keeps it now, with the period the
      // user had set before the rebuild, which the next turning on offers.
      const kept = keptDelegation(key.keyId);
      if (kept !== null && !knowsOn(kept) && kept.period_days !== merged.ttl_days) {
        writeStored("delegation." + key.keyId, { setting: kept.setting, off_pending: kept.off_pending, period_days: merged.ttl_days });
        publishState();
      }
      return null;
    }
    const sent = await sendCommands(key, function (base) {
      return setCommand(key, base, null, merged.ttl_days, firstGen);
    }, null, guard);
    // The delegations of the nodes before the rebuild are revoked only after a node of the rebuilt
    // structure answered that it holds the delegation: until then the calls of the account go on.
    if (delegationPlaced(sent)) compatRevokeEarlier(key).then(noop, noop);
    return null;
  }

  /** A device that never kept a setting of the key the account uses read setting records of it:
   *  another device of the account moved what the user set before the rebuild. A turning off, or a
   *  shorter period, that this device knows from its own ledger may not have reached the shared
   *  ledger when that device moved, and the move then left the user key at the nodes for longer
   *  than the user set. This device moves the setting that way, once: an off command when the
   *  ledgers say off, and a set command that shows the setting read and sets the shorter period
   *  when the user had set one. It never turns a delegation on and never sets a longer period.
   *
   *  It does so only while every setting record of the key is the on of one gen (no one changed
   *  the setting since the move) and the time of the node (timeMs) is not after MIGRATE_UNTIL_MS:
   *  an old ledger must not undo what the user set in the rebuilt structure.
   *
   *  Returns "none" when there is nothing to move (the caller follows the setting read), "followed"
   *  when a command was answered and the answer was followed, and "pending" when the shared ledger
   *  was not answered with 200 or 404, the app is not on the screen or no node confirmed the
   *  command: the device keeps nothing then, sends no user key, and does this again at its next
   *  read. */
  async function compatReconcile(key, records, setting, timeMs) {
    if (setting === null || setting.state !== "on" || timeMs > MIGRATE_UNTIL_MS) return "none";
    for (const record of records) {
      if (record.gen !== setting.gen || record.state !== "on") return "none";
    }
    const judged = judgedKey();
    if (judged === null || judged.keyId !== key.keyId) return "none";
    if (appState().foreground !== true) return "pending";
    const answered = await settled(api("GET", "/api/secure/ledger"));
    let merged = null;
    if (answered.ok) merged = compatOpenLedger(key, judged.userId, answered.value.ledger);
    else if (answered.error === null || typeof answered.error !== "object" || answered.error.status !== 404) return "pending";
    for (const ledger of compatLocalLedgers()) merged = merged === null ? ledger : compatMergeLedger(merged, ledger);
    if (merged === null) return "none";
    const off = merged.revoked_ms > merged.resumed_ms;
    const shorter = merged.ttl_set_ms > 0 && merged.ttl_days < setting.days;
    if (!off && !shorter) return "none";
    const firstGen = randomGen();
    const guard = function () {
      return keptDelegation(key.keyId) === null && appState().foreground === true ? null : "invalid_state";
    };
    if (off) {
      compatRevokeEarlier(key).then(noop, noop);
      await sendCommands(key, function (base) { return offCommand(key, base, firstGen); }, null, guard);
      const kept = keptDelegation(key.keyId);
      if (kept !== null && !knowsOn(kept) && kept.period_days !== merged.ttl_days) {
        writeStored("delegation." + key.keyId, { setting: kept.setting, off_pending: kept.off_pending, period_days: merged.ttl_days });
        publishState();
      }
    } else {
      await sendCommands(key, function (base) {
        return setCommand(key, base, setting, merged.ttl_days, firstGen);
      }, null, guard);
    }
    return keptDelegation(key.keyId) === null ? "pending" : "followed";
  }

  /** The node and the sealing public key of a node of the structure before the rebuild, read from
   *  its attestation response without verifying it. null when they cannot be read. */
  function compatEarlierBinding(response) {
    const document = b64uBytes(member(response, "document"));
    if (document === null) return null;
    let bytes = null;
    if (response.platform === "nitro") {
      const cose = cborDecode(document);
      const fields = Array.isArray(cose) && cose.length === 4 && cose[2] instanceof Uint8Array ? cborDecode(cose[2]) : null;
      const userData = fields instanceof Map ? fields.get("user_data") : null;
      bytes = userData instanceof Uint8Array ? userData : null;
    } else {
      bytes = b64uBytes(member(jsonOfBytes(document), "binding"));
    }
    const binding = bytes === null || bytes.length > 512 ? undefined : jsonOfBytes(bytes);
    const sign = b64uOfLength(member(binding, "sign"), 32);
    const seal = b64uOfLength(member(binding, "seal"), 32);
    return sign === null || seal === null ? null : { node: b64u(sign), seal: b64u(seal) };
  }

  // When this runtime last began to revoke the delegations of the nodes before the rebuild.
  let compatRevokeAt = null;
  // Within this time of such a revoking, a setting of off the device learns starts no other one.
  const COMPAT_REVOKE_AGAIN_MS = 30000;

  /** A device learned from a node that the delegation of a key is off, and its user did not turn
   *  it off on this device: the delegations the nodes before the rebuild hold for the account are
   *  revoked once. Another device that still ran a program before the rebuild may have handed
   *  them a delegation after the turning off. */
  function compatLearnedOff(keyId) {
    const now = native.nowMs();
    if (compatRevokeAt !== null && now >= compatRevokeAt && now - compatRevokeAt < COMPAT_REVOKE_AGAIN_MS) return;
    const key = deviceKey(keyId);
    if (key !== null) compatRevokeEarlier(key).then(noop, noop);
  }

  /** At an app that came to the screen, on a device that knows that the delegation of the key the
   *  account uses is not on (off, an off that waits for its confirmation, or no record of a
   *  setting): the delegations the nodes before the rebuild hold for the account are revoked once
   *  more. The revoke command of an earlier turning off may not have reached one of those nodes,
   *  and another device that still runs a program before the rebuild hands them a delegation again
   *  at each of its events. */
  function compatKeepRevoked(key) {
    const now = native.nowMs();
    if (compatRevokeAt !== null && now >= compatRevokeAt && now - compatRevokeAt < COMPAT_REVOKE_AGAIN_MS) return;
    compatRevokeEarlier(key).then(noop, noop);
  }

  /** Sends the revoke command of the structure before the rebuild to every node of its pool, for the
   *  key the account uses. The command carries no secret, so those nodes are not verified. Once
   *  that pool is gone the backend answers 404 and nothing is sent. The outcome decides nothing. */
  async function compatRevokeEarlier(key) {
    const judged = judgedKey();
    if (judged === null || judged.keyId !== key.keyId) return;
    compatRevokeAt = native.nowMs();
    let listed = null;
    try {
      listed = await api("GET", "/api/secure/nodes", null, { nonce: native.randomBytes(32) });
    } catch (error) {
      return;
    }
    for (const response of Array.isArray(listed.nodes) ? listed.nodes : []) {
      try {
        const target = compatEarlierBinding(response);
        if (target === null || typeof response.challenge !== "string") continue;
        const payload = jsonBytes({
          v: 1, type: "revoke", user_id: judged.userId, node: target.node, challenge: response.challenge,
          sign_pk: key.signPk,
        });
        const sig = native.ed25519Sign(key.signSeed, b64u(concat(utf8("pickle.secure.v1.command\n"), payload)));
        const sealed = native.hpkeSeal({
          kem: "x25519", kdf: "sha256", aead: "chacha20poly1305", recipientPublicKey: target.seal,
          info: b64u(utf8("pickle.secure.v1.message")), aad: b64u(utf8(target.node)),
          plaintext: b64u(jsonBytes({ payload: b64u(payload), sig: sig })),
        });
        await settled(api("POST", "/api/secure/nodes/" + target.node + "/messages", {
          envelope: { v: 1, node: target.node, enc: sealed.enc, ct: sealed.ciphertext },
        }));
      } catch (error) {
        continue;
      }
    }
  }
  // ---- compat_log.js ----
  // The records the nodes before the rebuild wrote. The backend reads them from the bucket of that
  // structure and gives their contents; this module opens them with the log decryption key and makes
  // items like those of the records of the rebuilt structure. These rows are what the operator
  // domain read and gave: it can leave them out, and they are not counted into the uses of the last
  // seven days.

  /** The body of a record of the structure before the rebuild from what the backend gave: the
   *  base64url of the JSON of the body, or the stored object {body, sig} as an object, as a JSON
   *  text or as the base64 of one. null for anything else. */
  function compatEntryBody(value, depth) {
    let parsed = null;
    if (isObject(value)) {
      parsed = value;
    } else if (typeof value === "string" && value !== "") {
      if (value[0] === "{") {
        parsed = parseJson(value);
      } else {
        const direct = b64uBytes(value);
        const bytes = direct === null ? b64Bytes(value) : direct;
        const decoded = bytes === null ? null : utf8Text(bytes);
        parsed = decoded === null ? null : parseJson(decoded);
      }
    }
    if (!isObject(parsed)) return null;
    if (typeof parsed.body === "string" && parsed.ct === undefined) return depth > 0 ? null : compatEntryBody(parsed.body, 1);
    return parsed;
  }

  /** The item of one event of the structure before the rebuild. A grant a node accepted is a row of
   *  the delegation being on; a kind the rows of the rebuilt structure do not have is a row of kind
   *  other that names it. */
  function compatEarlierItem(id, timeMs, event) {
    const kind = event.t;
    const provider = textOf(event.provider);
    const item = newItem(id, timeMs, "other");
    item.context = declaredText(event.context, DECLARED_CONTEXT_CHARS);
    item.provider = provider;
    item.service = provider;
    if (kind === "grant_accepted") {
      const days = Number.isSafeInteger(event.not_after_ms) ? Math.round((event.not_after_ms - timeMs) / DAY_MS) : 0;
      item.kind = "access_on";
      item.detail = isPeriod(days) ? String(days) : "";
    } else if (kind === "grant_revoked") {
      item.kind = "access_off";
    } else if (kind === "connection_created") {
      item.kind = "connected";
    } else if (kind === "connection_removed") {
      item.kind = "disconnected";
    } else if (kind === "credential_refreshed") {
      item.kind = "signed_in";
    } else if (kind === "credential_sealed") {
      item.kind = event.renewal === true ? "signed_in" : "connected";
    } else if (kind === "provider_request") {
      const method = textOf(event.method);
      const host = textOf(event.host);
      const path = textOf(event.path);
      item.kind = "request";
      item.service = serviceOf(provider, host, path);
      item.action = requestAction(method, host, path, event.context);
      item.method = method;
      item.target = host + path;
      item.request = true;
    } else if (kind === "mail_request") {
      const request = isObject(event.request) ? event.request : {};
      item.kind = "request";
      item.action = event.operation === "submit" ? "send_mail" : event.operation === "verify" ? "verify" : "read";
      item.method = textOf(event.operation);
      item.target = event.operation === "submit" && Array.isArray(request.recipients)
        ? request.recipients.filter(function (one) { return typeof one === "string"; }).join(", ")
        : textOf(request.mailbox);
      item.request = true;
    } else if (kind === "secret_released") {
      item.kind = "filled";
      item.field = textOf(event.field);
      item.detail = originHost(event.origin);
    } else if (kind === "totp_issued") {
      item.kind = "code";
      item.detail = originHost(event.origin);
    } else {
      item.detail = declaredText(kind, DECLARED_TEXT_CHARS);
    }
    return item;
  }

  /** From what time on the grant events of the nodes before the rebuild are no rows of the access
   *  log of a key. settings is the setting records of the key a verified node listed to their end,
   *  or null when that list was not read.
   *
   *  Once a key has a setting record, the setting of its delegation is what those records state,
   *  and the rows of the delegation are made from them. What the nodes before the rebuild recorded
   *  about the delegation from then on states no setting of the user: the move of the setting
   *  revokes the delegations those nodes held (compatMigrate), and every such node records that as
   *  a grant it revoked, right after the setting record that says the delegation is on. Shown as
   *  rows, those records would tell the user that the access was turned off when it was not. So
   *  the grant events of those nodes are rows only up to EARLIER_GRANT_SLACK_MS before the first
   *  setting record of the key. A key with no setting record shows all of them (0), and a reading
   *  that did not learn the setting records shows none (1): it cannot tell the two apart. */
  function compatGrantCut(settings) {
    if (settings === null) return 1;
    let first = 0;
    for (const record of settings) {
      if (record.time_ms > 0 && (first === 0 || record.time_ms < first)) first = record.time_ms;
    }
    return first === 0 ? 0 : Math.max(1, first - EARLIER_GRANT_SLACK_MS);
  }

  /** The items of one record of the structure before the rebuild, or none when it is of another key
   *  or does not open. cutMs: the grant events at or after this time are left out (0: none is). */
  function compatEarlierItems(key, entry, cutMs) {
    try {
      const body = compatEntryBody(member(entry, "body"), 0);
      if (body === null || body.key_id !== key.keyId || [1, 2, 3].indexOf(body.v) < 0) return [];
      const aad = [body.node, body.user_id, body.key_id, String(body.seq)].join("\n");
      const plain = bytesOf(native.hpkeOpen({
        kem: "x25519", kdf: "sha256", aead: "chacha20poly1305", recipientPrivateKey: key.logSk,
        enc: body.enc, info: b64u(utf8("pickle.secure.v" + String(body.v) + ".log-entry")), aad: b64u(utf8(aad)),
        ciphertext: body.ct,
      }));
      const decoded = utf8Text(plain);
      const opened = decoded === null ? undefined : parseJson(decoded);
      const events = body.v === 1 ? [opened] : opened;
      if (!Array.isArray(events)) return [];
      const base = "x" + textOf(body.node).slice(0, 8) + "." + String(body.seq) + ".";
      const recorded = Number.isSafeInteger(entry.time_ms) && entry.time_ms > 0 ? entry.time_ms
        : Number.isSafeInteger(body.time_ms) ? body.time_ms : 0;
      const items = [];
      events.forEach(function (event, index) {
        if (!isObject(event) || typeof event.t !== "string") return;
        const time = Number.isSafeInteger(event.time_ms) && event.time_ms > 0 ? event.time_ms : recorded;
        if (time <= 0) return;
        if (cutMs > 0 && time >= cutMs && (event.t === "grant_accepted" || event.t === "grant_revoked")) return;
        items.push(compatEarlierItem(base + String(index), time, event));
      });
      return items;
    } catch (error) {
      return [];
    }
  }

  /** Reads the next records of the structure before the rebuild into the place, latest first. A
   *  request that fails ends the reading of them for this place: the screen shows the access log
   *  without those rows, and the failure is no problem to tell. */
  async function compatEarlierFetch(key, state, turn) {
    let answered = null;
    try {
      answered = await api("POST", "/api/secure/earlier-log", { before_ms: state.beforeMs, limit: PAGE_ITEMS }, null,
        null, turn);
    } catch (error) {
      state.more = false;
      return;
    }
    const entries = Array.isArray(answered.entries) ? answered.entries : [];
    let oldest = state.beforeMs;
    for (const entry of entries) {
      const time = isObject(entry) && Number.isSafeInteger(entry.time_ms) ? entry.time_ms : 0;
      if (time > 0 && (oldest === 0 || time < oldest)) oldest = time;
      const items = compatEarlierItems(key, entry, state.cutMs);
      if (items.length > 0) state.buffer.push({ time_ms: time > 0 ? time : items[0].time_ms, items: items });
    }
    state.more = answered.has_more === true && entries.length > 0 && oldest !== state.beforeMs;
    state.beforeMs = oldest;
  }

  /** The items of the records of the structure before the rebuild for one page of the access log.
   *  floor is the time of the oldest record of the page when newer records remain beyond it (then
   *  only the earlier records not older than it are taken), or 0 when the records of the rebuilt
   *  structure are all read (then the page is filled up to PAGE_ITEMS records). Returns
   *  {items, more}. */
  async function compatEarlierRows(key, place, floor, taken, turn) {
    if (place.earlier === null) place.earlier = { buffer: [], beforeMs: 0, more: true, cutMs: place.grantCutMs };
    const state = place.earlier;
    if (state.buffer.length === 0 && state.more) await compatEarlierFetch(key, state, turn);
    let items = [];
    let room = floor > 0 ? state.buffer.length : Math.max(0, PAGE_ITEMS - taken);
    while (room > 0 && state.buffer.length > 0 && (floor === 0 || state.buffer[0].time_ms >= floor)) {
      items = items.concat(state.buffer.shift().items);
      room -= 1;
    }
    return { items: items, more: state.buffer.length > 0 || state.more };
  }
  // ---- compat_ui.js ----
  // The app builds without protected screens: the procedures their ordinary screens call and the
  // values those screens read, in the forms of the programs before the rebuild. In such a build a
  // secret value passes an input of the UI definition and the turning on and off of the delegation
  // comes from an action of the UI definition; what the protected screens are for holds once the
  // app of the device is a build that has them.

  // ---- The published values ----

  // The places of the later pages of the access log the ordinary screen draws: {id, before_ms,
  // after_day, rows, opened}, and the pages read, by their before_ms.
  let compatPages = [];
  let compatPagesRead = new Map();
  // The setting up of the mail the user left to the character agent from this runtime.
  let compatMailSetup = null;
  // Whether this runtime judged the key of the account (the ready value such a build reads).
  let compatJudged = false;

  /** Publishes everything such a build reads anew at the start of a runtime, so nothing a program
   *  before this one left there stays: no state of a problem, no transfer, no page of the log. */
  function compatStart() {
    compatPages = [];
    compatPagesRead = new Map();
    compatMailSetup = null;
    compatJudged = false;
    native.publish({
      state: { error: null, transfer: null, mail_setup: null },
      runtime: {
        ready: false, log_pages: [], transfer_code: null, named_secrets: false, program_stale: null,
        log_rounds: null, rejected_nodes: null, account_mismatch: null, protected_sheets: null,
      },
    });
  }

  /** Whether the delegation is on, as such a build shows it: {state, not_after_ms}. state is active
   *  (the device knows it is on), off, or none (the device does not know the setting yet, and the
   *  ledger a program before the rebuild kept on the device does not say off). */
  function compatGrant(keyId) {
    const kept = keyId === null ? null : keptDelegation(keyId);
    if (kept === null) {
      const local = compatLocalSetting();
      return { state: local !== null && local.off ? "off" : "none", not_after_ms: 0 };
    }
    if (!knowsOn(kept)) return { state: "off", not_after_ms: 0 };
    return { state: "active", not_after_ms: commandState(keyId).deadlineMs };
  }

  /** The period in days such a build shows. */
  function compatGrantDays(keyId) {
    const kept = keyId === null ? null : keptDelegation(keyId);
    if (kept === null) {
      const local = compatLocalSetting();
      return local === null ? FIRST_PERIOD_DAYS : local.days;
    }
    return knowsOn(kept) ? kept.setting.days : kept.period_days;
  }

  /** Publishes the values of the key, the delegation and the log in the forms of the programs
   *  before the rebuild. The state of the log is verified once this device read the log of the key,
   *  and pending before that; no state of a problem exists. Until this runtime judged the key of
   *  the account, the key state is the one the device last judged; a device that never judged one
   *  with this program leaves the published key state as it is. */
  function compatPublishState() {
    const judged = judgedKey();
    const kept = readStored("account");
    const keyId = judged !== null ? judged.keyId : kept === null ? null : kept.key_id;
    const held = keyId !== null && deviceKey(keyId) !== null;
    const read = keyId === null ? null : readStored("log." + keyId);
    const state = {
      grant: compatGrant(held ? keyId : null),
      grant_days: compatGrantDays(held ? keyId : null),
      log: { status: read !== null && read.read_ms > 0 ? "verified" : "pending", verified_ms: read === null ? 0 : read.read_ms },
    };
    if (judged !== null || keyId !== null) {
      state.key_state = judged !== null ? judged.keyState : held ? "present" : "waiting";
      state.key_id = keyId;
    }
    if (judged !== null) compatJudged = true;
    const runtime = { ready: compatJudged };
    if (judged !== null) {
      state.named_secrets = judged.namedSecrets;
      runtime.named_secrets = judged.namedSecrets;
    }
    native.publish({ state: state, runtime: runtime });
  }

  /** Publishes the transfer of a master key as the transfer screen of such a build reads it. The
   *  code goes to the runtime values only, which the executor hands to its own transfer screen. */
  function compatPublishTransfer() {
    native.publish({ state: { transfer: transferView() }, runtime: { transfer_code: transferShownCode() } });
  }

  // ---- The key ----

  async function compatSync(args, turn) {
    const judged = await judgeKey(turn);
    wake();
    compatPublishState();
    return { key_state: judged.keyState };
  }

  /** Makes the key of an account that has none (create_key) or replaces the key of an account whose
   *  key is not on this device (reset_key), without a protected screen: the press of the button of
   *  the UI definition that called the procedure is the confirmation of the user. The set command
   *  shows "no setting" and sets on for FIRST_PERIOD_DAYS days. */
  async function compatMakeKey(replace, turn) {
    const judged = await judgeKey(turn);
    if (replace && judged.keyState !== "waiting") throw fail("invalid_state", judged.keyState);
    if (!replace && judged.keyState !== "absent") return { key_state: judged.keyState, key_id: judged.keyId };
    try {
      const made = await makeKey(judged, replace, turn);
      await settled(judgeKey(turn));
      return made;
    } catch (error) {
      if (failureCode(error) !== "key_exists") throw error;
      // Another device registered a key between the query and the registration.
      forgetJudgedKey();
      const again = await judgeKey(turn);
      return { key_state: again.keyState, key_id: again.keyId };
    }
  }

  // ---- The delegation ----

  /** The days argument: an integer from 1 to 30 or its decimal text; otherwise null. */
  function compatPeriod(value) {
    const days = typeof value === "string" && /^[0-9]+$/.test(value) ? Number(value) : value;
    return isPeriod(days) ? days : null;
  }

  /** Turns the delegation of the key the account uses on or off. Turning on sends the set command
   *  with the setting the device keeps as the one the screen showed; a device that does not know the
   *  setting, and a device whose turning off was not confirmed, reads the setting first. */
  async function compatSetDelegation(args, turn) {
    if (typeof args.enabled !== "boolean") throw fail("invalid_input", "enabled");
    const key = (await presentKey(turn)).key;
    if (args.enabled) {
      const before = keptDelegation(key.keyId);
      if (before === null || before.off_pending) await settled(readSetting(key, turn));
      const kept = keptDelegation(key.keyId);
      if (!knowsOn(kept)) {
        await changeSetting(key, kept === null ? compatGrantDays(null) : kept.period_days,
          kept === null ? null : kept.setting, turn);
      }
    } else {
      const off = await turnOff(key, turn);
      compatPublishState();
      // The device keeps off and sends no user key any more, and no node confirmed that off is
      // recorded: the screen of such a build has a text for exactly that.
      if (!off.confirmed) throw fail("revoke_incomplete", "no node confirmed");
    }
    compatPublishState();
    return { grant: compatGrant(key.keyId) };
  }

  /** Changes the period of the delegation. While the delegation is on the set command goes out;
   *  while it is off only the period the next turning on offers changes. */
  async function compatSetGrantDays(args, turn) {
    const days = compatPeriod(args.days);
    if (days === null) throw fail("invalid_input", "days");
    const key = (await presentKey(turn)).key;
    if (keptDelegation(key.keyId) === null) await settled(readSetting(key, turn));
    const kept = keptDelegation(key.keyId);
    if (kept === null) throw fail("change_unconfirmed", "setting unknown");
    if (knowsOn(kept)) {
      if (kept.setting.days !== days) await changeSetting(key, days, kept.setting, turn);
    } else {
      writeStored("delegation." + key.keyId, { setting: kept.setting, off_pending: kept.off_pending, period_days: days });
    }
    compatPublishState();
    return { grant: compatGrant(key.keyId), days: compatGrantDays(key.keyId) };
  }

  // ---- The access log ----

  /** A row as such a build draws it: the kinds have the names of the programs before the rebuild
   *  (the delegation being on is grant_renewed, off grant_revoked), a row made from a name alone is
   *  of kind other, and the image is one of the UI definition. */
  function compatGroup(row) {
    let kind = row.kind;
    let detail = row.detail;
    if (!row.opened) {
      kind = "other";
      detail = "";
    } else if (kind === "access_on") {
      kind = "grant_renewed";
      detail = "";
    } else if (kind === "access_off") {
      kind = "grant_revoked";
    } else if (kind === "other" && detail === "credential_opened") {
      kind = "used";
      detail = "";
    } else if (kind === "other" && (detail === "grant_transferred_out" || detail === "grant_transferred_in")) {
      kind = "moved";
      detail = "";
    } else if (kind === "other") {
      detail = "";
    }
    return {
      id: row.id, time_ms: row.time_ms, time_text: row.time_text, day_key: row.day_key, day_offset: row.day_offset,
      kind: kind, action: row.action, provider: row.provider, provider_name: row.provider_name,
      service: row.service, service_name: row.service_name,
      icon_image: row.icon_image === "" ? "" : "ui_image/" + row.icon_image.slice("definition_image/".length),
      icon_glyph: row.icon_glyph, context: row.context, context_kind: row.context_kind, detail: detail,
      field: row.field, name: row.name, count: row.count, verified: true, requests: row.requests,
    };
  }

  /** The rows of a page as days {key, offset, groups}. */
  function compatDays(rows) {
    return rowDays(rows).map(function (day) {
      return { key: day.key, offset: day.offset, groups: day.rows.map(compatGroup) };
    });
  }

  /** The time of the oldest row of a page (the oldest request of a row of requests). */
  function compatOldest(rows) {
    let oldest = 0;
    for (const row of rows) {
      let time = row.time_ms;
      for (const request of row.requests) time = Math.min(time, request.time_ms);
      if (oldest === 0 || time < oldest) oldest = time;
    }
    return oldest;
  }

  function compatPublishPages() {
    native.publish({ runtime: { log_pages: compatPages } });
  }

  /** The place of the page after a page that has more: its before_ms is below the one of the place
   *  before it, so every place has another id. A page without a row has a next place as well (its
   *  names were no records, and the list goes on): readMs, the time the first content was read,
   *  stands in for the time of a row on the first page. */
  function compatNextPlace(rows, before, shown, readMs) {
    let cursor = rows.length > 0 ? compatOldest(rows) : before === null ? readMs : before.before_ms - 1;
    if (before !== null && cursor >= before.before_ms) cursor = before.before_ms - 1;
    if (!(cursor >= 1)) return null;
    return {
      id: String(cursor), before_ms: cursor,
      after_day: rows.length > 0 ? rows[rows.length - 1].day_key : before === null ? "" : before.after_day,
      rows: (before === null ? 0 : before.rows) + shown, opened: false,
    };
  }

  /** read_log: the first content of the access log of the key the account uses, with the uses of the
   *  last seven days counted from the names of the records. A log that was not read is the failure
   *  log_store_unreachable. */
  async function compatReadLog() {
    const key = (await presentKey()).key;
    const started = native.nowMs();
    let counting = null;
    let count = null;
    const first = await readFirst(key, function (page) {
      count = beginSummary(key, page);
      counting = (async function () {
        while (!count.done) await stepSummary(key, count, null);
      })();
    });
    if (!first.events_read) throw fail("log_store_unreachable", "log");
    const left = FIRST_CONTENT_DEADLINE_MS - (native.nowMs() - started);
    if (left > 0) await settled(within(left, counting));
    const days = compatDays(first.rows);
    const next = first.has_more ? compatNextPlace(first.rows, null, first.rows.length, first.read_ms) : null;
    compatPages = next === null ? [] : [next];
    compatPagesRead = new Map();
    compatPublishPages();
    compatPublishState();
    return {
      status: "verified", verified_ms: first.read_ms, has_more: first.has_more,
      summary: { uses: count.uses, truncated: count.truncated || !count.done }, days: days,
    };
  }

  function compatPageCursor(value) {
    const before = typeof value === "string" && /^[0-9]+$/.test(value) ? Number(value) : value;
    return Number.isSafeInteger(before) && before >= 1 ? before : null;
  }

  /** Notes that the screen began to read the page of a place, when read_log_page is called and
   *  before the earlier reads end. */
  function compatOpenPage(before) {
    const at = compatPages.findIndex(function (place) { return place.before_ms === before; });
    if (at < 0 || compatPages[at].opened) return;
    const place = compatPages[at];
    compatPages = compatPages.slice();
    compatPages[at] = { id: place.id, before_ms: place.before_ms, after_day: place.after_day, rows: place.rows, opened: true };
    compatPublishPages();
  }

  /** read_log_page: one older page of the access log. The pages are read one after another from
   *  where the reading stands; a page that was read before is given again as it was read. */
  async function compatReadLogPage(args) {
    const before = compatPageCursor(args.before_ms);
    if (before === null) throw fail("invalid_input", "before_ms");
    const read = compatPagesRead.get(before);
    if (read !== undefined) return read;
    const last = compatPages.length === 0 ? null : compatPages[compatPages.length - 1];
    if (last === null || last.before_ms !== before) return { has_more: false, days: [] };
    const key = (await presentKey()).key;
    let page = null;
    try {
      page = await readOlder(key);
    } catch (error) {
      throw fail("log_store_unreachable", "log");
    }
    const result = { has_more: page.has_more, days: compatDays(page.rows) };
    compatPagesRead.set(before, result);
    const still = compatPages.length === 0 ? null : compatPages[compatPages.length - 1];
    if (still !== null && still.before_ms === before) {
      const next = page.has_more ? compatNextPlace(page.rows, still, page.rows.length, 0) : null;
      if (next !== null) {
        compatPages = compatPages.concat([next]);
        compatPublishPages();
      }
    }
    return result;
  }

  // ---- The mail ----

  async function compatConnectAppPassword(args, turn) {
    const judged = await presentKey(turn);
    await ensureOn(judged.key, turn);
    return saveAppPassword(judged, args, turn);
  }

  async function compatBeginMailSetup(args, turn) {
    const begun = await beginAppPasswordSetup(args, turn);
    compatMailSetup = { phase: "pending", error: null };
    native.publish({ state: { mail_setup: compatMailSetup } });
    return begun;
  }

  async function compatCancelMailSetup(args, turn) {
    await cancelAppPasswordSetup(turn);
    compatMailSetup = null;
    native.publish({ state: { mail_setup: null } });
    return {};
  }

  // ---- The vault ----

  // What separates the places of a list an action of the UI definition gives as one text: commas
  // and white space.
  const COMPAT_HOST_SEPARATOR = /[\s,]+/;

  const COMPAT_OWNER_AUTH = {
    en: { reveal: "Show the saved value", change: "Change where the saved value can be used", remove: "Delete the saved value" },
    ko: { reveal: "저장된 값 보기", change: "저장된 값이 쓰이는 곳 변경", remove: "저장된 값 삭제" },
    ja: { reveal: "保存した値を表示", change: "保存した値の使用先を変更", remove: "保存した値を削除" },
  };

  /** A list argument: an array, the JSON of one, the text "any", or names in one text. null for any
   *  other value. */
  function compatList(value, separator) {
    if (Array.isArray(value)) return value;
    if (typeof value !== "string") return null;
    const trimmed = value.trim();
    if (trimmed === "any") return "any";
    if (trimmed[0] === "[") {
      const parsed = parseJson(trimmed);
      return Array.isArray(parsed) ? parsed : null;
    }
    return trimmed.split(separator).filter(function (part) { return part !== ""; });
  }

  function compatListGiven(value) {
    return Array.isArray(value) || (typeof value === "string" && value.trim() !== "");
  }

  /** The device owner authentication before a saved value is shown, changed or deleted. */
  async function compatOwnerAuth(turn, purposeOf) {
    const locale = String(native.deviceInfo().locale || "");
    const language = locale.indexOf("ko") === 0 ? "ko" : locale.indexOf("ja") === 0 ? "ja" : "en";
    const passed = await turn.user(native.deviceOwnerAuth(COMPAT_OWNER_AUTH[language][purposeOf]));
    if (passed !== true) throw fail("auth_failed", "device owner authentication");
  }

  function compatSecretName(args) {
    const name = textOf(args.name).trim();
    if (!SECRET_NAME.test(name)) throw fail("invalid_input", "name");
    return name;
  }

  function compatSavedState(saved) {
    return typeof saved.state === "string" ? saved.state : "ready";
  }

  /** store_secret: saves the value the user entered on an ordinary screen. Such a screen is of the
   *  operator domain, so the plaintext of the record says that the value came through it (source
   *  operator), and a one-time value is deposited with the nodes instead of being made a record.
   *  With a name the places of the item come from the backend and must be the ones the screen
   *  showed (binding_changed otherwise). Without a name an item is made from the label and the
   *  sites given, and removed again when the value could not be stored in it: such a value is used
   *  at every place when sites is "any" and at the places given otherwise. */
  async function compatStoreSecret(args, turn) {
    const given = textOf(args.name);
    const name = given.trim();
    if (given !== "" && !SECRET_NAME.test(name)) throw fail("invalid_input", "name");
    const judged = await presentKey(turn);
    if (name === "") return compatStoreNewSecret(args, judged, turn);
    const item = await api("GET", VAULT_PATH + "/secret/" + name, null, null, null, turn);
    const sites = readSites(item.sites);
    if (item.name !== name || sites === null) throw fail("unavailable", "secret");
    if (compatListGiven(args.sites)) {
      const shown = compatList(args.sites, COMPAT_HOST_SEPARATOR);
      if (shown === null) throw fail("invalid_input", "sites");
      if (!sameMembers(shown, sites)) throw fail("binding_changed", "sites");
    }
    if (item.one_time === true) {
      const kept = await depositOneTime(judged, { name: name, sites: sites, value: args.value }, turn, true);
      return { name: name, state: compatSavedState(kept) };
    }
    const plaintext = secretPlaintext(args.value, name, sites, "operator");
    const saved = await api("PUT", VAULT_PATH + "/secret/" + name, {
      record: sealVaultRecord(judged, "vault_secret", plaintext), sites: sites, source: "operator",
    }, null, null, turn);
    return { name: name, state: compatSavedState(saved) };
  }

  async function compatStoreNewSecret(args, judged, turn) {
    const label = textOf(args.label).trim();
    if (label === "" || Array.from(label).length > 80 || hasControl(label)) throw fail("invalid_input", "label");
    const wanted = readSites(compatList(args.sites, COMPAT_HOST_SEPARATOR));
    if (wanted === null) throw fail("invalid_input", "sites");
    // The value is checked before the item is made, whatever name the item gets.
    secretPlaintext(args.value, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", wanted, "operator");
    const made = await api("POST", VAULT_PATH + "/secret", { label: label, sites: wanted }, null, null, turn);
    const name = textOf(made.name);
    const named = SECRET_NAME.test(name);
    try {
      if (!named) throw fail("unavailable", "name");
      const sites = readSites(made.sites);
      if (sites === null || !sameMembers(wanted, sites)) throw fail("binding_changed", "secret");
      const record = sealVaultRecord(judged, "vault_secret", secretPlaintext(args.value, name, wanted, "operator"));
      const saved = await api("PUT", VAULT_PATH + "/secret/" + name, {
        record: record, sites: wanted, source: "operator",
      }, null, null, turn);
      return { name: name, state: compatSavedState(saved) };
    } catch (failure) {
      if (named) await settled(api("DELETE", VAULT_PATH + "/secret/" + name));
      throw failure;
    }
  }

  /** The plaintext of the record of an item, opened with the key the account uses, for a procedure
   *  of such a build. A value the user entered on a protected screen (source device) is neither
   *  shown on an ordinary screen nor sealed anew from what an ordinary screen gives:
   *  screen_unavailable. An item without a record is secret_empty. */
  function compatOpenSecret(judged, item, name) {
    if (item.record === undefined || item.record === null) throw fail("secret_empty", name);
    const plain = openVaultRecord(judged.key, item.record, "vault_secret");
    if (plain.name !== name) throw fail("record_invalid", "vault_secret");
    if (plain.source !== "operator") throw fail("screen_unavailable", "device value");
    return plain;
  }

  /** reveal_secret: gives the value of an item to the ordinary screen after the device owner
   *  authentication. The record is opened on this device. */
  async function compatRevealSecret(args, turn) {
    const name = compatSecretName(args);
    const judged = await presentKey(turn);
    const item = await api("GET", VAULT_PATH + "/secret/" + name, null, null, null, turn);
    const plain = compatOpenSecret(judged, item, name);
    await compatOwnerAuth(turn, "reveal");
    return { name: name, value: plain.value, sites: plain.sites, source: plain.source };
  }

  /** update_secret: changes the places the value of an item may be used at: sites is the text "any"
   *  or the places. An item with a record has it opened
   *  and a new record with the new places made; the value, the name and where the value came from
   *  stay. An item without a value has the places of its copy changed only. A one-time value that
   *  was deposited is held by the nodes with the places it was deposited for, and the device cannot
   *  change them: invalid_state. */
  async function compatUpdateSecret(args, turn) {
    const name = compatSecretName(args);
    const sites = readSites(compatList(args.sites, COMPAT_HOST_SEPARATOR));
    if (sites === null) throw fail("invalid_input", "sites");
    const judged = await presentKey(turn);
    const item = await api("GET", VAULT_PATH + "/secret/" + name, null, null, null, turn);
    const filled = item.record !== undefined && item.record !== null;
    if (item.one_time === true && item.state === "ready") throw fail("invalid_state", "one-time value");
    const plain = filled ? compatOpenSecret(judged, item, name) : null;
    await compatOwnerAuth(turn, "change");
    const body = { sites: sites };
    if (plain !== null) {
      body.record = sealVaultRecord(judged, "vault_secret", secretPlaintext(plain.value, name, sites, plain.source));
    }
    const saved = await api("POST", VAULT_PATH + "/secret/" + name + "/binding", body, null, null, turn);
    return { name: name, sites: Array.isArray(saved.sites) ? saved.sites : sites };
  }

  /** delete_secret: removes an item after the device owner authentication. An item the backend has
   *  no more was removed on another device, which is what the user asked for. */
  async function compatDeleteSecret(args, turn) {
    const name = compatSecretName(args);
    await compatOwnerAuth(turn, "remove");
    const removed = await settled(api("DELETE", VAULT_PATH + "/secret/" + name, null, null, null, turn));
    if (!removed.ok && !(removed.error !== null && typeof removed.error === "object" && removed.error.status === 404)) {
      throw removed.error;
    }
    return { name: name };
  }

  /** reveal_login_password: gives a password the vault made for a login (a record whose plaintext
   *  says that a node made it) to the ordinary screen after the device owner authentication. */
  async function compatRevealLoginPassword(args, turn) {
    const site = textOf(args.site).trim();
    if (site === "" || site.length > 253) throw fail("invalid_input", "site");
    const judged = await presentKey(turn);
    const listed = await api("GET", VAULT_PATH + "/login/" + encodeURIComponent(site) + "/passwords", null, null, null, turn);
    const wanted = typeof args.at === "string" && /^[0-9]+$/.test(args.at) ? Number(args.at) : args.at;
    const current = listed.current;
    const asked = wanted !== undefined && wanted !== null && wanted !== "";
    if (!isObject(current) || !isObject(current.record) || (asked && current.at !== wanted)) {
      throw fail("password_unavailable", "login password");
    }
    const plain = openVaultRecord(judged.key, current.record, "vault_password");
    if (plain.source !== "operator" || typeof plain.value !== "string" || plain.value === "") {
      throw fail("record_invalid", "vault_password");
    }
    await compatOwnerAuth(turn, "reveal");
    return { site: site, value: plain.value };
  }

  async function compatStoreLogin(args, turn) {
    if (typeof args.name !== "string") throw fail("invalid_input", "login");
    const judged = await presentKey(turn);
    return saveLogin(judged, {
      name: args.name, username: textOf(args.username), password: textOf(args.password), totp: textOf(args.totp),
    }, turn);
  }

  async function compatStoreCard(args, turn) {
    const judged = await presentKey(turn);
    return saveCard(judged, {
      name: textOf(args.name), cardholder: textOf(args.cardholder), number: textOf(args.number),
      expiry: textOf(args.expiry), cvc: textOf(args.cvc), postal: textOf(args.postal),
      request_id: textOf(args.request_id),
    }, turn);
  }

  // ---- The transfer ----

  async function compatBeginTransfer(args, turn) {
    return { transfer: await beginTransfer(turn) };
  }

  async function compatEnterTransferCode(args, turn) {
    return { transfer: await enterTransferCode(args.code, turn) };
  }

  async function compatApproveTransfer(args, turn) {
    if (typeof args.request_id === "string" && transferRun !== null && args.request_id !== transferRun.requestId) {
      throw fail("invalid_state", "request");
    }
    return { transfer: await approveTransfer(turn) };
  }

  async function compatCancelTransfer(args, turn) {
    await cancelTransfer(turn);
    return {};
  }

  async function compatPollTransfer() {
    return { transfer: await pollTransfer() };
  }
  // ---- procedures.js ----
  // The procedures the ordinary screens call, the events of the app, and what the program registers.

  /** A procedure of the user line: the work runs after the work before it on that line, within
   *  PROCEDURE_DEADLINE_MS without the time the user spends. Arguments the work does not know are
   *  passed over. */
  function userProcedure(work) {
    return function (args) {
      const given = isObject(args) ? args : {};
      return onLine("user", function () { return work(given, newTurn(PROCEDURE_DEADLINE_MS)); });
    };
  }

  /** A procedure that reads the records: it runs on the read line and waits for no procedure of the
   *  user line. */
  function readProcedure(work) {
    return function (args) {
      const given = isObject(args) ? args : {};
      return onLine("read", function () { return work(given); });
    };
  }

  /** A procedure that differs by what the app build can do: screens is the procedure of a build with
   *  protected screens, earlier the one of a build without. A build that has none of the two for a
   *  name does not know that procedure. The build is asked when the procedure is called. */
  function byBuild(screens, earlier) {
    return function (args) {
      const procedure = has("screenOpen") ? screens : earlier;
      if (procedure === null) return Promise.reject(fail("unknown_procedure", ""));
      return procedure(args);
    };
  }

  async function syncProcedure(args, turn) {
    const judged = await judgeKey(turn);
    wake();
    return { key_state: judged.keyState };
  }

  const PROCEDURES = {
    sync: byBuild(userProcedure(syncProcedure), userProcedure(compatSync)),
    create_key: byBuild(screenProcedure(createKeyProcedure),
      userProcedure(function (args, turn) { return compatMakeKey(false, turn); })),
    reset_key: byBuild(null, userProcedure(function (args, turn) { return compatMakeKey(true, turn); })),
    begin_transfer: byBuild(screenProcedure(beginTransferProcedure), userProcedure(compatBeginTransfer)),
    enter_transfer_code: byBuild(null, userProcedure(compatEnterTransferCode)),
    approve_transfer: byBuild(null, userProcedure(compatApproveTransfer)),
    cancel_transfer: byBuild(null, userProcedure(compatCancelTransfer)),
    poll_transfer: byBuild(null, userProcedure(compatPollTransfer)),
    open_access_log: byBuild(screenProcedure(openAccessLogProcedure), null),
    connect: userProcedure(connect),
    manage_repositories: userProcedure(manageRepositories),
    set_connection_writes: userProcedure(setConnectionWrites),
    enter_app_password: byBuild(screenProcedure(enterAppPasswordProcedure), null),
    connect_app_password: byBuild(null, userProcedure(compatConnectAppPassword)),
    begin_app_password_setup: byBuild(userProcedure(beginAppPasswordSetup), userProcedure(compatBeginMailSetup)),
    cancel_app_password_setup: byBuild(
      userProcedure(function (args, turn) { return cancelAppPasswordSetup(turn); }), userProcedure(compatCancelMailSetup)),
    open_login: byBuild(screenProcedure(openLoginProcedure), null),
    open_card: byBuild(screenProcedure(openCardProcedure), null),
    open_secret: byBuild(screenProcedure(openSecretProcedure), null),
    open_secret_add: byBuild(screenProcedure(openSecretAddProcedure), null),
    close_panel: byBuild(userProcedure(closePanelProcedure), null),
    store_login: byBuild(null, userProcedure(compatStoreLogin)),
    store_card: byBuild(null, userProcedure(compatStoreCard)),
    store_secret: byBuild(null, userProcedure(compatStoreSecret)),
    update_secret: byBuild(null, userProcedure(compatUpdateSecret)),
    reveal_secret: byBuild(null, userProcedure(compatRevealSecret)),
    delete_secret: byBuild(null, userProcedure(compatDeleteSecret)),
    reveal_login_password: byBuild(null, userProcedure(compatRevealLoginPassword)),
    set_delegation: byBuild(null, userProcedure(compatSetDelegation)),
    set_grant_days: byBuild(null, userProcedure(compatSetGrantDays)),
    read_log: byBuild(null, readProcedure(compatReadLog)),
    read_log_page: byBuild(null, function (args) {
      const before = compatPageCursor(member(args, "before_ms"));
      if (before !== null) compatOpenPage(before);
      return readProcedure(compatReadLogPage)(args);
    }),
  };

  /** One event of the app. An app build without the operation appState tells its events under
   *  other names (compatEvent). A failure of the handling is dropped. */
  function onEvent(name, payload) {
    try {
      if (has("appState")) handleEvent(name, payload);
      else compatEvent(name, payload);
    } catch (error) {
      return undefined;
    }
    return undefined;
  }

  globalThis.secureProgram = {
    version: VERSION,
    procedures: PROCEDURES,
    onEvent: onEvent,
    protectedScreensDigest: SCREENS_DIGEST,
  };
})();
