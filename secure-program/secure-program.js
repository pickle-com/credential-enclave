// Pickle secure program. Source: https://github.com/pickle-com/credential-enclave (secure-program/).
(function () {
  "use strict";
  const VERSION = 104;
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
  const TRUST = {"certificate_authorities":[{"intermediate":"MIICGjCCAaGgAwIBAgIUALnViVfnU0brJasmRkHrn_UnfaQwCgYIKoZIzj0EAwMwKjEVMBMGA1UEChMMc2lnc3RvcmUuZGV2MREwDwYDVQQDEwhzaWdzdG9yZTAeFw0yMjA0MTMyMDA2MTVaFw0zMTEwMDUxMzU2NThaMDcxFTATBgNVBAoTDHNpZ3N0b3JlLmRldjEeMBwGA1UEAxMVc2lnc3RvcmUtaW50ZXJtZWRpYXRlMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE8RVS_ysH-NOvuDZyPIZtilgUF9NlarYpAd9HP1vBBH1U5CV77LSS7s0ZiH4nE7Hv7ptS6LvvR_STk798LVgMzLlJ4HeIfF3tHSaexLcYpSASr1kS0N_RgBJz_9jWCiXno3sweTAOBgNVHQ8BAf8EBAMCAQYwEwYDVR0lBAwwCgYIKwYBBQUHAwMwEgYDVR0TAQH_BAgwBgEB_wIBADAdBgNVHQ4EFgQU39Ppz1YkEZb5qNjpKFWixi4YZD8wHwYDVR0jBBgwFoAUWMAeX5FFpWapesyQoZMi0CrFxfowCgYIKoZIzj0EAwMDZwAwZAIwPCsQK4DYiZYDPIaDi5HFKnfxXx6ASSVmERfsynYBiX2X6SJRnZU84_9DZdnFvvxmAjBOt6QpBlc4J_0DxvkTCqpclvziL6BCCPnjdlIB3Pu3BxsPmygUY7Ii2zbdCdliiow","root":"MIIB9zCCAXygAwIBAgIUALZNAPFdxHPwjeDloDwyYChAO_4wCgYIKoZIzj0EAwMwKjEVMBMGA1UEChMMc2lnc3RvcmUuZGV2MREwDwYDVQQDEwhzaWdzdG9yZTAeFw0yMTEwMDcxMzU2NTlaFw0zMTEwMDUxMzU2NThaMCoxFTATBgNVBAoTDHNpZ3N0b3JlLmRldjERMA8GA1UEAxMIc2lnc3RvcmUwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAAT7XeFT4rb3PQGwS4IajtLk3_OlnpgangaBclYpsYBr5i-4ynB07ceb3LP0OIOZdxexX69c5iVuyJRQ-Hz05yi-UF3uBWAlHpiS5sh0-H2GHE7SXrk1EC5m1Tr19L9gg92jYzBhMA4GA1UdDwEB_wQEAwIBBjAPBgNVHRMBAf8EBTADAQH_MB0GA1UdDgQWBBRYwB5fkUWlZql6zJChkyLQKsXF-jAfBgNVHSMEGDAWgBRYwB5fkUWlZql6zJChkyLQKsXF-jAKBggqhkjOPQQDAwNpADBmAjEAj1nHeXZp-13NWBNa-EDsDP8G1WWg1tCMWP_WHPqpaVo0jhsweNFZgSs0eE7wYI4qAjEA2WB9ot98sIkoF3vZYdd3_VtWB5b9TNMea7Ix_stJ5TfcLLeABLE4BNJOsQ4vnBHJ"}],"nitro_roots":["MIICETCCAZagAwIBAgIRAPkxdWgbkK_hHUbMtOTn-FYwCgYIKoZIzj0EAwMwSTELMAkGA1UEBhMCVVMxDzANBgNVBAoMBkFtYXpvbjEMMAoGA1UECwwDQVdTMRswGQYDVQQDDBJhd3Mubml0cm8tZW5jbGF2ZXMwHhcNMTkxMDI4MTMyODA1WhcNNDkxMDI4MTQyODA1WjBJMQswCQYDVQQGEwJVUzEPMA0GA1UECgwGQW1hem9uMQwwCgYDVQQLDANBV1MxGzAZBgNVBAMMEmF3cy5uaXRyby1lbmNsYXZlczB2MBAGByqGSM49AgEGBSuBBAAiA2IABPwCVOumCMHzaHDimtqQvkY4MpJzbolL__Zy2YlES1BR5TSksfbb48C8WBoyt7F2Bw7eEtaaP-ohG2bnUs990d0JX28TcPQXCEPZ3BABIeTPYwEoCWZEh8l5YoQwTcU_9KNCMEAwDwYDVR0TAQH_BAUwAwEB_zAdBgNVHQ4EFgQUkCW1DdkFR-eWw5b6cp3PmanfS5YwDgYDVR0PAQH_BAQDAgGGMAoGCCqGSM49BAMDA2kAMGYCMQCjfy-Rocm9Xue4YnwWmNJVA44fA0P5W2OpYow9OYCVRaEevL8uO1XYru5xtMPWrfMCMQCi85sWBbJwKKXdS6BptQFuZbT73o_gBh1qUxl_nNr12UO8Yfwr6wPLb-6NIwLz3_Y"],"operator_keys":[{"key":"d7f37c9078039593","public":"BMmAKgzDJrstCVvT7NlSQxUEqOAGTX4IECkxeAD6GvJ7XcMi2Gd6vBkCfXvFBO-zk1PF3zDbVTUI8Q8lgqXI3pU"},{"key":"3da468360f48585d","public":"BNMWk6iRqq6bzUIKNZkNwIgQVOApLg2oen0AkkhrT7SJP-rL3BMpWcSwHnCIj3_sUvYRMQJR9BaYh3yJWb9QFss"}],"repository":{"address":"https://github.com/pickle-com/credential-enclave","id":"1400118248","owner_id":"151645824"},"transparency_logs":["BNhtmPtrWm3U1eQXBogSMdGvXwBcK5AW5i0hrZLOC96l-smGNM7nwZ4QvFK_4sueRoVj__QP22Ni4Qt9DPfkWLc"]};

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
   *  is judged with the placement. Members the program does not know are passed over. Throws
   *  unverified for any other bytes. */
  function readBinding(bytes, local) {
    const binding = bytes.length <= 512 ? jsonOfBytes(bytes) : undefined;
    const sign = b64uOfLength(member(binding, "sign"), 32);
    const seal = b64uOfLength(member(binding, "seal"), 32);
    if (!isObject(binding) || binding.v !== 4 || sign === null || seal === null) throw unverified("binding");
    const envs = local ? ["prod", "dev", "alpha", "local"] : ["prod", "dev", "alpha"];
    if (envs.indexOf(binding.env) < 0 || ["call", "reserve", "send"].indexOf(binding.role) < 0) throw unverified("binding");
    if (!local && (!isLogStore(binding.log) || !Number.isSafeInteger(binding.format))) throw unverified("binding");
    return { sign: sign, seal: seal, env: binding.env, role: binding.role, log: binding.log, format: binding.format };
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

  /** Verifies a node from its verification material {document, proof, operator_signature} for a
   *  verifier {env, log, format, roles} and returns {node, sign_pk, seal_pk, role} read from the
   *  binding of its document. The conditions, in this order: attestation (the attestation document
   *  verifies), proof (the proof is the record of a node release in the public ledger whose
   *  measurement is the one of the document), operator_signature (the operator signature approves
   *  that release for the env of the verifier), placement (the env, the log store and the log
   *  format of the binding are those of the verifier), role (the role of the binding is one the
   *  verifier looks for). A verifier whose env is local takes the document of a development node
   *  instead of the first three conditions. A verifier whose log is null compares no log store.
   *  Throws node_unverified whose message names the first condition that does not hold. */
  function verifyNodeFor(material, verifier) {
    const failed = function (condition) { return fail("node_unverified", condition); };
    const document = b64uBytes(member(material, "document"));
    if (document === null) throw failed("attestation");
    let binding = null;
    if (verifier.env === "local") {
      try {
        binding = readLocalDocument(document);
      } catch (error) {
        throw failed("attestation");
      }
    } else {
      let attested = null;
      try {
        attested = verifyAttestation(document);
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
    if (verifier.roles.indexOf(binding.role) < 0) throw failed("role");
    return { node: b64u(binding.sign), sign_pk: b64u(binding.sign), seal_pk: b64u(binding.seal), role: binding.role };
  }

  /** Verifies a node for this device: the env is the env of the device, the log store the value of
   *  that env in LOG_STORES, the log format LOG_FORMAT, and the roles call and reserve. A device
   *  whose env is local gives the user key to development nodes only, and compares no log store.
   *  A document that verified once in this runtime is not verified again. Throws node_unverified. */
  function verifyNode(material) {
    const document = b64uBytes(member(material, "document"));
    if (document === null) throw fail("node_unverified", "attestation");
    const digest = hex(sha256(document));
    const kept = verifiedDocuments.get(digest);
    if (kept !== undefined) return kept;
    const env = deviceEnv();
    const store = LOG_STORES[env];
    if (env !== "local" && store === undefined) throw fail("node_unverified", "placement");
    const verified = verifyNodeFor(material, {
      env: env, log: env === "local" ? null : store, format: LOG_FORMAT, roles: ["call", "reserve"],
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
      ? { version: value.version, sha256: value.sha256 } : null;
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

  /** Looks whether the backend serves a program of a higher version and hands the first source that
   *  verifies to the app binary. The releases are looked at from the highest version down, and at
   *  most PROGRAM_CANDIDATES sources are received. A list, a source or a verification that fails
   *  ends the check without a hand-over, and the running program runs on: no answer of the backend
   *  stops it. A device whose env is local hands over the last release listed without verification
   *  whenever its SHA-256 differs from the one of the running program, at every check. An app build
   *  that receives and replaces the program by itself has no hand-over, and the check does nothing. */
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
      if (last !== null && last.sha256 !== running.sha256) candidates = [last];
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
      await native.programAccept({ version: candidate.version, source: source });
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

  /** The members every command begins with. base is {user_id, node, challenge, nonce}. */
  function commandHead(type, base, key) {
    return {
      v: 4, type: type, user_id: base.user_id, node: base.node, challenge: base.challenge, nonce: base.nonce,
      sign_pk: key.signPk,
    };
  }

  function renewCommand(key, base) {
    return Object.assign(commandHead("renew", base, key), { log_pk: key.logPk, user_key: key.userKey });
  }

  function setCommand(key, base, seen, days, firstGen) {
    return Object.assign(commandHead("set", base, key), {
      log_pk: key.logPk, user_key: key.userKey,
      seen: seen === null ? null : { gen: seen.gen, state: seen.state, days: seen.days },
      days: days, first_gen: firstGen,
    });
  }

  function offCommand(key, base, firstGen) {
    return Object.assign(commandHead("off", base, key), { log_pk: key.logPk, name_key: key.nameKey, first_gen: firstGen });
  }

  /** The envelope of a command for one node: the command signed with the account signing key and
   *  sealed so that only that node opens it. */
  function sealCommand(key, node, command) {
    const payload = jsonBytes(command);
    const sig = native.ed25519Sign(key.signSeed, b64u(concat(utf8("pickle.secure.v4.command\n"), payload)));
    const signed = jsonBytes({ payload: b64u(payload), sig: sig });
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
      const command = make({ user_id: userId, node: node.node, challenge: item.challenge, nonce: nonce });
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
   *  returns the command for one node from {user_id, node, challenge, nonce}. The work holds the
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
  const USE_KINDS = ["mail_request", "provider_request", "secret_release", "secret_request", "totp_code"];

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

  /** The events of one record from the content the backend gave (standard base64), or null: the
   *  SHA-256 of the bytes is the body_hash of the name, and the bytes open with the log decryption
   *  private key of the key into {"v":4,"events":[...]}. */
  function openBody(key, record, encoded) {
    const body = b64Bytes(encoded);
    if (body === null || body.length <= 32 || b64u(sha256(body)) !== record.body_hash) return null;
    try {
      const plain = bytesOf(native.hpkeOpen({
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
    ["browser:scrub_rebuild", "web_fill"], ["shell:request", "task"], ["tool:naver-mail-setup", "connect"],
  ]);

  /** The kind of a declared text: the value of the table; a text that begins with vault: or
   *  phone: has none (the row of such a use says what was done by its own kind: a value shown in
   *  the vault, a value pressed on the keypad of a call); cli:* is task; everything else is memo
   *  (the definition shows the text as it is). An absent text has no kind. */
  function contextKind(context) {
    if (typeof context !== "string" || context === "") return "";
    const kind = CONTEXT_KINDS.get(context);
    if (kind !== undefined) return kind;
    if (context.indexOf("vault:") === 0 || context.indexOf("phone:") === 0) return "";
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
    ["secret_release", "filled"], ["totp_code", "code"], ["secret_request", "secret_sent"],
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
      // A value that was handed out for the keypad of a call names the number of the call.
      const phone = originPhone(event.origin);
      item.kind = phone === null ? "filled" : "pressed";
      item.name = textOf(event.name);
      item.field = textOf(event.field);
      item.detail = phone === null ? originHost(event.origin) : phone;
    } else if (kind === "totp_code") {
      item.kind = "code";
      item.detail = originHost(event.origin);
    } else if (kind === "secret_request") {
      item.kind = "secret_sent";
      item.name = textOf(event.name);
      item.detail = textOf(event.host);
      item.method = textOf(event.method);
      item.target = textOf(event.host) + textOf(event.path);
      item.request = true;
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
  // device seals the master key with that key. The backend carries the public messages (ya, yb),
  // the confirmation tags (ta, tb) and the ciphertext; the code, the PAKE secrets, the session key
  // and the master key exist on the two devices only. The secrets of a transfer in progress live in
  // the variable transferRun of the runtime only.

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
   *  name of the env, so a master key sealed between two devices of different envs does not open. */
  function transferSessionKey(shared, run, ya, yb) {
    const env = deviceEnv();
    const info = concat(
      utf8("pickle.secure.v1.transfer.session"), transferTranscript(run, ya, yb),
      env === "prod" ? new Uint8Array(0) : concat(new Uint8Array([0x0a]), utf8(env)));
    return native.hkdf("sha256", shared, null, b64u(info), 32);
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

  function newTransferRun(role, judged, request, device, approver) {
    return {
      role: role, userId: judged.userId, keyId: judged.keyId, requestId: String(request.request_id),
      phase: role === "requesting" ? "requested" : "pending_approval", device: device, approver: approver,
      expiresMs: Number(request.expires_ms), failure: null, yb: null, ya: null, scalar: null, sessionKey: null,
      code: null,
    };
  }

  /** Whether a value the backend gave is a transfer the program can take up. */
  function isTransfer(value) {
    return isObject(value) && typeof value.request_id === "string" && /^[A-Za-z0-9_-]{22}$/.test(value.request_id) &&
      Number.isFinite(Number(value.expires_ms));
  }

  /** Drops the transfer of this runtime from memory. */
  function forgetTransfer() {
    transferRun = null;
  }

  function resetTransfer() {
    transferRun = null;
    showTransfer();
  }

  /** Ends the transfer in this runtime: keeps the phase and the cause, and drops the secrets (the
   *  PAKE scalar, the session key, the code). */
  function transferSettle(run, phase, failure) {
    if (transferRun !== run) return;
    run.phase = phase;
    run.failure = failure === undefined ? null : failure;
    run.scalar = null;
    run.sessionKey = null;
    run.code = null;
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
        if (b64uOfLength(remote.yb, 32) === null) {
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
   *  key the account uses is not on this device. */
  async function beginTransfer(turn) {
    if (transferActive()) return transferView();
    const judged = await judgeKey(turn);
    if (judged.keyState !== "waiting") throw fail("invalid_state", judged.keyState);
    const device = transferDevice();
    const created = (await api("POST", TRANSFER_PATH, { device: device }, null, null, turn)).transfer;
    if (!isTransfer(created)) throw fail("unavailable", "transfer");
    transferRun = newTransferRun("requesting", judged, created, device, null);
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
    transferRun = newTransferRun("approving", judged, asked, declaredDevice(asked.device), transferDevice());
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
   *  message, sends the approval and shows the code. The code is made here only. */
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
    try {
      await api("PUT", TRANSFER_PATH + "/" + run.requestId + "/approval", { yb: yb, device: run.approver }, null, null, turn);
    } catch (error) {
      const failed = failureCode(error);
      if (failed !== "invalid_phase" && failed !== "not_found") throw error;
      transferSettle(run, failed === "invalid_phase" ? "taken" : "expired");
      return transferView();
    }
    if (transferRun !== run) return transferView();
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
  // The protected screens: the definition the app binary draws them from, and the one screen this
  // runtime has open.

  // The definition of the protected screens. The assembly puts it into the line below from
  // secure-program/screens/: tokens, styles and motion of shared.json, one component per file of
  // components/ with its texts in every language, the names of the protected screens, the images.
  const SCREENS = {"components":{"access_log":{"derived":{"days_open":"local.days_open ?? false","setting_busy":"local.setting_busy ?? false"},"props":{},"tree":{"children":[{"children":[{"children":[{"children":[{"children":[{"on":{"tap":[{"action":"secure_run","args":{"key_id":"${key.key_id}"},"procedure":"select_key","when":"key.key_id != params.selected"}]},"props":{"current":"key.current == true","selected":"key.key_id == params.selected","short":"${key.short}"},"repeat":{"id_field":"key_id","item_name":"key","source":"params.keys"},"type":"access_log_key_chip"}],"props":{"align":"center","axis":"h","spacing":8},"type":"stack"}],"props":{"axis":"h","indicators":false},"style":{"max_width":"fill"},"type":"scroll","visible":"params.keys.length > 1"},{"children":[{"children":[{"children":[{"children":[{"props":{"fit":"fit","system":"checkmark","tint":"@textInverse"},"style":{"font_size":11,"font_weight":700},"type":"image"}],"props":{"align":"center","axis":"z"},"style":{"background":"@actionPrimary","height":20,"shape":"circle","width":20},"type":"stack"},{"children":[{"props":{"runs":[{"text":{"$t":{"en":"Records checked · ","ja":"記録を確認しました · ","ko":"기록을 확인했어요 · ","tr":"Kayıtlar kontrol edildi · ","zh-Hant":"已檢查記錄 · "}}},{"text":"${params.read_text ?? ''}"}]},"style":{"color":"@textPrimary","fixed_size":"vertical","font_size":15,"font_weight":510,"frame_align":"leading","line_height":19,"max_width":"fill","text_align":"leading"},"type":"text"},{"props":{"content":{"$t":{"en":"A record is kept every time ${params.character_name} uses your cards or accounts. Nothing is missing or changed in the records this device’s key checked.","ja":"${params.character_name}がカードやアカウントを使うたびに残る記録です。この端末のキーで確認した記録に、抜けや改変はありません。","ko":"${params.character_name_subject} 카드나 계정을 쓸 때마다 남는 기록이에요. 이 기기가 키로 직접 확인한 기록에는 빠지거나 바뀐 것이 없어요.","tr":"${params.character_name} senin kartlarını veya hesaplarını her kullandığında bir kayıt tutulur. Bu cihazın anahtarıyla kontrol edilen kayıtlarda eksik ya da değiştirilmiş bir şey yok.","zh-Hant":"${params.character_name}每次使用你的卡或帳戶都會留下記錄。此裝置的密鑰已檢查的記錄中，沒有任何遺漏或更改。"}}},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":13,"frame_align":"leading","line_height":16,"max_width":"fill","text_align":"leading"},"type":"text"}],"props":{"align":"leading","axis":"v","spacing":3},"style":{"frame_align":"leading","max_width":"fill"},"type":"stack"}],"props":{"align":"top","axis":"h","spacing":10},"style":{"max_width":"fill"},"type":"stack","visible":"params.read_state == 'read'"},{"children":[{"children":[{"props":{"size":"small"},"type":"progress_spinner"}],"props":{"align":"center","axis":"z"},"style":{"height":20,"width":20},"type":"stack"},{"props":{"content":{"$t":{"en":"Checking records…","ja":"記録を確認中…","ko":"기록 확인 중…","tr":"Kayıtlar kontrol ediliyor…","zh-Hant":"正在檢查記錄……"}}},"style":{"color":"@textPrimary","fixed_size":"vertical","font_size":15,"font_weight":510,"frame_align":"leading","line_height":19,"max_width":"fill","text_align":"leading"},"type":"text"}],"props":{"align":"top","axis":"h","spacing":10},"style":{"max_width":"fill"},"type":"stack","visible":"params.read_state == 'reading'"},{"children":[{"children":[{"props":{"content":"!"},"style":{"color":"#FFFFFF","fixed_size":"both","font_size":12,"font_weight":590},"type":"text"}],"props":{"align":"center","axis":"z"},"style":{"background":"#C0392B/#F96E6E","height":20,"shape":"circle","width":20},"type":"stack"},{"children":[{"props":{"content":{"$t":{"en":"Couldn’t load the records","ja":"記録を読み込めませんでした","ko":"기록을 불러오지 못했어요","tr":"Kayıtlar yüklenemedi","zh-Hant":"未能載入記錄"}}},"style":{"color":"@textPrimary","fixed_size":"vertical","font_size":15,"font_weight":510,"frame_align":"leading","line_height":19,"max_width":"fill","text_align":"leading"},"type":"text"},{"props":{"runs":[{"text":{"$t":{"en":"Last checked · ","ja":"最後に確認した時刻 · ","ko":"마지막으로 확인한 때 · ","tr":"Son kontrol · ","zh-Hant":"上次檢查 · "}}},{"text":"${params.read_text ?? ''}"}]},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":13,"frame_align":"leading","line_height":16,"max_width":"fill","text_align":"leading"},"type":"text","visible":"params.read_text != null"},{"props":{"content":{"$t":{"en":"Tap to try again.","ja":"タップしてもう一度お試しください。","ko":"탭해서 다시 시도해 주세요.","tr":"Tekrar denemek için dokun.","zh-Hant":"點按以再試一次。"}}},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":13,"frame_align":"leading","line_height":16,"max_width":"fill","text_align":"leading"},"type":"text"}],"props":{"align":"leading","axis":"v","spacing":3},"style":{"frame_align":"leading","max_width":"fill"},"type":"stack"}],"props":{"align":"top","axis":"h","spacing":10},"style":{"max_width":"fill"},"type":"stack","visible":"params.read_state == 'unread'"}],"props":{"axis":"v","spacing":0},"style":{"background":"@surfaceCard","corner_radius":20,"max_width":"fill","padding_horizontal":16,"padding_vertical":14},"type":"stack"}],"on":{"tap":[{"action":"secure_run","procedure":"refresh","when":"params.read_state != 'reading'"}]},"style":{"max_width":"fill"},"type":"button"},{"children":[{"children":[{"props":{"content":{"$t":{"en":"Card and connection access is off","ja":"カード・連携アクセスがオフです","ko":"카드·연결 접근이 꺼져 있어요","tr":"Kart ve bağlantı erişimi kapalı","zh-Hant":"卡及連結存取已關閉"}}},"style":{"color":"@textPrimary","fixed_size":"vertical","font_size":15,"font_weight":510,"frame_align":"leading","line_height":19,"max_width":"fill","text_align":"leading"},"type":"text"},{"children":[{"props":{"content":{"$t":{"en":"Turn on","ja":"オンにする","ko":"켜기","tr":"Aç","zh-Hant":"開啟"}}},"style":{"color":"@accentBlue","fixed_size":"both","font_size":15,"font_weight":510},"type":"text"}],"on":{"tap":[{"action":"secure_run","args":{"enabled":true},"busy_local":"setting_busy","error_local":"setting_error","on_success":[{"action":"haptic","name":"success_notification"}],"procedure":"set_delegation"}]},"props":{"accessibility_label":{"$t":{"en":"Turn access on","ja":"アクセスをオンにする","ko":"접근 켜기","tr":"Erişimi aç","zh-Hant":"開啟存取"}},"disabled":"derived.setting_busy","haptic":"light_impact"},"style":{"opacity":"derived.setting_busy ? 0.4 : 1"},"type":"button","visible":"params.selected_current"}],"props":{"align":"center","axis":"h","spacing":12},"style":{"max_width":"fill"},"type":"stack"},{"props":{"content":{"$t":{"en":"Access is off on this device. Couldn’t confirm that the secure servers recorded it. Pickle will send it again the next time you open the app.","ja":"この端末ではアクセスをオフにしました。セキュアサーバーにオフが記録されたかは確認できませんでした。アプリを開いたときにもう一度送信します。","ko":"이 기기에서는 접근을 껐어요. 보안 서버에 꺼짐이 기록됐는지는 확인하지 못했어요. 앱을 열 때 다시 보내요.","tr":"Erişim bu cihazda kapalı. Güvenli sunucuların bunu kaydettiği doğrulanamadı. Pickle, uygulamayı bir sonraki açışında bunu yeniden gönderecek.","zh-Hant":"此裝置上的存取已關閉。未能確認安全伺服器已記錄這項更改。下次開啟應用程式時，Pickle會再次傳送。"}}},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":13,"frame_align":"leading","line_height":16,"max_width":"fill","text_align":"leading"},"type":"text","visible":"params.off_pending"}],"props":{"align":"leading","axis":"v","spacing":8},"style":{"background":"@surfaceCard","corner_radius":20,"max_width":"fill","padding_leading":16,"padding_trailing":16,"padding_vertical":14},"type":"stack","visible":"params.setting.state == 'off'"},{"children":[{"type":"access_log_setting_failure"}],"props":{"align":"leading","axis":"v"},"style":{"max_width":"fill","padding_horizontal":4},"type":"stack","visible":"(local.view ?? '') != 'settings'"},{"children":[{"props":{"content":{"$t":{"en":"These are the records of another encryption key kept on this device. This account doesn’t use this key.","ja":"この端末に残っている別の暗号化キーの記録です。ログイン中のアカウントはこのキーを使っていません。","ko":"이 기기에 남아 있는 다른 암호화 키의 기록이에요. 지금 로그인한 계정은 이 키를 쓰지 않아요.","tr":"Bunlar, bu cihazda duran başka bir şifreleme anahtarının kayıtları. Bu hesap bu anahtarı kullanmıyor.","zh-Hant":"這些是此裝置上保留的另一條加密密鑰的記錄。此帳戶並不使用這條密鑰。"}}},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":13,"frame_align":"leading","line_height":16,"max_width":"fill","text_align":"leading"},"type":"text"}],"props":{"align":"leading","axis":"v"},"style":{"background":"@surfaceCard","corner_radius":20,"max_width":"fill","padding_horizontal":16,"padding_vertical":14},"type":"stack","visible":"params.selected != null && !params.selected_current"},{"children":[{"props":{"content":{"$t":{"en":"Last 7 days","ja":"最近7日間","ko":"최근 7일","tr":"Son 7 gün","zh-Hant":"最近7天"}},"line_limit":1},"style":{"color":"@textPrimary","fixed_size":"both","font_size":16,"font_weight":510,"line_height":20},"type":"text"},{"children":[{"props":{"content":"${params.summary.uses}${params.summary.truncated ? '+' : ''}","line_limit":1},"style":{"color":"@textPrimary","font_size":22,"font_weight":590,"frame_align":"leading","line_height":28,"max_width":"fill","text_align":"leading"},"type":"text"},{"props":{"content":{"$t":{"en":"Uses","ja":"使用履歴","ko":"사용 이력","tr":"Kullanım","zh-Hant":"使用次數"}},"line_limit":1},"style":{"color":"@textSecondary","font_size":13,"frame_align":"leading","line_height":16,"max_width":"fill","text_align":"leading"},"type":"text"}],"props":{"align":"leading","axis":"v","spacing":2},"style":{"background":"@surfaceFlatButton","corner_radius":"device.platform == 'android' ? 16 : 14","frame_align":"leading","max_width":"fill","padding_horizontal":14,"padding_vertical":12},"type":"stack"}],"props":{"align":"leading","axis":"v","spacing":14},"style":{"background":"@surfaceCard","corner_radius":"device.platform == 'android' ? 20 : 24","max_width":"fill","padding_bottom":"device.platform == 'android' ? 16 : 18","padding_horizontal":"device.platform == 'android' ? 16 : 20","padding_top":16},"type":"stack","visible":"params.summary != null"},{"children":[{"children":[{"props":{"content":{"$t":{"en":"${day.offset == 0 ? 'Today' : day.offset == 1 ? 'Yesterday' : day.key}","ja":"${day.offset == 0 ? '今日' : day.offset == 1 ? '昨日' : day.key}","ko":"${day.offset == 0 ? '오늘' : day.offset == 1 ? '어제' : day.key}","tr":"${day.offset == 0 ? 'Bugün' : day.offset == 1 ? 'Dün' : day.key}","zh-Hant":"${day.offset == 0 ? '今天' : day.offset == 1 ? '昨天' : day.key}"}},"line_limit":1},"style":{"color":"@textSecondary","fixed_size":"both","font_size":13,"line_height":16,"padding_bottom":16,"padding_leading":4,"padding_top":4},"type":"text"},{"children":[{"children":[{"props":{"action":"${entry.action}","context":"${entry.context}","context_kind":"${entry.context_kind}","count":"${entry.count}","detail":"${entry.detail}","divider":"!entry_first","field":"${entry.field}","has_detail":"entry.requests.length > 0 || entry.definitions != ''","icon_glyph":"entry.icon_glyph == true","icon_image":"${entry.icon_image}","kind":"${entry.kind}","name":"${entry.name}","opened":"entry.opened == true","provider_name":"${entry.provider_name}","service_name":"${entry.service_name}","time_text":"${entry.time_text}"},"type":"credential_activity_row"}],"on":{"tap":[{"action":"set_local","name":"detail","value":"entry","when":"entry.requests.length > 0 || entry.definitions != ''"},{"action":"set_local","name":"view","value":"'entry'","when":"entry.requests.length > 0 || entry.definitions != ''"}]},"props":{"press":"plain"},"repeat":{"id_field":"id","item_name":"entry","source":"day.rows"},"style":{"max_width":"fill"},"type":"button"}],"props":{"axis":"v","spacing":0},"style":{"background":"@surfaceCard","clip":true,"corner_radius":"device.platform == 'android' ? 20 : 24","max_width":"fill"},"type":"stack"}],"props":{"align":"leading","axis":"v","spacing":0},"repeat":{"id_field":"key","item_name":"day","source":"params.days"},"style":{"frame_align":"leading","max_width":"fill"},"type":"stack"},{"children":[{"children":[{"type":"access_log_older_button"}],"on":{"seen":[{"action":"secure_run","procedure":"load_older"}]},"props":{"axis":"v"},"repeat":{"id_field":"id","item_name":"tail_row","source":"tail_day.rows"},"style":{"max_width":"fill"},"type":"stack","visible":"tail_row_last"}],"props":{"axis":"v"},"repeat":{"id_field":"key","item_name":"tail_day","source":"params.days"},"style":{"max_width":"fill"},"type":"stack","visible":"tail_day_last && params.has_more && params.older_state == 'idle'"},{"type":"access_log_older_button","visible":"params.read_state == 'read' && params.days.length == 0 && params.has_more && params.older_state == 'idle'"},{"children":[{"props":{"size":"small"},"type":"progress_spinner"}],"props":{"align":"center","axis":"v"},"style":{"max_width":"fill","padding_vertical":12},"type":"stack","visible":"params.older_state == 'reading'"},{"children":[{"children":[{"props":{"content":{"$t":{"en":"Couldn’t load the records","ja":"記録を読み込めませんでした","ko":"기록을 불러오지 못했어요","tr":"Kayıtlar yüklenemedi","zh-Hant":"未能載入記錄"}}},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":13,"max_width":"fill","text_align":"center"},"type":"text"},{"props":{"content":{"$t":{"en":"Load older activity","ja":"以前の記録を読み込む","ko":"더 오래된 기록 불러오기","tr":"Daha eski etkinlikleri yükle","zh-Hant":"載入較舊的活動"}}},"style":{"color":"@accentBlue","fixed_size":"vertical","font_size":15,"max_width":"fill","text_align":"center"},"type":"text"}],"props":{"align":"center","axis":"v","spacing":4},"style":{"max_width":"fill","padding_vertical":20},"type":"stack"}],"on":{"tap":[{"action":"secure_run","procedure":"load_older"}]},"props":{"haptic":"light_impact"},"style":{"max_width":"fill"},"type":"button","visible":"params.older_state == 'unread'"},{"props":{"content":{"$t":{"en":"Nothing yet. Every time your cards or connections are used, it shows up here.","ja":"まだ記録はありません。カードや連携が使われるたびに、ここに表示されます。","ko":"아직 기록이 없어요. 카드나 연결이 쓰일 때마다 여기에 표시돼요.","tr":"Henüz bir şey yok. Kartların veya bağlantıların her kullanıldığında burada görünür.","zh-Hant":"暫時未有記錄。每次使用你的卡或連結時，都會在這裏顯示。"}}},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":15,"max_width":"fill","padding_vertical":24,"text_align":"center"},"type":"text","visible":"params.read_state == 'read' && params.days.length == 0 && !params.has_more"}],"props":{"align":"leading","axis":"v","spacing":16},"style":{"max_width":"fill"},"type":"stack"}],"props":{"align":"leading","axis":"v","spacing":16},"style":{"max_width":"fill","padding_bottom":"device.platform == 'android' ? 48 : 32","padding_horizontal":"device.platform == 'android' ? 16 : 20","padding_top":"device.platform == 'android' ? 8 : 0"},"type":"stack"}],"props":{"axis":"v","indicators":true},"type":"scroll"}],"props":{"footer_scrim":{"children":[{"props":{"content":[{"type":"credential_activity_detail"}]},"type":"sheet_panel","visible":"(local.view ?? '') == 'entry'"},{"props":{"content":[{"children":[{"props":{"content":{"$t":{"en":"Access settings","ja":"アクセス設定","ko":"접근 설정","tr":"Erişim ayarları","zh-Hant":"存取設定"}}},"style":{"color":"@textPrimary","fixed_size":"vertical","font_size":"device.platform == 'android' ? 18 : 20","font_weight":590,"frame_align":"leading","line_height":"device.platform == 'android' ? 26 : 25","max_width":"fill","padding_horizontal":"device.platform == 'android' ? 8 : null","text_align":"leading"},"type":"text"},{"children":[{"children":[{"children":[{"props":{"content":{"$t":{"en":"Keep access for","ja":"アクセスの保持期間","ko":"접근 유지 기간","tr":"Erişim süresi","zh-Hant":"存取保持期限"}}},"style":{"color":"@textPrimary","fixed_size":"vertical","font_size":16,"frame_align":"leading","line_height":20,"max_width":"fill","text_align":"leading"},"type":"text"},{"props":{"content":{"$t":{"en":"${(local.days_draft ?? params.setting.days)} ${(local.days_draft ?? params.setting.days) == 1 ? 'day' : 'days'}","ja":"${(local.days_draft ?? params.setting.days)}${(local.days_draft ?? params.setting.days) == 1 ? '日' : '日'}","ko":"${(local.days_draft ?? params.setting.days)}일","tr":"${(local.days_draft ?? params.setting.days)} gün","zh-Hant":"${(local.days_draft ?? params.setting.days)}天"}},"line_limit":1},"style":{"color":"@textSecondary","fixed_size":"both","font_size":15,"line_height":19},"type":"text"},{"props":{"content":"›"},"style":{"color":"@textTertiary","fixed_size":"both","font_size":18},"type":"text"}],"props":{"align":"center","axis":"h","spacing":12},"style":{"max_width":"fill","padding_leading":"device.platform == 'android' ? 16 : 20","padding_trailing":16,"padding_vertical":16},"type":"stack"}],"on":{"tap":[{"action":"set_local","name":"days_open","value":"!(local.days_open ?? false)"}]},"props":{"accessibility_selected":"derived.days_open","haptic":"light_impact","press":"plain"},"style":{"max_width":"fill"},"type":"button","visible":"params.setting.state == 'on' && params.selected_current"},{"children":[{"on":{"commit":[{"action":"secure_run","args":{"days":"${local.days_draft}"},"busy_local":"setting_busy","error_local":"setting_error","on_failure":[{"action":"set_local","name":"days_draft","value":"params.setting.days"}],"on_success":[{"action":"haptic","name":"success_notification"}],"procedure":"set_days","when":"local.days_draft != null && local.days_draft != params.setting.days"}]},"props":{"fill_color":"@accentBlue","haptic":"selection","knob_color":"#FFFFFF@0.32","knob_diameter":28,"knob_glass":true,"knob_height":28,"knob_width":40,"stops":[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30],"track_color":"#000000@0.08/#FFFFFF@0.12","track_height":5,"value":"local.days_draft ?? params.setting.days","value_local":"days_draft"},"style":{"height":28,"hit_disabled":"derived.setting_busy","hit_inset":-8,"max_width":"fill","opacity":"derived.setting_busy ? 0.4 : 1"},"type":"slider"}],"props":{"axis":"v","spacing":0},"style":{"max_width":"fill","padding_bottom":16,"padding_horizontal":"device.platform == 'android' ? 16 : 20"},"type":"stack","visible":"derived.days_open && params.setting.state == 'on' && params.selected_current"},{"props":{"fill":"#000000@0.08/#FFFFFF@0.12","kind":"rect"},"style":{"height":1,"max_width":"fill"},"type":"shape","visible":"params.setting.state == 'on' && params.selected_current"},{"children":[{"children":[{"props":{"content":{"$t":{"en":"Turn off card and connection access","ja":"カード・連携アクセスをオフにする","ko":"카드·연결 접근 끄기","tr":"Kart ve bağlantı erişimini kapat","zh-Hant":"關閉卡及連結存取"}}},"style":{"color":"#C0392B/#F96E6E","fixed_size":"vertical","font_size":16,"frame_align":"leading","line_height":20,"max_width":"fill","text_align":"leading"},"type":"text"}],"props":{"align":"center","axis":"h","spacing":12},"style":{"max_width":"fill","padding_leading":"device.platform == 'android' ? 16 : 20","padding_trailing":16,"padding_vertical":16},"type":"stack"}],"on":{"tap":[{"action":"secure_run","args":{"enabled":false},"busy_local":"setting_busy","error_local":"setting_error","on_success":[{"action":"haptic","name":"success_notification"}],"procedure":"set_delegation"}]},"props":{"disabled":"derived.setting_busy","haptic":"light_impact","press":"plain"},"style":{"max_width":"fill","opacity":"derived.setting_busy ? 0.4 : 1"},"type":"button","visible":"params.setting.state == 'on'"},{"children":[{"children":[{"props":{"content":{"$t":{"en":"Turn on card and connection access","ja":"カード・連携アクセスをオンにする","ko":"카드·연결 접근 켜기","tr":"Kart ve bağlantı erişimini aç","zh-Hant":"開啟卡及連結存取"}}},"style":{"color":"@accentBlue","fixed_size":"vertical","font_size":16,"frame_align":"leading","line_height":20,"max_width":"fill","text_align":"leading"},"type":"text"}],"props":{"align":"center","axis":"h","spacing":12},"style":{"max_width":"fill","padding_leading":"device.platform == 'android' ? 16 : 20","padding_trailing":16,"padding_vertical":16},"type":"stack"}],"on":{"tap":[{"action":"secure_run","args":{"enabled":true},"busy_local":"setting_busy","error_local":"setting_error","on_success":[{"action":"haptic","name":"success_notification"}],"procedure":"set_delegation"}]},"props":{"disabled":"derived.setting_busy","haptic":"light_impact","press":"plain"},"style":{"max_width":"fill","opacity":"derived.setting_busy ? 0.4 : 1"},"type":"button","visible":"params.setting.state != 'on' && params.selected_current"},{"children":[{"props":{"content":{"$t":{"en":"Card and connection access is off","ja":"カード・連携アクセスがオフです","ko":"카드·연결 접근이 꺼져 있어요","tr":"Kart ve bağlantı erişimi kapalı","zh-Hant":"卡及連結存取已關閉"}}},"style":{"color":"@textPrimary","fixed_size":"vertical","font_size":16,"frame_align":"leading","line_height":20,"max_width":"fill","text_align":"leading"},"type":"text"}],"props":{"align":"center","axis":"h","spacing":12},"style":{"max_width":"fill","padding_leading":"device.platform == 'android' ? 16 : 20","padding_trailing":16,"padding_vertical":16},"type":"stack","visible":"params.setting.state != 'on' && !params.selected_current"}],"props":{"axis":"v","spacing":0},"style":{"background":"@surfaceFlatButton","clip":true,"corner_radius":"device.platform == 'android' ? 20 : 24","max_width":"fill"},"type":"stack"},{"props":{"content":{"$t":{"en":"Turns off on its own if you don’t open Pickle for ${(local.days_draft ?? params.setting.days)} ${(local.days_draft ?? params.setting.days) == 1 ? 'day' : 'days'}. While it’s off, ${params.character_name} can’t use your cards and connections.","ja":"${(local.days_draft ?? params.setting.days)}日間Pickleを開かないとアクセスは自動でオフになります。オフにすると${params.character_name}はカードや連携アカウントを使えません。","ko":"${(local.days_draft ?? params.setting.days)}일 동안 피클을 안 열면 접근이 자동으로 꺼져요. 끄면 ${params.character_name_subject} 카드와 연결된 계정을 쓸 수 없어요.","tr":"Pickle uygulamasını ${(local.days_draft ?? params.setting.days)} gün açmazsan erişim kendiliğinden kapanır. Kapalıyken ${params.character_name} senin kartlarını ve bağlantılarını kullanamaz.","zh-Hant":"如你${(local.days_draft ?? params.setting.days)}天沒有開啟Pickle，存取會自動關閉。關閉期間，${params.character_name}無法使用你的卡及連結。"}}},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":13,"frame_align":"leading","line_height":16,"max_width":"fill","text_align":"leading"},"type":"text","visible":"params.setting.state == 'on'"},{"props":{"content":{"$t":{"en":"Couldn’t read the access setting. Showing the setting saved on this device.","ja":"アクセス設定を読み取れませんでした。この端末に保存された設定を表示しています。","ko":"접근 설정을 읽지 못했어요. 이 기기에 저장된 설정을 보여드려요.","tr":"Erişim ayarı okunamadı. Bu cihazda kayıtlı ayar gösteriliyor.","zh-Hant":"未能讀取存取設定。現正顯示此裝置儲存的設定。"}}},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":13,"frame_align":"leading","line_height":16,"max_width":"fill","text_align":"leading"},"type":"text","visible":"params.read_state != 'reading' && !params.setting_read"},{"type":"access_log_setting_failure"}],"props":{"align":"leading","axis":"v","spacing":16},"style":{"max_width":"fill","padding_bottom":"device.platform == 'android' ? 16 : 14","padding_horizontal":"device.platform == 'android' ? 16 : 20","padding_top":"device.platform == 'android' ? 18 : 20"},"type":"stack"}]},"type":"sheet_panel","visible":"(local.view ?? '') == 'settings'"},{"type":"marker_layer"}],"props":{"axis":"z"},"style":{"max_height":"fill","max_width":"fill"},"type":"stack"},"header":{"props":{"background":"#F7F7F7/#101114","title":{"props":{"content":{"$t":{"en":"Activity","ja":"アクセス記録","ko":"접근 기록","tr":"Erişim kayıtları","zh-Hant":"存取記錄"}}},"style":{"color":"@textPrimary","font_size":18,"font_weight":510,"tracking":0.08},"type":"text"},"trailing":[{"children":[{"props":{"content":{"$t":{"en":"Settings","ja":"設定","ko":"설정","tr":"Ayarlar","zh-Hant":"設定"}},"line_limit":1},"style":{"color":"@textOnGlass","fixed_size":"both","font_size":16,"font_weight":510},"type":"text","visible":"device.platform != 'android'"},{"props":{"content":{"$t":{"en":"Settings","ja":"設定","ko":"설정","tr":"Ayarlar","zh-Hant":"設定"}},"line_limit":1},"style":{"color":"@textOnGlass","fixed_size":"both","font_size":15,"font_weight":"regular"},"type":"text","visible":"device.platform == 'android'"}],"on":{"tap":[{"action":"set_local","name":"view","value":"'settings'"}]},"props":{"accessibility_label":{"$t":{"en":"Access settings","ja":"アクセス設定","ko":"접근 설정","tr":"Erişim ayarları","zh-Hant":"存取設定"}}},"style":{"glass":"buttonCircleSystem","height":"device.platform == 'android' ? 42 : 44","padding_horizontal":"device.platform == 'android' ? 14 : 12","shape":"capsule"},"type":"button"}]},"type":"presentation_header_bar"}},"style":{"background":"#F7F7F7/#101114","edge_to_edge":["top"]},"type":"screen"}},"access_log_key_chip":{"props":{"current":{"default":false,"type":"bool"},"selected":{"default":false,"type":"bool"},"short":{"type":"string"}},"tree":{"children":[{"children":[{"props":{"content":{"$t":{"en":"This account’s key","ja":"このアカウントのキー","ko":"이 계정의 키","tr":"Bu hesabın anahtarı","zh-Hant":"此帳戶的密鑰"}},"line_limit":1},"style":{"color":"@textInverse","fixed_size":"both","font_size":14,"font_weight":510},"type":"text","visible":"props.current"},{"props":{"content":{"$t":{"en":"Other key · ${props.short}","ja":"別のキー · ${props.short}","ko":"다른 키 · ${props.short}","tr":"Başka anahtar · ${props.short}","zh-Hant":"其他密鑰 · ${props.short}"}},"line_limit":1},"style":{"color":"@textInverse","fixed_size":"both","font_size":14,"font_weight":510},"type":"text","visible":"!props.current"}],"props":{"align":"center","axis":"h"},"style":{"background":"@actionPrimary","height":"device.platform == 'android' ? 31 : 32","padding_horizontal":14,"shape":"capsule"},"type":"stack","visible":"props.selected"},{"children":[{"props":{"content":{"$t":{"en":"This account’s key","ja":"このアカウントのキー","ko":"이 계정의 키","tr":"Bu hesabın anahtarı","zh-Hant":"此帳戶的密鑰"}},"line_limit":1},"style":{"color":"@textPrimary","fixed_size":"both","font_size":14},"type":"text","visible":"props.current"},{"props":{"content":{"$t":{"en":"Other key · ${props.short}","ja":"別のキー · ${props.short}","ko":"다른 키 · ${props.short}","tr":"Başka anahtar · ${props.short}","zh-Hant":"其他密鑰 · ${props.short}"}},"line_limit":1},"style":{"color":"@textPrimary","fixed_size":"both","font_size":14},"type":"text","visible":"!props.current"}],"props":{"align":"center","axis":"h"},"style":{"background":"@surfaceCard","height":"device.platform == 'android' ? 31 : 32","padding_horizontal":14,"shape":"capsule"},"type":"stack","visible":"!props.selected"}],"props":{"accessibility_selected":"props.selected","haptic":"selection"},"type":"button"}},"access_log_older_button":{"props":{},"tree":{"children":[{"props":{"content":{"$t":{"en":"Load older activity","ja":"以前の記録を読み込む","ko":"더 오래된 기록 불러오기","tr":"Daha eski etkinlikleri yükle","zh-Hant":"載入較舊的活動"}}},"style":{"color":"@accentBlue","fixed_size":"vertical","font_size":15,"max_width":"fill","padding_vertical":24,"text_align":"center"},"type":"text"}],"on":{"tap":[{"action":"secure_run","procedure":"load_older"}]},"props":{"haptic":"light_impact"},"style":{"max_width":"fill"},"type":"button"}},"access_log_setting_failure":{"props":{},"tree":{"children":[{"props":{"accessibility_announce":true,"content":{"$t":{"en":"The setting was changed on another device. Check the setting shown here and try again.","ja":"別の端末で設定が変更されました。表示された設定を確認して、もう一度お試しください。","ko":"다른 기기에서 설정이 바뀌었어요. 여기 보이는 설정을 확인하고 다시 시도해 주세요.","tr":"Ayar başka bir cihazda değiştirildi. Burada gösterilen ayarı kontrol edip tekrar dene.","zh-Hant":"設定已在另一部裝置上更改。請檢查這裡顯示的設定後再試一次。"}}},"style":{"color":"#C0392B/#F96E6E","fixed_size":"vertical","font_size":13,"frame_align":"leading","line_height":16,"max_width":"fill","text_align":"leading"},"type":"text","visible":"(local.setting_error ?? '') == 'setting_changed'"},{"props":{"accessibility_announce":true,"content":{"$t":{"en":"Couldn’t confirm the change. Check your connection and try again.","ja":"変更を確認できませんでした。接続を確認して、もう一度お試しください。","ko":"변경을 확인하지 못했어요. 연결을 확인하고 다시 시도해 주세요.","tr":"Değişiklik doğrulanamadı. Bağlantını kontrol edip tekrar dene.","zh-Hant":"未能確認更改。請檢查連線後再試一次。"}}},"style":{"color":"#C0392B/#F96E6E","fixed_size":"vertical","font_size":13,"frame_align":"leading","line_height":16,"max_width":"fill","text_align":"leading"},"type":"text","visible":"(local.setting_error ?? '') == 'change_unconfirmed'"},{"props":{"accessibility_announce":true,"content":{"$t":{"en":"${local.setting_error == 'revoke_incomplete' ? 'Access is off on this device. Servers that didn’t get the word yet are told again on the next sync.' : local.setting_error == 'key_required' ? 'Create your encryption key first.' : (local.setting_error == 'grant_required' || local.setting_error == 'node_unverified') ? 'Couldn’t reach Pickle’s secure servers. Try again.' : 'Couldn’t reach Pickle. Try again.'}","ja":"${local.setting_error == 'revoke_incomplete' ? 'アクセスはオフにしました。まだ届いていないセキュアサーバーには次回の同期で再度通知します。' : local.setting_error == 'key_required' ? '先に暗号化キーを作成してください。' : (local.setting_error == 'grant_required' || local.setting_error == 'node_unverified') ? 'Pickleのセキュアサーバーに接続できませんでした。もう一度お試しください。' : 'Pickleに接続できませんでした。もう一度お試しください。'}","ko":"${local.setting_error == 'revoke_incomplete' ? '접근은 껐어요. 아직 닿지 않은 보안 서버에는 다음 동기화 때 다시 알려요.' : local.setting_error == 'key_required' ? '먼저 암호화 키를 만들어 주세요.' : (local.setting_error == 'grant_required' || local.setting_error == 'node_unverified') ? '피클 보안 서버에 연결하지 못했어요. 다시 시도해 주세요.' : '피클에 연결하지 못했어요. 다시 시도해 주세요.'}","tr":"${local.setting_error == 'revoke_incomplete' ? 'Bu cihazda erişim kapatıldı. Haberi henüz almamış sunuculara bir sonraki eşitlemede tekrar bildirilecek.' : local.setting_error == 'key_required' ? 'Önce şifreleme anahtarını oluştur.' : (local.setting_error == 'grant_required' || local.setting_error == 'node_unverified') ? 'Güvenli Pickle sunucularına ulaşılamadı. Tekrar dene.' : 'Pickle ile bağlantı kurulamadı. Tekrar dene.'}","zh-Hant":"${local.setting_error == 'revoke_incomplete' ? '此裝置上的存取已關閉。尚未收到通知的伺服器將在下次同步時再次獲通知。' : local.setting_error == 'key_required' ? '請先建立加密密鑰。' : (local.setting_error == 'grant_required' || local.setting_error == 'node_unverified') ? '未能連接Pickle的安全伺服器，請再試一次。' : '未能連接Pickle，請再試一次。'}"}}},"style":{"color":"#C0392B/#F96E6E","fixed_size":"vertical","font_size":13,"frame_align":"leading","line_height":16,"max_width":"fill","text_align":"leading"},"type":"text","visible":"(local.setting_error ?? '') != '' && local.setting_error != 'setting_changed' && local.setting_error != 'change_unconfirmed' && local.setting_error != 'too_early' && local.setting_error != 'screen_closed'"}],"props":{"align":"leading","axis":"v","spacing":0},"style":{"max_width":"fill"},"type":"stack"}},"back_button":{"props":{"glyph_size":{"default":24,"type":"double"}},"tree":{"children":[{"props":{"asset":"settings-chevron-left","fit":"fit","tint":"@textOnGlass"},"style":{"height":"props.glyph_size","width":"props.glyph_size"},"type":"image","visible":"device.platform != 'android'"},{"props":{"asset":"android-icon-arrow-left","fit":"fit","tint":"@textOnGlassSecondary"},"style":{"height":"props.glyph_size","width":"props.glyph_size"},"type":"image","visible":"device.platform == 'android'"}],"on":{"tap":{"action":"secure_run","procedure":"close"}},"props":{"accessibility_label":{"$t":{"en":"Back","ja":"戻る","ko":"뒤로","tr":"Geri","zh-Hant":"返回"}},"haptic":"light_impact"},"style":{"glass":"buttonCircleSystem","height":44,"shape":"circle","width":44},"type":"button"}},"connection_login_footnote":{"props":{},"tree":{"children":[{"children":[{"props":{"fit":"fit","runtime_path":"definition_image/encryption-icon-lock-small","tint":"@textPrimary"},"style":{"height":12,"width":12},"type":"image"}],"props":{"align":"center","axis":"z"},"style":{"height":16,"opacity":0.5,"width":16},"type":"stack"},{"props":{"content":{"$t":{"en":"Your password is encrypted with your key.","ja":"パスワードはあなたのキーで暗号化されます。","ko":"비밀번호는 내 키로 암호화돼요.","tr":"Şifren kendi anahtarınla şifrelenir.","zh-Hant":"你的密碼會以你的密鑰加密。"}}},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":13,"frame_align":"leading","line_height":16,"max_width":"fill","text_align":"leading","tracking":0.08},"type":"text"}],"props":{"align":"top","axis":"h","spacing":4},"style":{"max_width":"fill","padding_leading":4,"padding_vertical":4},"type":"stack"}},"credential_activity_detail":{"props":{},"tree":{"children":[{"children":[{"props":{"action":"${local.detail.action}","count":"${local.detail.count}","field":"${local.detail.field}","kind":"${local.detail.kind}","large":"true","name":"${local.detail.name}","opened":"local.detail.opened == true","provider_name":"${local.detail.provider_name}","service_name":"${local.detail.service_name}"},"type":"credential_activity_title"},{"props":{"content":{"$t":{"en":"${local.detail.day_offset == 0 ? 'Today' : local.detail.day_offset == 1 ? 'Yesterday' : local.detail.day_key} ${local.detail.time_text}","ja":"${local.detail.day_offset == 0 ? '今日' : local.detail.day_offset == 1 ? '昨日' : local.detail.day_key} ${local.detail.time_text}","ko":"${local.detail.day_offset == 0 ? '오늘' : local.detail.day_offset == 1 ? '어제' : local.detail.day_key} ${local.detail.time_text}","tr":"${local.detail.day_offset == 0 ? 'Bugün' : local.detail.day_offset == 1 ? 'Dün' : local.detail.day_key} ${local.detail.time_text}","zh-Hant":"${local.detail.day_offset == 0 ? '今天' : local.detail.day_offset == 1 ? '昨天' : local.detail.day_key} ${local.detail.time_text}"}}},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":14,"frame_align":"leading","line_height":18,"max_width":"fill","text_align":"leading"},"type":"text"}],"props":{"align":"leading","axis":"v","spacing":4},"style":{"frame_align":"leading","max_width":"fill","padding_horizontal":"device.platform == 'android' ? 8 : null"},"type":"stack"},{"children":[{"children":[{"children":[{"props":{"fill":"#000000@0.08/#FFFFFF@0.12","kind":"rect"},"style":{"height":1,"max_width":"fill"},"type":"shape","visible":"!req_first"},{"children":[{"props":{"content":{"$t":{"en":"${req.method != '' ? req.method : local.detail.action == 'send_mail' ? 'SEND' : local.detail.action == 'verify' ? 'CHECK' : 'READ'}","ja":"${req.method != '' ? req.method : local.detail.action == 'send_mail' ? '送信' : local.detail.action == 'verify' ? '確認' : '読取'}","ko":"${req.method != '' ? req.method : local.detail.action == 'send_mail' ? '보냄' : local.detail.action == 'verify' ? '확인' : '읽음'}","tr":"${req.method != '' ? req.method : local.detail.action == 'send_mail' ? 'GÖNDERİM' : local.detail.action == 'verify' ? 'KONTROL' : 'OKUMA'}","zh-Hant":"${req.method != '' ? req.method : local.detail.action == 'send_mail' ? '傳送' : local.detail.action == 'verify' ? '檢查' : '讀取'}"}},"line_limit":1},"style":{"color":"#000000@0.6/#FFFFFF@0.8","fixed_size":"both","font_size":12,"font_weight":590,"line_height":15},"type":"text"},{"props":{"content":"${req.target_short}","line_limit":2},"style":{"color":"#000000@0.8/#FFFFFF@0.95","fixed_size":"vertical","font_size":13,"frame_align":"leading","line_height":16,"max_width":"fill","text_align":"leading"},"type":"text"},{"props":{"content":"${req.time_text}","line_limit":1},"style":{"color":"@textTertiary","fixed_size":"both","font_size":12,"line_height":15},"type":"text"}],"props":{"align":"top","axis":"h","spacing":10},"style":{"max_width":"fill","padding_horizontal":16,"padding_vertical":12},"type":"stack"}],"props":{"axis":"v","spacing":0},"repeat":{"id_field":"id","item_name":"req","source":"local.detail.requests"},"style":{"max_width":"fill"},"type":"stack"}],"props":{"axis":"v","spacing":0},"style":{"background":"@surfaceFlatButton","clip":true,"corner_radius":20,"max_width":"fill"},"type":"stack"}],"props":{"axis":"v","indicators":true},"style":{"max_height":400,"max_width":"fill"},"type":"scroll","visible":"local.detail.requests.length > 0"},{"props":{"content":{"$t":{"en":"Service definition file (SHA-256) · ${local.detail.definitions}","ja":"サービス定義ファイル（SHA-256）· ${local.detail.definitions}","ko":"서비스 정의 파일(SHA-256) · ${local.detail.definitions}","tr":"Hizmet tanım dosyası (SHA-256) · ${local.detail.definitions}","zh-Hant":"服務定義檔（SHA-256）· ${local.detail.definitions}"}}},"style":{"color":"@textPrimary","fixed_size":"vertical","font_size":13,"frame_align":"leading","line_height":16,"max_width":"fill","opacity":0.5,"text_align":"leading"},"type":"text","visible":"local.detail.definitions != null && local.detail.definitions != ''"}],"props":{"align":"leading","axis":"v","spacing":16},"style":{"max_width":"fill","padding_bottom":"device.platform == 'android' ? 16 : 14","padding_horizontal":"device.platform == 'android' ? 16 : 20","padding_top":"device.platform == 'android' ? 18 : 20"},"type":"stack"}},"credential_activity_row":{"props":{"action":{"type":"string"},"context":{"type":"string"},"context_kind":{"type":"string"},"count":{"type":"string"},"detail":{"type":"string"},"divider":{"default":false,"type":"bool"},"field":{"type":"string"},"has_detail":{"default":false,"type":"bool"},"icon_glyph":{"default":false,"type":"bool"},"icon_image":{"type":"string"},"kind":{"type":"string"},"name":{"default":"","type":"string"},"opened":{"default":true,"type":"bool"},"provider_name":{"type":"string"},"service_name":{"type":"string"},"time_text":{"type":"string"}},"tree":{"children":[{"props":{"fill":"#000000@0.08/#FFFFFF@0.12","kind":"rect"},"style":{"height":1,"max_width":"fill"},"type":"shape","visible":"props.divider"},{"children":[{"children":[{"props":{"fit":"fit","runtime_path":"props.icon_image"},"style":{"height":20,"width":20},"type":"image","visible":"props.icon_image != '' && props.icon_glyph"},{"props":{"fit":"fill","runtime_path":"props.icon_image"},"style":{"height":32,"width":32},"type":"image","visible":"props.icon_image != '' && !props.icon_glyph"},{"props":{"fit":"fit","runtime_path":"definition_image/activity-icon-plug","tint":"@textPrimary"},"style":{"height":21,"width":21},"type":"image","visible":"props.icon_image == '' && (props.kind == 'connected' || props.kind == 'disconnected')"},{"props":{"fit":"fit","runtime_path":"definition_image/activity-icon-lock-key","tint":"@textPrimary"},"style":{"height":19,"width":19},"type":"image","visible":"props.icon_image == '' && props.kind != 'connected' && props.kind != 'disconnected'"}],"props":{"align":"center","axis":"z"},"style":{"background":"@surfaceRaised","clip":true,"corner_radius":8,"height":32,"width":32},"type":"stack"},{"children":[{"props":{"action":"props.action","count":"props.count","emphasis":"props.action == 'send_mail' || props.action == 'send_message' || props.action == 'payment'","field":"props.field","kind":"props.kind","name":"props.name","opened":"props.opened","provider_name":"props.provider_name","service_name":"props.service_name"},"type":"credential_activity_title"},{"props":{"content":{"$t":{"en":"Details couldn’t be loaded","ja":"内容を読み込めませんでした","ko":"내용을 불러오지 못했어요","tr":"Ayrıntılar yüklenemedi","zh-Hant":"無法載入詳細資料"}}},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":13,"frame_align":"leading","line_height":16,"max_width":"fill","text_align":"leading"},"type":"text","visible":"!props.opened"},{"props":{"content":{"$t":{"en":"Kept for ${props.detail} ${props.detail == '1' ? 'day' : 'days'}","ja":"保持期間${props.detail}日","ko":"유지 기간 ${props.detail}일","tr":"${props.detail} gün boyunca açık","zh-Hant":"保留${props.detail}天"}}},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":13,"frame_align":"leading","line_height":16,"max_width":"fill","text_align":"leading"},"type":"text","visible":"props.opened && props.kind == 'access_on' && props.detail != ''"},{"props":{"content":{"$t":{"en":"${props.kind == 'other_key' ? 'Recorded under a key this device does not have' : props.kind == 'grant_renewed' && props.detail != '' ? 'Until ' + props.detail + '' : (props.kind == 'filled' || props.kind == 'pressed' || props.kind == 'code' || props.kind == 'secret_sent' || props.kind == 'secret_saved') && props.detail != '' ? props.detail : props.context_kind == 'task' ? 'Working on a task' : props.context_kind == 'connect' ? 'Connecting' : props.context_kind == 'repositories' ? 'Reading which repositories are shared' : props.context_kind == 'payment_check' ? 'Checking a payment request' : props.context_kind == 'checkout_card' ? 'Getting a one-time card for checkout' : props.context_kind == 'web_fill' ? 'Filling in a web page' : props.context_kind == 'today_calendar' ? 'Checking today’s calendar' : props.context_kind == 'profiles' ? 'Reading your connected profiles' : props.context_kind == 'x_bio' ? 'Reading your X bio' : props.context_kind == 'identity' ? 'Confirming the connected account' : props.context_kind == 'undo_connect' ? 'Undoing a connection that wasn’t saved' : props.context_kind == 'signed_in' ? 'Keeping you signed in' : props.context_kind == 'disconnect' ? 'Disconnecting' : props.context_kind == 'account_delete' ? 'Deleting your account' : props.context_kind == 'smoke' ? 'Connection check by the Pickle team' : props.context_kind == 'memo' ? props.context : ''}","ja":"${props.kind == 'other_key' ? 'この端末にないキーで残した記録です' : props.kind == 'grant_renewed' && props.detail != '' ? '' + props.detail + 'まで' : (props.kind == 'filled' || props.kind == 'pressed' || props.kind == 'code' || props.kind == 'secret_sent' || props.kind == 'secret_saved') && props.detail != '' ? props.detail : props.context_kind == 'task' ? 'タスクを処理中' : props.context_kind == 'connect' ? '連携中' : props.context_kind == 'repositories' ? '共有リポジトリを確認' : props.context_kind == 'payment_check' ? '支払いリクエストを確認' : props.context_kind == 'checkout_card' ? '決済用ワンタイムカードを取得' : props.context_kind == 'web_fill' ? 'Webページに入力' : props.context_kind == 'today_calendar' ? '今日の予定を確認' : props.context_kind == 'profiles' ? '連携プロフィールを確認' : props.context_kind == 'x_bio' ? 'Xのプロフィールを確認' : props.context_kind == 'identity' ? '連携アカウントを確認' : props.context_kind == 'undo_connect' ? '保存されなかった連携を取り消し' : props.context_kind == 'signed_in' ? '自動更新' : props.context_kind == 'disconnect' ? '連携を解除中' : props.context_kind == 'account_delete' ? 'アカウントを削除' : props.context_kind == 'smoke' ? 'Pickleチームによる接続確認' : props.context_kind == 'memo' ? props.context : ''}","ko":"${props.kind == 'other_key' ? '이 기기에 없는 키로 남긴 기록이에요' : props.kind == 'grant_renewed' && props.detail != '' ? '' + props.detail + '까지' : (props.kind == 'filled' || props.kind == 'pressed' || props.kind == 'code' || props.kind == 'secret_sent' || props.kind == 'secret_saved') && props.detail != '' ? props.detail : props.context_kind == 'task' ? '할 일 처리 중' : props.context_kind == 'connect' ? '연결 중' : props.context_kind == 'repositories' ? '공유할 저장소 확인' : props.context_kind == 'payment_check' ? '결제 요청 확인' : props.context_kind == 'checkout_card' ? '결제용 일회용 카드 발급' : props.context_kind == 'web_fill' ? '웹 페이지 입력' : props.context_kind == 'today_calendar' ? '오늘 일정 확인' : props.context_kind == 'profiles' ? '연결된 프로필 확인' : props.context_kind == 'x_bio' ? 'X 소개 확인' : props.context_kind == 'identity' ? '연결된 계정 확인' : props.context_kind == 'undo_connect' ? '저장되지 않은 연결 되돌림' : props.context_kind == 'signed_in' ? '자동 갱신' : props.context_kind == 'disconnect' ? '연결 해제 중' : props.context_kind == 'account_delete' ? '계정 삭제' : props.context_kind == 'smoke' ? '피클 팀의 연결 점검' : props.context_kind == 'memo' ? props.context : ''}","tr":"${props.kind == 'other_key' ? 'Bu cihazda olmayan bir anahtarla kaydedildi' : props.kind == 'grant_renewed' && props.detail != '' ? '' + props.detail + ' tarihine kadar' : (props.kind == 'filled' || props.kind == 'pressed' || props.kind == 'code' || props.kind == 'secret_sent' || props.kind == 'secret_saved') && props.detail != '' ? props.detail : props.context_kind == 'task' ? 'Bir görev sırasında' : props.context_kind == 'connect' ? 'Bağlanırken' : props.context_kind == 'repositories' ? 'Paylaşılan depolar kontrol edilirken' : props.context_kind == 'payment_check' ? 'Bir ödeme isteği kontrol edilirken' : props.context_kind == 'checkout_card' ? 'Ödeme için tek kullanımlık kart alınırken' : props.context_kind == 'web_fill' ? 'Bir web sayfası doldurulurken' : props.context_kind == 'today_calendar' ? 'Bugünkü takvimin kontrol edilirken' : props.context_kind == 'profiles' ? 'Bağlı profillerin okunurken' : props.context_kind == 'x_bio' ? 'X biyografin okunurken' : props.context_kind == 'identity' ? 'Bağlı hesap doğrulanırken' : props.context_kind == 'undo_connect' ? 'Kaydedilmeyen bir bağlantı geri alınırken' : props.context_kind == 'signed_in' ? 'Oturumun açık tutulurken' : props.context_kind == 'disconnect' ? 'Bağlantı kesilirken' : props.context_kind == 'account_delete' ? 'Hesabın silinirken' : props.context_kind == 'smoke' ? 'Pickle ekibinin bağlantı kontrolü' : props.context_kind == 'memo' ? props.context : ''}","zh-Hant":"${props.kind == 'other_key' ? '以此裝置沒有的密鑰記錄' : props.kind == 'grant_renewed' && props.detail != '' ? '有效至' + props.detail + '' : (props.kind == 'filled' || props.kind == 'pressed' || props.kind == 'code' || props.kind == 'secret_sent' || props.kind == 'secret_saved') && props.detail != '' ? props.detail : props.context_kind == 'task' ? '正在處理工作' : props.context_kind == 'connect' ? '正在連結' : props.context_kind == 'repositories' ? '正在查看共享的儲存庫' : props.context_kind == 'payment_check' ? '正在核對付款請求' : props.context_kind == 'checkout_card' ? '正在取得結帳用的一次性卡' : props.context_kind == 'web_fill' ? '正在填寫網頁' : props.context_kind == 'today_calendar' ? '正在查看今天的日程' : props.context_kind == 'profiles' ? '正在讀取已連結的個人檔案' : props.context_kind == 'x_bio' ? '正在讀取你的X簡介' : props.context_kind == 'identity' ? '正在確認已連結的帳戶' : props.context_kind == 'undo_connect' ? '正在撤銷未儲存的連結' : props.context_kind == 'signed_in' ? '保持你的登入狀態' : props.context_kind == 'disconnect' ? '正在中斷連結' : props.context_kind == 'account_delete' ? '正在刪除你的帳戶' : props.context_kind == 'smoke' ? 'Pickle團隊的連結檢查' : props.context_kind == 'memo' ? props.context : ''}"}}},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":13,"frame_align":"leading","line_height":16,"max_width":"fill","text_align":"leading"},"type":"text","visible":"props.opened && props.kind != 'access_on' && (props.detail != '' || props.context_kind != '')"}],"props":{"align":"leading","axis":"v","spacing":3},"style":{"frame_align":"leading","max_width":"fill"},"type":"stack"},{"children":[{"props":{"content":"${props.time_text}","line_limit":1},"style":{"color":"@textTertiary","fixed_size":"both","font_size":13},"type":"text"},{"children":[{"props":{"content":"›"},"style":{"color":"@textTertiary","fixed_size":"both","font_size":18},"type":"text"}],"props":{"accessibility_hidden":"true","axis":"z"},"type":"stack","visible":"props.has_detail"}],"props":{"align":"center","axis":"h","spacing":6},"type":"stack"}],"props":{"align":"center","axis":"h","spacing":12},"style":{"max_width":"fill","padding_leading":16,"padding_trailing":14,"padding_vertical":14},"type":"stack"}],"props":{"axis":"v","spacing":0},"style":{"max_width":"fill"},"type":"stack"}},"credential_activity_title":{"props":{"action":{"type":"string"},"count":{"type":"string"},"emphasis":{"default":false,"type":"bool"},"field":{"type":"string"},"kind":{"type":"string"},"large":{"default":false,"type":"bool"},"name":{"default":"","type":"string"},"opened":{"default":true,"type":"bool"},"provider_name":{"type":"string"},"service_name":{"type":"string"}},"tree":{"children":[{"props":{"emphasis":"props.emphasis","large":"props.large","text":{"$t":{"en":"${props.kind == 'request' ? 'Requests' : props.kind == 'connected' ? 'Connections' : props.kind == 'disconnected' ? 'Disconnections' : props.kind == 'signed_in' ? 'Stayed signed in' : props.kind == 'filled' ? 'Values filled in' : props.kind == 'code' ? 'One-time codes filled' : props.kind == 'secret_sent' ? 'Values sent in requests' : props.kind == 'secret_saved' ? 'Values saved' : props.kind == 'one_time_kept' ? 'One-time values entrusted' : props.kind == 'one_time_discarded' ? 'One-time values erased' : 'Other activity'}: ${props.count}","ja":"${props.kind == 'request' ? 'リクエスト' : props.kind == 'connected' ? '連携' : props.kind == 'disconnected' ? '連携の解除' : props.kind == 'signed_in' ? 'ログインを維持' : props.kind == 'filled' ? '値の入力' : props.kind == 'code' ? '認証コードの入力' : props.kind == 'secret_sent' ? '値をリクエストで送信' : props.kind == 'secret_saved' ? '値の保存' : props.kind == 'one_time_kept' ? '1回限りの値の預け入れ' : props.kind == 'one_time_discarded' ? '1回限りの値の消去' : 'その他の活動'} ${props.count}件","ko":"${props.kind == 'request' ? '요청' : props.kind == 'connected' ? '연결' : props.kind == 'disconnected' ? '연결 해제' : props.kind == 'signed_in' ? '로그인 유지' : props.kind == 'filled' ? '값 입력' : props.kind == 'code' ? '인증 코드 입력' : props.kind == 'secret_sent' ? '값을 요청에 실어 보냄' : props.kind == 'secret_saved' ? '값 저장' : props.kind == 'one_time_kept' ? '1회용 값 맡김' : props.kind == 'one_time_discarded' ? '1회용 값 지움' : '기타 활동'} ${props.count}건","tr":"${props.kind == 'request' ? 'İstekler' : props.kind == 'connected' ? 'Bağlantılar' : props.kind == 'disconnected' ? 'Kesilen bağlantılar' : props.kind == 'signed_in' ? 'Oturum açık tutuldu' : props.kind == 'filled' ? 'Doldurulan değerler' : props.kind == 'code' ? 'Doldurulan tek kullanımlık kodlar' : props.kind == 'secret_sent' ? 'İsteklerle gönderilen değerler' : props.kind == 'secret_saved' ? 'Kaydedilen değerler' : props.kind == 'one_time_kept' ? 'Emanet edilen tek kullanımlık değerler' : props.kind == 'one_time_discarded' ? 'Silinen tek kullanımlık değerler' : 'Diğer etkinlik'}: ${props.count}","zh-Hant":"${props.kind == 'request' ? '請求' : props.kind == 'connected' ? '連結' : props.kind == 'disconnected' ? '中斷連結' : props.kind == 'signed_in' ? '保持登入' : props.kind == 'filled' ? '填入的值' : props.kind == 'code' ? '填入的一次性驗證碼' : props.kind == 'secret_sent' ? '隨請求傳送的值' : props.kind == 'secret_saved' ? '儲存的值' : props.kind == 'one_time_kept' ? '交託的一次性值' : props.kind == 'one_time_discarded' ? '清除的一次性值' : '其他活動'}：${props.count}項"}}},"type":"credential_activity_title_text","visible":"!props.opened"},{"props":{"emphasis":"props.emphasis","large":"props.large","text":{"$t":{"en":"Access on","ja":"アクセスオン","ko":"접근 켜짐","tr":"Erişim açık","zh-Hant":"存取已開啟"}}},"type":"credential_activity_title_text","visible":"props.opened && props.kind == 'access_on'"},{"props":{"emphasis":"props.emphasis","large":"props.large","text":{"$t":{"en":"Access off","ja":"アクセスオフ","ko":"접근 꺼짐","tr":"Erişim kapalı","zh-Hant":"存取已關閉"}}},"type":"credential_activity_title_text","visible":"props.opened && props.kind == 'access_off'"},{"props":{"emphasis":"props.emphasis","large":"props.large","text":{"$t":{"en":"${props.kind == 'request' ? (props.action == 'read' ? 'Read ' + props.service_name + ' ' + (props.count == '1' ? 'once' : props.count + ' times') : props.action == 'send_mail' ? props.service_name + ' mail sent ' + (props.count == '1' ? 'once' : props.count + ' times') : props.action == 'send_message' ? props.service_name + ' message sent ' + (props.count == '1' ? 'once' : props.count + ' times') : props.action == 'payment' ? props.service_name + ' payment request ' + (props.count == '1' ? 'once' : props.count + ' times') : props.action == 'delete' ? 'Deleted in ' + props.service_name + ' ' + (props.count == '1' ? 'once' : props.count + ' times') : props.action == 'verify' ? 'Checked ' + props.service_name + ' connection ' + (props.count == '1' ? 'once' : props.count + ' times') : 'Changed ' + props.service_name + ' ' + (props.count == '1' ? 'once' : props.count + ' times')) : props.kind == 'grant_renewed' ? 'Access on' : props.kind == 'grant_revoked' ? 'Access turned off' : props.kind == 'connected' ? props.provider_name + ' connected' : props.kind == 'disconnected' ? props.provider_name + ' disconnected' : props.kind == 'signed_in' ? 'Stayed signed in' : props.kind == 'used' ? props.provider_name + ' used' : props.kind == 'moved' ? 'Access moved to another server' : props.kind == 'filled' ? (props.name != '' ? props.name + ' filled in' : props.field == 'password' ? 'Password filled' : props.field == 'card_number' ? 'Card number filled' : props.field == 'card_cvc' ? 'Security code filled' : 'Saved value filled') : props.kind == 'pressed' ? (props.name != '' ? props.name + ' entered on a phone keypad' : 'Saved value entered on a phone keypad') : props.kind == 'secret_sent' ? props.name + ' sent in a request' : props.kind == 'secret_saved' ? (props.field == 'vault_password' ? 'New password saved by ' + params.character_name : props.field == 'app_password' ? 'Mail app password saved by ' + params.character_name : props.name + ' saved by ' + params.character_name) : props.kind == 'one_time_kept' ? props.name + ' entrusted for one-time use' : props.kind == 'one_time_discarded' ? props.name + ' erased' : props.kind == 'code' ? 'One-time code filled' : props.kind == 'other_key' ? 'Activity under another encryption key' : 'Other activity'}","ja":"${props.kind == 'request' ? (props.action == 'read' ? '' + props.service_name + 'を' + (props.count == '1' ? '1回' : props.count + '回') + '読み取り' : props.action == 'send_mail' ? props.service_name + 'でメール' + (props.count == '1' ? '1件' : props.count + '件') + '送信' : props.action == 'send_message' ? props.service_name + 'でメッセージ' + (props.count == '1' ? '1件' : props.count + '件') + '送信' : props.action == 'payment' ? props.service_name + 'の支払いリクエスト' + (props.count == '1' ? '1件' : props.count + '件') + '' : props.action == 'delete' ? '' + props.service_name + 'で' + (props.count == '1' ? '1件' : props.count + '件') + '削除' : props.action == 'verify' ? '' + props.service_name + 'の接続確認' + (props.count == '1' ? '1回' : props.count + '回') + '' : '' + props.service_name + 'で' + (props.count == '1' ? '1件' : props.count + '件') + '変更') : props.kind == 'grant_renewed' ? 'アクセスオン' : props.kind == 'grant_revoked' ? 'アクセスをオフ' : props.kind == 'connected' ? props.provider_name + 'を連携' : props.kind == 'disconnected' ? props.provider_name + 'の連携を解除' : props.kind == 'signed_in' ? 'ログインを維持' : props.kind == 'used' ? props.provider_name + 'を使用' : props.kind == 'moved' ? 'アクセス情報を移動' : props.kind == 'filled' ? (props.name != '' ? props.name + 'を入力' : props.field == 'password' ? 'パスワードを入力' : props.field == 'card_number' ? 'カード番号を入力' : props.field == 'card_cvc' ? 'セキュリティコードを入力' : '保存した値を入力') : props.kind == 'pressed' ? (props.name != '' ? props.name + 'を電話のキーパッドで入力' : '保存した値を電話のキーパッドで入力') : props.kind == 'secret_sent' ? props.name + 'をリクエストで送信' : props.kind == 'secret_saved' ? (props.field == 'vault_password' ? params.character_name + 'が新しいパスワードを保存' : props.field == 'app_password' ? params.character_name + 'がメールのアプリパスワードを保存' : params.character_name + 'が' + props.name + 'を保存') : props.kind == 'one_time_kept' ? props.name + 'を1回限りで預け入れ' : props.kind == 'one_time_discarded' ? props.name + 'を消去' : props.kind == 'code' ? 'ワンタイムコードを入力' : props.kind == 'other_key' ? '別の暗号化キーの記録' : 'その他の活動'}","ko":"${props.kind == 'request' ? (props.action == 'read' ? '' + props.service_name + ' 읽기 ' + (props.count == '1' ? '1회' : props.count + '회') : props.action == 'send_mail' ? props.service_name + ' 메일 보냄 ' + (props.count == '1' ? '1건' : props.count + '건') : props.action == 'send_message' ? props.service_name + ' 메시지 보냄 ' + (props.count == '1' ? '1건' : props.count + '건') : props.action == 'payment' ? props.service_name + ' 결제 요청 ' + (props.count == '1' ? '1건' : props.count + '건') : props.action == 'delete' ? '' + props.service_name + ' 지움 ' + (props.count == '1' ? '1건' : props.count + '건') : props.action == 'verify' ? '' + props.service_name + ' 연결 확인 ' + (props.count == '1' ? '1회' : props.count + '회') : '' + props.service_name + ' 바꿈 ' + (props.count == '1' ? '1건' : props.count + '건')) : props.kind == 'grant_renewed' ? '접근 켜짐' : props.kind == 'grant_revoked' ? '접근 끔' : props.kind == 'connected' ? props.provider_name + ' 연결됨' : props.kind == 'disconnected' ? props.provider_name + ' 연결 해제' : props.kind == 'signed_in' ? '로그인 유지' : props.kind == 'used' ? props.provider_name + ' 사용' : props.kind == 'moved' ? '접근 정보 이동' : props.kind == 'filled' ? (props.name != '' ? props.name + ' 입력' : props.field == 'password' ? '비밀번호 입력' : props.field == 'card_number' ? '카드 번호 입력' : props.field == 'card_cvc' ? '카드 보안 코드 입력' : '저장된 값 입력') : props.kind == 'pressed' ? (props.name != '' ? props.name + ' 전화 키패드로 입력' : '저장된 값 전화 키패드로 입력') : props.kind == 'secret_sent' ? props.name + ' 요청에 실어 보냄' : props.kind == 'secret_saved' ? (props.field == 'vault_password' ? params.character_name_subject + ' 새 비밀번호 저장' : props.field == 'app_password' ? params.character_name_subject + ' 메일 앱 비밀번호 저장' : params.character_name_subject + ' ' + props.name + ' 저장') : props.kind == 'one_time_kept' ? props.name + ' 1회용으로 맡김' : props.kind == 'one_time_discarded' ? props.name + ' 지움' : props.kind == 'code' ? '인증 코드 입력' : props.kind == 'other_key' ? '다른 암호화 키의 기록' : '기타 활동'}","tr":"${props.kind == 'request' ? (props.action == 'read' ? '' + props.service_name + ' ' + (props.count == '1' ? '1 kez' : props.count + ' kez') + ' okundu' : props.action == 'send_mail' ? props.service_name + ' ile ' + (props.count == '1' ? '1 e-posta' : props.count + ' e-posta') + ' gönderildi' : props.action == 'send_message' ? props.service_name + ' ile ' + (props.count == '1' ? '1 mesaj' : props.count + ' mesaj') + ' gönderildi' : props.action == 'payment' ? props.service_name + ' üzerinden ' + (props.count == '1' ? '1 ödeme isteği' : props.count + ' ödeme isteği') : props.action == 'delete' ? '' + props.service_name + ' içinde ' + (props.count == '1' ? '1 silme işlemi' : props.count + ' silme işlemi') : props.action == 'verify' ? '' + props.service_name + ' bağlantısı ' + (props.count == '1' ? '1 kez' : props.count + ' kez') + ' kontrol edildi' : '' + props.service_name + ' içinde ' + (props.count == '1' ? '1 değişiklik' : props.count + ' değişiklik')) : props.kind == 'grant_renewed' ? 'Erişim açık' : props.kind == 'grant_revoked' ? 'Erişim kapatıldı' : props.kind == 'connected' ? props.provider_name + ' bağlandı' : props.kind == 'disconnected' ? props.provider_name + ' bağlantısı kesildi' : props.kind == 'signed_in' ? 'Oturum açık tutuldu' : props.kind == 'used' ? props.provider_name + ' kullanıldı' : props.kind == 'moved' ? 'Erişim başka bir sunucuya taşındı' : props.kind == 'filled' ? (props.name != '' ? props.name + ' dolduruldu' : props.field == 'password' ? 'Şifre dolduruldu' : props.field == 'card_number' ? 'Kart numarası dolduruldu' : props.field == 'card_cvc' ? 'Güvenlik kodu dolduruldu' : 'Kayıtlı değer dolduruldu') : props.kind == 'pressed' ? (props.name != '' ? props.name + ' telefon tuş takımıyla girildi' : 'Kayıtlı değer telefon tuş takımıyla girildi') : props.kind == 'secret_sent' ? props.name + ' bir istekle gönderildi' : props.kind == 'secret_saved' ? (props.field == 'vault_password' ? 'Yeni şifre ' + params.character_name + ' tarafından kaydedildi' : props.field == 'app_password' ? 'E-posta uygulama şifresi ' + params.character_name + ' tarafından kaydedildi' : props.name + ', ' + params.character_name + ' tarafından kaydedildi') : props.kind == 'one_time_kept' ? props.name + ' tek kullanımlık olarak emanet edildi' : props.kind == 'one_time_discarded' ? props.name + ' silindi' : props.kind == 'code' ? 'Tek kullanımlık kod dolduruldu' : props.kind == 'other_key' ? 'Başka bir şifreleme anahtarıyla yapılan etkinlik' : 'Diğer etkinlik'}","zh-Hant":"${props.kind == 'request' ? (props.action == 'read' ? '從' + props.service_name + '讀取' + (props.count == '1' ? '1次' : props.count + '次') : props.action == 'send_mail' ? '經' + props.service_name + '傳送' + (props.count == '1' ? '1封電郵' : props.count + '封電郵') : props.action == 'send_message' ? '經' + props.service_name + '傳送' + (props.count == '1' ? '1則訊息' : props.count + '則訊息') : props.action == 'payment' ? '經' + props.service_name + '發出' + (props.count == '1' ? '1項付款請求' : props.count + '項付款請求') : props.action == 'delete' ? '在' + props.service_name + '刪除' + (props.count == '1' ? '1次' : props.count + '次') : props.action == 'verify' ? '檢查' + props.service_name + '連結' + (props.count == '1' ? '1次' : props.count + '次') : '在' + props.service_name + '更改' + (props.count == '1' ? '1次' : props.count + '次')) : props.kind == 'grant_renewed' ? '存取已開啟' : props.kind == 'grant_revoked' ? '已關閉存取權' : props.kind == 'connected' ? props.provider_name + '已連結' : props.kind == 'disconnected' ? props.provider_name + '已中斷連結' : props.kind == 'signed_in' ? '已保持登入' : props.kind == 'used' ? '已使用' + props.provider_name : props.kind == 'moved' ? '存取權已移至另一部伺服器' : props.kind == 'filled' ? (props.name != '' ? '已填入' + props.name : props.field == 'password' ? '已填入密碼' : props.field == 'card_number' ? '已填入卡號' : props.field == 'card_cvc' ? '已填入保安編碼' : '已填入已儲存的資料') : props.kind == 'pressed' ? (props.name != '' ? props.name + '以電話按鍵輸入' : '已儲存的值以電話按鍵輸入') : props.kind == 'secret_sent' ? props.name + '已隨請求傳送' : props.kind == 'secret_saved' ? (props.field == 'vault_password' ? params.character_name + '已儲存新密碼' : props.field == 'app_password' ? params.character_name + '已儲存電郵應用程式密碼' : params.character_name + '已儲存' + props.name) : props.kind == 'one_time_kept' ? props.name + '已交託作一次性使用' : props.kind == 'one_time_discarded' ? props.name + '已清除' : props.kind == 'code' ? '已填入一次性驗證碼' : props.kind == 'other_key' ? '其他加密密鑰下的活動' : '其他活動'}"}}},"type":"credential_activity_title_text","visible":"props.opened && props.kind != 'access_on' && props.kind != 'access_off'"}],"props":{"align":"leading","axis":"v","spacing":0},"style":{"frame_align":"leading","max_width":"fill"},"type":"stack"}},"credential_activity_title_text":{"props":{"emphasis":{"default":false,"type":"bool"},"large":{"default":false,"type":"bool"},"text":{"type":"string"}},"tree":{"children":[{"props":{"content":"props.text"},"style":{"color":"@textPrimary","fixed_size":"vertical","font_size":20,"font_weight":590,"frame_align":"leading","line_height":25,"max_width":"fill","text_align":"leading"},"type":"text","visible":"props.large"},{"props":{"content":"props.text"},"style":{"color":"@textPrimary","fixed_size":"vertical","font_size":16,"font_weight":510,"frame_align":"leading","line_height":20,"max_width":"fill","text_align":"leading"},"type":"text","visible":"!props.large && props.emphasis"},{"props":{"content":"props.text"},"style":{"color":"@textPrimary","fixed_size":"vertical","font_size":16,"font_weight":400,"frame_align":"leading","line_height":20,"max_width":"fill","text_align":"leading"},"type":"text","visible":"!props.large && !props.emphasis"}],"props":{"align":"leading","axis":"v","spacing":0},"style":{"frame_align":"leading","max_width":"fill"},"type":"stack"}},"device_marker":{"props":{},"tree":{"children":[{"children":[{"children":[{"props":{"weight":1},"type":"spacer"},{"children":[{"props":{"anchor":1,"fill":"#EE2B2B","hue":1},"type":"marker_bar"},{"props":{"anchor":1,"fill":"#EEBD2B","hue":2},"type":"marker_bar"},{"props":{"anchor":1,"fill":"#8CEE2B","hue":3},"type":"marker_bar"},{"props":{"anchor":1,"fill":"#2BEE5B","hue":4},"type":"marker_bar"},{"props":{"anchor":1,"fill":"#2BEEEE","hue":5},"type":"marker_bar"},{"props":{"anchor":1,"fill":"#2B5BEE","hue":6},"type":"marker_bar"},{"props":{"anchor":1,"fill":"#8C2BEE","hue":7},"type":"marker_bar"},{"props":{"anchor":1,"fill":"#EE2BBD","hue":8},"type":"marker_bar"}],"props":{"group":"marker.hue"},"type":"device_mark"},{"props":{"weight":8},"type":"spacer"}],"props":{"align":"center","axis":"h"},"style":{"max_height":"fill","max_width":"fill"},"type":"stack"},{"children":[{"props":{"weight":2},"type":"spacer"},{"children":[{"props":{"anchor":2,"fill":"#EE2B2B","hue":1},"type":"marker_bar"},{"props":{"anchor":2,"fill":"#EEBD2B","hue":2},"type":"marker_bar"},{"props":{"anchor":2,"fill":"#8CEE2B","hue":3},"type":"marker_bar"},{"props":{"anchor":2,"fill":"#2BEE5B","hue":4},"type":"marker_bar"},{"props":{"anchor":2,"fill":"#2BEEEE","hue":5},"type":"marker_bar"},{"props":{"anchor":2,"fill":"#2B5BEE","hue":6},"type":"marker_bar"},{"props":{"anchor":2,"fill":"#8C2BEE","hue":7},"type":"marker_bar"},{"props":{"anchor":2,"fill":"#EE2BBD","hue":8},"type":"marker_bar"}],"props":{"group":"marker.hue"},"type":"device_mark"},{"props":{"weight":7},"type":"spacer"}],"props":{"align":"center","axis":"h"},"style":{"max_height":"fill","max_width":"fill"},"type":"stack"},{"children":[{"props":{"weight":3},"type":"spacer"},{"children":[{"props":{"anchor":3,"fill":"#EE2B2B","hue":1},"type":"marker_bar"},{"props":{"anchor":3,"fill":"#EEBD2B","hue":2},"type":"marker_bar"},{"props":{"anchor":3,"fill":"#8CEE2B","hue":3},"type":"marker_bar"},{"props":{"anchor":3,"fill":"#2BEE5B","hue":4},"type":"marker_bar"},{"props":{"anchor":3,"fill":"#2BEEEE","hue":5},"type":"marker_bar"},{"props":{"anchor":3,"fill":"#2B5BEE","hue":6},"type":"marker_bar"},{"props":{"anchor":3,"fill":"#8C2BEE","hue":7},"type":"marker_bar"},{"props":{"anchor":3,"fill":"#EE2BBD","hue":8},"type":"marker_bar"}],"props":{"group":"marker.hue"},"type":"device_mark"},{"props":{"weight":6},"type":"spacer"}],"props":{"align":"center","axis":"h"},"style":{"max_height":"fill","max_width":"fill"},"type":"stack"},{"children":[{"props":{"weight":4},"type":"spacer"},{"children":[{"props":{"anchor":4,"fill":"#EE2B2B","hue":1},"type":"marker_bar"},{"props":{"anchor":4,"fill":"#EEBD2B","hue":2},"type":"marker_bar"},{"props":{"anchor":4,"fill":"#8CEE2B","hue":3},"type":"marker_bar"},{"props":{"anchor":4,"fill":"#2BEE5B","hue":4},"type":"marker_bar"},{"props":{"anchor":4,"fill":"#2BEEEE","hue":5},"type":"marker_bar"},{"props":{"anchor":4,"fill":"#2B5BEE","hue":6},"type":"marker_bar"},{"props":{"anchor":4,"fill":"#8C2BEE","hue":7},"type":"marker_bar"},{"props":{"anchor":4,"fill":"#EE2BBD","hue":8},"type":"marker_bar"}],"props":{"group":"marker.hue"},"type":"device_mark"},{"props":{"weight":5},"type":"spacer"}],"props":{"align":"center","axis":"h"},"style":{"max_height":"fill","max_width":"fill"},"type":"stack"},{"children":[{"props":{"weight":5},"type":"spacer"},{"children":[{"props":{"anchor":5,"fill":"#EE2B2B","hue":1},"type":"marker_bar"},{"props":{"anchor":5,"fill":"#EEBD2B","hue":2},"type":"marker_bar"},{"props":{"anchor":5,"fill":"#8CEE2B","hue":3},"type":"marker_bar"},{"props":{"anchor":5,"fill":"#2BEE5B","hue":4},"type":"marker_bar"},{"props":{"anchor":5,"fill":"#2BEEEE","hue":5},"type":"marker_bar"},{"props":{"anchor":5,"fill":"#2B5BEE","hue":6},"type":"marker_bar"},{"props":{"anchor":5,"fill":"#8C2BEE","hue":7},"type":"marker_bar"},{"props":{"anchor":5,"fill":"#EE2BBD","hue":8},"type":"marker_bar"}],"props":{"group":"marker.hue"},"type":"device_mark"},{"props":{"weight":4},"type":"spacer"}],"props":{"align":"center","axis":"h"},"style":{"max_height":"fill","max_width":"fill"},"type":"stack"},{"children":[{"props":{"weight":6},"type":"spacer"},{"children":[{"props":{"anchor":6,"fill":"#EE2B2B","hue":1},"type":"marker_bar"},{"props":{"anchor":6,"fill":"#EEBD2B","hue":2},"type":"marker_bar"},{"props":{"anchor":6,"fill":"#8CEE2B","hue":3},"type":"marker_bar"},{"props":{"anchor":6,"fill":"#2BEE5B","hue":4},"type":"marker_bar"},{"props":{"anchor":6,"fill":"#2BEEEE","hue":5},"type":"marker_bar"},{"props":{"anchor":6,"fill":"#2B5BEE","hue":6},"type":"marker_bar"},{"props":{"anchor":6,"fill":"#8C2BEE","hue":7},"type":"marker_bar"},{"props":{"anchor":6,"fill":"#EE2BBD","hue":8},"type":"marker_bar"}],"props":{"group":"marker.hue"},"type":"device_mark"},{"props":{"weight":3},"type":"spacer"}],"props":{"align":"center","axis":"h"},"style":{"max_height":"fill","max_width":"fill"},"type":"stack"},{"children":[{"props":{"weight":7},"type":"spacer"},{"children":[{"props":{"anchor":7,"fill":"#EE2B2B","hue":1},"type":"marker_bar"},{"props":{"anchor":7,"fill":"#EEBD2B","hue":2},"type":"marker_bar"},{"props":{"anchor":7,"fill":"#8CEE2B","hue":3},"type":"marker_bar"},{"props":{"anchor":7,"fill":"#2BEE5B","hue":4},"type":"marker_bar"},{"props":{"anchor":7,"fill":"#2BEEEE","hue":5},"type":"marker_bar"},{"props":{"anchor":7,"fill":"#2B5BEE","hue":6},"type":"marker_bar"},{"props":{"anchor":7,"fill":"#8C2BEE","hue":7},"type":"marker_bar"},{"props":{"anchor":7,"fill":"#EE2BBD","hue":8},"type":"marker_bar"}],"props":{"group":"marker.hue"},"type":"device_mark"},{"props":{"weight":2},"type":"spacer"}],"props":{"align":"center","axis":"h"},"style":{"max_height":"fill","max_width":"fill"},"type":"stack"},{"children":[{"props":{"weight":8},"type":"spacer"},{"children":[{"props":{"anchor":8,"fill":"#EE2B2B","hue":1},"type":"marker_bar"},{"props":{"anchor":8,"fill":"#EEBD2B","hue":2},"type":"marker_bar"},{"props":{"anchor":8,"fill":"#8CEE2B","hue":3},"type":"marker_bar"},{"props":{"anchor":8,"fill":"#2BEE5B","hue":4},"type":"marker_bar"},{"props":{"anchor":8,"fill":"#2BEEEE","hue":5},"type":"marker_bar"},{"props":{"anchor":8,"fill":"#2B5BEE","hue":6},"type":"marker_bar"},{"props":{"anchor":8,"fill":"#8C2BEE","hue":7},"type":"marker_bar"},{"props":{"anchor":8,"fill":"#EE2BBD","hue":8},"type":"marker_bar"}],"props":{"group":"marker.hue"},"type":"device_mark"},{"props":{"weight":1},"type":"spacer"}],"props":{"align":"center","axis":"h"},"style":{"max_height":"fill","max_width":"fill"},"type":"stack"}],"props":{"group":"marker.anchor"},"type":"device_mark"}],"props":{"axis":"z"},"style":{"height":12,"hit_disabled":true,"max_width":"fill"},"type":"stack"}},"encryption_dialog_button":{"props":{"busy":{"default":false,"type":"bool"},"disabled":{"default":false,"type":"bool"},"label":{"type":"string"}},"tree":{"children":[{"children":[{"type":"spacer"},{"props":{"size":"small","tint":"@textInverse"},"type":"progress_spinner","visible":"props.busy"},{"props":{"content":"props.label","line_limit":1},"style":{"color":"@textInverse","fixed_size":"both","font_size":"device.platform == 'android' ? 15 : 16","font_weight":"medium"},"type":"text"},{"type":"spacer"}],"props":{"align":"center","axis":"h","spacing":8},"style":{"background":"@actionPrimary","height":"device.platform == 'android' ? 42 : 53","max_width":"fill","shape":"capsule"},"type":"stack"}],"props":{"disabled":"props.disabled","haptic":"light_impact"},"style":{"max_width":"fill","opacity":"props.disabled && !props.busy ? 0.4 : 1"},"type":"button"}},"encryption_dialog_description":{"props":{"text":{"type":"string"}},"tree":{"props":{"content":"props.text"},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":15,"line_height":21,"max_width":"fill","text_align":"center"},"type":"text"}},"encryption_dialog_key_glyph":{"props":{},"tree":{"children":[{"props":{"fit":"fit","runtime_path":"definition_image/encryption-icon-key-created","tint":"@textTertiary"},"style":{"height":31,"width":31},"type":"image"}],"props":{"align":"center","axis":"z"},"style":{"height":44,"width":44},"type":"stack"}},"encryption_dialog_text_button":{"props":{"disabled":{"default":false,"type":"bool"},"label":{"type":"string"}},"tree":{"children":[{"props":{"content":"props.label","line_limit":1},"style":{"color":"#000000@0.8/#FFFFFF@0.95","font_size":"device.platform == 'android' ? 15 : 16","font_weight":510},"type":"text"}],"props":{"disabled":"props.disabled","haptic":"light_impact"},"style":{"opacity":"props.disabled ? 0.4 : 1","padding_bottom":4,"padding_horizontal":16,"padding_top":4},"type":"button"}},"encryption_dialog_title":{"props":{"text":{"type":"string"}},"tree":{"props":{"content":"props.text"},"style":{"color":"@textPrimary","fixed_size":"vertical","font_size":18,"font_weight":510,"line_height":26,"max_width":"fill","text_align":"center"},"type":"text"}},"encryption_footnote":{"props":{},"tree":{"children":[{"type":"spacer"},{"props":{"fit":"fit","runtime_path":"definition_image/encryption-icon-lock-small","tint":"@textPrimary"},"style":{"height":13,"width":13},"type":"image"},{"props":{"content":{"$t":{"en":"Protected by your encryption key","ja":"あなたの暗号化キーで保護されています","ko":"내 암호화 키로 보호돼요","tr":"Şifreleme anahtarınla korunur","zh-Hant":"受你的加密密鑰保護"}},"line_limit":1},"style":{"color":"@textSecondary","font_size":13,"height":16,"tracking":0.08},"type":"text"},{"type":"spacer"}],"props":{"align":"center","axis":"h","spacing":6},"style":{"max_width":"fill"},"type":"stack"}},"header_backdrop":{"props":{"background":{"default":"@surfaceScreen","type":"color"},"constant_until":{"type":"double"},"height":{"type":"double"}},"tree":{"children":[{"props":{"fill":"props.background","kind":"rect"},"style":{"hit_disabled":true,"max_height":"fill","max_width":"fill"},"type":"shape","visible":"device.platform == 'android'"},{"props":{"constant_until":0,"max_radius":2},"style":{"hit_disabled":true,"max_height":"fill","max_width":"fill"},"type":"progressive_blur","visible":"device.platform != 'android'"},{"children":[{"props":{"fill":"#FFFFFF@0.8/#101114@0.8","kind":"rect"},"style":{"height":"props.constant_until","max_width":"fill"},"type":"shape"},{"props":{"fill":{"axis":"vertical","stops":[{"color":"#FFFFFF@0.8/#101114@0.8","location":0},{"color":"#FFFFFF@0.695/#101114@0.695","location":0.213},{"color":"#FFFFFF@0.442/#101114@0.442","location":0.591},{"color":"#FFFFFF@0.0/#101114@0.0","location":1}]},"kind":"rect"},"style":{"max_height":"fill","max_width":"fill"},"type":"shape"}],"props":{"axis":"v","spacing":0},"style":{"hit_disabled":true,"max_height":"fill","max_width":"fill"},"type":"stack","visible":"device.platform != 'android'"}],"props":{"align":"top","axis":"z"},"style":{"height":"props.height","hit_disabled":true,"max_width":"fill"},"type":"stack"}},"key_create":{"derived":{"busy":"local.busy ?? false","failed":"(local.error ?? '') != '' && local.error != 'too_early' && local.error != 'screen_closed'"},"props":{},"tree":{"children":[{"children":[{"children":[{"children":[{"children":[{"type":"encryption_dialog_key_glyph"},{"props":{"text":{"$t":{"en":"Protect your credentials with encryption","ja":"暗号化でログイン情報を保護しましょう","ko":"로그인 정보를 암호화로 보호하세요","tr":"Giriş bilgilerini şifrelemeyle koru","zh-Hant":"以加密保護你的登入資料"}}},"type":"encryption_dialog_title"}],"props":{"align":"center","axis":"v","spacing":24},"style":{"max_width":"fill","padding_bottom":12,"padding_horizontal":24,"padding_top":18},"type":"stack"},{"children":[{"children":[{"props":{"text":{"$t":{"en":"Create your encryption key that encrypts your card details and credentials for connections.","ja":"あなただけのキーで、カード情報と連携のログイン情報を暗号化します。","ko":"카드 정보와 연결에 쓰는 로그인 정보를 암호화할 나만의 키를 만들어요.","tr":"Kart bilgilerini ve bağlantıların için giriş bilgilerini şifreleyecek anahtarını oluştur.","zh-Hant":"建立你的加密密鑰，用來加密你的卡資料及連結的登入資料。"}}},"type":"encryption_dialog_description"},{"props":{"text":{"$t":{"en":"Creating the key turns on card and connection access for ${params.character_name}. Access turns off on its own if you don’t open Pickle for ${params.period_days} days.","ja":"キーを作成すると、${params.character_name}がカードや連携アカウントを使えるようにアクセスがオンになります。${params.period_days}日間Pickleを開かないと、アクセスは自動でオフになります。","ko":"키를 만들면 ${params.character_name_subject} 카드와 연결된 계정을 쓸 수 있게 접근이 켜져요. ${params.period_days}일 동안 피클을 안 열면 접근이 자동으로 꺼져요.","tr":"Anahtarı oluşturduğunda ${params.character_name} için kart ve bağlantı erişimi açılır. Pickle uygulamasını ${params.period_days} gün açmazsan erişim kendiliğinden kapanır.","zh-Hant":"建立密鑰後，${params.character_name}的卡及連結存取便會開啟。如你${params.period_days}天沒有開啟Pickle，存取會自動關閉。"}}},"type":"encryption_dialog_description"},{"props":{"accessibility_announce":true,"content":{"$t":{"en":"${params.mode == 'replace' ? 'Something went wrong. Try again.' : 'Couldn\\'t create your key. Try again.'}","ja":"${params.mode == 'replace' ? '問題が発生しました。もう一度お試しください。' : 'キーを作成できませんでした。もう一度お試しください。'}","ko":"${params.mode == 'replace' ? '문제가 생겼어요. 다시 시도해 주세요.' : '키를 만들지 못했어요. 다시 시도해 주세요.'}","tr":"${params.mode == 'replace' ? 'Bir sorun oluştu. Tekrar dene.' : 'Anahtarın oluşturulamadı. Tekrar dene.'}","zh-Hant":"${params.mode == 'replace' ? '發生問題，請再試一次。' : '無法建立你的密鑰，請再試一次。'}"}}},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":13,"line_height":17,"max_width":"fill","text_align":"center"},"type":"text","visible":"derived.failed"}],"props":{"align":"center","axis":"v","spacing":12},"style":{"max_width":"fill"},"type":"stack"},{"children":[{"on":{"tap":[{"action":"secure_run","busy_local":"busy","error_local":"error","procedure":"confirm"}]},"props":{"busy":"derived.busy","disabled":"derived.busy","label":{"$t":{"en":"Create encryption key","ja":"暗号化キーを作成","ko":"암호화 키 만들기","tr":"Şifreleme anahtarı oluştur","zh-Hant":"建立加密密鑰"}}},"type":"encryption_dialog_button"},{"on":{"tap":{"action":"secure_run","procedure":"close"}},"props":{"disabled":"derived.busy","label":{"$t":{"en":"Close","ja":"閉じる","ko":"닫기","tr":"Kapat","zh-Hant":"關閉"}}},"type":"encryption_dialog_text_button"}],"props":{"align":"center","axis":"v","spacing":8},"style":{"max_width":"fill"},"type":"stack"}],"props":{"align":"center","axis":"v","spacing":24},"style":{"max_width":"fill","padding_bottom":20,"padding_horizontal":20,"padding_top":8},"type":"stack"}],"props":{"align":"center","axis":"v","spacing":0},"style":{"max_width":"fill"},"type":"stack"}],"motion":{"atom":"popover-in"},"props":{"align":"top","axis":"z"},"style":{"background":"@surfaceCard","clip":true,"corner_radius":"device.platform == 'android' ? 20 : 32","padding_top":7,"width":282},"type":"stack"}],"props":{"align":"center","axis":"z"},"style":{"max_height":"fill","max_width":"fill"},"type":"stack","visible":"params.mode != 'replace'"},{"children":[{"children":[{"on":{"tap":{"action":"secure_run","procedure":"close","when":"!derived.busy"}},"props":{"fill":"#000000@0.2/#000000@0.4","kind":"rect"},"style":{"edge_to_edge":true,"max_height":"fill","max_width":"fill"},"type":"shape"},{"children":[{"children":[{"props":{"content":{"$t":{"en":"Create a new key?","ja":"新しいキーを作成しますか？","ko":"새 키를 만들까요?","tr":"Yeni anahtar oluşturulsun mu?","zh-Hant":"要建立新密鑰嗎？"}}},"style":{"color":"@textOnGlass","font_size":18,"font_weight":"medium","tracking":-0.4},"type":"text"},{"props":{"content":{"$t":{"en":"Your saved cards and connections will need to be added again.","ja":"保存したカードと連携を、もう一度追加する必要があります。","ko":"저장한 카드와 연결을 다시 추가해야 해요.","tr":"Kayıtlı kartlarını ve bağlantılarını yeniden eklemen gerekecek.","zh-Hant":"你需要重新加入已儲存的卡及連結。"}}},"style":{"color":"@textOnGlassMedium","fixed_size":"vertical","font_size":16,"tracking":-0.4},"type":"text"},{"props":{"content":{"$t":{"en":"Creating the key turns on card and connection access for ${params.character_name}. Access turns off on its own if you don’t open Pickle for ${params.period_days} days.","ja":"キーを作成すると、${params.character_name}がカードや連携アカウントを使えるようにアクセスがオンになります。${params.period_days}日間Pickleを開かないと、アクセスは自動でオフになります。","ko":"키를 만들면 ${params.character_name_subject} 카드와 연결된 계정을 쓸 수 있게 접근이 켜져요. ${params.period_days}일 동안 피클을 안 열면 접근이 자동으로 꺼져요.","tr":"Anahtarı oluşturduğunda ${params.character_name} için kart ve bağlantı erişimi açılır. Pickle uygulamasını ${params.period_days} gün açmazsan erişim kendiliğinden kapanır.","zh-Hant":"建立密鑰後，${params.character_name}的卡及連結存取便會開啟。如你${params.period_days}天沒有開啟Pickle，存取會自動關閉。"}}},"style":{"color":"@textOnGlassMedium","fixed_size":"vertical","font_size":16,"tracking":-0.4},"type":"text"},{"props":{"accessibility_announce":true,"content":{"$t":{"en":"${params.mode == 'replace' ? 'Something went wrong. Try again.' : 'Couldn\\'t create your key. Try again.'}","ja":"${params.mode == 'replace' ? '問題が発生しました。もう一度お試しください。' : 'キーを作成できませんでした。もう一度お試しください。'}","ko":"${params.mode == 'replace' ? '문제가 생겼어요. 다시 시도해 주세요.' : '키를 만들지 못했어요. 다시 시도해 주세요.'}","tr":"${params.mode == 'replace' ? 'Bir sorun oluştu. Tekrar dene.' : 'Anahtarın oluşturulamadı. Tekrar dene.'}","zh-Hant":"${params.mode == 'replace' ? '發生問題，請再試一次。' : '無法建立你的密鑰，請再試一次。'}"}}},"style":{"color":"@textOnGlassMedium","fixed_size":"vertical","font_size":14,"tracking":-0.4},"type":"text","visible":"derived.failed"},{"children":[{"type":"spacer"},{"children":[{"props":{"content":{"$t":{"en":"Cancel","ja":"キャンセル","ko":"취소","tr":"Vazgeç","zh-Hant":"取消"}}},"style":{"color":"@textOnGlassMedium","font_size":"device.platform == 'android' ? 15 : 16"},"type":"text"}],"on":{"tap":{"action":"secure_run","procedure":"close"}},"props":{"disabled":"derived.busy"},"style":{"opacity":"derived.busy ? 0.4 : 1"},"type":"button"},{"children":[{"children":[{"props":{"size":"small","tint":"@accentDanger"},"type":"progress_spinner","visible":"derived.busy"},{"props":{"content":{"$t":{"en":"Create new key","ja":"新しいキーを作成","ko":"새 키 만들기","tr":"Yeni anahtar oluştur","zh-Hant":"建立新密鑰"}}},"style":{"color":"@accentDanger","font_size":"device.platform == 'android' ? 15 : 16","font_weight":"medium","tracking":-0.4},"type":"text"}],"props":{"align":"center","axis":"h","spacing":6},"type":"stack"}],"on":{"tap":[{"action":"secure_run","busy_local":"busy","error_local":"error","procedure":"confirm"}]},"props":{"disabled":"derived.busy"},"type":"button"}],"props":{"align":"center","axis":"h","spacing":18},"type":"stack"}],"props":{"align":"leading","axis":"v","spacing":16},"style":{"padding":20},"type":"stack"}],"props":{"axis":"z"},"style":{"corner_radius":"@radiusCard","glass":"surfaceSystem","width":290},"type":"stack"}],"motion":{"atom":"dim-fade","transition":"fade"},"props":{"align":"center","axis":"z"},"style":{"max_height":"fill","max_width":"fill"},"type":"stack"}],"props":{"align":"center","axis":"z"},"style":{"max_height":"fill","max_width":"fill"},"type":"stack","visible":"params.mode == 'replace'"},{"type":"marker_layer"}],"type":"screen"}},"key_transfer":{"derived":{"app_approved":"params.role != 'requesting' && params.stage == 'approved'","app_cancelled":"params.role != 'requesting' && params.stage != 'pending_approval' && params.stage != 'approved' && params.stage != 'sealed' && params.stage != 'done' && params.stage != 'failed' && params.stage != 'expired' && params.stage != 'taken'","app_failed":"params.role != 'requesting' && params.stage == 'failed'","app_pending":"params.role != 'requesting' && params.stage == 'pending_approval'","app_shared":"params.role != 'requesting' && (params.stage == 'sealed' || params.stage == 'done')","busy":"local.busy ?? false","ended":"(params.role == 'requesting' && (params.stage == 'done' || params.stage == 'failed' || params.stage == 'expired' || params.stage == 'declined' || params.stage == 'cancelled' || params.stage == 'taken')) || (params.role != 'requesting' && params.stage != 'pending_approval' && params.stage != 'approved')","failed_approve":"params.role != 'requesting' && params.stage == 'pending_approval' && (local.error ?? '') != '' && local.error != 'auth_failed' && local.error != 'too_early' && local.error != 'screen_closed'","failed_auth":"params.role != 'requesting' && params.stage == 'pending_approval' && (local.error ?? '') == 'auth_failed'","failed_entry":"params.role == 'requesting' && params.stage == 'code_entry' && (local.error ?? '') != '' && local.error != 'too_early' && local.error != 'screen_closed'","ongoing":"(params.role == 'requesting' && params.stage != 'done' && params.stage != 'failed' && params.stage != 'expired' && params.stage != 'declined' && params.stage != 'cancelled' && params.stage != 'taken') || (params.role != 'requesting' && params.stage == 'approved')","req_code_entry":"params.role == 'requesting' && params.stage == 'code_entry'","req_done":"params.role == 'requesting' && params.stage == 'done'","req_replied":"params.role == 'requesting' && params.stage == 'replied'","req_start_again":"params.role == 'requesting' && (params.stage == 'failed' || params.stage == 'expired' || params.stage == 'declined' || params.stage == 'cancelled' || params.stage == 'taken')","req_waiting":"params.role == 'requesting' && params.stage != 'code_entry' && params.stage != 'replied' && params.stage != 'done' && params.stage != 'failed' && params.stage != 'expired' && params.stage != 'declined' && params.stage != 'cancelled' && params.stage != 'taken'"},"props":{},"tree":{"children":[{"motion":{"atom":"popover-in","transition":"fade"},"props":{"fill":"#000000@0.2/#000000@0.4","kind":"rect"},"style":{"edge_to_edge":true,"max_height":"fill","max_width":"fill"},"type":"shape"},{"children":[{"children":[{"children":[{"props":{"fit":"fit","runtime_path":"definition_image/encryption-icon-key-large","tint":"#000000@0.4/#FFFFFF@0.6"},"style":{"height":29,"width":29},"type":"image"}],"props":{"axis":"z"},"style":{"background":"@surfaceFillSoft","corner_radius":22,"height":64,"width":64},"type":"stack"},{"children":[{"props":{"text":{"$t":{"en":"Approve on your other device","ja":"他のデバイスで承認してください","ko":"다른 기기에서 승인해 주세요","tr":"Diğer cihazında onayla","zh-Hant":"請在另一部裝置上批准"}}},"type":"key_transfer_title","visible":"derived.req_waiting"},{"props":{"text":{"$t":{"en":"Enter the code from your other device","ja":"他のデバイスに表示されたコードを入力してください","ko":"다른 기기에 표시된 코드를 입력하세요","tr":"Diğer cihazındaki kodu gir","zh-Hant":"輸入另一部裝置上顯示的代碼"}}},"type":"key_transfer_title","visible":"derived.req_code_entry"},{"props":{"text":{"$t":{"en":"Receiving your key","ja":"キーを受信しています","ko":"키를 받는 중이에요","tr":"Anahtarın alınıyor","zh-Hant":"正在接收你的密鑰"}}},"type":"key_transfer_title","visible":"derived.req_replied"},{"props":{"text":{"$t":{"en":"Your encryption key is ready","ja":"暗号化キーの準備ができました","ko":"암호화 키가 준비됐어요","tr":"Şifreleme anahtarın hazır","zh-Hant":"你的加密密鑰已準備就緒"}}},"type":"key_transfer_title","visible":"derived.req_done"},{"props":{"text":{"$t":{"en":"The code didn’t match","ja":"コードが一致しませんでした","ko":"코드가 맞지 않았어요","tr":"Kod eşleşmedi","zh-Hant":"代碼不相符"}}},"type":"key_transfer_title","visible":"(params.role == 'requesting' && params.stage == 'failed' && params.failure == 'code_mismatch') || derived.app_failed"},{"props":{"text":{"$t":{"en":"Couldn’t receive your key","ja":"キーを受信できませんでした","ko":"키를 받지 못했어요","tr":"Anahtarın alınamadı","zh-Hant":"無法接收你的密鑰"}}},"type":"key_transfer_title","visible":"params.role == 'requesting' && params.stage == 'failed' && params.failure != 'code_mismatch'"},{"props":{"text":{"$t":{"en":"The request expired","ja":"リクエストの有効期限が切れました","ko":"요청이 만료됐어요","tr":"İsteğin süresi doldu","zh-Hant":"請求已逾期"}}},"type":"key_transfer_title","visible":"params.stage == 'expired'"},{"props":{"text":{"$t":{"en":"The request was declined","ja":"他のデバイスで拒否されました","ko":"다른 기기에서 거절했어요","tr":"İstek reddedildi","zh-Hant":"請求已被拒絕"}}},"type":"key_transfer_title","visible":"params.role == 'requesting' && params.stage == 'declined'"},{"props":{"text":{"$t":{"en":"The request was cancelled","ja":"リクエストはキャンセルされました","ko":"요청이 취소됐어요","tr":"İstek iptal edildi","zh-Hant":"請求已取消"}}},"type":"key_transfer_title","visible":"(params.role == 'requesting' && (params.stage == 'cancelled' || params.stage == 'taken')) || derived.app_cancelled"},{"props":{"text":{"$t":{"en":"Approve a new device?","ja":"新しいデバイスを承認しますか？","ko":"새 기기를 승인할까요?","tr":"Yeni bir cihaz onaylansın mı?","zh-Hant":"要批准新裝置嗎？"}}},"type":"key_transfer_title","visible":"derived.app_pending"},{"props":{"text":{"$t":{"en":"Enter this code on ${params.device}","ja":"${params.device}にこのコードを入力してください","ko":"${params.device}에 이 코드를 입력하세요","tr":"Bu kodu ${params.device} cihazına gir","zh-Hant":"在${params.device}上輸入此代碼"}}},"type":"key_transfer_title","visible":"derived.app_approved"},{"props":{"text":{"$t":{"en":"Key shared","ja":"キーを共有しました","ko":"키를 공유했어요","tr":"Anahtar paylaşıldı","zh-Hant":"已分享密鑰"}}},"type":"key_transfer_title","visible":"derived.app_shared"},{"props":{"text":{"$t":{"en":"Approved on another device","ja":"別のデバイスで承認されました","ko":"다른 기기에서 승인했어요","tr":"Başka bir cihazda onaylandı","zh-Hant":"已在另一部裝置上批准"}}},"type":"key_transfer_title","visible":"params.role != 'requesting' && params.stage == 'taken'"}],"motion":{"animate_on":"derived.req_done","atom":"key-transfer-received","haptic_on_change":true},"props":{"axis":"z"},"style":{"max_width":"fill"},"type":"stack"},{"props":{"text":{"$t":{"en":"Open Pickle on a device that has your key and approve this request.","ja":"キーがあるデバイスでPickleを開き、このリクエストを承認してください。","ko":"키가 있는 기기에서 피클을 열고 이 요청을 승인해 주세요.","tr":"Anahtarının bulunduğu bir cihazda Pickle uygulamasını açıp bu isteği onayla.","zh-Hant":"請在有你密鑰的裝置上開啟Pickle，並批准此請求。"}}},"type":"key_transfer_body","visible":"derived.req_waiting"},{"props":{"text":{"$t":{"en":"Your other device is showing a 6-digit code.","ja":"他のデバイスに6桁のコードが表示されています。","ko":"다른 기기 화면에 6자리 코드가 보여요.","tr":"Diğer cihazında 6 haneli bir kod görünüyor.","zh-Hant":"你的另一部裝置正顯示6位數代碼。"}}},"type":"key_transfer_body","visible":"derived.req_code_entry"},{"props":{"text":{"$t":{"en":"Start again on this device.","ja":"このデバイスでやり直してください。","ko":"이 기기에서 다시 시작하세요.","tr":"Bu cihazda yeniden başlat.","zh-Hant":"請在此裝置上重新開始。"}}},"type":"key_transfer_body","visible":"derived.req_start_again"},{"props":{"text":{"$t":{"en":"${params.device} wants your encryption key. Approve only if this is your device and you're setting it up right now.","ja":"${params.device}があなたの暗号化キーを要求しています。いま自分で設定している自分のデバイスの場合だけ承認してください。","ko":"${params.device}이(가) 암호화 키를 요청했어요. 지금 직접 설정 중인 내 기기일 때만 승인하세요.","tr":"${params.device} şifreleme anahtarını istiyor. Yalnızca bu senin cihazınsa ve şu anda onu kuruyorsan onayla.","zh-Hant":"${params.device}正在要求取得你的加密密鑰。只有在這是你的裝置，而且你正在進行設定時，才可批准。"}}},"type":"key_transfer_body","visible":"derived.app_pending"},{"props":{"text":{"$t":{"en":"Never share this code. Pickle will never ask you for it.","ja":"このコードは誰にも教えないでください。Pickleがコードを尋ねることはありません。","ko":"이 코드는 누구에게도 알리지 마세요. 피클은 이 코드를 묻지 않아요.","tr":"Bu kodu kimseyle paylaşma. Pickle bu kodu senden asla istemez.","zh-Hant":"切勿向任何人透露此代碼。Pickle絕不會向你索取此代碼。"}}},"type":"key_transfer_body","visible":"derived.app_approved"},{"props":{"text":{"$t":{"en":"${params.device} now has your key.","ja":"${params.device}にキーを渡しました。","ko":"${params.device}에 키가 전달됐어요.","tr":"Anahtarın artık ${params.device} cihazında.","zh-Hant":"${params.device}已取得你的密鑰。"}}},"type":"key_transfer_body","visible":"derived.app_shared"},{"props":{"text":{"$t":{"en":"The request was cancelled. Start again on the other device.","ja":"リクエストをキャンセルしました。他のデバイスでやり直してください。","ko":"요청을 취소했어요. 다른 기기에서 다시 시작하세요.","tr":"İstek iptal edildi. Diğer cihazda yeniden başlat.","zh-Hant":"已取消請求。請在另一部裝置上重新開始。"}}},"type":"key_transfer_body","visible":"derived.app_failed"},{"motion":{"atom":"screen-crossfade","transition":"fade"},"props":{"tint":"@textSecondary"},"type":"progress_spinner","visible":"derived.req_waiting || derived.req_replied"},{"children":[{"children":[{"props":{"digit":"${local.code_input[0]}"},"type":"key_transfer_code_box"},{"props":{"digit":"${local.code_input[1]}"},"type":"key_transfer_code_box"},{"props":{"digit":"${local.code_input[2]}"},"type":"key_transfer_code_box"},{"props":{"digit":"${local.code_input[3]}"},"type":"key_transfer_code_box"},{"props":{"digit":"${local.code_input[4]}"},"type":"key_transfer_code_box"},{"props":{"digit":"${local.code_input[5]}"},"type":"key_transfer_code_box"}],"props":{"accessibility_hidden":true,"axis":"h","spacing":8},"style":{"hit_disabled":true},"type":"stack"},{"on":{"filled":[{"action":"set_local","name":"error","value":"''"},{"action":"secure_run","args":{"code":"${local.code_input}"},"busy_local":"busy","error_local":"error","on_failure":[{"action":"set_local","name":"code_input","value":"''"},{"action":"set_local","name":"code_focus","value":true}],"procedure":"submit_code"}]},"props":{"accessibility_label":{"$t":{"en":"6-digit code","ja":"6桁のコード","ko":"6자리 코드","tr":"6 haneli kod","zh-Hant":"6位數代碼"}},"content_type":"one_time_code","disabled":"derived.busy","filled_digits":6,"focus_local":"code_focus","focus_on_mount":true,"keyboard":"number_pad","max_digits":6,"value_local":"code_input"},"style":{"color":"#000000@0","font_size":20,"height":48,"opacity":0.01,"width":280},"type":"text_input"}],"motion":{"atom":"screen-crossfade","transition":"fade"},"props":{"axis":"z"},"style":{"height":48,"width":280},"type":"stack","visible":"derived.req_code_entry"},{"children":[{"props":{"content":"${params.code}"},"style":{"color":"@textPrimary","fixed_size":"vertical","font_size":36,"font_weight":600,"line_height":44,"max_width":"fill","text_align":"center","tracking":10},"type":"text"}],"motion":{"atom":"screen-crossfade","transition":"fade"},"props":{"accessibility_label":{"$t":{"en":"Code ${params.code[0]} ${params.code[1]} ${params.code[2]} ${params.code[3]} ${params.code[4]} ${params.code[5]}","ja":"コード ${params.code[0]} ${params.code[1]} ${params.code[2]} ${params.code[3]} ${params.code[4]} ${params.code[5]}","ko":"코드 ${params.code[0]} ${params.code[1]} ${params.code[2]} ${params.code[3]} ${params.code[4]} ${params.code[5]}","tr":"Kod ${params.code[0]} ${params.code[1]} ${params.code[2]} ${params.code[3]} ${params.code[4]} ${params.code[5]}","zh-Hant":"代碼${params.code[0]} ${params.code[1]} ${params.code[2]} ${params.code[3]} ${params.code[4]} ${params.code[5]}"}},"axis":"z"},"style":{"max_width":"fill","padding_vertical":4},"type":"stack","visible":"derived.app_approved"},{"props":{"text":{"$t":{"en":"Something went wrong. Try again.","ja":"問題が発生しました。もう一度お試しください。","ko":"문제가 생겼어요. 다시 시도해 주세요.","tr":"Bir sorun oluştu. Tekrar dene.","zh-Hant":"發生問題，請再試一次。"}}},"type":"key_transfer_note","visible":"derived.failed_entry"},{"props":{"text":{"$t":{"en":"Couldn’t verify you. Try again.","ja":"本人確認に失敗しました。もう一度お試しください。","ko":"본인 확인에 실패했어요. 다시 시도해 주세요.","tr":"Kimliğin doğrulanamadı. Tekrar dene.","zh-Hant":"無法驗證你的身份，請再試一次。"}}},"type":"key_transfer_note","visible":"derived.failed_auth"},{"props":{"text":{"$t":{"en":"Couldn’t approve. Try again.","ja":"承認できませんでした。もう一度お試しください。","ko":"승인하지 못했어요. 다시 시도해 주세요.","tr":"Onaylanamadı. Tekrar dene.","zh-Hant":"無法批准，請再試一次。"}}},"type":"key_transfer_note","visible":"derived.failed_approve"},{"children":[{"on":{"tap":[{"action":"set_local","name":"error","value":"''"},{"action":"secure_run","busy_local":"busy","error_local":"error","procedure":"approve"}]},"props":{"disabled":"derived.busy","label":{"$t":{"en":"Approve","ja":"承認","ko":"승인","tr":"Onayla","zh-Hant":"批准"}}},"type":"key_transfer_primary_button","visible":"derived.app_pending"},{"on":{"tap":[{"action":"set_local","name":"error","value":"''"},{"action":"secure_run","busy_local":"busy","error_local":"error","procedure":"decline"}]},"props":{"disabled":"derived.busy","label":{"$t":{"en":"Not now","ja":"今はしない","ko":"나중에","tr":"Şimdi değil","zh-Hant":"暫時不要"}}},"type":"key_transfer_text_button","visible":"derived.app_pending"},{"on":{"tap":[{"action":"set_local","name":"error","value":"''"},{"action":"secure_run","busy_local":"busy","error_local":"error","procedure":"cancel"}]},"props":{"disabled":"derived.busy","label":{"$t":{"en":"Cancel","ja":"キャンセル","ko":"취소","tr":"Vazgeç","zh-Hant":"取消"}}},"type":"key_transfer_text_button","visible":"derived.ongoing"},{"on":{"tap":[{"action":"set_local","name":"error","value":"''"},{"action":"secure_run","busy_local":"busy","error_local":"error","procedure":"close"}]},"props":{"disabled":"derived.busy","label":{"$t":{"en":"Done","ja":"完了","ko":"확인","tr":"Bitti","zh-Hant":"完成"}}},"type":"key_transfer_primary_button","visible":"derived.ended"}],"props":{"align":"center","axis":"v","spacing":6},"style":{"max_width":"fill","padding_top":8},"type":"stack"}],"motion":{"atom":"popover-in"},"props":{"align":"center","axis":"v","spacing":12},"style":{"background":"#FFFFFF@0.7/#424651@0.74","corner_radius":33,"material":"ultra_thin","padding_bottom":20,"padding_horizontal":22,"padding_top":24,"width":300},"type":"stack"}],"motion":{"animate_on":"params.stage + '|' + (local.error ?? '')","atom":"screen-crossfade"},"props":{"align":"center","axis":"z"},"style":{"max_height":"fill","max_width":"fill"},"type":"stack"},{"type":"marker_layer"}],"type":"screen"}},"key_transfer_body":{"props":{"text":{"type":"string"}},"tree":{"motion":{"atom":"screen-crossfade","transition":"fade"},"props":{"content":"props.text"},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":15,"line_height":20,"max_width":"fill","text_align":"center","tracking":0.08},"type":"text"}},"key_transfer_code_box":{"props":{"digit":{"type":"string"}},"tree":{"children":[{"props":{"content":"props.digit"},"style":{"color":"@textPrimary","font_size":20,"font_weight":"medium"},"type":"text"}],"props":{"axis":"z"},"style":{"background":"@surfaceFillFaint","corner_radius":16,"height":48,"width":40},"type":"stack"}},"key_transfer_note":{"props":{"text":{"type":"string"}},"tree":{"motion":{"atom":"screen-crossfade","transition":"fade"},"props":{"content":"props.text"},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":13,"line_height":17,"max_width":"fill","text_align":"center","tracking":0.04},"type":"text"}},"key_transfer_primary_button":{"props":{"disabled":{"default":false,"type":"bool"},"label":{"type":"string"}},"tree":{"children":[{"children":[{"type":"spacer"},{"props":{"content":"props.label","line_limit":1},"style":{"color":"@textInverse","fixed_size":"both","font_size":16,"font_weight":"medium","tracking":-0.01},"type":"text"},{"type":"spacer"}],"props":{"align":"center","axis":"h","spacing":0},"style":{"background":"@actionPrimary","height":52,"max_width":"fill","shape":"capsule"},"type":"stack"}],"props":{"disabled":"props.disabled"},"style":{"max_width":"fill","opacity":"props.disabled ? 0.4 : 1"},"type":"button"}},"key_transfer_text_button":{"props":{"disabled":{"default":false,"type":"bool"},"label":{"type":"string"}},"tree":{"children":[{"props":{"content":"props.label","line_limit":1},"style":{"color":"@textPrimary","font_size":16,"font_weight":510,"opacity":0.8,"tracking":0.31},"type":"text"}],"props":{"disabled":"props.disabled"},"style":{"opacity":"props.disabled ? 0.4 : 1","padding_horizontal":16,"padding_vertical":6},"type":"button"}},"key_transfer_title":{"props":{"text":{"type":"string"}},"tree":{"motion":{"atom":"screen-crossfade","transition":"fade"},"props":{"content":"props.text"},"style":{"color":"@textPrimary","fixed_size":"vertical","font_size":20,"font_weight":510,"line_height":25,"max_width":"fill","text_align":"center","tracking":-0.2},"type":"text"}},"mail_app_password":{"derived":{"busy":"local.save_busy ?? false"},"props":{},"tree":{"children":[{"children":[{"children":[{"children":[{"children":[{"props":{"content":{"$t":{"en":"An app password is a separate password for outside apps, not your NAVER login password. It is shown only once, right after you create it.","ja":"アプリパスワードはログインパスワードとは別の、外部アプリ用のパスワードです。作成した直後に一度だけ表示されます。","ko":"앱 비밀번호는 로그인 비밀번호와 다른, 외부 앱용 비밀번호예요. 만든 직후 한 번만 보여요.","tr":"Uygulama şifresi, NAVER giriş şifren değil, dış uygulamalar için ayrı bir şifredir. Yalnızca oluşturduğun anda bir kez gösterilir.","zh-Hant":"應用程式密碼是供外部應用程式使用的獨立密碼，並非你的NAVER登入密碼。它只會在建立後顯示一次。"}}},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":15,"frame_align":"leading","max_width":"fill"},"type":"text"},{"children":[{"children":[{"props":{"content":"1."},"style":{"color":"@textSecondary","font_size":15,"line_height":22,"width":20},"type":"text"},{"props":{"content":{"$t":{"en":"In the NAVER app (menu > NAVER ID) or at nid.naver.com, turn on two-step verification in Security settings.","ja":"NAVERアプリ(メニュー > NAVER ID)または nid.naver.com のセキュリティ設定で2段階認証をオンにします。","ko":"네이버 앱(메뉴 > 네이버ID)이나 nid.naver.com의 보안설정에서 2단계 인증을 켜 주세요.","tr":"NAVER uygulamasında (menü > NAVER ID) veya nid.naver.com adresinde, Güvenlik ayarlarından iki adımlı doğrulamayı aç.","zh-Hant":"在NAVER應用程式（選單 > NAVER ID）或nid.naver.com的保安設定中，開啟兩步驗證。"}}},"style":{"color":"@textPrimary","fixed_size":"vertical","font_size":15,"frame_align":"leading","line_height":22,"max_width":"fill"},"type":"text"}],"props":{"align":"top","axis":"h"},"style":{"max_width":"fill"},"type":"stack"},{"children":[{"props":{"content":"2."},"style":{"color":"@textSecondary","font_size":15,"line_height":22,"width":20},"type":"text"},{"props":{"content":{"$t":{"en":"Lower on the two-step verification page, under Application passwords, choose Direct, name it Pickle, and create it.","ja":"2段階認証の管理画面の下にあるアプリケーションパスワードで「直接入力」を選び、名前をPickleにして作成します。","ko":"2단계 인증 관리 화면 아래쪽 애플리케이션 비밀번호에서 '직접 입력'을 고르고, 이름을 Pickle로 정해 만들어 주세요.","tr":"İki adımlı doğrulama sayfasının alt kısmındaki Uygulama şifreleri bölümünde “Direct” seçeneğini seç, ad olarak Pickle yaz ve oluştur.","zh-Hant":"在兩步驗證頁面下方的「應用程式密碼」中選擇「Direct」，將名稱設為Pickle並建立。"}}},"style":{"color":"@textPrimary","fixed_size":"vertical","font_size":15,"frame_align":"leading","line_height":22,"max_width":"fill"},"type":"text"}],"props":{"align":"top","axis":"h"},"style":{"max_width":"fill"},"type":"stack"},{"children":[{"props":{"content":"3."},"style":{"color":"@textSecondary","font_size":15,"line_height":22,"width":20},"type":"text"},{"props":{"content":{"$t":{"en":"In NAVER Mail settings > POP3/IMAP, turn on IMAP/SMTP.","ja":"NAVERメールの環境設定 > POP3/IMAP設定で IMAP/SMTP の使用をオンにします。","ko":"네이버 메일 환경설정 > POP3/IMAP 설정에서 IMAP/SMTP 사용을 켜 주세요.","tr":"NAVER Mail ayarları > POP3/IMAP bölümünde IMAP/SMTP kullanımını aç.","zh-Hant":"在NAVER Mail設定 > POP3/IMAP中，開啟IMAP/SMTP。"}}},"style":{"color":"@textPrimary","fixed_size":"vertical","font_size":15,"frame_align":"leading","line_height":22,"max_width":"fill"},"type":"text"}],"props":{"align":"top","axis":"h"},"style":{"max_width":"fill"},"type":"stack"},{"children":[{"props":{"content":"4."},"style":{"color":"@textSecondary","font_size":15,"line_height":22,"width":20},"type":"text"},{"props":{"content":{"$t":{"en":"Enter the app password you just created below.","ja":"作成したアプリパスワードを下に入力してください。","ko":"방금 만든 앱 비밀번호를 아래에 넣어 주세요.","tr":"Az önce oluşturduğun uygulama şifresini aşağıya gir.","zh-Hant":"在下方輸入你剛建立的應用程式密碼。"}}},"style":{"color":"@textPrimary","fixed_size":"vertical","font_size":15,"frame_align":"leading","line_height":22,"max_width":"fill"},"type":"text"}],"props":{"align":"top","axis":"h"},"style":{"max_width":"fill"},"type":"stack"}],"props":{"align":"leading","axis":"v","spacing":8},"style":{"max_width":"fill"},"type":"stack"}],"props":{"align":"leading","axis":"v","spacing":14},"style":{"max_width":"fill","padding_bottom":8},"type":"stack"},{"children":[{"props":{"focus_local":"login_username_focus","input":{"props":{"autocorrect":false,"capitalize":false,"content_type":"username","focus_local":"login_username_focus","placeholder":{"$t":{"en":"name@naver.com","ja":"name@naver.com","ko":"name@naver.com","tr":"name@naver.com","zh-Hant":"name@naver.com"}},"placeholder_color":"@textDisabled","value_local":"login_username"},"style":{"color":"@textPrimary","font_size":16,"height":19,"max_width":"fill","tracking":-0.01},"type":"text_input"},"label":{"$t":{"en":"NAVER ID","ja":"NAVER ID","ko":"네이버 아이디","tr":"NAVER kimliği","zh-Hant":"NAVER ID"}}},"type":"vault_card_field"},{"props":{"focus_local":"login_password_focus","input":{"props":{"autocorrect":false,"capitalize":false,"content_type":"password","focus_local":"login_password_focus","placeholder":{"$t":{"en":"Application password","ja":"アプリパスワード","ko":"앱 비밀번호","tr":"Uygulama şifresi","zh-Hant":"應用程式密碼"}},"placeholder_color":"@textDisabled","secure":true,"value_local":"login_password"},"style":{"color":"@textPrimary","font_size":16,"height":19,"max_width":"fill","tracking":-0.01},"type":"text_input"},"label":{"$t":{"en":"Application password","ja":"アプリパスワード","ko":"앱 비밀번호","tr":"Uygulama şifresi","zh-Hant":"應用程式密碼"}}},"type":"vault_card_field"}],"props":{"align":"leading","axis":"v","spacing":12},"style":{"max_width":"fill","padding_bottom":26},"type":"stack"},{"children":[{"children":[{"type":"spacer"},{"props":{"content":{"$t":{"en":"Connect","ja":"連携","ko":"연결","tr":"Bağlan","zh-Hant":"連結"}},"line_limit":1},"style":{"color":"@textInverse","font_size":"device.platform == 'android' ? 16 : 17","font_weight":510,"tracking":0.09},"type":"text"},{"type":"spacer"}],"props":{"align":"center","axis":"h"},"style":{"background":"@actionPrimary","height":58,"max_width":"fill","shape":"capsule"},"type":"stack"}],"on":{"tap":[{"action":"secure_run","args":{"password":"${local.login_password}","username":"${local.login_username.trim}"},"busy_local":"save_busy","error_local":"save_error","on_failure":[{"action":"set_local","name":"notice_text","value":{"$t":{"en":"(local.save_error == 'invalid_input' || local.save_error == 'authentication_failed') ? 'Check the account, application password and IMAP settings.' : local.save_error == 'delegation_off' ? 'Access is turned off. Turn it back on to continue.' : (local.save_error == 'grant_required' || local.save_error == 'node_unverified') ? 'Couldn\\'t reach Pickle\\'s secure servers. Try again.' : (local.save_error == 'transport' || local.save_error == 'program_unavailable' || local.save_error == 'program_timeout') ? 'Couldn\\'t reach Pickle. Try again.' : 'Something went wrong. Try again.'","ja":"(local.save_error == 'invalid_input' || local.save_error == 'authentication_failed') ? 'アカウント、アプリパスワード、IMAP設定を確認してください。' : local.save_error == 'delegation_off' ? 'アクセスがオフになっています。続けるにはオンに戻してください。' : (local.save_error == 'grant_required' || local.save_error == 'node_unverified') ? 'Pickleのセキュアサーバーに接続できませんでした。もう一度お試しください。' : (local.save_error == 'transport' || local.save_error == 'program_unavailable' || local.save_error == 'program_timeout') ? 'Pickleに接続できませんでした。もう一度お試しください。' : '問題が発生しました。もう一度お試しください。'","ko":"(local.save_error == 'invalid_input' || local.save_error == 'authentication_failed') ? '계정, 앱 비밀번호, IMAP 설정을 확인해 주세요.' : local.save_error == 'delegation_off' ? '접근이 꺼져 있어요. 계속하려면 다시 켜 주세요.' : (local.save_error == 'grant_required' || local.save_error == 'node_unverified') ? '피클 보안 서버에 연결하지 못했어요. 다시 시도해 주세요.' : (local.save_error == 'transport' || local.save_error == 'program_unavailable' || local.save_error == 'program_timeout') ? '피클에 연결하지 못했어요. 다시 시도해 주세요.' : '문제가 생겼어요. 다시 시도해 주세요.'","tr":"(local.save_error == 'invalid_input' || local.save_error == 'authentication_failed') ? 'Hesabı, uygulama şifresini ve IMAP ayarlarını kontrol et.' : local.save_error == 'delegation_off' ? 'Erişim kapalı. Devam etmek için tekrar aç.' : (local.save_error == 'grant_required' || local.save_error == 'node_unverified') ? 'Güvenli Pickle sunucularına ulaşılamadı. Tekrar dene.' : (local.save_error == 'transport' || local.save_error == 'program_unavailable' || local.save_error == 'program_timeout') ? 'Pickle ile bağlantı kurulamadı. Tekrar dene.' : 'Bir sorun oluştu. Tekrar dene.'","zh-Hant":"(local.save_error == 'invalid_input' || local.save_error == 'authentication_failed') ? '請檢查帳戶、應用程式密碼及IMAP設定。' : local.save_error == 'delegation_off' ? '存取已關閉。如要繼續，請重新開啟。' : (local.save_error == 'grant_required' || local.save_error == 'node_unverified') ? '未能連接Pickle的安全伺服器，請再試一次。' : (local.save_error == 'transport' || local.save_error == 'program_unavailable' || local.save_error == 'program_timeout') ? '未能連接Pickle，請再試一次。' : '發生問題，請再試一次。'"}},"when":"local.save_error != 'too_early' && local.save_error != 'screen_closed'"},{"action":"set_local","name":"notice_visible","value":"true","when":"local.save_error != 'too_early' && local.save_error != 'screen_closed'"}],"procedure":"submit"}]},"props":{"accessibility_label":{"$t":{"en":"Connect","ja":"連携","ko":"연결","tr":"Bağlan","zh-Hant":"連結"}},"disabled":"derived.busy","haptic":"light_impact"},"style":{"max_width":"fill","opacity":"derived.busy ? 0.4 : 1"},"type":"button"}],"props":{"align":"leading","axis":"v","spacing":16},"style":{"max_width":"fill","padding_bottom":"device.platform == 'android' ? 48 : 16","padding_horizontal":"device.platform == 'android' ? 16 : 20","padding_top":"device.platform == 'android' ? 8 : 16"},"type":"stack"}],"props":{"axis":"v","indicators":true},"type":"scroll"},{"children":[{"props":{"text":"${local.notice_text}"},"type":"notice_pill","visible":"local.notice_visible"}],"props":{"align":"center","axis":"v"},"style":{"hit_disabled":true,"max_width":"fill","padding_bottom":"keyboard.inset > 0 ? 12 : 18","padding_horizontal":"device.platform == 'android' ? 16 : 20"},"type":"stack"}],"props":{"align":"bottom","axis":"z"},"style":{"max_height":"fill","max_width":"fill"},"type":"stack"}],"on":{"mounted":[{"action":"set_local","name":"login_username","value":"params.identity ?? ''","when":"!(local.login_seeded ?? false)"},{"action":"set_local","name":"login_seeded","value":"true"}]},"props":{"footer_scrim":{"type":"marker_layer"},"header":{"props":{"title":{"props":{"content":{"$t":{"en":"Connect NAVER Mail","ja":"NAVERメールを連携","ko":"네이버 메일 연결","tr":"NAVER Mail hesabını bağla","zh-Hant":"連結NAVER Mail"}},"line_limit":1},"style":{"color":"#000000@0.7/#FFFFFF@0.9","font_size":18,"font_weight":510,"tracking":0.08},"type":"text"},"trailing":[{"props":{"accessibility_label":{"$t":{"en":"Encrypted","ja":"暗号化済み","ko":"암호화됨","tr":"Şifrelenmiş","zh-Hant":"已加密"}},"asset":"vault-shield","tint":"@textPrimary"},"style":{"height":22,"width":22},"type":"image"}]},"type":"presentation_header_bar"}},"style":{"background":"@surfaceScreen","edge_to_edge":["top"]},"type":"screen"}},"marker_bar":{"props":{"anchor":{"type":"double"},"fill":{"type":"color"},"hue":{"type":"double"}},"tree":{"children":[{"props":{"fill":"props.fill","kind":"capsule"},"style":{"height":5,"width":44},"type":"shape"}],"props":{"accessibility_label":{"$t":{"en":"Device mark: color ${props.hue}, position ${props.anchor}","ja":"端末マーク：色${props.hue}番、位置${props.anchor}番","ko":"기기 표식: 색 ${props.hue}번, 위치 ${props.anchor}번","tr":"Cihaz işareti: renk ${props.hue}, konum ${props.anchor}","zh-Hant":"裝置標記：顏色${props.hue}號，位置${props.anchor}號"}},"axis":"z"},"type":"stack"}},"marker_layer":{"props":{},"tree":{"children":[{"type":"device_marker"}],"props":{"align":"top","axis":"z"},"style":{"frame_align":"top","hit_disabled":true,"max_height":"fill","max_width":"fill"},"type":"stack"}},"notice_pill":{"props":{"text":{"type":"string"}},"tree":{"motion":{"atom":"toast-rise","transition":"move_bottom_fade"},"props":{"accessibility_announce":true,"content":"props.text"},"style":{"background":"#000000@0.7/#363A43@0.96","color":"#FFFFFF@0.7","font_size":14,"padding_horizontal":16,"padding_vertical":10,"shape":"capsule","text_align":"center","tracking":-0.14},"type":"text"}},"presentation_header_bar":{"props":{"background":{"default":"@surfaceScreen","type":"color"},"title":{"type":"node"},"trailing":{"default":[],"type":"node_list"}},"tree":{"children":[{"props":{"background":"props.background","constant_until":"device.safe_area_top + 23","height":"device.safe_area_top + 56 + (device.platform == 'android' ? 12 : 14)"},"type":"header_backdrop"},{"children":[{"type":"back_button"},{"children":[{"type":"props.title"}],"props":{"axis":"z"},"style":{"max_width":"fill"},"type":"stack"},{"children":[{"type":"props.trailing"}],"props":{"axis":"z"},"style":{"height":44,"min_width":44},"type":"stack"}],"props":{"align":"center","axis":"h","spacing":12},"style":{"max_width":"fill","padding_bottom":"device.platform == 'android' ? 12 : 14","padding_horizontal":16,"padding_top":"device.safe_area_top + 12"},"type":"stack"}],"props":{"align":"top","axis":"z"},"style":{"frame_align":"top","max_width":"fill"},"type":"stack"}},"row_group":{"props":{"background":{"default":"@surfaceCardSoft","type":"color"},"rows":{"type":"node_list"}},"tree":{"children":[{"type":"props.rows"}],"props":{"axis":"v"},"style":{"background":"props.background","clip":true,"corner_radius":"device.platform == 'android' ? 20 : 24","max_width":"fill"},"type":"stack"}},"settings_dialog":{"props":{"content":{"type":"node_list"},"spacing":{"default":16,"type":"int"}},"tree":{"children":[{"on":{"tap":{"action":"set_local","name":"view","value":"''"}},"props":{"fill":"#000000@0.2/#000000@0.4","kind":"rect"},"style":{"edge_to_edge":true,"max_height":"fill","max_width":"fill"},"type":"shape"},{"children":[{"children":[{"type":"props.content"}],"props":{"align":"leading","axis":"v","spacing":"props.spacing"},"style":{"padding":20},"type":"stack"}],"motion":{"atom":"popover-in"},"props":{"axis":"z"},"style":{"corner_radius":"@radiusCard","frame_align":"leading","glass":"surfaceSystem","width":290},"type":"stack"}],"motion":{"atom":"dim-fade","transition":"fade"},"props":{"axis":"z"},"style":{"max_height":"fill","max_width":"fill"},"type":"stack"}},"sheet_panel":{"props":{"content":{"type":"node_list"}},"tree":{"children":[{"on":{"tap":{"action":"set_local","name":"view","value":"''"}},"props":{"fill":"#000000@0.2/#000000@0.4","kind":"rect"},"style":{"edge_to_edge":true,"max_height":"fill","max_width":"fill"},"type":"shape"},{"children":[{"type":"props.content"}],"motion":{"atom":"sheet-present","transition":"move_bottom"},"props":{"align":"leading","axis":"v"},"style":{"background":"@surfaceSheet","corner_radii":["device.platform == 'android' ? 32 : 24",0,0,"device.platform == 'android' ? 32 : 24"],"edge_to_edge":["bottom"],"frame_align":"bottom","max_width":"fill","padding_bottom":"device.safe_area_bottom"},"type":"stack"}],"motion":{"atom":"dim-fade","transition":"fade"},"props":{"align":"bottom","axis":"z"},"style":{"edge_to_edge":["bottom"],"max_height":"fill","max_width":"fill"},"type":"stack"}},"vault_card":{"derived":{"busy":"local.save_busy ?? false","deleting":"local.delete_busy ?? false"},"props":{},"tree":{"children":[{"children":[{"children":[{"children":[{"children":[{"children":[{"props":{"focus_local":"card_cardholder_focus","input":{"props":{"autocorrect":false,"content_type":"credit_card_name","focus_local":"card_cardholder_focus","placeholder":{"$t":{"en":"Full Name","ja":"氏名（ローマ字）","ko":"이름","tr":"Ad soyad","zh-Hant":"全名"}},"placeholder_color":"@textDisabled","value_local":"card_cardholder"},"style":{"color":"@textPrimary","font_size":16,"height":19,"max_width":"fill","tracking":-0.01},"type":"text_input"},"label":{"$t":{"en":"Name on card","ja":"カード名義","ko":"카드 명의자","tr":"Kart üzerindeki ad","zh-Hant":"持卡人姓名"}}},"type":"vault_card_field"},{"props":{"focus_local":"card_number_focus","input":{"on":{"filled":[{"action":"set_local","name":"card_expiry_focus","value":"true"}]},"props":{"autocorrect":false,"capitalize":false,"content_type":"credit_card_number","digit_group_size":4,"filled_digits":16,"focus_local":"card_number_focus","keyboard":"number_pad","max_digits":19,"placeholder":"4242 4242 4242 4242","placeholder_color":"@textDisabled","value_local":"card_number"},"style":{"color":"@textPrimary","font_size":16,"height":19,"max_width":"fill","tracking":0.08},"type":"text_input"},"label":{"$t":{"en":"Card number","ja":"カード番号","ko":"카드 번호","tr":"Kart numarası","zh-Hant":"卡號"}}},"type":"vault_card_field"},{"children":[{"props":{"focus_local":"card_expiry_focus","input":{"on":{"filled":[{"action":"set_local","name":"card_expiry_focus","value":"false"},{"action":"set_local","name":"card_cvc_focus","value":"true"}]},"props":{"autocorrect":false,"capitalize":false,"content_type":"credit_card_expiration","digit_mask":"##/##","filled_digits":4,"focus_local":"card_expiry_focus","keyboard":"number_pad","max_digits":6,"placeholder":{"$t":{"en":"MM/YY","ja":"MM/YY","ko":"MM/YY","tr":"AA/YY","zh-Hant":"MM/YY"}},"placeholder_color":"@textDisabled","value_local":"card_expiry"},"style":{"color":"@textPrimary","font_size":16,"height":19,"max_width":"fill","tracking":-0.01},"type":"text_input"},"label":{"$t":{"en":"Expiration","ja":"有効期限","ko":"유효기간","tr":"Son kullanma tarihi","zh-Hant":"到期日"}}},"type":"vault_card_field"},{"props":{"focus_local":"card_cvc_focus","input":{"props":{"autocorrect":false,"capitalize":false,"content_type":"credit_card_security_code","focus_local":"card_cvc_focus","keyboard":"number_pad","max_digits":4,"placeholder":"123","placeholder_color":"@textDisabled","secure":true,"value_local":"card_cvc"},"style":{"color":"@textPrimary","font_size":16,"height":19,"max_width":"fill","tracking":-0.01},"type":"text_input"},"label":{"$t":{"en":"CVC","ja":"CVC","ko":"CVC","tr":"CVC","zh-Hant":"CVC"}}},"type":"vault_card_field"}],"props":{"align":"top","axis":"h","spacing":12},"style":{"max_width":"fill"},"type":"stack"},{"props":{"focus_local":"card_postal_focus","input":{"props":{"autocorrect":false,"capitalize":false,"content_type":"postal_code","focus_local":"card_postal_focus","placeholder":"12345","placeholder_color":"@textDisabled","value_local":"card_postal"},"style":{"color":"@textPrimary","font_size":16,"height":19,"max_width":"fill","tracking":-0.01},"type":"text_input"},"label":{"$t":{"en":"Postal Code","ja":"郵便番号","ko":"우편번호","tr":"Posta kodu","zh-Hant":"郵政編碼"}}},"type":"vault_card_field"}],"props":{"align":"leading","axis":"v","spacing":12},"style":{"max_width":"fill","padding_bottom":26},"type":"stack"},{"children":[{"props":{"busy":"derived.busy"},"type":"vault_card_save_button"}],"on":{"tap":[{"action":"secure_run","args":{"cardholder":"${local.card_cardholder.trim}","cvc":"${local.card_cvc.trim}","expiry":"${local.card_expiry.trim}","number":"${local.card_number.trim}","postal":"${local.card_postal.trim}"},"busy_local":"save_busy","error_local":"save_error","on_failure":[{"action":"set_local","name":"notice_text","value":{"$t":{"en":"local.save_error == 'invalid_input' ? 'Check the card details and try again.' : local.save_error == 'delegation_off' ? 'Access is turned off. Turn it back on to continue.' : (local.save_error == 'grant_required' || local.save_error == 'node_unverified') ? 'Couldn\\'t reach Pickle\\'s secure servers. Try again.' : (local.save_error == 'transport' || local.save_error == 'program_unavailable' || local.save_error == 'program_timeout') ? 'Couldn\\'t reach Pickle. Try again.' : 'Something went wrong. Try again.'","ja":"local.save_error == 'invalid_input' ? 'カード情報を確認して、もう一度お試しください。' : local.save_error == 'delegation_off' ? 'アクセスがオフになっています。オンに戻して続けてください。' : (local.save_error == 'grant_required' || local.save_error == 'node_unverified') ? 'Pickleのセキュアサーバーに接続できませんでした。もう一度お試しください。' : (local.save_error == 'transport' || local.save_error == 'program_unavailable' || local.save_error == 'program_timeout') ? 'Pickleに接続できませんでした。もう一度お試しください。' : '問題が発生しました。もう一度お試しください。'","ko":"local.save_error == 'invalid_input' ? '카드 정보를 확인하고 다시 시도해 주세요.' : local.save_error == 'delegation_off' ? '접근이 꺼져 있어요. 계속하려면 다시 켜 주세요.' : (local.save_error == 'grant_required' || local.save_error == 'node_unverified') ? '피클 보안 서버에 연결하지 못했어요. 다시 시도해 주세요.' : (local.save_error == 'transport' || local.save_error == 'program_unavailable' || local.save_error == 'program_timeout') ? '피클에 연결하지 못했어요. 다시 시도해 주세요.' : '문제가 생겼어요. 다시 시도해 주세요.'","tr":"local.save_error == 'invalid_input' ? 'Kart bilgilerini kontrol edip tekrar dene.' : local.save_error == 'delegation_off' ? 'Erişim kapalı. Devam etmek için tekrar aç.' : (local.save_error == 'grant_required' || local.save_error == 'node_unverified') ? 'Güvenli Pickle sunucularına ulaşılamadı. Tekrar dene.' : (local.save_error == 'transport' || local.save_error == 'program_unavailable' || local.save_error == 'program_timeout') ? 'Pickle ile bağlantı kurulamadı. Tekrar dene.' : 'Bir sorun oluştu. Tekrar dene.'","zh-Hant":"local.save_error == 'invalid_input' ? '請檢查卡資料，然後再試一次。' : local.save_error == 'delegation_off' ? '存取權限已關閉，請重新開啟以繼續。' : (local.save_error == 'grant_required' || local.save_error == 'node_unverified') ? '未能連接Pickle的安全伺服器，請再試一次。' : (local.save_error == 'transport' || local.save_error == 'program_unavailable' || local.save_error == 'program_timeout') ? '未能連接Pickle，請再試一次。' : '發生錯誤，請再試一次。'"}},"when":"local.save_error != 'too_early' && local.save_error != 'screen_closed'"},{"action":"set_local","name":"notice_visible","value":"true","when":"local.save_error != 'too_early' && local.save_error != 'screen_closed'"}],"procedure":"save"}]},"props":{"accessibility_label":{"$t":{"en":"Save","ja":"保存","ko":"저장","tr":"Kaydet","zh-Hant":"儲存"}},"disabled":"derived.busy","haptic":"light_impact"},"style":{"max_width":"fill"},"type":"button"},{"type":"encryption_footnote"}],"props":{"align":"leading","axis":"v","spacing":16},"style":{"max_width":"fill"},"type":"stack","visible":"!params.existing"},{"children":[{"children":[{"props":{"focus_local":"card_cardholder_focus","input":{"props":{"autocorrect":false,"content_type":"credit_card_name","focus_local":"card_cardholder_focus","placeholder":{"$t":{"en":"${params.cardholder != '' ? params.cardholder : 'Full Name'}","ja":"${params.cardholder != '' ? params.cardholder : '氏名（ローマ字）'}","ko":"${params.cardholder != '' ? params.cardholder : '이름'}","tr":"${params.cardholder != '' ? params.cardholder : 'Ad soyad'}","zh-Hant":"${params.cardholder != '' ? params.cardholder : '全名'}"}},"placeholder_color":"@textSecondary","value_local":"card_cardholder"},"style":{"color":"@textPrimary","font_size":16,"height":19,"max_width":"fill","tracking":-0.01},"type":"text_input"},"label":{"$t":{"en":"Name on card","ja":"カード名義","ko":"카드 명의자","tr":"Kart üzerindeki ad","zh-Hant":"持卡人姓名"}}},"type":"vault_card_field"},{"props":{"focus_local":"card_number_focus","input":{"on":{"filled":[{"action":"set_local","name":"card_expiry_focus","value":"true"}]},"props":{"autocorrect":false,"capitalize":false,"content_type":"credit_card_number","digit_group_size":4,"filled_digits":16,"focus_local":"card_number_focus","keyboard":"number_pad","max_digits":19,"placeholder":"•••• ${params.last4}","placeholder_color":"@textSecondary","value_local":"card_number"},"style":{"color":"@textPrimary","font_size":16,"height":19,"max_width":"fill","tracking":0.08},"type":"text_input"},"label":{"$t":{"en":"Card number","ja":"カード番号","ko":"카드 번호","tr":"Kart numarası","zh-Hant":"卡號"}}},"type":"vault_card_field","visible":"params.has_value"},{"props":{"focus_local":"card_number_focus","input":{"on":{"filled":[{"action":"set_local","name":"card_expiry_focus","value":"true"}]},"props":{"autocorrect":false,"capitalize":false,"content_type":"credit_card_number","digit_group_size":4,"filled_digits":16,"focus_local":"card_number_focus","keyboard":"number_pad","max_digits":19,"placeholder":"4242 4242 4242 4242","placeholder_color":"@textDisabled","value_local":"card_number"},"style":{"color":"@textPrimary","font_size":16,"height":19,"max_width":"fill","tracking":0.08},"type":"text_input"},"label":{"$t":{"en":"Card number","ja":"カード番号","ko":"카드 번호","tr":"Kart numarası","zh-Hant":"卡號"}}},"type":"vault_card_field","visible":"!params.has_value"},{"children":[{"props":{"focus_local":"card_expiry_focus","input":{"on":{"filled":[{"action":"set_local","name":"card_expiry_focus","value":"false"},{"action":"set_local","name":"card_cvc_focus","value":"true"}]},"props":{"autocorrect":false,"capitalize":false,"content_type":"credit_card_expiration","digit_mask":"##/##","filled_digits":4,"focus_local":"card_expiry_focus","keyboard":"number_pad","max_digits":6,"placeholder":"${params.expiry[0]}${params.expiry[1]}/${params.expiry[2]}${params.expiry[3]}","placeholder_color":"@textSecondary","value_local":"card_expiry"},"style":{"color":"@textPrimary","font_size":16,"height":19,"max_width":"fill","tracking":-0.01},"type":"text_input"},"label":{"$t":{"en":"Expiration","ja":"有効期限","ko":"유효기간","tr":"Son kullanma tarihi","zh-Hant":"到期日"}}},"type":"vault_card_field","visible":"params.expiry != ''"},{"props":{"focus_local":"card_expiry_focus","input":{"on":{"filled":[{"action":"set_local","name":"card_expiry_focus","value":"false"},{"action":"set_local","name":"card_cvc_focus","value":"true"}]},"props":{"autocorrect":false,"capitalize":false,"content_type":"credit_card_expiration","digit_mask":"##/##","filled_digits":4,"focus_local":"card_expiry_focus","keyboard":"number_pad","max_digits":6,"placeholder":{"$t":{"en":"MM/YY","ja":"MM/YY","ko":"MM/YY","tr":"AA/YY","zh-Hant":"MM/YY"}},"placeholder_color":"@textDisabled","value_local":"card_expiry"},"style":{"color":"@textPrimary","font_size":16,"height":19,"max_width":"fill","tracking":-0.01},"type":"text_input"},"label":{"$t":{"en":"Expiration","ja":"有効期限","ko":"유효기간","tr":"Son kullanma tarihi","zh-Hant":"到期日"}}},"type":"vault_card_field","visible":"params.expiry == ''"},{"props":{"focus_local":"card_cvc_focus","input":{"props":{"autocorrect":false,"capitalize":false,"content_type":"credit_card_security_code","focus_local":"card_cvc_focus","keyboard":"number_pad","max_digits":4,"placeholder":"•••","placeholder_color":"@textSecondary","secure":true,"value_local":"card_cvc"},"style":{"color":"@textPrimary","font_size":16,"height":19,"max_width":"fill","tracking":-0.01},"type":"text_input"},"label":{"$t":{"en":"CVC","ja":"CVC","ko":"CVC","tr":"CVC","zh-Hant":"CVC"}}},"type":"vault_card_field","visible":"params.has_value"},{"props":{"focus_local":"card_cvc_focus","input":{"props":{"autocorrect":false,"capitalize":false,"content_type":"credit_card_security_code","focus_local":"card_cvc_focus","keyboard":"number_pad","max_digits":4,"placeholder":"123","placeholder_color":"@textDisabled","secure":true,"value_local":"card_cvc"},"style":{"color":"@textPrimary","font_size":16,"height":19,"max_width":"fill","tracking":-0.01},"type":"text_input"},"label":{"$t":{"en":"CVC","ja":"CVC","ko":"CVC","tr":"CVC","zh-Hant":"CVC"}}},"type":"vault_card_field","visible":"!params.has_value"}],"props":{"align":"top","axis":"h","spacing":12},"style":{"max_width":"fill"},"type":"stack"},{"props":{"focus_local":"card_postal_focus","input":{"props":{"autocorrect":false,"capitalize":false,"content_type":"postal_code","focus_local":"card_postal_focus","placeholder":"${params.postal != '' ? params.postal : '12345'}","placeholder_color":"@textSecondary","value_local":"card_postal"},"style":{"color":"@textPrimary","font_size":16,"height":19,"max_width":"fill","tracking":-0.01},"type":"text_input"},"label":{"$t":{"en":"Postal Code","ja":"郵便番号","ko":"우편번호","tr":"Posta kodu","zh-Hant":"郵政編碼"}}},"type":"vault_card_field"}],"props":{"align":"leading","axis":"v","spacing":12},"style":{"max_width":"fill","padding_bottom":26},"type":"stack"},{"children":[{"props":{"busy":"derived.busy"},"type":"vault_card_save_button"}],"on":{"tap":[{"action":"secure_run","args":{"cardholder":"${local.card_cardholder != null && local.card_cardholder.trim != '' ? local.card_cardholder.trim : params.cardholder}","cvc":"${local.card_cvc.trim}","expiry":"${local.card_expiry != null && local.card_expiry.trim != '' ? local.card_expiry.trim : params.expiry}","number":"${local.card_number.trim}","postal":"${local.card_postal != null && local.card_postal.trim != '' ? local.card_postal.trim : params.postal}"},"busy_local":"save_busy","error_local":"save_error","on_failure":[{"action":"set_local","name":"notice_text","value":{"$t":{"en":"local.save_error == 'invalid_input' ? 'Check the card details and try again.' : local.save_error == 'delegation_off' ? 'Access is turned off. Turn it back on to continue.' : (local.save_error == 'grant_required' || local.save_error == 'node_unverified') ? 'Couldn\\'t reach Pickle\\'s secure servers. Try again.' : (local.save_error == 'transport' || local.save_error == 'program_unavailable' || local.save_error == 'program_timeout') ? 'Couldn\\'t reach Pickle. Try again.' : 'Something went wrong. Try again.'","ja":"local.save_error == 'invalid_input' ? 'カード情報を確認して、もう一度お試しください。' : local.save_error == 'delegation_off' ? 'アクセスがオフになっています。オンに戻して続けてください。' : (local.save_error == 'grant_required' || local.save_error == 'node_unverified') ? 'Pickleのセキュアサーバーに接続できませんでした。もう一度お試しください。' : (local.save_error == 'transport' || local.save_error == 'program_unavailable' || local.save_error == 'program_timeout') ? 'Pickleに接続できませんでした。もう一度お試しください。' : '問題が発生しました。もう一度お試しください。'","ko":"local.save_error == 'invalid_input' ? '카드 정보를 확인하고 다시 시도해 주세요.' : local.save_error == 'delegation_off' ? '접근이 꺼져 있어요. 계속하려면 다시 켜 주세요.' : (local.save_error == 'grant_required' || local.save_error == 'node_unverified') ? '피클 보안 서버에 연결하지 못했어요. 다시 시도해 주세요.' : (local.save_error == 'transport' || local.save_error == 'program_unavailable' || local.save_error == 'program_timeout') ? '피클에 연결하지 못했어요. 다시 시도해 주세요.' : '문제가 생겼어요. 다시 시도해 주세요.'","tr":"local.save_error == 'invalid_input' ? 'Kart bilgilerini kontrol edip tekrar dene.' : local.save_error == 'delegation_off' ? 'Erişim kapalı. Devam etmek için tekrar aç.' : (local.save_error == 'grant_required' || local.save_error == 'node_unverified') ? 'Güvenli Pickle sunucularına ulaşılamadı. Tekrar dene.' : (local.save_error == 'transport' || local.save_error == 'program_unavailable' || local.save_error == 'program_timeout') ? 'Pickle ile bağlantı kurulamadı. Tekrar dene.' : 'Bir sorun oluştu. Tekrar dene.'","zh-Hant":"local.save_error == 'invalid_input' ? '請檢查卡資料，然後再試一次。' : local.save_error == 'delegation_off' ? '存取權限已關閉，請重新開啟以繼續。' : (local.save_error == 'grant_required' || local.save_error == 'node_unverified') ? '未能連接Pickle的安全伺服器，請再試一次。' : (local.save_error == 'transport' || local.save_error == 'program_unavailable' || local.save_error == 'program_timeout') ? '未能連接Pickle，請再試一次。' : '發生錯誤，請再試一次。'"}},"when":"local.save_error != 'too_early' && local.save_error != 'screen_closed'"},{"action":"set_local","name":"notice_visible","value":"true","when":"local.save_error != 'too_early' && local.save_error != 'screen_closed'"}],"procedure":"save"}]},"props":{"accessibility_label":{"$t":{"en":"Save","ja":"保存","ko":"저장","tr":"Kaydet","zh-Hant":"儲存"}},"disabled":"derived.busy","haptic":"light_impact"},"style":{"max_width":"fill"},"type":"button"},{"type":"encryption_footnote"}],"props":{"align":"leading","axis":"v","spacing":16},"style":{"max_width":"fill"},"type":"stack","visible":"params.existing"},{"children":[{"children":[{"props":{"content":{"$t":{"en":"Delete card","ja":"カードを削除","ko":"카드 삭제","tr":"Kartı sil","zh-Hant":"刪除卡"}},"line_limit":1},"style":{"color":"#F56363","font_size":16,"line_height":20,"tracking":-0.01},"type":"text"},{"type":"spacer"}],"props":{"align":"center","axis":"h"},"style":{"background":"@surfaceCardSoft","corner_radius":"device.platform == 'android' ? 20 : 24","height":24,"max_width":"fill","padding_horizontal":"device.platform == 'android' ? 16 : 20","padding_vertical":14},"type":"stack"}],"on":{"tap":{"action":"set_local","name":"view","value":"'delete'"}},"props":{"accessibility_label":{"$t":{"en":"Delete card","ja":"カードを削除","ko":"카드 삭제","tr":"Kartı sil","zh-Hant":"刪除卡"}},"haptic":"light_impact"},"style":{"max_width":"fill","padding_top":24},"type":"button","visible":"params.existing"}],"props":{"align":"leading","axis":"v","spacing":16},"style":{"max_width":"fill","padding_bottom":"device.platform == 'android' ? 48 : 16","padding_horizontal":"device.platform == 'android' ? 16 : 20","padding_top":"device.platform == 'android' ? 8 : 16"},"type":"stack"}],"props":{"axis":"v","indicators":true},"type":"scroll"},{"children":[{"props":{"text":"${local.notice_text}"},"type":"notice_pill","visible":"local.notice_visible"}],"props":{"align":"center","axis":"v"},"style":{"hit_disabled":true,"max_width":"fill","padding_bottom":"keyboard.inset > 0 ? 12 : 18","padding_horizontal":"device.platform == 'android' ? 16 : 20"},"type":"stack"}],"props":{"align":"bottom","axis":"z"},"style":{"max_height":"fill","max_width":"fill"},"type":"stack"}],"props":{"footer_scrim":{"children":[{"props":{"content":[{"props":{"content":{"$t":{"en":"Delete this card?","ja":"このカードを削除しますか？","ko":"이 카드를 삭제할까요?","tr":"Bu kart silinsin mi?","zh-Hant":"要刪除這張卡嗎？"}}},"style":{"color":"@textOnGlass","font_size":18,"font_weight":"medium","tracking":-0.4},"type":"text"},{"props":{"content":{"$t":{"en":"${params.character_name} won’t be able to use it anymore.","ja":"${params.character_name}はこのカードを使えなくなります。","ko":"${params.character_name_subject} 더 이상 이 카드를 쓸 수 없어요.","tr":"${params.character_name} artık bu kartı kullanamayacak.","zh-Hant":"${params.character_name}將無法再使用這張卡。"}}},"style":{"color":"@textOnGlassMedium","font_size":16,"tracking":-0.4},"type":"text"},{"children":[{"type":"spacer"},{"children":[{"props":{"content":{"$t":{"en":"Cancel","ja":"キャンセル","ko":"취소","tr":"Vazgeç","zh-Hant":"取消"}}},"style":{"color":"@textOnGlassMedium","font_size":"device.platform == 'android' ? 15 : 16"},"type":"text"}],"on":{"tap":{"action":"set_local","name":"view","value":"''"}},"type":"button"},{"children":[{"props":{"content":{"$t":{"en":"Delete","ja":"削除","ko":"삭제","tr":"Sil","zh-Hant":"刪除"}}},"style":{"color":"@accentDanger","font_size":"device.platform == 'android' ? 15 : 16","font_weight":"medium","tracking":-0.4},"type":"text"}],"on":{"tap":{"action":"secure_run","busy_local":"delete_busy","error_local":"delete_error","on_failure":[{"action":"set_local","name":"view","value":"''","when":"local.delete_error != 'too_early'"},{"action":"set_local","name":"notice_text","value":{"$t":{"en":"'Couldn\\'t delete the card. Try again.'","ja":"'カードを削除できませんでした。もう一度お試しください。'","ko":"'카드를 삭제하지 못했어요. 다시 시도해 주세요.'","tr":"'Kart silinemedi. Tekrar dene.'","zh-Hant":"'未能刪除這張卡，請再試一次。'"}},"when":"local.delete_error != 'too_early' && local.delete_error != 'screen_closed'"},{"action":"set_local","name":"notice_visible","value":"true","when":"local.delete_error != 'too_early' && local.delete_error != 'screen_closed'"}],"procedure":"delete"}},"props":{"disabled":"derived.deleting"},"style":{"opacity":"derived.deleting ? 0.4 : 1"},"type":"button"}],"props":{"axis":"h","spacing":18},"type":"stack"}]},"type":"settings_dialog","visible":"(local.view ?? '') == 'delete'"},{"type":"marker_layer"}],"props":{"axis":"z"},"style":{"max_height":"fill","max_width":"fill"},"type":"stack"},"header":{"props":{"title":{"children":[{"props":{"content":{"$t":{"en":"Add card","ja":"カードを追加","ko":"카드 추가","tr":"Kart ekle","zh-Hant":"新增卡"}},"line_limit":1},"style":{"color":"#000000@0.7/#FFFFFF@0.9","font_size":18,"font_weight":510,"tracking":0.08},"type":"text","visible":"!params.existing"},{"props":{"content":{"$t":{"en":"${params.brand == 'visa' ? 'Visa' : params.brand == 'mastercard' ? 'MasterCard' : params.brand == 'amex' ? 'Amex' : 'Credit Card'} •••• ${params.last4}","ja":"${params.brand == 'visa' ? 'Visa' : params.brand == 'mastercard' ? 'MasterCard' : params.brand == 'amex' ? 'Amex' : 'クレジットカード'} •••• ${params.last4}","ko":"${params.brand == 'visa' ? 'Visa' : params.brand == 'mastercard' ? 'MasterCard' : params.brand == 'amex' ? 'Amex' : '신용카드'} •••• ${params.last4}","tr":"${params.brand == 'visa' ? 'Visa' : params.brand == 'mastercard' ? 'MasterCard' : params.brand == 'amex' ? 'Amex' : 'Kredi kartı'} •••• ${params.last4}","zh-Hant":"${params.brand == 'visa' ? 'Visa' : params.brand == 'mastercard' ? 'MasterCard' : params.brand == 'amex' ? 'Amex' : '信用卡'} •••• ${params.last4}"}},"line_limit":1},"style":{"color":"#000000@0.7/#FFFFFF@0.9","font_size":18,"font_weight":510,"tracking":0.08},"type":"text","visible":"params.existing"}],"props":{"axis":"z"},"type":"stack"},"trailing":[{"props":{"accessibility_label":{"$t":{"en":"Encrypted","ja":"暗号化済み","ko":"암호화됨","tr":"Şifrelenmiş","zh-Hant":"已加密"}},"asset":"vault-shield","tint":"@textPrimary"},"style":{"height":22,"width":22},"type":"image"}]},"type":"presentation_header_bar"}},"style":{"background":"@surfaceScreen","edge_to_edge":["top"]},"type":"screen"}},"vault_card_field":{"props":{"focus_local":{"type":"string"},"input":{"type":"node"},"label":{"type":"string"}},"tree":{"children":[{"props":{"content":"props.label","line_limit":1},"style":{"color":"#000000@0.7/#FFFFFF@0.9","font_size":13,"height":16,"tracking":-0.18},"type":"text"},{"type":"props.input"}],"on":{"tap":{"action":"set_local","name":"props.focus_local","value":"true"}},"props":{"accessibility_label":"props.label","align":"leading","axis":"v","spacing":4},"style":{"background":"@surfaceFillFaint","corner_radius":12,"max_width":"fill","padding_bottom":10,"padding_horizontal":12,"padding_top":8},"type":"stack"}},"vault_card_save_button":{"props":{"busy":{"default":false,"type":"bool"}},"tree":{"children":[{"type":"spacer"},{"props":{"fit":"fit","runtime_path":"definition_image/vault-icon-save-lock","tint":"@textInverse"},"style":{"height":22,"width":22},"type":"image"},{"props":{"content":{"$t":{"en":"Save","ja":"保存","ko":"저장","tr":"Kaydet","zh-Hant":"儲存"}},"line_limit":1},"style":{"color":"@textInverse","font_size":"device.platform == 'android' ? 16 : 17","font_weight":510,"frame_align":"leading","tracking":0.09,"width":39},"type":"text"},{"type":"spacer"}],"props":{"align":"center","axis":"h","spacing":6},"style":{"background":"@actionPrimary","height":58,"max_width":"fill","opacity":"props.busy ? 0.4 : 1","shape":"capsule"},"type":"stack"}},"vault_login":{"derived":{"busy":"local.save_busy ?? false","revealing":"local.reveal_busy ?? false"},"props":{},"tree":{"children":[{"children":[{"children":[{"children":[{"children":[{"props":{"content":"${params.site}","line_limit":1},"style":{"color":"@textSecondary","font_size":15,"frame_align":"leading","max_width":"fill","padding_horizontal":4,"tracking":-0.05},"type":"text"},{"props":{"focus_local":"login_username_focus","input":{"props":{"autocorrect":false,"capitalize":false,"content_type":"username","focus_local":"login_username_focus","placeholder":{"$t":{"en":"name@example.com","ja":"name@example.com","ko":"name@example.com","tr":"name@example.com","zh-Hant":"name@example.com"}},"placeholder_color":"@textDisabled","value_local":"login_username"},"style":{"color":"@textPrimary","font_size":16,"height":19,"max_width":"fill","tracking":-0.01},"type":"text_input"},"label":{"$t":{"en":"Email or username","ja":"メールアドレスまたはユーザー名","ko":"이메일 또는 사용자 이름","tr":"E-posta veya kullanıcı adı","zh-Hant":"電郵或用戶名稱"}}},"type":"vault_card_field"},{"props":{"focus_local":"login_password_focus","input":{"props":{"autocorrect":false,"capitalize":false,"content_type":"password","focus_local":"login_password_focus","placeholder":"••••••••••","placeholder_color":"@textSecondary","secure":true,"value_local":"login_password"},"style":{"color":"@textPrimary","font_size":16,"height":19,"max_width":"fill","tracking":-0.01},"type":"text_input"},"label":{"$t":{"en":"Password","ja":"パスワード","ko":"비밀번호","tr":"Şifre","zh-Hant":"密碼"}}},"type":"vault_card_field","visible":"params.has_password"},{"props":{"focus_local":"login_password_focus","input":{"props":{"autocorrect":false,"capitalize":false,"content_type":"password","focus_local":"login_password_focus","placeholder":{"$t":{"en":"Password","ja":"パスワード","ko":"비밀번호","tr":"Şifre","zh-Hant":"密碼"}},"placeholder_color":"@textDisabled","secure":true,"value_local":"login_password"},"style":{"color":"@textPrimary","font_size":16,"height":19,"max_width":"fill","tracking":-0.01},"type":"text_input"},"label":{"$t":{"en":"Password","ja":"パスワード","ko":"비밀번호","tr":"Şifre","zh-Hant":"密碼"}}},"type":"vault_card_field","visible":"!params.has_password"},{"children":[{"props":{"content":{"$t":{"en":"The vault made this password when ${params.character_name} signed up or changed the password for you. You can view it here.","ja":"${params.character_name}が登録やパスワード変更をしたときに保管庫が作成したパスワードです。ここで表示できます。","ko":"${params.character_name_subject} 가입하거나 비밀번호를 바꿀 때 금고가 만든 비밀번호예요. 여기에서 볼 수 있어요.","tr":"Bu şifreyi, ${params.character_name} senin için kaydolurken veya şifreni değiştirirken kasa oluşturdu. Burada görebilirsin.","zh-Hant":"這個密碼是${params.character_name}替你註冊或更改密碼時，由保險箱產生的。你可以在這裏查看。"}}},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":13,"frame_align":"leading","line_height":16,"max_width":"fill","tracking":-0.05},"type":"text"},{"children":[{"props":{"content":{"$t":{"en":"Show password","ja":"パスワードを表示","ko":"비밀번호 보기","tr":"Şifreyi göster","zh-Hant":"顯示密碼"}}},"style":{"color":"@accentBlue","font_size":15,"font_weight":"medium"},"type":"text"}],"on":{"tap":[{"action":"set_local","name":"copied_text","value":"''"},{"action":"secure_run","busy_local":"reveal_busy","error_local":"reveal_error","on_failure":[{"action":"set_local","name":"notice_text","value":{"$t":{"en":"local.reveal_error == 'record_invalid' ? 'This password can’t be opened on this device.' : (local.reveal_error == 'transport' || local.reveal_error == 'timeout' || local.reveal_error == 'program_unavailable' || local.reveal_error == 'program_timeout') ? 'Couldn’t reach Pickle. Try again.' : 'Something went wrong. Try again.'","ja":"local.reveal_error == 'record_invalid' ? 'この端末では開けないパスワードです。' : (local.reveal_error == 'transport' || local.reveal_error == 'timeout' || local.reveal_error == 'program_unavailable' || local.reveal_error == 'program_timeout') ? 'Pickleに接続できませんでした。もう一度お試しください。' : '問題が発生しました。もう一度お試しください。'","ko":"local.reveal_error == 'record_invalid' ? '이 기기에서 열 수 없는 비밀번호예요.' : (local.reveal_error == 'transport' || local.reveal_error == 'timeout' || local.reveal_error == 'program_unavailable' || local.reveal_error == 'program_timeout') ? '피클에 연결하지 못했어요. 다시 시도해 주세요.' : '문제가 생겼어요. 다시 시도해 주세요.'","tr":"local.reveal_error == 'record_invalid' ? 'Bu şifre bu cihazda açılamaz.' : (local.reveal_error == 'transport' || local.reveal_error == 'timeout' || local.reveal_error == 'program_unavailable' || local.reveal_error == 'program_timeout') ? 'Pickle ile bağlantı kurulamadı. Tekrar dene.' : 'Bir sorun oluştu. Tekrar dene.'","zh-Hant":"local.reveal_error == 'record_invalid' ? '無法在此裝置上開啟這個密碼。' : (local.reveal_error == 'transport' || local.reveal_error == 'timeout' || local.reveal_error == 'program_unavailable' || local.reveal_error == 'program_timeout') ? '未能連接Pickle，請再試一次。' : '發生問題，請再試一次。'"}},"when":"local.reveal_error != 'auth_failed' && local.reveal_error != 'cancelled' && local.reveal_error != 'too_early' && local.reveal_error != 'screen_closed'"},{"action":"set_local","name":"notice_visible","value":"true","when":"local.reveal_error != 'auth_failed' && local.reveal_error != 'cancelled' && local.reveal_error != 'too_early' && local.reveal_error != 'screen_closed'"}],"procedure":"show_password"}]},"props":{"disabled":"derived.revealing","haptic":"light_impact"},"style":{"opacity":"derived.revealing ? 0.4 : 1"},"type":"button","visible":"params.revealed == null"},{"children":[{"type":"vault_revealed_value"}],"props":{"align":"leading","axis":"v"},"style":{"max_width":"fill"},"type":"stack","visible":"params.revealed != null"}],"props":{"align":"leading","axis":"v","spacing":10},"style":{"background":"@surfaceFillFaint","corner_radius":12,"max_width":"fill","padding_horizontal":12,"padding_vertical":10},"type":"stack","visible":"params.made_by_vault"},{"props":{"focus_local":"login_totp_focus","input":{"props":{"autocorrect":false,"capitalize":false,"focus_local":"login_totp_focus","placeholder":{"$t":{"en":"Saved","ja":"保存済み","ko":"저장됨","tr":"Kaydedildi","zh-Hant":"已儲存"}},"placeholder_color":"@textSecondary","value_local":"login_totp"},"style":{"color":"@textPrimary","font_size":16,"height":19,"max_width":"fill","tracking":-0.01},"type":"text_input"},"label":{"$t":{"en":"2FA secret key (optional)","ja":"2段階認証のシークレットキー（任意）","ko":"2단계 인증 키(선택)","tr":"2FA gizli anahtarı (isteğe bağlı)","zh-Hant":"2FA密鑰（選填）"}}},"type":"vault_card_field","visible":"params.has_totp"},{"props":{"focus_local":"login_totp_focus","input":{"props":{"autocorrect":false,"capitalize":false,"focus_local":"login_totp_focus","placeholder":{"$t":{"en":"From your authenticator app setup","ja":"認証アプリの設定時に表示されたキー","ko":"인증 앱을 설정할 때 받은 키","tr":"Doğrulama uygulaması kurulumunda verilen anahtar","zh-Hant":"設定驗證應用程式時取得的密鑰"}},"placeholder_color":"@textDisabled","value_local":"login_totp"},"style":{"color":"@textPrimary","font_size":16,"height":19,"max_width":"fill","tracking":-0.01},"type":"text_input"},"label":{"$t":{"en":"2FA secret key (optional)","ja":"2段階認証のシークレットキー（任意）","ko":"2단계 인증 키(선택)","tr":"2FA gizli anahtarı (isteğe bağlı)","zh-Hant":"2FA密鑰（選填）"}}},"type":"vault_card_field","visible":"!params.has_totp"}],"props":{"align":"leading","axis":"v","spacing":12},"style":{"max_width":"fill","padding_bottom":26},"type":"stack"},{"children":[{"props":{"busy":"derived.busy"},"type":"vault_card_save_button"}],"on":{"tap":[{"action":"secure_run","args":{"password":"${local.login_password}","totp":"${local.login_totp.trim}","username":"${local.login_username.trim}"},"busy_local":"save_busy","error_local":"save_error","on_failure":[{"action":"set_local","name":"notice_text","value":{"$t":{"en":"local.save_error == 'invalid_input' ? 'Check the login details and try again.' : local.save_error == 'delegation_off' ? 'Access is turned off. Turn it back on to continue.' : (local.save_error == 'grant_required' || local.save_error == 'node_unverified') ? 'Couldn\\'t reach Pickle\\'s secure servers. Try again.' : (local.save_error == 'transport' || local.save_error == 'program_unavailable' || local.save_error == 'program_timeout') ? 'Couldn\\'t reach Pickle. Try again.' : 'Something went wrong. Try again.'","ja":"local.save_error == 'invalid_input' ? 'ログイン情報を確認して、もう一度お試しください。' : local.save_error == 'delegation_off' ? 'アクセスがオフになっています。オンに戻して続けてください。' : (local.save_error == 'grant_required' || local.save_error == 'node_unverified') ? 'Pickleのセキュアサーバーに接続できませんでした。もう一度お試しください。' : (local.save_error == 'transport' || local.save_error == 'program_unavailable' || local.save_error == 'program_timeout') ? 'Pickleに接続できませんでした。もう一度お試しください。' : '問題が発生しました。もう一度お試しください。'","ko":"local.save_error == 'invalid_input' ? '로그인 정보를 확인하고 다시 시도해 주세요.' : local.save_error == 'delegation_off' ? '접근이 꺼져 있어요. 계속하려면 다시 켜 주세요.' : (local.save_error == 'grant_required' || local.save_error == 'node_unverified') ? '피클 보안 서버에 연결하지 못했어요. 다시 시도해 주세요.' : (local.save_error == 'transport' || local.save_error == 'program_unavailable' || local.save_error == 'program_timeout') ? '피클에 연결하지 못했어요. 다시 시도해 주세요.' : '문제가 생겼어요. 다시 시도해 주세요.'","tr":"local.save_error == 'invalid_input' ? 'Giriş bilgilerini kontrol edip tekrar dene.' : local.save_error == 'delegation_off' ? 'Erişim kapalı. Devam etmek için tekrar aç.' : (local.save_error == 'grant_required' || local.save_error == 'node_unverified') ? 'Güvenli Pickle sunucularına ulaşılamadı. Tekrar dene.' : (local.save_error == 'transport' || local.save_error == 'program_unavailable' || local.save_error == 'program_timeout') ? 'Pickle ile bağlantı kurulamadı. Tekrar dene.' : 'Bir sorun oluştu. Tekrar dene.'","zh-Hant":"local.save_error == 'invalid_input' ? '請檢查登入資料，然後再試一次。' : local.save_error == 'delegation_off' ? '存取已關閉。如要繼續，請重新開啟。' : (local.save_error == 'grant_required' || local.save_error == 'node_unverified') ? '未能連接Pickle的安全伺服器，請再試一次。' : (local.save_error == 'transport' || local.save_error == 'program_unavailable' || local.save_error == 'program_timeout') ? '未能連接Pickle，請再試一次。' : '發生問題，請再試一次。'"}},"when":"local.save_error != 'too_early' && local.save_error != 'screen_closed'"},{"action":"set_local","name":"notice_visible","value":"true","when":"local.save_error != 'too_early' && local.save_error != 'screen_closed'"}],"procedure":"save"}]},"props":{"accessibility_label":{"$t":{"en":"Save","ja":"保存","ko":"저장","tr":"Kaydet","zh-Hant":"儲存"}},"disabled":"derived.busy","haptic":"light_impact"},"style":{"max_width":"fill"},"type":"button"},{"type":"connection_login_footnote"}],"props":{"align":"leading","axis":"v","spacing":16},"style":{"max_width":"fill","padding_bottom":"device.platform == 'android' ? 48 : 16","padding_horizontal":"device.platform == 'android' ? 16 : 20","padding_top":"device.platform == 'android' ? 8 : 16"},"type":"stack"}],"props":{"axis":"v","indicators":true},"type":"scroll"},{"children":[{"props":{"text":"${local.notice_text}"},"type":"notice_pill","visible":"local.notice_visible"}],"props":{"align":"center","axis":"v"},"style":{"hit_disabled":true,"max_width":"fill","padding_bottom":"keyboard.inset > 0 ? 12 : 18","padding_horizontal":"device.platform == 'android' ? 16 : 20"},"type":"stack"}],"props":{"align":"bottom","axis":"z"},"style":{"max_height":"fill","max_width":"fill"},"type":"stack"}],"on":{"mounted":[{"action":"set_local","name":"login_username","value":"params.username ?? ''","when":"!(local.login_seeded ?? false)"},{"action":"set_local","name":"login_seeded","value":"true"}]},"props":{"footer_scrim":{"type":"marker_layer"},"header":{"props":{"title":{"props":{"content":{"$t":{"en":"Login","ja":"ログイン","ko":"로그인","tr":"Giriş bilgileri","zh-Hant":"登入資料"}},"line_limit":1},"style":{"color":"#000000@0.7/#FFFFFF@0.9","font_size":18,"font_weight":510,"tracking":0.08},"type":"text"},"trailing":[{"props":{"accessibility_label":{"$t":{"en":"Encrypted","ja":"暗号化済み","ko":"암호화됨","tr":"Şifrelenmiş","zh-Hant":"已加密"}},"asset":"vault-shield","tint":"@textPrimary"},"style":{"height":22,"width":22},"type":"image"}]},"type":"presentation_header_bar"}},"style":{"background":"@surfaceScreen","edge_to_edge":["top"]},"type":"screen"}},"vault_revealed_value":{"props":{},"tree":{"children":[{"props":{"content":"${screen.visible ? (params.revealed ?? '') : '••••••••'}"},"style":{"color":"@textPrimary","fixed_size":"vertical","font_size":16,"frame_align":"leading","line_height":21,"max_width":"fill","tracking":-0.01},"type":"text"},{"children":[{"children":[{"props":{"content":{"$t":{"en":"Copy","ja":"コピー","ko":"복사","tr":"Kopyala","zh-Hant":"複製"}}},"style":{"color":"@accentBlue","font_size":15,"font_weight":"medium"},"type":"text","visible":"(local.copied_text ?? '') == ''"},{"props":{"accessibility_announce":true,"content":"${local.copied_text}"},"style":{"color":"@accentBlue","font_size":15,"font_weight":"medium"},"type":"text","visible":"(local.copied_text ?? '') != ''"}],"on":{"copied":[{"action":"haptic","name":"light_impact"},{"action":"set_local","name":"copied_text","value":{"$t":{"en":"'Copied'","ja":"'コピーしました'","ko":"'복사했어요'","tr":"'Kopyalandı'","zh-Hant":"'已複製'"}}},{"action":"delay","ms":3000},{"action":"set_local","name":"copied_text","value":"''"}]},"props":{"text":"${params.revealed ?? ''}"},"type":"copy_button"},{"children":[{"props":{"content":{"$t":{"en":"Hide","ja":"隠す","ko":"가리기","tr":"Gizle","zh-Hant":"隱藏"}}},"style":{"color":"@accentBlue","font_size":15,"font_weight":"medium"},"type":"text"}],"on":{"tap":[{"action":"set_local","name":"copied_text","value":"''"},{"action":"secure_run","procedure":"hide"}]},"props":{"haptic":"light_impact"},"type":"button"},{"type":"spacer"}],"props":{"align":"center","axis":"h","spacing":18},"style":{"max_width":"fill"},"type":"stack"},{"props":{"content":{"$t":{"en":"Hidden again after one minute.","ja":"1分後に再び非表示になります。","ko":"1분 뒤에 다시 가려져요.","tr":"Bir dakika sonra tekrar gizlenir.","zh-Hant":"一分鐘後會再次隱藏。"}}},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":13,"frame_align":"leading","line_height":16,"max_width":"fill","tracking":-0.05},"type":"text"}],"props":{"align":"leading","axis":"v","spacing":10},"style":{"max_width":"fill"},"type":"stack"}},"vault_secret":{"derived":{"can_add":"!(local.update_busy ?? false) && local.new_host != null && local.new_host.trim != ''","can_save":"!(local.save_busy ?? false) && (local.value ?? '') != ''","deleting":"local.delete_busy ?? false","revealing":"local.reveal_busy ?? false","saving":"local.save_busy ?? false","stored":"params.state == 'ready' && !params.one_time","updating":"local.update_busy ?? false"},"props":{},"tree":{"children":[{"children":[{"children":[{"children":[{"children":[{"props":{"content":{"$t":{"en":"This item is no longer in your vault.","ja":"この項目は保管庫から削除されています。","ko":"금고에서 지워진 항목이에요.","tr":"Bu öğe artık kasanda değil.","zh-Hant":"此項目已不在你的保險箱中。"}}},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":15,"max_width":"fill","text_align":"center"},"type":"text"}],"props":{"align":"center","axis":"v"},"style":{"max_width":"fill","padding_vertical":40},"type":"stack","visible":"params.state == 'absent'"},{"children":[{"props":{"content":{"$t":{"en":"Value","ja":"値","ko":"값","tr":"Değer","zh-Hant":"值"}}},"style":{"color":"@textSecondary","font_size":"device.platform == 'android' ? 14 : 16","font_weight":510,"height":19,"padding_bottom":"device.platform == 'android' ? 8 : 12","padding_horizontal":16,"tracking":-0.01},"type":"text"},{"props":{"rows":[{"children":[{"props":{"content":"••••••••","line_limit":1},"style":{"color":"@textPrimary","font_size":16,"frame_align":"leading","line_height":20,"max_width":"fill","tracking":1},"type":"text"},{"children":[{"props":{"content":{"$t":{"en":"Show","ja":"表示","ko":"보기","tr":"Göster","zh-Hant":"顯示"}}},"style":{"color":"@accentBlue","font_size":15,"font_weight":"medium"},"type":"text"}],"on":{"tap":[{"action":"set_local","name":"copied_text","value":"''"},{"action":"secure_run","busy_local":"reveal_busy","error_local":"op_error","on_failure":[{"action":"set_local","name":"notice_text","value":{"$t":{"en":"local.op_error == 'binding_changed' ? 'Where this value goes has changed. Check it again, then save.' : local.op_error == 'invalid_input' ? 'Check what you entered and try again.' : local.op_error == 'too_large' ? 'That value is too long to save.' : local.op_error == 'secret_empty' ? 'No value is saved yet.' : local.op_error == 'record_invalid' ? 'This value can’t be opened with this device’s key.' : local.op_error == 'delegation_off' ? 'Access is turned off. Turn it back on to continue.' : (local.op_error == 'grant_required' || local.op_error == 'node_unverified') ? 'Couldn’t reach Pickle’s secure servers. Try again.' : (local.op_error == 'transport' || local.op_error == 'timeout' || local.op_error == 'program_unavailable' || local.op_error == 'program_timeout') ? 'Couldn’t reach Pickle. Try again.' : 'Something went wrong. Try again.'","ja":"local.op_error == 'binding_changed' ? 'この値の行き先が変更されました。もう一度確認してから保存してください。' : local.op_error == 'invalid_input' ? '入力内容を確認して、もう一度お試しください。' : local.op_error == 'too_large' ? '値が長すぎて保存できません。' : local.op_error == 'secret_empty' ? 'まだ値が保存されていません。' : local.op_error == 'record_invalid' ? 'この端末のキーでは開けない値です。' : local.op_error == 'delegation_off' ? 'アクセスがオフになっています。オンに戻して続けてください。' : (local.op_error == 'grant_required' || local.op_error == 'node_unverified') ? 'Pickleのセキュアサーバーに接続できませんでした。もう一度お試しください。' : (local.op_error == 'transport' || local.op_error == 'timeout' || local.op_error == 'program_unavailable' || local.op_error == 'program_timeout') ? 'Pickleに接続できませんでした。もう一度お試しください。' : '問題が発生しました。もう一度お試しください。'","ko":"local.op_error == 'binding_changed' ? '이 값이 가는 곳이 바뀌었어요. 다시 확인한 뒤 저장해 주세요.' : local.op_error == 'invalid_input' ? '입력한 내용을 확인하고 다시 시도해 주세요.' : local.op_error == 'too_large' ? '값이 너무 길어서 저장할 수 없어요.' : local.op_error == 'secret_empty' ? '아직 저장된 값이 없어요.' : local.op_error == 'record_invalid' ? '이 기기의 키로 열 수 없는 값이에요.' : local.op_error == 'delegation_off' ? '접근이 꺼져 있어요. 계속하려면 다시 켜 주세요.' : (local.op_error == 'grant_required' || local.op_error == 'node_unverified') ? '피클 보안 서버에 연결하지 못했어요. 다시 시도해 주세요.' : (local.op_error == 'transport' || local.op_error == 'timeout' || local.op_error == 'program_unavailable' || local.op_error == 'program_timeout') ? '피클에 연결하지 못했어요. 다시 시도해 주세요.' : '문제가 생겼어요. 다시 시도해 주세요.'","tr":"local.op_error == 'binding_changed' ? 'Bu değerin gideceği yer değişti. Tekrar kontrol et, sonra kaydet.' : local.op_error == 'invalid_input' ? 'Girdiklerini kontrol edip tekrar dene.' : local.op_error == 'too_large' ? 'Bu değer kaydedilemeyecek kadar uzun.' : local.op_error == 'secret_empty' ? 'Henüz kayıtlı bir değer yok.' : local.op_error == 'record_invalid' ? 'Bu değer, bu cihazın anahtarıyla açılamıyor.' : local.op_error == 'delegation_off' ? 'Erişim kapalı. Devam etmek için tekrar aç.' : (local.op_error == 'grant_required' || local.op_error == 'node_unverified') ? 'Güvenli Pickle sunucularına ulaşılamadı. Tekrar dene.' : (local.op_error == 'transport' || local.op_error == 'timeout' || local.op_error == 'program_unavailable' || local.op_error == 'program_timeout') ? 'Pickle ile bağlantı kurulamadı. Tekrar dene.' : 'Bir sorun oluştu. Tekrar dene.'","zh-Hant":"local.op_error == 'binding_changed' ? '此值的傳送目的地已變更，請再次確認後儲存。' : local.op_error == 'invalid_input' ? '請檢查輸入的內容，然後再試一次。' : local.op_error == 'too_large' ? '這個值太長，無法儲存。' : local.op_error == 'secret_empty' ? '尚未儲存任何值。' : local.op_error == 'record_invalid' ? '無法用這部裝置的密鑰開啟這個值。' : local.op_error == 'delegation_off' ? '存取權限已關閉，請重新開啟以繼續。' : (local.op_error == 'grant_required' || local.op_error == 'node_unverified') ? '未能連接Pickle的安全伺服器，請再試一次。' : (local.op_error == 'transport' || local.op_error == 'timeout' || local.op_error == 'program_unavailable' || local.op_error == 'program_timeout') ? '未能連接Pickle，請再試一次。' : '發生錯誤，請再試一次。'"}},"when":"local.op_error != 'auth_failed' && local.op_error != 'cancelled' && local.op_error != 'too_early' && local.op_error != 'screen_closed'"},{"action":"set_local","name":"notice_visible","value":"true","when":"local.op_error != 'auth_failed' && local.op_error != 'cancelled' && local.op_error != 'too_early' && local.op_error != 'screen_closed'"}],"procedure":"show"}]},"props":{"disabled":"derived.revealing","haptic":"light_impact"},"style":{"opacity":"derived.revealing ? 0.4 : 1"},"type":"button","visible":"params.openable"}],"props":{"align":"center","axis":"h","spacing":12},"style":{"max_width":"fill","padding_leading":"device.platform == 'android' ? 16 : 20","padding_trailing":16,"padding_vertical":14},"type":"stack","visible":"derived.stored && params.revealed == null"},{"children":[{"props":{"content":{"$t":{"en":"A one-time value. It isn’t saved, so it can’t be shown here.","ja":"一度だけ使う値です。保存されないため、ここでは表示できません。","ko":"한 번 쓰고 지우는 값이에요. 저장되지 않아서 여기에서 볼 수 없어요.","tr":"Tek kullanımlık bir değer. Kaydedilmediği için burada gösterilemez.","zh-Hant":"這是一次性的值。由於不會被儲存，因此無法在這裡顯示。"}}},"style":{"color":"@textPrimary","fixed_size":"vertical","font_size":16,"frame_align":"leading","line_height":20,"max_width":"fill"},"type":"text"}],"props":{"align":"leading","axis":"v"},"style":{"max_width":"fill","padding_leading":"device.platform == 'android' ? 16 : 20","padding_trailing":16,"padding_vertical":14},"type":"stack","visible":"params.state == 'ready' && params.one_time"},{"children":[{"type":"vault_revealed_value"}],"props":{"align":"leading","axis":"v"},"style":{"max_width":"fill","padding_leading":"device.platform == 'android' ? 16 : 20","padding_trailing":16,"padding_vertical":14},"type":"stack","visible":"derived.stored && params.revealed != null"},{"children":[{"props":{"content":{"$t":{"en":"Enter this value for ${params.character_name}. ${params.character_name} can’t read what you enter.","ja":"${params.character_name}に預ける値を入力してください。入力した値を${params.character_name}が読むことはありません。","ko":"${params.character_name}에게 맡길 값을 입력해 주세요. 입력한 값은 ${params.character_name_subject} 읽을 수 없어요.","tr":"Bu değeri ${params.character_name} için gir. ${params.character_name} girdiğin değeri okuyamaz.","zh-Hant":"請為${params.character_name}輸入此值。${params.character_name}無法讀取你輸入的值。"}}},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":16,"frame_align":"leading","line_height":20,"max_width":"fill","tracking":-0.01},"type":"text"},{"props":{"content":{"$t":{"en":"This value isn’t saved. It is kept only in the memory of Pickle’s secure servers and erased after it is used, within a day at most.","ja":"この値は保存されません。Pickleのセキュアサーバーのメモリにだけ置かれ、使われた後に消去されます。遅くとも1日以内に消去されます。","ko":"이 값은 저장되지 않아요. 피클 보안 서버의 메모리에만 있다가 쓰인 뒤에 지워지고, 늦어도 하루 안에 지워져요.","tr":"Bu değer kaydedilmez. Yalnızca Pickle’ın güvenli sunucularının belleğinde tutulur ve kullanıldıktan sonra, en geç bir gün içinde silinir.","zh-Hant":"這個值不會被儲存。它只會保留在Pickle安全伺服器的記憶體中，使用後便會清除，最遲在一天內清除。"}}},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":13,"frame_align":"leading","line_height":16,"max_width":"fill","tracking":-0.05},"type":"text","visible":"params.one_time"},{"props":{"disabled":"derived.saving"},"type":"vault_secret_value_input"},{"children":[{"children":[{"props":{"fill":"@actionPrimary","kind":"capsule"},"style":{"opacity":"(derived.can_save || derived.saving) ? 1 : 0.25"},"type":"shape"},{"children":[{"props":{"size":"small","tint":"@textInverse"},"type":"progress_spinner","visible":"derived.saving"},{"props":{"content":{"$t":{"en":"${params.one_time == true ? 'Entrust' : 'Save'}","ja":"${params.one_time == true ? '預ける' : '保存'}","ko":"${params.one_time == true ? '맡기기' : '저장'}","tr":"${params.one_time == true ? 'Emanet et' : 'Kaydet'}","zh-Hant":"${params.one_time == true ? '交託' : '儲存'}"}}},"style":{"color":"@textInverse","font_size":15,"font_weight":"medium","tracking":-0.17},"type":"text"}],"props":{"align":"center","axis":"h","spacing":6},"type":"stack"}],"props":{"align":"center","axis":"z"},"style":{"height":"device.platform == 'android' ? 42 : 44","max_width":"fill"},"type":"stack"}],"on":{"tap":[{"action":"secure_run","args":{"value":"${local.value}"},"busy_local":"save_busy","error_local":"op_error","on_failure":[{"action":"set_local","name":"notice_text","value":{"$t":{"en":"local.op_error == 'binding_changed' ? 'Where this value goes has changed. Check it again, then save.' : local.op_error == 'invalid_input' ? 'Check what you entered and try again.' : local.op_error == 'too_large' ? 'That value is too long to save.' : local.op_error == 'secret_empty' ? 'No value is saved yet.' : local.op_error == 'record_invalid' ? 'This value can’t be opened with this device’s key.' : local.op_error == 'delegation_off' ? 'Access is turned off. Turn it back on to continue.' : (local.op_error == 'grant_required' || local.op_error == 'node_unverified') ? 'Couldn’t reach Pickle’s secure servers. Try again.' : (local.op_error == 'transport' || local.op_error == 'timeout' || local.op_error == 'program_unavailable' || local.op_error == 'program_timeout') ? 'Couldn’t reach Pickle. Try again.' : 'Something went wrong. Try again.'","ja":"local.op_error == 'binding_changed' ? 'この値の行き先が変更されました。もう一度確認してから保存してください。' : local.op_error == 'invalid_input' ? '入力内容を確認して、もう一度お試しください。' : local.op_error == 'too_large' ? '値が長すぎて保存できません。' : local.op_error == 'secret_empty' ? 'まだ値が保存されていません。' : local.op_error == 'record_invalid' ? 'この端末のキーでは開けない値です。' : local.op_error == 'delegation_off' ? 'アクセスがオフになっています。オンに戻して続けてください。' : (local.op_error == 'grant_required' || local.op_error == 'node_unverified') ? 'Pickleのセキュアサーバーに接続できませんでした。もう一度お試しください。' : (local.op_error == 'transport' || local.op_error == 'timeout' || local.op_error == 'program_unavailable' || local.op_error == 'program_timeout') ? 'Pickleに接続できませんでした。もう一度お試しください。' : '問題が発生しました。もう一度お試しください。'","ko":"local.op_error == 'binding_changed' ? '이 값이 가는 곳이 바뀌었어요. 다시 확인한 뒤 저장해 주세요.' : local.op_error == 'invalid_input' ? '입력한 내용을 확인하고 다시 시도해 주세요.' : local.op_error == 'too_large' ? '값이 너무 길어서 저장할 수 없어요.' : local.op_error == 'secret_empty' ? '아직 저장된 값이 없어요.' : local.op_error == 'record_invalid' ? '이 기기의 키로 열 수 없는 값이에요.' : local.op_error == 'delegation_off' ? '접근이 꺼져 있어요. 계속하려면 다시 켜 주세요.' : (local.op_error == 'grant_required' || local.op_error == 'node_unverified') ? '피클 보안 서버에 연결하지 못했어요. 다시 시도해 주세요.' : (local.op_error == 'transport' || local.op_error == 'timeout' || local.op_error == 'program_unavailable' || local.op_error == 'program_timeout') ? '피클에 연결하지 못했어요. 다시 시도해 주세요.' : '문제가 생겼어요. 다시 시도해 주세요.'","tr":"local.op_error == 'binding_changed' ? 'Bu değerin gideceği yer değişti. Tekrar kontrol et, sonra kaydet.' : local.op_error == 'invalid_input' ? 'Girdiklerini kontrol edip tekrar dene.' : local.op_error == 'too_large' ? 'Bu değer kaydedilemeyecek kadar uzun.' : local.op_error == 'secret_empty' ? 'Henüz kayıtlı bir değer yok.' : local.op_error == 'record_invalid' ? 'Bu değer, bu cihazın anahtarıyla açılamıyor.' : local.op_error == 'delegation_off' ? 'Erişim kapalı. Devam etmek için tekrar aç.' : (local.op_error == 'grant_required' || local.op_error == 'node_unverified') ? 'Güvenli Pickle sunucularına ulaşılamadı. Tekrar dene.' : (local.op_error == 'transport' || local.op_error == 'timeout' || local.op_error == 'program_unavailable' || local.op_error == 'program_timeout') ? 'Pickle ile bağlantı kurulamadı. Tekrar dene.' : 'Bir sorun oluştu. Tekrar dene.'","zh-Hant":"local.op_error == 'binding_changed' ? '此值的傳送目的地已變更，請再次確認後儲存。' : local.op_error == 'invalid_input' ? '請檢查輸入的內容，然後再試一次。' : local.op_error == 'too_large' ? '這個值太長，無法儲存。' : local.op_error == 'secret_empty' ? '尚未儲存任何值。' : local.op_error == 'record_invalid' ? '無法用這部裝置的密鑰開啟這個值。' : local.op_error == 'delegation_off' ? '存取權限已關閉，請重新開啟以繼續。' : (local.op_error == 'grant_required' || local.op_error == 'node_unverified') ? '未能連接Pickle的安全伺服器，請再試一次。' : (local.op_error == 'transport' || local.op_error == 'timeout' || local.op_error == 'program_unavailable' || local.op_error == 'program_timeout') ? '未能連接Pickle，請再試一次。' : '發生錯誤，請再試一次。'"}},"when":"local.op_error != 'auth_failed' && local.op_error != 'cancelled' && local.op_error != 'too_early' && local.op_error != 'screen_closed'"},{"action":"set_local","name":"notice_visible","value":"true","when":"local.op_error != 'auth_failed' && local.op_error != 'cancelled' && local.op_error != 'too_early' && local.op_error != 'screen_closed'"}],"procedure":"save","when":"derived.can_save"}]},"props":{"disabled":"!derived.can_save","haptic":"light_impact"},"style":{"max_width":"fill"},"type":"button"}],"props":{"align":"leading","axis":"v","spacing":10},"style":{"max_width":"fill","padding_leading":"device.platform == 'android' ? 16 : 20","padding_trailing":16,"padding_vertical":14},"type":"stack","visible":"params.state == 'empty'"}]},"type":"row_group"},{"props":{"content":{"$t":{"en":"You entered this value on a device of yours. ${params.character_name} can’t see it.","ja":"ご自身の端末で入力した値です。${params.character_name}が値を見ることはありません。","ko":"내 기기에서 직접 넣은 값이에요. ${params.character_name_subject} 값을 볼 수 없어요.","tr":"Bu değeri kendi cihazından girdin. ${params.character_name} bunu göremez.","zh-Hant":"這個值是你在自己的裝置上輸入的。${params.character_name}無法看到。"}}},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":13,"frame_align":"leading","line_height":16,"max_width":"fill","padding_horizontal":16,"padding_top":10,"tracking":-0.05},"type":"text","visible":"derived.stored && params.source == 'device'"},{"props":{"content":{"$t":{"en":"${params.character_name} saved this value while working for you, from a web page or a command. It passed through Pickle’s servers when it was saved.","ja":"${params.character_name}が作業中にウェブページやコマンドから取得して保存した値です。保存時にPickleのサーバーを経由しました。","ko":"${params.character_name_subject} 일하다가 웹 페이지나 명령에서 얻어 저장한 값이에요. 저장될 때 Pickle 서버를 거쳤어요.","tr":"${params.character_name} bu değeri senin için çalışırken bir web sayfasından ya da bir komuttan alıp kaydetti. Değer kaydedilirken Pickle sunucularından geçti.","zh-Hant":"這個值是${params.character_name}替你工作時，從網頁或指令取得並儲存的。儲存時曾經過Pickle的伺服器。"}}},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":13,"frame_align":"leading","line_height":16,"max_width":"fill","padding_horizontal":16,"padding_top":10,"tracking":-0.05},"type":"text","visible":"derived.stored && params.source == 'operator'"},{"props":{"content":{"$t":{"en":"This value can’t be opened with this device’s key.","ja":"この端末のキーでは開けない値です。","ko":"이 기기의 키로 열 수 없는 값이에요.","tr":"Bu değer, bu cihazın anahtarıyla açılamıyor.","zh-Hant":"無法用這部裝置的密鑰開啟這個值。"}}},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":13,"frame_align":"leading","line_height":16,"max_width":"fill","padding_horizontal":16,"padding_top":10,"tracking":-0.05},"type":"text","visible":"derived.stored && !params.openable"}],"props":{"align":"leading","axis":"v","spacing":0},"style":{"max_width":"fill"},"type":"stack","visible":"params.state != 'absent'"},{"children":[{"props":{"content":{"$t":{"en":"${params.any_site == true ? 'Where it is used' : 'This value only goes to'}","ja":"${params.any_site == true ? '使われる場所' : 'この値の行き先はここだけです'}","ko":"${params.any_site == true ? '쓰이는 곳' : '이 값은 여기로만 가요'}","tr":"${params.any_site == true ? 'Kullanıldığı yer' : 'Bu değer yalnızca şuraya gider'}","zh-Hant":"${params.any_site == true ? '使用位置' : '此值只會傳送至以下位置'}"}}},"style":{"color":"@textSecondary","font_size":"device.platform == 'android' ? 14 : 16","font_weight":510,"height":19,"padding_bottom":"device.platform == 'android' ? 8 : 12","padding_horizontal":16,"tracking":-0.01},"type":"text"},{"props":{"rows":[{"children":[{"type":"vault_secret_reach"}],"props":{"align":"leading","axis":"v"},"style":{"max_width":"fill","padding_leading":"device.platform == 'android' ? 16 : 20","padding_trailing":16,"padding_vertical":14},"type":"stack"}]},"type":"row_group"}],"props":{"align":"leading","axis":"v","spacing":0},"style":{"max_width":"fill"},"type":"stack","visible":"params.state == 'empty'"},{"children":[{"props":{"content":{"$t":{"en":"Where it goes","ja":"使われる場所","ko":"쓰이는 곳","tr":"Kullanıldığı yer","zh-Hant":"使用位置"}}},"style":{"color":"@textSecondary","font_size":"device.platform == 'android' ? 14 : 16","font_weight":510,"height":19,"padding_bottom":"device.platform == 'android' ? 8 : 12","padding_horizontal":16,"tracking":-0.01},"type":"text"},{"props":{"rows":[{"children":[{"props":{"divider":false,"text":{"$t":{"en":"${params.call == true ? (params.page == true ? 'Any website or phone call' : 'Any phone call') : 'Any website'}","ja":"${params.call == true ? (params.page == true ? 'すべてのウェブサイトと電話' : 'すべての電話') : 'すべてのウェブサイト'}","ko":"${params.call == true ? (params.page == true ? '모든 웹사이트와 전화' : '모든 전화') : '모든 웹사이트'}","tr":"${params.call == true ? (params.page == true ? 'Herhangi bir web sitesi veya telefon araması' : 'Herhangi bir telefon araması') : 'Herhangi bir web sitesi'}","zh-Hant":"${params.call == true ? (params.page == true ? '任何網站或電話' : '任何電話') : '任何網站'}"}}},"type":"vault_secret_line"}],"props":{"axis":"v"},"style":{"max_width":"fill"},"type":"stack","visible":"params.any_site == true"},{"children":[{"props":{"divider":"params.use != 'call' || !site_last","text":{"$t":{"en":"${site.kind == 'phone' ? 'Phone ' + site.text : site.text}","ja":"${site.kind == 'phone' ? '電話 ' + site.text : site.text}","ko":"${site.kind == 'phone' ? '전화 ' + site.text : site.text}","tr":"${site.kind == 'phone' ? 'Telefon ' + site.text : site.text}","zh-Hant":"${site.kind == 'phone' ? '電話 ' + site.text : site.text}"}},"trailing":[{"children":[{"props":{"content":{"$t":{"en":"Remove","ja":"削除","ko":"지우기","tr":"Kaldır","zh-Hant":"移除"}}},"style":{"color":"@accentDanger","font_size":15},"type":"text"}],"on":{"tap":[{"action":"set_local","name":"remove_item","value":"site"},{"action":"set_local","name":"view","value":"'remove_site'"}]},"props":{"accessibility_label":{"$t":{"en":"Remove ${site.text}","ja":"${site.text}を削除","ko":"${site.text} 지우기","tr":"${site.text} kaldır","zh-Hant":"移除${site.text}"}},"disabled":"derived.updating","haptic":"light_impact"},"style":{"opacity":"derived.updating ? 0.4 : 1"},"type":"button","visible":"params.sites.length > 1"}]},"type":"vault_secret_line"}],"props":{"axis":"v"},"repeat":{"id_field":"site","item_name":"site","source":"params.site_items"},"style":{"max_width":"fill"},"type":"stack"},{"children":[{"props":{"autocorrect":false,"capitalize":false,"disabled":"derived.updating","focus_local":"new_host_focus","placeholder":{"$t":{"en":"Add an address, like example.com","ja":"アドレスを追加（例: example.com）","ko":"주소 추가 (예: example.com)","tr":"Bir adres ekle, ör. example.com","zh-Hant":"新增地址，例如example.com"}},"placeholder_color":"@textDisabled","return_key":"done","value_local":"new_host"},"style":{"color":"@textPrimary","font_size":16,"height":20,"max_width":"fill","tracking":-0.01},"type":"text_input"},{"children":[{"props":{"content":{"$t":{"en":"Add","ja":"追加","ko":"추가","tr":"Ekle","zh-Hant":"新增"}}},"style":{"color":"@accentBlue","font_size":15,"font_weight":"medium"},"type":"text"}],"on":{"tap":[{"action":"secure_run","args":{"host":"${local.new_host.trim}"},"busy_local":"update_busy","error_local":"update_error","on_failure":[{"action":"set_local","name":"notice_text","value":{"$t":{"en":"local.update_error == 'invalid_input' ? 'Check the address. Write it in lower case, like example.com.' : local.update_error == 'limit_hosts' ? 'Your vault can’t hold any more addresses.' : local.update_error == 'record_invalid' ? 'This value can’t be opened with this device’s key.' : local.update_error == 'delegation_off' ? 'Access is turned off. Turn it back on to continue.' : (local.update_error == 'grant_required' || local.update_error == 'node_unverified') ? 'Couldn’t reach Pickle’s secure servers. Try again.' : (local.update_error == 'transport' || local.update_error == 'timeout' || local.update_error == 'program_unavailable' || local.update_error == 'program_timeout') ? 'Couldn’t reach Pickle. Try again.' : 'Something went wrong. Try again.'","ja":"local.update_error == 'invalid_input' ? 'アドレスを確認してください。example.com のように小文字で入力します。' : local.update_error == 'limit_hosts' ? '保管庫にこれ以上アドレスを登録できません。' : local.update_error == 'record_invalid' ? 'この端末のキーでは開けない値です。' : local.update_error == 'delegation_off' ? 'アクセスがオフになっています。オンに戻して続けてください。' : (local.update_error == 'grant_required' || local.update_error == 'node_unverified') ? 'Pickleのセキュアサーバーに接続できませんでした。もう一度お試しください。' : (local.update_error == 'transport' || local.update_error == 'timeout' || local.update_error == 'program_unavailable' || local.update_error == 'program_timeout') ? 'Pickleに接続できませんでした。もう一度お試しください。' : '問題が発生しました。もう一度お試しください。'","ko":"local.update_error == 'invalid_input' ? '주소를 확인해 주세요. example.com처럼 소문자로 적어요.' : local.update_error == 'limit_hosts' ? '금고에 주소를 더 둘 수 없어요.' : local.update_error == 'record_invalid' ? '이 기기의 키로 열 수 없는 값이에요.' : local.update_error == 'delegation_off' ? '접근이 꺼져 있어요. 계속하려면 다시 켜 주세요.' : (local.update_error == 'grant_required' || local.update_error == 'node_unverified') ? '피클 보안 서버에 연결하지 못했어요. 다시 시도해 주세요.' : (local.update_error == 'transport' || local.update_error == 'timeout' || local.update_error == 'program_unavailable' || local.update_error == 'program_timeout') ? '피클에 연결하지 못했어요. 다시 시도해 주세요.' : '문제가 생겼어요. 다시 시도해 주세요.'","tr":"local.update_error == 'invalid_input' ? 'Adresi kontrol et. example.com gibi küçük harfle yaz.' : local.update_error == 'limit_hosts' ? 'Kasana daha fazla adres eklenemez.' : local.update_error == 'record_invalid' ? 'Bu değer, bu cihazın anahtarıyla açılamıyor.' : local.update_error == 'delegation_off' ? 'Erişim kapalı. Devam etmek için tekrar aç.' : (local.update_error == 'grant_required' || local.update_error == 'node_unverified') ? 'Güvenli Pickle sunucularına ulaşılamadı. Tekrar dene.' : (local.update_error == 'transport' || local.update_error == 'timeout' || local.update_error == 'program_unavailable' || local.update_error == 'program_timeout') ? 'Pickle ile bağlantı kurulamadı. Tekrar dene.' : 'Bir sorun oluştu. Tekrar dene.'","zh-Hant":"local.update_error == 'invalid_input' ? '請檢查地址，並以小寫輸入，例如example.com。' : local.update_error == 'limit_hosts' ? '你的保險箱無法再加入更多地址。' : local.update_error == 'record_invalid' ? '無法用這部裝置的密鑰開啟這個值。' : local.update_error == 'delegation_off' ? '存取權限已關閉，請重新開啟以繼續。' : (local.update_error == 'grant_required' || local.update_error == 'node_unverified') ? '未能連接Pickle的安全伺服器，請再試一次。' : (local.update_error == 'transport' || local.update_error == 'timeout' || local.update_error == 'program_unavailable' || local.update_error == 'program_timeout') ? '未能連接Pickle，請再試一次。' : '發生錯誤，請再試一次。'"}},"when":"local.update_error != 'auth_failed' && local.update_error != 'cancelled' && local.update_error != 'too_early' && local.update_error != 'screen_closed'"},{"action":"set_local","name":"notice_visible","value":"true","when":"local.update_error != 'auth_failed' && local.update_error != 'cancelled' && local.update_error != 'too_early' && local.update_error != 'screen_closed'"}],"on_success":[{"action":"set_local","name":"new_host","value":"''"}],"procedure":"add_site","when":"derived.can_add"}]},"props":{"disabled":"!derived.can_add","haptic":"light_impact"},"style":{"opacity":"derived.can_add ? 1 : 0.4"},"type":"button"}],"props":{"align":"center","axis":"h","spacing":12},"style":{"max_width":"fill","padding_leading":"device.platform == 'android' ? 16 : 20","padding_trailing":16,"padding_vertical":14},"type":"stack","visible":"params.any_site != true && params.use != 'call' && params.sites.length < 8"}]},"type":"row_group"},{"props":{"content":{"$t":{"en":"The value is only entered on pages of the sites listed here.","ja":"値は、ここにあるサイトの画面にだけ入力されます。","ko":"값은 여기 적힌 사이트의 화면에만 입력돼요.","tr":"Değer yalnızca burada yazan sitelerin sayfalarına girilir.","zh-Hant":"這個值只會輸入到這裡列出的網站的頁面中。"}}},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":13,"frame_align":"leading","line_height":16,"max_width":"fill","padding_horizontal":16,"padding_top":10,"tracking":-0.05},"type":"text","visible":"params.use == 'page'"},{"props":{"content":{"$t":{"en":"The value is only added to requests sent to these addresses. An address covers that exact host only.","ja":"値はこれらのアドレスへのリクエストにだけ入れて送られます。アドレスは書かれたホストだけを指します。","ko":"값은 이 주소로 보내는 요청에만 실려요. 주소는 적힌 그 호스트 하나만 가리켜요.","tr":"Değer yalnızca bu adreslere gönderilen isteklere eklenir. Her adres yalnızca tam olarak yazılan alan adını kapsar.","zh-Hant":"這個值只會加入傳送至這些地址的請求。每個地址只涵蓋完全相同的網域。"}}},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":13,"frame_align":"leading","line_height":16,"max_width":"fill","padding_horizontal":16,"padding_top":10,"tracking":-0.05},"type":"text","visible":"params.use == 'request'"},{"props":{"content":{"$t":{"en":"On calls, it is only pressed on the keypad for the numbers listed here.","ja":"電話では、ここにある番号との通話でだけキーパッドに入力されます。","ko":"전화는 여기 적힌 번호와의 통화에서만 키패드로 눌러요.","tr":"Aramalarda yalnızca burada yazan numaralarla yapılan görüşmelerde tuş takımıyla girilir.","zh-Hant":"通話時，只會在與這裡列出的號碼通話時以按鍵輸入。"}}},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":13,"frame_align":"leading","line_height":16,"max_width":"fill","padding_horizontal":16,"padding_top":10,"tracking":-0.05},"type":"text","visible":"params.call == true && params.any_site != true"}],"props":{"align":"leading","axis":"v","spacing":0},"style":{"max_width":"fill"},"type":"stack","visible":"derived.stored && params.openable"},{"children":[{"props":{"content":{"$t":{"en":"Where the value is placed","ja":"値が入る場所","ko":"실리는 자리","tr":"Değerin yerleştirildiği yer","zh-Hant":"值的放置位置"}}},"style":{"color":"@textSecondary","font_size":"device.platform == 'android' ? 14 : 16","font_weight":510,"height":19,"padding_bottom":"device.platform == 'android' ? 8 : 12","padding_horizontal":16,"tracking":-0.01},"type":"text"},{"props":{"rows":[{"children":[{"props":{"divider":"!place_last","text":{"$t":{"en":"${place.kind == 'field' ? 'Typed into its pages' : place.kind == 'keypad' ? 'Pressed on the keypad during a call' : place.kind == 'header' ? 'Request header ' + place.name : place.kind == 'query' ? 'Request parameter ' + place.name : place.kind == 'form' ? 'Form field ' + place.name : place.kind == 'json' ? 'JSON field ' + place.name : place.kind == 'path' ? 'The path of a request' : place.kind == 'basic_user' ? 'The user name of a request' : place.kind == 'basic_password' ? 'The password of a request' : place.slot}","ja":"${place.kind == 'field' ? 'ページに入力' : place.kind == 'keypad' ? '通話中にキーパッドで代わりに入力します' : place.kind == 'header' ? 'リクエストヘッダー ' + place.name : place.kind == 'query' ? 'リクエストパラメータ ' + place.name : place.kind == 'form' ? 'フォーム項目 ' + place.name : place.kind == 'json' ? 'JSON項目 ' + place.name : place.kind == 'path' ? 'リクエストのパス' : place.kind == 'basic_user' ? 'リクエストのユーザー名' : place.kind == 'basic_password' ? 'リクエストのパスワード' : place.slot}","ko":"${place.kind == 'field' ? '웹 페이지에 입력' : place.kind == 'keypad' ? '통화 중에 키패드로 대신 눌러요' : place.kind == 'header' ? '요청 헤더 ' + place.name : place.kind == 'query' ? '요청 매개변수 ' + place.name : place.kind == 'form' ? '폼 필드 ' + place.name : place.kind == 'json' ? 'JSON 필드 ' + place.name : place.kind == 'path' ? '요청의 주소 경로' : place.kind == 'basic_user' ? '요청의 사용자 이름' : place.kind == 'basic_password' ? '요청의 비밀번호' : place.slot}","tr":"${place.kind == 'field' ? 'Sayfalarına yazılır' : place.kind == 'keypad' ? 'Arama sırasında tuş takımıyla girilir' : place.kind == 'header' ? 'İstek başlığı ' + place.name : place.kind == 'query' ? 'İstek parametresi ' + place.name : place.kind == 'form' ? 'Form alanı ' + place.name : place.kind == 'json' ? 'JSON alanı ' + place.name : place.kind == 'path' ? 'Bir isteğin yolu' : place.kind == 'basic_user' ? 'Bir isteğin kullanıcı adı' : place.kind == 'basic_password' ? 'Bir isteğin şifresi' : place.slot}","zh-Hant":"${place.kind == 'field' ? '在網頁中輸入' : place.kind == 'keypad' ? '通話中以按鍵代為輸入' : place.kind == 'header' ? '請求標頭：' + place.name : place.kind == 'query' ? '請求參數：' + place.name : place.kind == 'form' ? '表單欄位：' + place.name : place.kind == 'json' ? 'JSON欄位：' + place.name : place.kind == 'path' ? '請求的路徑' : place.kind == 'basic_user' ? '請求的用戶名稱' : place.kind == 'basic_password' ? '請求的密碼' : place.slot}"}}},"type":"vault_secret_line"}],"props":{"axis":"v"},"repeat":{"id_field":"slot","item_name":"place","source":"params.places"},"style":{"max_width":"fill"},"type":"stack"}]},"type":"row_group"}],"props":{"align":"leading","axis":"v","spacing":0},"style":{"max_width":"fill"},"type":"stack","visible":"derived.stored && params.openable"},{"children":[{"children":[{"props":{"content":{"$t":{"en":"Delete secret","ja":"秘密情報を削除","ko":"비밀 정보 삭제","tr":"Gizli bilgiyi sil","zh-Hant":"刪除機密資料"}},"line_limit":1},"style":{"color":"#F56363","font_size":16,"line_height":20,"tracking":-0.01},"type":"text"},{"type":"spacer"}],"props":{"align":"center","axis":"h"},"style":{"background":"@surfaceCardSoft","corner_radius":"device.platform == 'android' ? 20 : 24","height":24,"max_width":"fill","opacity":"derived.deleting ? 0.4 : 1","padding_horizontal":"device.platform == 'android' ? 16 : 20","padding_vertical":14},"type":"stack"}],"on":{"tap":{"action":"set_local","name":"view","value":"'delete'"}},"props":{"accessibility_label":{"$t":{"en":"Delete this secret","ja":"この秘密情報を削除","ko":"이 비밀 정보 삭제","tr":"Bu gizli bilgiyi sil","zh-Hant":"刪除這項機密資料"}},"disabled":"derived.deleting","haptic":"light_impact"},"style":{"max_width":"fill"},"type":"button","visible":"params.state != 'absent'"}],"props":{"align":"leading","axis":"v","spacing":24},"style":{"max_width":"fill","padding_bottom":48,"padding_horizontal":"device.platform == 'android' ? 16 : 20","padding_top":"device.platform == 'android' ? 8 : 16"},"type":"stack"}],"props":{"axis":"v","indicators":true},"type":"scroll"},{"children":[{"props":{"text":"${local.notice_text}"},"type":"notice_pill","visible":"local.notice_visible"}],"props":{"align":"center","axis":"v"},"style":{"hit_disabled":true,"max_width":"fill","padding_bottom":"keyboard.inset > 0 ? 12 : 18","padding_horizontal":"device.platform == 'android' ? 16 : 20"},"type":"stack"}],"props":{"align":"bottom","axis":"z"},"style":{"max_height":"fill","max_width":"fill"},"type":"stack"}],"props":{"footer_scrim":{"children":[{"props":{"content":[{"props":{"content":{"$t":{"en":"${local.remove_item.kind == 'phone' ? 'Remove phone ' + local.remove_item.text + '?' : 'Remove ' + local.remove_item.text + '?'}","ja":"${local.remove_item.kind == 'phone' ? '電話 ' + local.remove_item.text + 'を削除しますか？' : local.remove_item.text + 'を削除しますか？'}","ko":"${local.remove_item.kind == 'phone' ? '전화 ' + local.remove_item.text + ' 번호를 지울까요?' : local.remove_item.text + ' 주소를 지울까요?'}","tr":"${local.remove_item.kind == 'phone' ? 'Telefon ' + local.remove_item.text + ' kaldırılsın mı?' : local.remove_item.text + ' adresi kaldırılsın mı?'}","zh-Hant":"${local.remove_item.kind == 'phone' ? '要移除電話 ' + local.remove_item.text + '嗎？' : '要移除' + local.remove_item.text + '嗎？'}"}}},"style":{"color":"@textOnGlass","font_size":18,"font_weight":"medium","tracking":-0.4},"type":"text"},{"props":{"content":{"$t":{"en":"${local.remove_item.kind == 'phone' ? 'This value will no longer be pressed on calls with this number.' : 'This value will no longer go to this address.'}","ja":"${local.remove_item.kind == 'phone' ? 'この値は、この番号との通話では入力されなくなります。' : 'この値はこのアドレスに送られなくなります。'}","ko":"${local.remove_item.kind == 'phone' ? '이 값이 더는 이 번호와의 통화에서 눌리지 않아요.' : '이 값이 더는 이 주소로 가지 않아요.'}","tr":"${local.remove_item.kind == 'phone' ? 'Bu değer artık bu numarayla yapılan aramalarda girilmeyecek.' : 'Bu değer artık bu adrese gönderilmeyecek.'}","zh-Hant":"${local.remove_item.kind == 'phone' ? '這個值將不會再於與此號碼的通話中輸入。' : '這個值將不會再傳送至這個地址。'}"}}},"style":{"color":"@textOnGlassMedium","font_size":16,"tracking":-0.4},"type":"text"},{"children":[{"type":"spacer"},{"children":[{"props":{"content":{"$t":{"en":"Cancel","ja":"キャンセル","ko":"취소","tr":"Vazgeç","zh-Hant":"取消"}}},"style":{"color":"@textOnGlassMedium","font_size":"device.platform == 'android' ? 15 : 16"},"type":"text"}],"on":{"tap":{"action":"set_local","name":"view","value":"''"}},"type":"button"},{"children":[{"props":{"content":{"$t":{"en":"Remove","ja":"削除","ko":"지우기","tr":"Kaldır","zh-Hant":"移除"}}},"style":{"color":"@accentDanger","font_size":"device.platform == 'android' ? 15 : 16","font_weight":"medium","tracking":-0.4},"type":"text"}],"on":{"tap":{"action":"secure_run","args":{"host":"${local.remove_item.site}"},"busy_local":"update_busy","error_local":"update_error","on_failure":[{"action":"set_local","name":"view","value":"''","when":"local.update_error != 'too_early'"},{"action":"set_local","name":"notice_text","value":{"$t":{"en":"local.update_error == 'invalid_input' ? 'Check the address. Write it in lower case, like example.com.' : local.update_error == 'limit_hosts' ? 'Your vault can’t hold any more addresses.' : local.update_error == 'record_invalid' ? 'This value can’t be opened with this device’s key.' : local.update_error == 'delegation_off' ? 'Access is turned off. Turn it back on to continue.' : (local.update_error == 'grant_required' || local.update_error == 'node_unverified') ? 'Couldn’t reach Pickle’s secure servers. Try again.' : (local.update_error == 'transport' || local.update_error == 'timeout' || local.update_error == 'program_unavailable' || local.update_error == 'program_timeout') ? 'Couldn’t reach Pickle. Try again.' : 'Something went wrong. Try again.'","ja":"local.update_error == 'invalid_input' ? 'アドレスを確認してください。example.com のように小文字で入力します。' : local.update_error == 'limit_hosts' ? '保管庫にこれ以上アドレスを登録できません。' : local.update_error == 'record_invalid' ? 'この端末のキーでは開けない値です。' : local.update_error == 'delegation_off' ? 'アクセスがオフになっています。オンに戻して続けてください。' : (local.update_error == 'grant_required' || local.update_error == 'node_unverified') ? 'Pickleのセキュアサーバーに接続できませんでした。もう一度お試しください。' : (local.update_error == 'transport' || local.update_error == 'timeout' || local.update_error == 'program_unavailable' || local.update_error == 'program_timeout') ? 'Pickleに接続できませんでした。もう一度お試しください。' : '問題が発生しました。もう一度お試しください。'","ko":"local.update_error == 'invalid_input' ? '주소를 확인해 주세요. example.com처럼 소문자로 적어요.' : local.update_error == 'limit_hosts' ? '금고에 주소를 더 둘 수 없어요.' : local.update_error == 'record_invalid' ? '이 기기의 키로 열 수 없는 값이에요.' : local.update_error == 'delegation_off' ? '접근이 꺼져 있어요. 계속하려면 다시 켜 주세요.' : (local.update_error == 'grant_required' || local.update_error == 'node_unverified') ? '피클 보안 서버에 연결하지 못했어요. 다시 시도해 주세요.' : (local.update_error == 'transport' || local.update_error == 'timeout' || local.update_error == 'program_unavailable' || local.update_error == 'program_timeout') ? '피클에 연결하지 못했어요. 다시 시도해 주세요.' : '문제가 생겼어요. 다시 시도해 주세요.'","tr":"local.update_error == 'invalid_input' ? 'Adresi kontrol et. example.com gibi küçük harfle yaz.' : local.update_error == 'limit_hosts' ? 'Kasana daha fazla adres eklenemez.' : local.update_error == 'record_invalid' ? 'Bu değer, bu cihazın anahtarıyla açılamıyor.' : local.update_error == 'delegation_off' ? 'Erişim kapalı. Devam etmek için tekrar aç.' : (local.update_error == 'grant_required' || local.update_error == 'node_unverified') ? 'Güvenli Pickle sunucularına ulaşılamadı. Tekrar dene.' : (local.update_error == 'transport' || local.update_error == 'timeout' || local.update_error == 'program_unavailable' || local.update_error == 'program_timeout') ? 'Pickle ile bağlantı kurulamadı. Tekrar dene.' : 'Bir sorun oluştu. Tekrar dene.'","zh-Hant":"local.update_error == 'invalid_input' ? '請檢查地址，並以小寫輸入，例如example.com。' : local.update_error == 'limit_hosts' ? '你的保險箱無法再加入更多地址。' : local.update_error == 'record_invalid' ? '無法用這部裝置的密鑰開啟這個值。' : local.update_error == 'delegation_off' ? '存取權限已關閉，請重新開啟以繼續。' : (local.update_error == 'grant_required' || local.update_error == 'node_unverified') ? '未能連接Pickle的安全伺服器，請再試一次。' : (local.update_error == 'transport' || local.update_error == 'timeout' || local.update_error == 'program_unavailable' || local.update_error == 'program_timeout') ? '未能連接Pickle，請再試一次。' : '發生錯誤，請再試一次。'"}},"when":"local.update_error != 'auth_failed' && local.update_error != 'cancelled' && local.update_error != 'too_early' && local.update_error != 'screen_closed'"},{"action":"set_local","name":"notice_visible","value":"true","when":"local.update_error != 'auth_failed' && local.update_error != 'cancelled' && local.update_error != 'too_early' && local.update_error != 'screen_closed'"}],"on_success":[{"action":"set_local","name":"view","value":"''"}],"procedure":"remove_site"}},"props":{"disabled":"derived.updating"},"style":{"opacity":"derived.updating ? 0.4 : 1"},"type":"button"}],"props":{"axis":"h","spacing":18},"type":"stack"}]},"type":"settings_dialog","visible":"(local.view ?? '') == 'remove_site'"},{"props":{"content":[{"props":{"content":{"$t":{"en":"Delete this secret?","ja":"この秘密情報を削除しますか？","ko":"이 비밀 정보를 삭제할까요?","tr":"Bu gizli bilgi silinsin mi?","zh-Hant":"要刪除這項機密資料嗎？"}}},"style":{"color":"@textOnGlass","font_size":18,"font_weight":"medium","tracking":-0.4},"type":"text"},{"props":{"content":{"$t":{"en":"${params.character_name} won’t be able to use it anymore. The saved value can’t be brought back.","ja":"${params.character_name}はこの値を使えなくなります。保存した値は元に戻せません。","ko":"${params.character_name_subject} 더 이상 이 값을 쓸 수 없어요. 저장된 값은 되돌릴 수 없어요.","tr":"${params.character_name} artık bunu kullanamayacak. Kaydedilen değer geri getirilemez.","zh-Hant":"${params.character_name}將無法再使用它。已儲存的值無法復原。"}}},"style":{"color":"@textOnGlassMedium","font_size":16,"tracking":-0.4},"type":"text"},{"children":[{"type":"spacer"},{"children":[{"props":{"content":{"$t":{"en":"Cancel","ja":"キャンセル","ko":"취소","tr":"Vazgeç","zh-Hant":"取消"}}},"style":{"color":"@textOnGlassMedium","font_size":"device.platform == 'android' ? 15 : 16"},"type":"text"}],"on":{"tap":{"action":"set_local","name":"view","value":"''"}},"type":"button"},{"children":[{"props":{"content":{"$t":{"en":"Delete","ja":"削除","ko":"삭제","tr":"Sil","zh-Hant":"刪除"}}},"style":{"color":"@accentDanger","font_size":"device.platform == 'android' ? 15 : 16","font_weight":"medium","tracking":-0.4},"type":"text"}],"on":{"tap":{"action":"secure_run","busy_local":"delete_busy","error_local":"op_error","on_failure":[{"action":"set_local","name":"view","value":"''","when":"local.op_error != 'too_early'"},{"action":"set_local","name":"notice_text","value":{"$t":{"en":"(local.op_error == 'transport' || local.op_error == 'timeout' || local.op_error == 'program_unavailable' || local.op_error == 'program_timeout') ? 'Couldn’t reach Pickle. Try again.' : 'Couldn’t delete it. Try again.'","ja":"(local.op_error == 'transport' || local.op_error == 'timeout' || local.op_error == 'program_unavailable' || local.op_error == 'program_timeout') ? 'Pickleに接続できませんでした。もう一度お試しください。' : '削除できませんでした。もう一度お試しください。'","ko":"(local.op_error == 'transport' || local.op_error == 'timeout' || local.op_error == 'program_unavailable' || local.op_error == 'program_timeout') ? '피클에 연결하지 못했어요. 다시 시도해 주세요.' : '삭제하지 못했어요. 다시 시도해 주세요.'","tr":"(local.op_error == 'transport' || local.op_error == 'timeout' || local.op_error == 'program_unavailable' || local.op_error == 'program_timeout') ? 'Pickle ile bağlantı kurulamadı. Tekrar dene.' : 'Silinemedi. Tekrar dene.'","zh-Hant":"(local.op_error == 'transport' || local.op_error == 'timeout' || local.op_error == 'program_unavailable' || local.op_error == 'program_timeout') ? '未能連接Pickle，請再試一次。' : '未能刪除，請再試一次。'"}},"when":"local.op_error != 'auth_failed' && local.op_error != 'cancelled' && local.op_error != 'too_early' && local.op_error != 'screen_closed'"},{"action":"set_local","name":"notice_visible","value":"true","when":"local.op_error != 'auth_failed' && local.op_error != 'cancelled' && local.op_error != 'too_early' && local.op_error != 'screen_closed'"}],"procedure":"delete"}},"props":{"disabled":"derived.deleting"},"style":{"opacity":"derived.deleting ? 0.4 : 1"},"type":"button"}],"props":{"axis":"h","spacing":18},"type":"stack"}]},"type":"settings_dialog","visible":"(local.view ?? '') == 'delete'"},{"type":"marker_layer"}],"props":{"axis":"z"},"style":{"max_height":"fill","max_width":"fill"},"type":"stack"},"header":{"props":{"title":{"props":{"content":"${params.label != '' ? params.label : params.name}","line_limit":1},"style":{"color":"#000000@0.7/#FFFFFF@0.9","font_size":18,"font_weight":510,"tracking":0.08},"type":"text"},"trailing":[{"props":{"accessibility_label":{"$t":{"en":"Encrypted","ja":"暗号化済み","ko":"암호화됨","tr":"Şifrelenmiş","zh-Hant":"已加密"}},"asset":"vault-shield","tint":"@textPrimary"},"style":{"height":22,"width":22},"type":"image"}]},"type":"presentation_header_bar"}},"style":{"background":"@surfaceScreen","edge_to_edge":["top"]},"type":"screen"}},"vault_secret_add":{"derived":{"can_save":"!(local.save_busy ?? false) && local.label != null && local.label.trim != '' && local.host != null && local.host.trim != '' && (local.value ?? '') != ''","saving":"local.save_busy ?? false"},"props":{},"tree":{"children":[{"children":[{"children":[{"children":[{"props":{"content":{"$t":{"en":"Leave a value a site asks you for, like a payment password, and ${params.character_name} enters it on that site for you. ${params.character_name} can’t see the value.","ja":"決済パスワードのようにサイトが別に求める値を預けておくと、${params.character_name}がそのサイトで代わりに入力します。預けた値を${params.character_name}が見ることはできません。","ko":"결제 비밀번호처럼 사이트에서 따로 묻는 값을 맡겨 두면, ${params.character_name_subject} 그 사이트에서 대신 입력해요. 맡긴 값은 ${params.character_name_subject} 볼 수 없어요.","tr":"Ödeme şifresi gibi, bir sitenin ayrıca istediği bir değeri buraya bırak; ${params.character_name} o sitede senin yerine girer. ${params.character_name} değeri göremez.","zh-Hant":"把網站另外要求的值（例如付款密碼）交給這裡保管，${params.character_name}就會在那個網站替你輸入。${params.character_name}無法看到這個值。"}}},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":15,"frame_align":"leading","line_height":21,"max_width":"fill","padding_horizontal":16,"tracking":-0.01},"type":"text"},{"children":[{"props":{"focus_local":"label_focus","input":{"props":{"autocorrect":false,"disabled":"derived.saving","focus_local":"label_focus","placeholder":{"$t":{"en":"For example, Coupay payment password","ja":"例: 決済パスワード","ko":"예: 쿠페이 결제 비밀번호","tr":"Örneğin ödeme şifresi","zh-Hant":"例如付款密碼"}},"placeholder_color":"@textDisabled","value_local":"label"},"style":{"color":"@textPrimary","font_size":16,"height":19,"max_width":"fill","tracking":-0.01},"type":"text_input"},"label":{"$t":{"en":"What is this value?","ja":"どんな値ですか？","ko":"어떤 값인가요?","tr":"Bu değer ne?","zh-Hant":"這是什麼值？"}}},"type":"vault_card_field"},{"children":[{"props":{"focus_local":"host_focus","input":{"props":{"autocorrect":false,"capitalize":false,"disabled":"derived.saving","focus_local":"host_focus","placeholder":{"$t":{"en":"A site address, like example.com","ja":"サイトのアドレス（例: example.com）","ko":"사이트 주소 (예: coupang.com)","tr":"Site adresi, ör. example.com","zh-Hant":"網站地址，例如example.com"}},"placeholder_color":"@textDisabled","value_local":"host"},"style":{"color":"@textPrimary","font_size":16,"height":19,"max_width":"fill","tracking":-0.01},"type":"text_input"},"label":{"$t":{"en":"Which site is it for?","ja":"どのサイトで使いますか？","ko":"어느 사이트에서 쓰나요?","tr":"Hangi sitede kullanılacak?","zh-Hant":"在哪個網站使用？"}}},"type":"vault_card_field"},{"props":{"content":{"$t":{"en":"${params.character_name} only uses this value on the site you enter here.","ja":"${params.character_name}はこの値を、ここに入力したサイトでだけ使います。","ko":"${params.character_name_subject} 이 값을 여기 적은 사이트에서만 써요.","tr":"${params.character_name} bu değeri yalnızca buraya yazdığın sitede kullanır.","zh-Hant":"${params.character_name}只會在你這裡填寫的網站使用這個值。"}}},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":13,"frame_align":"leading","line_height":18,"max_width":"fill","padding_horizontal":16,"tracking":-0.05},"type":"text"}],"props":{"align":"leading","axis":"v","spacing":8},"style":{"max_width":"fill"},"type":"stack"},{"props":{"disabled":"derived.saving"},"type":"vault_secret_value_input"}],"props":{"align":"leading","axis":"v","spacing":12},"style":{"max_width":"fill"},"type":"stack"},{"children":[{"children":[{"props":{"busy":"derived.saving"},"type":"vault_card_save_button"}],"on":{"tap":[{"action":"secure_run","args":{"host":"${local.host.trim}","label":"${local.label.trim}","place":"field","place_name":"","value":"${local.value}"},"busy_local":"save_busy","error_local":"save_error","on_failure":[{"action":"set_local","name":"notice_text","value":{"$t":{"en":"local.save_error == 'invalid_input' ? 'Check what you entered. Write the address in lower case, like example.com.' : local.save_error == 'too_large' ? 'That value is too long to save.' : (local.save_error == 'limit_items' || local.save_error == 'limit_hosts') ? 'Your vault can’t hold any more secrets.' : local.save_error == 'delegation_off' ? 'Access is turned off. Turn it back on to continue.' : (local.save_error == 'grant_required' || local.save_error == 'node_unverified') ? 'Couldn’t reach Pickle’s secure servers. Try again.' : (local.save_error == 'transport' || local.save_error == 'timeout' || local.save_error == 'program_unavailable' || local.save_error == 'program_timeout') ? 'Couldn’t reach Pickle. Try again.' : 'Something went wrong. Try again.'","ja":"local.save_error == 'invalid_input' ? '入力した内容を確認してください。アドレスは example.com のように小文字で入力します。' : local.save_error == 'too_large' ? '値が長すぎて保存できません。' : (local.save_error == 'limit_items' || local.save_error == 'limit_hosts') ? '保管庫にこれ以上秘密情報を登録できません。' : local.save_error == 'delegation_off' ? 'アクセスがオフになっています。オンに戻して続けてください。' : (local.save_error == 'grant_required' || local.save_error == 'node_unverified') ? 'Pickleのセキュアサーバーに接続できませんでした。もう一度お試しください。' : (local.save_error == 'transport' || local.save_error == 'timeout' || local.save_error == 'program_unavailable' || local.save_error == 'program_timeout') ? 'Pickleに接続できませんでした。もう一度お試しください。' : '問題が発生しました。もう一度お試しください。'","ko":"local.save_error == 'invalid_input' ? '입력한 내용을 확인해 주세요. 주소는 coupang.com처럼 소문자로 적어요.' : local.save_error == 'too_large' ? '값이 너무 길어서 저장할 수 없어요.' : (local.save_error == 'limit_items' || local.save_error == 'limit_hosts') ? '금고에 비밀 정보를 더 둘 수 없어요.' : local.save_error == 'delegation_off' ? '접근이 꺼져 있어요. 계속하려면 다시 켜 주세요.' : (local.save_error == 'grant_required' || local.save_error == 'node_unverified') ? '피클 보안 서버에 연결하지 못했어요. 다시 시도해 주세요.' : (local.save_error == 'transport' || local.save_error == 'timeout' || local.save_error == 'program_unavailable' || local.save_error == 'program_timeout') ? '피클에 연결하지 못했어요. 다시 시도해 주세요.' : '문제가 생겼어요. 다시 시도해 주세요.'","tr":"local.save_error == 'invalid_input' ? 'Girdiklerini kontrol et. Adresi example.com gibi küçük harfle yaz.' : local.save_error == 'too_large' ? 'Bu değer kaydedilemeyecek kadar uzun.' : (local.save_error == 'limit_items' || local.save_error == 'limit_hosts') ? 'Kasana daha fazla gizli bilgi eklenemez.' : local.save_error == 'delegation_off' ? 'Erişim kapalı. Devam etmek için tekrar aç.' : (local.save_error == 'grant_required' || local.save_error == 'node_unverified') ? 'Güvenli Pickle sunucularına ulaşılamadı. Tekrar dene.' : (local.save_error == 'transport' || local.save_error == 'timeout' || local.save_error == 'program_unavailable' || local.save_error == 'program_timeout') ? 'Pickle ile bağlantı kurulamadı. Tekrar dene.' : 'Bir sorun oluştu. Tekrar dene.'","zh-Hant":"local.save_error == 'invalid_input' ? '請檢查你輸入的內容。地址請以小寫輸入，例如example.com。' : local.save_error == 'too_large' ? '這個值太長，無法儲存。' : (local.save_error == 'limit_items' || local.save_error == 'limit_hosts') ? '你的保險箱無法再加入更多機密資料。' : local.save_error == 'delegation_off' ? '存取權限已關閉，請重新開啟以繼續。' : (local.save_error == 'grant_required' || local.save_error == 'node_unverified') ? '未能連接Pickle的安全伺服器，請再試一次。' : (local.save_error == 'transport' || local.save_error == 'timeout' || local.save_error == 'program_unavailable' || local.save_error == 'program_timeout') ? '未能連接Pickle，請再試一次。' : '發生錯誤，請再試一次。'"}},"when":"local.save_error != 'too_early' && local.save_error != 'screen_closed'"},{"action":"set_local","name":"notice_visible","value":"true","when":"local.save_error != 'too_early' && local.save_error != 'screen_closed'"}],"procedure":"save","when":"derived.can_save"}]},"props":{"accessibility_label":{"$t":{"en":"Save","ja":"保存","ko":"저장","tr":"Kaydet","zh-Hant":"儲存"}},"disabled":"!derived.can_save","haptic":"light_impact"},"style":{"max_width":"fill"},"type":"button"},{"type":"encryption_footnote"}],"props":{"align":"leading","axis":"v","spacing":16},"style":{"max_width":"fill"},"type":"stack"}],"props":{"align":"leading","axis":"v","spacing":24},"style":{"max_width":"fill","padding_bottom":48,"padding_horizontal":"device.platform == 'android' ? 16 : 20","padding_top":"device.platform == 'android' ? 8 : 16"},"type":"stack"}],"props":{"axis":"v","indicators":true},"type":"scroll"},{"children":[{"props":{"text":"${local.notice_text}"},"type":"notice_pill","visible":"local.notice_visible"}],"props":{"align":"center","axis":"v"},"style":{"hit_disabled":true,"max_width":"fill","padding_bottom":"keyboard.inset > 0 ? 12 : 18","padding_horizontal":"device.platform == 'android' ? 16 : 20"},"type":"stack"}],"props":{"align":"bottom","axis":"z"},"style":{"max_height":"fill","max_width":"fill"},"type":"stack"}],"props":{"footer_scrim":{"type":"marker_layer"},"header":{"props":{"title":{"props":{"content":{"$t":{"en":"Add secret","ja":"秘密情報を追加","ko":"비밀 정보 추가","tr":"Gizli bilgi ekle","zh-Hant":"新增機密資料"}},"line_limit":1},"style":{"color":"#000000@0.7/#FFFFFF@0.9","font_size":18,"font_weight":510,"tracking":0.08},"type":"text"},"trailing":[{"props":{"accessibility_label":{"$t":{"en":"Encrypted","ja":"暗号化済み","ko":"암호화됨","tr":"Şifrelenmiş","zh-Hant":"已加密"}},"asset":"vault-shield","tint":"@textPrimary"},"style":{"height":22,"width":22},"type":"image"}]},"type":"presentation_header_bar"}},"style":{"background":"@surfaceScreen","edge_to_edge":["top"]},"type":"screen"}},"vault_secret_line":{"props":{"detail":{"default":"","type":"string"},"divider":{"default":true,"type":"bool"},"text":{"type":"string"},"trailing":{"default":[],"type":"node_list"}},"tree":{"children":[{"children":[{"children":[{"props":{"content":"props.text"},"style":{"color":"@textPrimary","fixed_size":"vertical","font_size":16,"frame_align":"leading","line_height":20,"max_width":"fill","tracking":-0.01},"type":"text"},{"props":{"content":"props.detail"},"style":{"color":"@textTertiary","fixed_size":"vertical","font_size":13,"frame_align":"leading","line_height":16,"max_width":"fill","tracking":-0.18},"type":"text","visible":"props.detail != ''"}],"props":{"align":"leading","axis":"v","spacing":2},"style":{"frame_align":"leading","max_width":"fill"},"type":"stack"},{"children":[{"type":"props.trailing"}],"props":{"align":"center","axis":"h","spacing":14},"type":"stack"}],"props":{"align":"center","axis":"h","spacing":12},"style":{"max_width":"fill","padding_leading":"device.platform == 'android' ? 16 : 20","padding_trailing":16,"padding_vertical":14},"type":"stack"},{"props":{"fill":"@borderHairline","kind":"rect"},"style":{"height":1,"max_width":"fill","padding_horizontal":"device.platform == 'android' ? 16 : 20","translate_y":0.5},"type":"shape","visible":"props.divider"}],"props":{"align":"bottom","axis":"z"},"style":{"max_width":"fill"},"type":"stack"}},"vault_secret_reach":{"props":{},"tree":{"children":[{"props":{"content":{"$t":{"en":"${params.call == true ? (params.page == true ? 'Any website or phone call' : 'Any phone call') : 'Any website'}","ja":"${params.call == true ? (params.page == true ? 'すべてのウェブサイトと電話' : 'すべての電話') : 'すべてのウェブサイト'}","ko":"${params.call == true ? (params.page == true ? '모든 웹사이트와 전화' : '모든 전화') : '모든 웹사이트'}","tr":"${params.call == true ? (params.page == true ? 'Herhangi bir web sitesi veya telefon araması' : 'Herhangi bir telefon araması') : 'Herhangi bir web sitesi'}","zh-Hant":"${params.call == true ? (params.page == true ? '任何網站或電話' : '任何電話') : '任何網站'}"}}},"style":{"color":"@textPrimary","fixed_size":"vertical","font_size":15,"font_weight":"medium","frame_align":"leading","max_width":"fill","tracking":-0.15},"type":"text","visible":"params.any_site == true"},{"props":{"content":{"$t":{"en":"${site.kind == 'phone' ? 'Phone ' + site.text : site.text + (params.use == 'page' ? ' (the whole site)' : '')}","ja":"${site.kind == 'phone' ? '電話 ' + site.text : site.text + (params.use == 'page' ? ' のサイト全体' : '')}","ko":"${site.kind == 'phone' ? '전화 ' + site.text : site.text + (params.use == 'page' ? ' 사이트 전체' : '')}","tr":"${site.kind == 'phone' ? 'Telefon ' + site.text : site.text + (params.use == 'page' ? ' sitesinin tamamı' : '')}","zh-Hant":"${site.kind == 'phone' ? '電話 ' + site.text : site.text + (params.use == 'page' ? ' 整個網站' : '')}"}}},"repeat":{"id_field":"site","item_name":"site","source":"params.site_items"},"style":{"color":"@textPrimary","fixed_size":"vertical","font_size":15,"font_weight":"medium","frame_align":"leading","max_width":"fill","tracking":-0.15},"type":"text"},{"props":{"content":{"$t":{"en":"${place.kind == 'field' ? 'Typed into its pages' : place.kind == 'keypad' ? 'Pressed on the keypad during a call' : place.kind == 'header' ? 'Request header ' + place.name : place.kind == 'query' ? 'Request parameter ' + place.name : place.kind == 'form' ? 'Form field ' + place.name : place.kind == 'json' ? 'JSON field ' + place.name : place.kind == 'path' ? 'The path of a request' : place.kind == 'basic_user' ? 'The user name of a request' : place.kind == 'basic_password' ? 'The password of a request' : place.slot}","ja":"${place.kind == 'field' ? 'ページに入力' : place.kind == 'keypad' ? '通話中にキーパッドで代わりに入力します' : place.kind == 'header' ? 'リクエストヘッダー ' + place.name : place.kind == 'query' ? 'リクエストパラメータ ' + place.name : place.kind == 'form' ? 'フォーム項目 ' + place.name : place.kind == 'json' ? 'JSON項目 ' + place.name : place.kind == 'path' ? 'リクエストのパス' : place.kind == 'basic_user' ? 'リクエストのユーザー名' : place.kind == 'basic_password' ? 'リクエストのパスワード' : place.slot}","ko":"${place.kind == 'field' ? '웹 페이지에 입력' : place.kind == 'keypad' ? '통화 중에 키패드로 대신 눌러요' : place.kind == 'header' ? '요청 헤더 ' + place.name : place.kind == 'query' ? '요청 매개변수 ' + place.name : place.kind == 'form' ? '폼 필드 ' + place.name : place.kind == 'json' ? 'JSON 필드 ' + place.name : place.kind == 'path' ? '요청의 주소 경로' : place.kind == 'basic_user' ? '요청의 사용자 이름' : place.kind == 'basic_password' ? '요청의 비밀번호' : place.slot}","tr":"${place.kind == 'field' ? 'Sayfalarına yazılır' : place.kind == 'keypad' ? 'Arama sırasında tuş takımıyla girilir' : place.kind == 'header' ? 'İstek başlığı ' + place.name : place.kind == 'query' ? 'İstek parametresi ' + place.name : place.kind == 'form' ? 'Form alanı ' + place.name : place.kind == 'json' ? 'JSON alanı ' + place.name : place.kind == 'path' ? 'Bir isteğin yolu' : place.kind == 'basic_user' ? 'Bir isteğin kullanıcı adı' : place.kind == 'basic_password' ? 'Bir isteğin şifresi' : place.slot}","zh-Hant":"${place.kind == 'field' ? '在網頁中輸入' : place.kind == 'keypad' ? '通話中以按鍵代為輸入' : place.kind == 'header' ? '請求標頭：' + place.name : place.kind == 'query' ? '請求參數：' + place.name : place.kind == 'form' ? '表單欄位：' + place.name : place.kind == 'json' ? 'JSON欄位：' + place.name : place.kind == 'path' ? '請求的路徑' : place.kind == 'basic_user' ? '請求的用戶名稱' : place.kind == 'basic_password' ? '請求的密碼' : place.slot}"}}},"repeat":{"id_field":"slot","item_name":"place","source":"params.places"},"style":{"color":"@textSecondary","fixed_size":"vertical","font_size":13,"frame_align":"leading","max_width":"fill","tracking":-0.13},"type":"text"}],"props":{"align":"leading","axis":"v","spacing":4},"style":{"max_width":"fill"},"type":"stack"}},"vault_secret_value_input":{"props":{"disabled":{"default":false,"type":"bool"}},"tree":{"children":[{"children":[{"props":{"autocorrect":false,"capitalize":false,"disabled":"props.disabled","focus_local":"value_focus_secure","placeholder":{"$t":{"en":"Value","ja":"値","ko":"값","tr":"Değer","zh-Hant":"值"}},"placeholder_color":"#000000@0.4/#FFFFFF@0.6","placeholder_font_size":15,"secure":true,"secure_visible":"local.show_value ?? false","value_local":"value"},"style":{"color":"@textPrimary","font_size":"device.platform == 'android' ? 15 : 16","height":20,"max_width":"fill","padding_leading":12,"padding_vertical":12},"type":"text_input"}],"props":{"align":"top_leading","axis":"z"},"style":{"height":44,"max_width":"fill"},"type":"stack"},{"children":[{"children":[{"props":{"asset":"chrome-icon-eye-slashed","fit":"fit","tint":"#000000@0.3/#FFFFFF@0.5"},"style":{"height":18,"padding":3,"width":18},"type":"image","visible":"device.platform != 'android' && !(local.show_value ?? false)"},{"props":{"asset":"android-icon-eye-slashed","fit":"fit","tint":"#000000@0.3/#FFFFFF@0.5"},"style":{"height":18,"padding":3,"width":18},"type":"image","visible":"device.platform == 'android' && !(local.show_value ?? false)"},{"props":{"asset":"chrome-icon-eye","fit":"fit","tint":"#000000@0.3/#FFFFFF@0.5"},"style":{"height":18,"padding":3,"width":18},"type":"image","visible":"local.show_value ?? false"}],"props":{"align":"center","axis":"z"},"type":"stack"}],"on":{"tap":[{"action":"set_local","name":"show_value","value":"!(local.show_value ?? false)"}]},"props":{"accessibility_label":{"$t":{"en":"Show or hide the value","ja":"値を表示または非表示","ko":"값 보기 또는 가리기","tr":"Değeri göster veya gizle","zh-Hant":"顯示或隱藏值"}}},"type":"button"}],"props":{"align":"center","axis":"h","spacing":2},"style":{"background":"@surfaceControl","corner_radius":"device.platform == 'android' ? 12 : 16","height":44,"max_width":"fill","padding_trailing":12},"type":"stack"}}},"images":{"activity-icon-lock-key":{"data":"iVBORw0KGgoAAAANSUhEUgAAADkAAAA5CAYAAACMGIOFAAAABmJLR0QA/wD/AP+gvaeTAAAD5klEQVRoge2aW4hNURjHf2cGQ4ZyjfFiXIpCUkSIKZlcXxiRS/LkxTyRQYpyCVEeldSExDyQu0koUyaX5JIpMRgZoZkRM4w5M8bDWsfZZ5199tlr77X3OcP862v22vv7/vv7z9lnrfV9+0A3/g1EQrrPFGAmMBwYBDQAH4Eq4HFIOQSCvsAOoA7odLA6YLv071JYiviknMSpVg8syUSyXrAN6CC1mBaHax1AWfgp66GU5MQbgb3AVKCP9Osjx/uAJpuYTaFmrYEiIEpisqeAAWniBgKnlbgoMCewTD0iB3hGYqIHNOIjwEEl/onkzRqsJjHBi+gvTznAZYVnlcEcfeMa8cTagNEeeQqBXxauK0ayM4B8oJV4Yud98l2wcP3EwPpp4pkfB+RZxld98lnje0t+XzAhskAZv/LJ9zoNvzZMiFSXiK8++RqV8UCffEZEqrNop08+Nd53EZFV61BQ6Bb5v2MIotq4B3xDr6TSte9ANaLmHByGOIA1iBkwSGGprBGxhQwUpcDvDAmM2W8CLMVmklxKZcragRlBiKzKAnFWqzItcGwWiLKzsW6Sd7uEzHLpFzamu3Hq4ZJsmI9ETOElokK5C7yT5z64CXQrMi+9S2CoAXYDFYiZVRtuRWYKZ4ENwA857gXMRXQe+gOfgQfAcxM320X4k8pR4hVIX0RjrCGF7wugpKuJvEX8KRsH1LqMK0d0E7JeZCswQt63EDG56MSfQalBw65C3iDajm8dfMqJz5rH0G9/rATW6yYGZj7JPUCu5MtFvDqw85skfYoduNqA/cBi+bdNuf4e6Bm2yEcktzEi8rzVr4n403XCgW+rwlVm41MUuxjW41otb2xFpzxvxUPia+FsBz617WnXhP67SwtL5KgU59VOe7Pl2GmXNUEZT7TxGR47CEtkMbBAObcQmK+cy7UcRx34jki+fpLnsI1Pa+wgrB1PBLiEmN6fIiaXVSR+T9uBk5bxK8Q7TDsMI32nvlY3yV0Euza2k9jWWEbyjKlrY7JJZBACPb2PCUpkFFhhuc9y/LdYWkiemDImMgiBKmdGRarJlBgQWA/M8yoQYGeWCuwA7gNbMPCydmMWCKxGbCpiVkDiuuob0wyJXOdRYCdw26QgO+TgvnBNZRUWPi+P6PUA9f3FWs2kVFskecaT+EMKJ6sEziF2SoF0zO1w0mVydhZrBG/WiJlsImndDfoGRLXuBbENd77HeM/QFRlFzLRFwA3E9isotOCyeZwOXquQO9LygZHAUNL/wz654K0EDsnjGuCLp+wU+C21mtFv7P50uPYauOk9HXtkooN+HPHJq9/NNuyL3250Q+IP2BGfgW6gA1kAAAAASUVORK5CYII=","ext":"png","scale":3},"activity-icon-plug":{"data":"iVBORw0KGgoAAAANSUhEUgAAAD8AAAA/CAYAAABXXxDfAAAABmJLR0QA/wD/AP+gvaeTAAACoklEQVRoge2ay2oUQRRAT49KRBAzblz4QBBX6sIXcenGjSaCRiV/4C/oTyjoQgR172MTkOg6RHwQ0UV2LtQPCApCIAPJuLhp0pN0d1VX962antSBSxbdlbrn1nRNddVAJBKJRCIjza7QCRSwB7gFXAN2A7/DpuOPLvAR6GfiQdCMPNEFFhkUT+NMwLzUKRPvAzPhUtPFJN7akd8HnAOOFFy3EX+sn2bzXAeWEYF14Ckye6fYiD8DOv5SboabQI/tMq+Rr7Jx4EvO9Ww8p4Xi0+SLZwswkiNuEreJkRxxm9ixI95K8SlaKN5EZxPAK2QGr8N+6udzCri98Vedg8gbV50Rz8ZLBtcBtnSAR8haIl1TqL8MvaA5cdcCdJBHJu9/Xa7hVspFNisdqgBl4n3gXm3LAmZLOvVRAJN4H7jTkOsAh4A1SwmNAtiIf6L+JJzL3YbkXApgI76IvDSp8F5J1FSA4OJ7gVXP8mkBgoqD7Kj4FreJyuIuK6rjDm20+QpcAf5UaeQif8ChjSZO4uAmnzi00cJZHNzkV1w6UuIn8M9nhxOEn9zyvga90MXP6q5KPFE13sJnJQnXWKf4XKAQ182Dt47ttEiAw746O0v40c7GMnIy5IUE+K4sZBs9YFJXdzszDSTehPi0tmgeCfChYrIjIZ5yPiepHSE+BswRxaO4dqwgv84KRijxX8AFfb1ibMTnkElwwXCfbawiJy+qW1MmbMXHNu5PkD3zb4Y2RbGGnP+dUDczUFV8K5eAh8AS5Sc8PWAeuA8c01EZxLQrkyAnM1Ml97wDbiAfURPjwEngKLIW7wN/kWf6B1KAoWES9xEfekyvtKdLrlUZ8VZSNPKtHnFbEuANg+KzjIi4zTZ0AlxFHoElNmf+SCQSiUQiw81/LRS3Z9EZOQQAAAAASUVORK5CYII=","ext":"png","scale":3},"connection-icon-github":{"data":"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","ext":"png","scale":3},"connection-icon-google-workspace-mail":{"data":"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","ext":"png","scale":3},"connection-icon-granola":{"data":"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","ext":"png","scale":3},"connection-icon-link":{"data":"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","ext":"png","scale":3},"connection-icon-mercury":{"data":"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","ext":"png","scale":3},"connection-icon-microsoft":{"data":"iVBORw0KGgoAAAANSUhEUgAAAQAAAAEACAIAAADTED8xAAAFSUlEQVR42u3aO49kRxnH4f97+kz3TM9qV5ZYs8aSEeKSYpkUkfMlnDuEmJSIjJQM8TEIIQWJEBCWjGTktdFqvZ5bX04RmcBMT0tAcLb6ecKJurrr99a5TG02m8CpGnwFCAAEAAIAAYAAQAAgABAACAAEAAIAAYAAQAAgABAACAAEAAIAAYAAQAAgABAACAAEAAIAAYAAQAAgABAACAAEAAIAAYAAQAAgABAACAAEAAIAAcAx4/ySPIEmp+neP1f1v/bWJgE8+AXd3qR1vQUqdbZM1VcXnrbd3XS+9MrZsBLAwdnfbm/ufv7T9vzDWq4zs1Hxf/n9225TT56ufvbLevQk+92XGbShxuvt57/+60+u958tatla627pw65dPx6/+f53f7FcXMznHJjZCdDSnn+Yv/22rZOpxxuu27Rn7+W+/d3SPt/95Yvd7xf19Za77o69i137R/LjuaU9u0ugWq7bOll/L9O2uxNgzOLTOn+c1H1bJGM9GodvjXncsu8ugDHJWGs3wUcPgSlTMm0zbboLoGV61ab94fNv39qm1a6/AJK03LT5XdZ6DEq8BwABgABAACAAEAAIAAQAAgABgABAACAAEAAIAAQAAgABgABAACAAEAAIAAQAAgABgABAACAAEAAIAAQAAgABgABAACAAEAAIAAQAAgABgABAACAAEAAIAAQAAgABgAAQAAgABAACAAGAAEAAIAAQAAgABAACAAGAAEAAIAAQALw+xtl9oqoMSY2p1t20GVPrqsXBpWeoOksW1d0+qywqq6oSwBFtt8ltsvg006vudsE6d6/a9jq5p+2W7Nvtvn2UvNOy7W3ptdy3T/ZtI4Ajg6KePG3P3qvzx23ad7cJFm17XW+8nfsGYaXWi7dafrio82Tq7wTYDd9YL742tyOgNps5Rdlau7lKa0l/VwFfDvqqurj8zwZa2t3+urWWflXVarGuOf24MwsgybDo/87rwOE2VP9rn9reJdCD9rv+AzhwLzi1E1j7zM728XXZHKfhlNfuPQA4AVpOec43p9ypBzCewFXA/tA+r7H/xbsJfnj8v7zr+kFgUsnl2b2vRFu2L9P36qsyXs7qEJhRAEPlZts++N3NH2/bG0Ptu/v1F8nV1N5Z1m9+dPFkVbv2743QUmM2L+sP72f3Ueoy6XH17UXO3m0/+FXGi7RJAPd7vsmfN8nQ6SCckoNDvmX392z/1PE7wNTbboKPWA3JkKdDrrtL4Lzyz+RyqIf+WaiS4Vnm9z8z//PFz3mmj1NLARx9U5i03LZcdTkCj1zcTEnSNslNd2sf5vmYy3sA4kUYCAAEAAIAAYAAQAAgABAACAAEAAIAAYAAQAAgABAACAAEAAIAAYAAQAAgABAACAAEAAIAAYAAQAAgABAACAAEAAIAAYAAQAAgABAACAAEAAIAAYAAQAAgABAACAAEgABAACAAEAAIAAQAAgABgABAACAAEAAIAAQAAgABgADg9THO7QMtKqmsK2m9fdfnlauWxYOrT5I6T+tuMNUqbY4Dd3YBfDElUz5JhwG8qmTKi+nwwqYXacn0cYeTtiVT0q4EcMR3Vknq0ZB9dwEMlbspby5TB4Zklt/P8FZq1WH9GdKucvbt2Z1Mm81mVh/obtffb/9Vy7Hq3iG533S/9ixWAjgyJrt38CKoTuCZRJtcAv1Xm+MUzGxzxGNQEAAIAAQAAgABgABAACAAEAAIAAQAAgABgABAACAAEAAIAAQAAgABgABAACAAEAAIAAQAAgABgABAACAAEAAIAAQAAgABgABAACAAEAAIAAQAAoDkX1AoPHK+QrVZAAAAAElFTkSuQmCC","ext":"png","scale":3},"connection-icon-naver-mail":{"data":"iVBORw0KGgoAAAANSUhEUgAAAQAAAAEACAIAAADTED8xAAA9fUlEQVR42u29d7xkd3UneM7vd++t9PqFDq9zlNSt0K0sFAgyrDGDRJgZMwabtCbMDjI2M3jHjGdmd2fWM+x4nBYWgTEII2zAgLFlJJCEbCEhlKWWOqtzfP26Xw4V772/39k/btWtm6vq9XtV9Z5+R/r0p7q66tYNJ4fvQSICRYper8TULVCkBECRIiUAihQpAVCkSAmAIkVKABQpUgKgSJESAEWKlAAoUqQEQJEiJQCKFCkBUKRICYAiRUoAFClSAqBIkRIARYqUAChSpARAkSIlAIoUKQFQpEgJgCJFSgAUKVICoEiREgBFipQAKFKkBECRIiUAihQpAVCkSAmAIkVKABQpUgKgSJESAEWKlAAoUrSQpKlb0GZKXsmDiOoWtZNQrUhqA7sjtnyfHUkgIiUSSgCWprJvVRgUKQF4ffG9EgMlAEuN772fIQBw/ooA4OPuhryuhEEJwCLjfh/rE3HGfDxPIEmCkgElAEuG9Z34NfCvkkhjHBAK5eLQ9Oh0aRaI+nO96/pW5VJZILCljYhYNQqYHAQrGVAC0NWKP6D1AYhzbao4+8zxV35y7Nkj+ZFRuyyJ1ujZbbmVb99609t23Nqf7RVCEAADRwoa8LqSASUAXcT64TeddyRJjWmAuPfsa1/f/eBDo4fXo6EJSVIgIDAmODtP5jtXbv/kTe+5buOVRGRLwWrM7eXySI5XYqAEoFvcnsBr509N06YKMw/uf/LLh35Kpoml0pnZkXGrVCEbAAzkq4zspmWrIZOxNe13d979rl135tJZ27axaRlQYqAEoIt0v0fxcwLYd+7I13c/+NjokVU2nJ44d7Y0xZFxZAjoZIJskpLkpszAlhUbLnK6e/XVn7z5vVeu3SalFFIwxtxwIlkSlAwoAWg33wciXVfxE5Gu6TOl/IP7n/jigUfQtuz8zO7Jc0AyhVyC73AIyAAqJBjjNw5spFwurWd+Z+dd77zmTT3pnGVbiOgwd4DFlUekBKBjAhCp9QFASskZQ2SHho/f9/KDD48cWmnDqfGzZ0tTKaYRIEH0PXcMgintrdnlG5avv8Dlu1df84mb3nPl2m1E0paCMx7J4koMlAB0hc/jKv58pfjYwWf+ZO+PLKsiC/lXJs9KKVLIBTS+2xywTEJj/IaBTZTLpfX07+x85zuvebNjCgABIcIaKHdICUC7ud/b6EZEkkhjDJEdvXjqL3c/9MDwvkGBZ8fPnSxOGEyDeMXflCkYvPqTt/zzK9duFUJKkoyxSEZXpkAJwII3crp/9YoBEelcz5vFxw4986V9P5mpFFixuGfyTEXY6eYUf5wp0Bm/fmAT5HK5VPZ3dt399qvu6EllnajAy9yR+SIlAEoAFjzLSUQMGWPsyMVT39z90APD+1YJOD85fDw/ZjANASXQJcwrIQGZ0r4st3Ld8nUjnP7F2l2/eeO7t6/eLEkKKZExDDG694X3nJUkKAGYY7DrducHLEDV4y8XHzv0zJf2VxX/3skz5UtQ/DGmwE5x/brlm2QmuyLT++lr737r9ltzRsYS9QSRy+Kqe0IJwEJlexymd6VC49qRiyf/8uV5VvwJpuCKZYNr+tdMaPC+9Td86Ia7Llu1UUopSTYvBkoGlADMJdVTz3ISAZHOtaJV+dnh57+458Hx8iyvKn4rjZqAhbqljinI8dTO5RvtTGYw03fPrrveuuMNuVpUEAiIlSlQAjCfOX5H/TuK/9TY0Ldefujb515aI9jw5IWj+ZGFUPyRpkACWSSu6Fm1un/1lIb/cv0NH7nhrstWbRRSSCI3QeTagbiWUiUDSgCim5bjuF8SGVwr2+ZTR1++d8+DZwrj6VJlz8TpojAXVPGHkqTAAMtk93DjmuWbRCazKtN3z7V3vW37rVkjbQk7smysPCIlAC1ne7zFXYbIuXZ6/Px3X3nk/jPPrxI4OnXxtdmLOnK28Io/yRTkVq0ZWDPK6SObbv2NG9+5ecU6W9gUZQqUO6QEYI5uj15T/F/e8+CpwkSmUjk4fmbaKqeZFujqaTNxwLK0e/TUrhWby6nU5tzyT133rju335LiuikshqyZQsHrWQxedwLQeo4fOeOnJ85/95VHv3X6+ZUSxqZGD81e0JExYO1X/BGmAFESWSSuWrZmZf/gBSbv2fbmX7v+HesGBqumAJk7W6PEQAkAxZV7wyVeXdMtYf386Mtf3/OToeJEqmyemxiq2BWnydkz3F7zzd13vFwU+GvsmTX3MfeT/s8joC3tlJbetGLDrMEv7xn83254922XXccZt4Wd0Dz3Oq8cqxggmOD3CsCZieFvvPijzx97GATCxCGYOgEI1f9d/vO3NQffR8+LwIfDsW3gK5H/FBa8wMcIoH8HDFwOXPyXHe/98I13b1y+JlwlaMYaKAFYTKwshPBmdbwTJAnXGJcFQsSSVXn1zKF8MZ/SDKtUklK2j1GidHzzRoOIGGd6OlO2zWWZnhu3XJ3ihtOKF9b9CXP33hSq98YiIudcCUC3kJTSNM15vxAENDSdMUZEgFhX4ej5M1JhRyrvZl5ji3Yj8l/dN4kQUZI0LXPenzFjzDCMJWA6Fr0AEFGlUpFSen2YeTx4vYeZ/E4ONXJg4gQj4CBBzKHCH4MY/weTzII7PDC/GHWIqGmaYRig0KE7rv6FEEKINkkyxahkin+RwLvU3E9QE6cU8w4tTJ7KKTJomuadTFAC0BkBsG0bFLX9ti8cCiqoBRmteSmqnalDMqAEYMlCMSsCtSJJkSIlAIoUKQFQpEgJgPL+FS29PISmWF+RsgCLu50zcnK3YfNzANzB2wIdNxYT6JRu5nwCc/QJQwiRcEMQBcU1h6VMFKJmTjXubMPvB9pplQVot+IP86jb4hbZ7tawNRr8XXQJxw/jpiRP24Q/HAk1Fz7zOOZraTtTM+eToFDCcGCBUw1DWCsLMM/c797cZJWT/BSb+aHk9UQNFX/zTnOCXm+euePG3pvBiQicT6vsG5bMRWQK2GJs3A+rqyafWfdopnk/E/c+eI8clrRI1gyczBwkOdJQLAoxYIslwxBW/AmO+HxFz01+vuHUeeQK+O5JyMztZJoRm+6XAbZYkmtxmqYb1HNL57ZkUliBLMIiTZJqixekbeFEQqVZ56CkAjct0j50YXDMFtEmomBeD6qoDYoROxKNICBH5uCFLV7FwRZXotPr/XNkzuSugvhrv7lDAEFitDiFiBzRbY1O9ou60B1i3VxOD1dtXNK5Zgn7b3f/9MUTe1O6oZyW9lsOQPyrF3/8D3seL9uWzrW4IlqXiwFbXEunnTd1TT85du6PH//WB37+Bcu0sJXtQ4rmcTY0X8r/6tP3/dHj9x8fO6trGgIGpmSaKYG/3oPg5kNeF6LwZ4df+P92PzBemoVCXlQqoDygTlgASXJienx9ofTwmd3Pjx2757q737r9DTkjYwk7UFCPi4OTS41LXwAirz+yoCikZIi6pp8eP//d3Y/cf+rZlQKt2SkYfppk84hqC+kNoPcSANH5s44MIUm2dJ4sumTrhK1VOI/O2j0EICmHLr44ALfqUv7ec9/+taHXfvOW9zjovFJWN/mFxaCrZEDrrOJP3j/nKn6jpvi//OqDJwtjA+Xy/omz/ZIDg25Q/6a0hRQJ4A2ImNZSjh+ATYiTIFm2K8m5G41xDXnHAwFg6fP5iVOliWuWb3jo7O69E2c+df273nzFTSnNsD1A7YE8XkAGOpgh1brQ7fHsYpEMUHMU/yuPfOv08ytsUZke3jM7YoCxQjO6wfO3pP2nB7/z5NSBAZaxQYbhsxhgCeiTm/7ZXRvuqFqHxNsige4/9uNvX3hyNc/ZIMOQQgxwWlbe0nfNZ6/+dZ1rnbSABACkM56X5vOjR3YsWzVC9Jln7//I+dc+fNPd6wdWB0xBnAx00BRoXYVL7n0hSRpcrwjr8YPPfHnPQycLo33lwt6JEzOWlWEpSQyIOqv+nWdm2dY/XnzpJes0sCyQjNGT8okDux8x/vCNq6+tCNNd+B6p/sui8uDICy/nDwLvAxJRH2Igi5VK4be3v09nGkCSULVFCggBM0w/nB8eLo/tXHHF35x67tWxk79143tvu+x6jWuWsBiyhpCMHZEBrRvAmQMkSSKgoRnnp0a+s/vhr518epUQ5amze/LndUylmC4IoAtyCOT8J2mAp0HkBlm6HGnZAHqQDQv+74988wc9v782u8Im4WUIvz4lktTP0sB6VrNMKUqi0ogjgMtZlojcL3XWkyYiAZBiRklaz4zuviq38awUH3/qL37r/Fv+1fW/sq5/0Ba2c7sCK5s6HhJo3VNzcfet61yzpXjy8AtfefWhQ7PDK0r5VyZeKwozzdKSmASJ6PH9qc6KCS54ZKHe20sch6QbUFfBGJ1ASmmTBJAlogJEWgCYJbmB5/bNHvzrkw//2yt/HdF3tvUfJZKSpBSCBIAsg8xHHZCIAUgbhJRSSiIEFnX+kVMQCW82/LzvA/5LcEyQJEJkaUwfyp/qKw9fvfzqPz/6s2cvHr7nhvfevu06p3ST/HPtlwHWJVVex+cBAEPTL86MffXp7/+bp+87OzVkjp9+duQlUwiDGQKcvAcG2J2oAQBgpLVt2L/ucnxkMtvhfiIppaRo/E7fXT5P1np99X879/0nh1/WkEuPavcfn6RsxrohETgLUiFqWKfJWxG5/7jxcAIGA5O67wokgFIsVRDWsyNP4dTxs9PnPvHU17781PfOT4/omt7M/EA7SwRaZ6Ne7xIujWtCimeOv/Tnrzywe+riQKm4b+zArCgaPCur2gVdRzkAANsQSTxOLwb+GnfrY8fEqAXwzWkgwJ7fOPaXz/Vu2LZsnUV2wBGqHs69K9TEXY06geQ2wbjrTcaRj8QepQicXgQCAQSAKbbsUOFwT/n0zoGb/vzY48+M7P30jb96+7abOOO2tBmybrADrFNRr/dNKaWu6SMz41995rv/+qk/Ozo+RGPnnh1+riBtg6UkyJrSQQBEQIqAyccm+72aVzaRjBJ6MC3k4gsk17J0pXzu6yd+VBQVBowixgnI9eyb40RKltuF74GloEqqQckLkAZmy9J+buwBmDp8ZnroE7/4f7/6zN+MzI7rXA+gi3aqVNz5VghJUuPawfNHP/vYH9975KHeGfPQuT0Hp48bPIsItSVcoYxPELac2tbe7BOMqtqmJpPmF8jeqK2698KPHht6niGjAMRsi5Ut6nAJP+wPYeCFBEnAdLb2tcLufRcfW16c/fKRB//3n/7J/qEjTvtQx8fqWWeTnlJKnevHRk5/5ok/Ozp5mo9MPzu0d1ZUdJ6yfYzlFlWx7gRFw+NDe9qGfVallcLRKIkcW/GR4984OHlSZ5oM5HlaZADq1GAD+owuuVaYEAhrp4Xk1ItJ6mygTPK50R/z6XOHp0787pNfODpyWmOaDA1Vtnm2mHWE+92GQc7YTKnwtVd/eLZ4Yfzc8P7J0zpPITIJEsNl0+pNR/+Tp84G8a3KXwUox3Qwp754/IczVpEBC3AANi9MnZ11proVrJ1APUhzLHbNcQUJAgB0tnLfzDMT4wdPFM9+c88DRbPEaoo/brp/oWWAtR/AxyvrjPEDF4780djTOJo/URjTtZRdTfUAVb1Kb7zr8f47YAPmR7kiwAjZG7UVfzP+jw+dfcppZZ3L0TyuXwc6K8kf+IaeBXr+iQAIkAAEWDpffry0n8+c/+LIz/cOH+GMdzAF1LEYwBEGp4z64sQhKM6MjE1omi5IeiMpjIu4Ao+gU0UxrNn+1m/6RbKX89WfOvHNV8YP66gt7nZuXxCEdTe1vuEJa++iIFPjvROzr+Urwy+MHrBs24uD1P4JVdYRfVkthQCYtnWgcg5mrLIUhBHajepM7zWy1a930gR4tnHN4flYQIgMpPX/HPubsfI0B1YfLGzdBer4YACGuR8hkB2i2opZAijIApRn9pfPVOyKo0Y6BSvEOqL7axIPEqmYJsiXkdfCA98NrTuSXpsb0pe0COepYJzERt732NRzPzzzuCQ3/08tMB51gxig/zlFyQVATV85VycRdSifLblNLdSxERnWSXwrImCA2QyYlkeH1KqTflbwhwWI6K0GYCcfPs391g+TvVpb83tnvv3c6H6dabIlBDugbjECGL4f6GmWcKo3gfKlBIuwJ1uLgJLgUxelACRD+nji4GqzC1ar+1Rndb9ux9gsUIdz4Yhz50MJVEYAyT939K+GCqMacqc81EIesmuMX8101+8HISDVt9F7gjUGQAApYDyg5+Jm6hdOKlin5mCo9gfTOBjOVDui7+lirekqrgW3K1wgan50JOr9aZLrec/+wsHvnH7UknZLm5u7ZrLcLQZ71H/tP/A8xZr+IgAAjXkyqdSpfC5rp/r3Igm7FV5maDC4yratYItBvdhSbRVw7yP5s6BdofoakQDSom43Axgmax1f/d+H/vapi684RoCoi4LcVnwg9AS/6GYvAs4qgmYLCX3bUONVT5ga178WyAiwTs5DApAkpmvbLttiCZMhEnpCXp/ur/3FbZjpDtuPzTlAEmgAUmWb4gZhZoAAcx848a2T+fM60ywQjW0LdpeMUGA9N/nqYt7TRdRtCVvWX8U03cvXARScpVAJbkYOpC0Gt24Y3LDFKudro1LeMm+9BdQXC9SC4BZzhwvj+CYyYgYYyOIvZbb89xV3V6yplcjDJ1sAuYalZfnc/ad/UrQrOdAAJDbVCNcVvh8ROSq/Xs+NkU6GacscWbVq1+qNW2V1SoYS9m4swTRoXdYRSIhCfiKdzWy781bQddt2xgWRMJTcoVpigSI60uLwmCI3oyTsbqEYijxgzRQ10FMcAAAliHduuP03s28asSdWoUYhbX6R7EG+4ktjjz1y8TmN6xA9DRmdWI67XogpwCdcbzN3owZIQTH9Uhhjp5CzlBB54LDtpren07liaZqkrCY14lujl9pAjLf5ERCnZ4dHC+MDm9bd8u53AWdWaYYzjr5GefSGWNXmYcA4RUiJGiUsDM1grCdiWGATmpLlycpqqY9svgtk7yhZ6dC3EGAcSIPcvzv/D0+VzwBmSyAblV+bXR4TO9PTzGNqJv2JbnHGW7L0xAbIORpWeZhY8aY3f7p/7abpysxM6aI3QqBOYIyyjjTMkLfoQ/LA5GsTs2Mrtm564/vet2bbVWZxQlgVzrjr8Qebzn33toU+4ku/s/WhHHeqtQlfHYAM4DaJbX0b7tvwQTLHB6IcIQmEyFLCvGDNcmTUQuyJ8wh82+zRYsd26r3rRADAONNsu2SWz67beOftb//cqk2X5Suzr84ekdKqiXLjVW6LuBkubsuV4z4AIpDYN3Xk7MTpzMr+a+9+x413va93+aCZHwWSVY8oUFl0bxm22w8OXVTTvZsIjHEB4i3rb/5M/93nrZE1qMkw4iyQBNSa4P6A+9fSAqVkwUg4Wv2LFKwC1vI/6ImJkDMNiMzi8d6+jTe85VNXv+Xu3MpVF/LDB2YOgyggMKAOhzJam3MmYVePgACZBnAgf/pCeeKy3k0rd2wb2LR+eP+hg3tegOJUKjNAwAjQm/uvPglynwF2xIP0lyMagYlzhoylkH1g8zt+uH/vOTm7DI3wHL1oiSGa64aYc8dl7MhoXfX4snVuOQeRIZBZHuPpnqtu/vCay3ekenKz5ZmTE2fPWxO9oANqTkCXfC4BFInFPRMcadEQ0NEtBurjdmF84uCmwvKNfRs33nLDiq2bz+07cPLAbkAjleohYLVuCPK3H9ZjwXZDIraSjkVknHFBYmPv6j/e/MEPnPijbGpl8RISum2oFjS4q7VkBUkCBCSsljCRV8wiUGXr9tvWX3NNz8DyklU6PnHsqDkKJHTUnYeOTaw8W+jHqi20vm8YXdUYgASQhhwBzlQmzoxO7cisWdu/fvudb1q1deupV/eOnD6hpXt1zRCCfCoBu74I7IH7ZIwBgSB527rr/o+ZX/2D8e+tN9YNkcUupRMJO3Tt5NZrqBoEI2qMW8K2rfzqdZu27NrVt26tBHl+Zui18nlTljloiFzUgfMgbjx/EbtADWP5YGu0t2cQiACc/vjDhXNDlYnLe9av3Lx219rBseOnjr28tzAxa6SzjDFfKqlzTiS1pBAYY4whoJCCE/7Lzf/LYzP7npPn+jEz3TDr371N0QSIIIFzJolKpVKur+fqW24avGwL17Wp0uTJwrkRewaQ6WA4EC4Yct2SnZwFlQetbYo/YNcSSn3OILzBjIIwX50+Nlgc3da7cfU1V/RvWDu8//jRvYfItFKp9CXel/kyry1NMDqVYw0127YHe5b//pb3v/fw53k6wwnkJfx6x2Dhaq0qjGG5XEZD337drnVXbksv68lX8ucmTp4yRwFAR00iSKJ6hb8mBC7GdRgurj3IKFoH5wGgUfMMR2Sgj1gzI+MHtxYHN/St23z7tSu2bTjz8oGh46elrl0KOvR8cX9LycoqWjIC51wIccPqK/9o5oP//uJ9G4z15+bkCFEtJGq/DFTbspgmLKssKhu3bt6wc3vv4ApLWOemzx4qnRdkaqg7Gs0JjqvpPETfkAdBJH56e66oHTFA5JL3Jm+xAHI8opOli2fKEztya1evWnPlO+4YPLm5sPsYDAPIzvREoq+/t1lpcZKE6DYyC3nXpjc/MbX3x/ahlXzZOAlsKQKnznaCExFB4UJm25U37Lp8xaZ1wHC0MHqyODQp8hw0HXVZTxXVW1cwyvtNgKNc3BagMfheIx3q3EQdNQHiYP70hfL4lp71A5dtWL1h3ZG1AnSmo1auYRR361A8eTQdIiJjjBNZUvSne35n26/++ODnLS51QLvpsIKAsGOjoMSAGahxXYc3v2fHNTtZxsiXZs4Uzg+ZE4Coo05Ast6ohQiE5GV6ChQRwgWHxY0MF/Zz4tR/k1wrgRigjvqEXdw9deTo2JFZKN3xxl96eP3ws/nXELlRzStTdwbCoQkfYIxpXBMgr15x2ZfWf3i6cnFVVHkYum78nRyf/pXi8aFr0nfecJ3N5enJk89OHRoyx3XUNODSbxoRyJ0I6DaIL63jKpNa0HlAtVTp2crEWXP66uya57Klhwo//m1tx13p67boq4jIAsHaZgqa7UlGL66so96czRGMM2nLX9l420enD91fema1tnyEbOxKZDgC0oAj4mlz5O9nXvpO5ehynRUL00eKQyVZ5qih4/NgVJTkeP7kGmrskokHrT1FgAb/hC1jcDiBwcH82cHy5Obc2i+lDj5kn/64seuX0let4n0WWbI9HtFcNxV4HCEuGWWNzMe2vvv+/ftHyUoDq7Q0Go/t83nGxOw/zu75ZnHPBVketO0zxQtD9iQic9x9qpcGIoSUCDDxoQQ8n/bEAKzjSzEwbuqxkUdEAAYzRkX5xZnjmelh05z+WOWZ/zz74M/LB00QBuqtg222IRVPYRnQOJcgL+vf8JebPizNsYHmHaGF537nBqZQN8l+Mr//cyM/+Fz+WWGX08XxZ2cOD9lTGmoMmPA05SLFZmsTrFfyMMCibIWI2zrheR8ukUedVCmCdsyc0KzpnenB/Vl4v/zpJyubP5C5ebuxjgFYJGBBVwjhHMMFN9nHGOOcC9u+c/3Nn5l+1xdmHl6rDw6TzZrMwuICsr6OmgDaXzrzvZnn7zVP7AS+pVLcXz6fFxUNNXdGtdoCQXGCST5smxg8pTguX9BuCK1j+2DcpZ+X9gBrgYEGQPtLwysqkzuya/4+deJRMfRx/aq70tet05YLkB7MucbrTyL3xMRC6RNxZACYqgFiBshABEAOGNkS69oByZiB7Ne3vONv9+4ZosIqNIoUXR5OAc4CcmS1ClKzLJJc+/Pl64A05AzZOXP84Znd95b2pUDeaMszxaFhe5oh15hWbWTDCJwOjKgVE7pLMqP8/6VTCW5SMBDmBgneQF1NkjmeP7W50pvJrvoDuedB8/gn0zfemb5qGcvYIKS/ASuyYh3JJZFeHNV6GSdFEaAyFlMWyxMDqEyKUmQDtcP9RMQ5t2xrw7LVf7LlQx84+l9HM4NxdbY8MIDKlCg1t3a12cq3y/oImGLGpMj/Yvbg1wov7JH5HYKNlUefr4wBQNXdr+PY1SWg+joUAdRnmfzWAZveHr24BSDAZ0FtOn8m3EmVctROW7Onp2evSq2azIiP05PvNw9/MHPzDcZWAzWLbPJXZ8PM3WwEj0AEGtPemLpSTlr9LCNqDQ3eBLiO/Lyd+uXl1xhcJwAGEUV+Z5Eo55qw7VvXXvvF0m/fN/RIP+rCHXzA+pZsjmxKFO/o36Fp1RWRDjXD3wmGzlEiBuom2c/lX/vr2ee+ZZ2/GfQN5fxLpQs22RrTAMJ7W6nekBGKT7BmorF6uwg9OVHqNPdDSyg0c16CHR45lVISEUMsmqX3v/Z//SNd6INUfv4CVgdPxSI7y/TL04NWZtkFxE/rl/+LzM1b9dXOP1264EkppZRCyopZMSsVZ2NXbVa4DnPHkCFjmXTa0A3H3Q8/Y+fmCCGEEM5Bi5ViDR+FQukjxhhLGamUkeI8+oAtt2wBacgB8Hhl+O+mX/h85bWrgWet8onShQm7yJEjonS7n11hrGLYY1xQRL6eB3SB1HuATVP57Xzdd6/5g6yeISDGmJsCQg9FTuEtYgsQLKa7WaB5vTQ3VVohubd4bo3ZsyUz+FV5+AH71D3G9b+c2bWG95tkS5BNikHcBkXnEaU0XWeakKI+L+7pfnO6oJExF/Yxzs117IBzx3LpHHn35dU6iJHVJIAxxLnzhHetHQOmM23Emnp05pV7C7svknmrhOHi+YPWFCLTmSZDFcbqfXP6oMOZz4iB54juf4pR/0vEBYrLArVtcqXWQ6FfsEsXZk9tNfq07KpPyWffbR75eOaWW1JXLGMZk6xmeigSPCLGmAQAkAyYs/HJvz4UEREYMsYYsuRQzzma89pZgOr0zXpjgVorhSsDeIng1gbTC6Ly+PTe+2aee0RO3Ez6YHnm+coIkHSKLZ5+Hg/f1ufzMMzTWHeB0LNBo4GH5sp/O/2iDswDzLkSPGcx0BAR2ElzWrdmr0mvOpHCfy4e/XTl8L/K3LTT2KQjN8meQ6rUq7YRkZxYFnjAz/Yyd3KLi3tANzKOy457jzYH5nC8NAM1G+jVwom/nn76a+bpnaBfZ5qvlc/mRZkzDZBLT16T6twM5I5pYx2lz/lI3NYSR1wofqe918+J3OW6WOcBktNt0BaQQ7eHgoAOlC4sr0zdkBl8gE5+xT7zeWPXOzPXb9JXEUibRKsn47KsF/XRa/e8AtDwWbqxbNy8hHvMwGFb7mhAjsBOmyMPTr/4n4p7NgLcJGCodO6ClUdkGtMptH4EqRowYhXXEv0JfQ8SFvoD4Fp8TJRU8vSuIk8oCMy7MHQgDerJSLQV5ttNlU6ROVE4s9HsvS6z4nO0+2/No7+VvvFt2Wv7WNYmu9Ueiibd1uafXDMpnbmpRgJigAYzxu2Zn83s/bOZZ/ZR+Sbik+XJl80JINIYd4ZUXPamqK3YAUBcT7o2rtabuMgW6/sBAgttWwKz6PaZ4E4tgYpLlZ61Zs/a+e3G8kqa/a+lJ37dPPyhzBtuSV+eQs0i0VJz9UI8mPk9puOBpJhRlJVnp/d9Y+bpv7OGr4PU1WZ5b3nEIktDDZznVZ1aiOL+EINjFC4GJSDJYxSwtadNfA6aZfHBogRt6wJkgZr0iADoSGUsZ03vSq16MTXyXfvBf1e+7Ddyt19mrEEAe6F7KNo4t6WjJoEOFE//YOrZPy0duBxT19l0pnx2UhQZcq2GUOIk6ZHA+aPu7fswi31NXGEGxcgskFOCdPUKNtUA5jqTS6oVIrL+0ilcWw21Msl9pfOrzez16VX30/Ef2WfuSV17d/bGddqATcIGyQAX7/Y6Dkxj+vnK+E+mX/ps/nmd5E1kXCiNHrOmAYCjRkQSqdrKQ1WmBk/TMrgBcDjFiVHzmRjtDCF6Z3i8fSWxDbWLciKsIcJmt7GIExiMyPLFwpmtRl8uPfC78sWHKkf+Tfa2N2au7GXZJlOl3XZdTkfDtCg8NfHSvdO/eFpM3gCZvDm7uzJOJDlywmqONbjalAJdCxgu9jr2AckddcT6LYrY70wugiVGdIZ2rAiwsFmgJmOAbmAsCcQBAdFJlV6VWnEhhe/PP/yx8oEP5W67NrXVQM0kC7pqMUeiSBuomSSen3ntr6Z+8S3z+A7M7LThcPlMUVYYcoaMfLEu+vp60OPh1wKCAFvXjQRgcPY/qW2VgmuvQvMUS6cXKA6cOYCp0SWrLpyTcFKlh8ojA9bMtamVj9C5b0z/4P82rn1X7qZtxhoi2dZxs7kNbSFHZCdKw9+b/MX/KOxdjux6aZwvj4zYeQTkNXc/cr2XU51H8i5j8wy0B79Dfo0QSIP6V7xVjwvgsaWU6O00kxhdlFkgD1oEdNnK27pHNC3NyeLQeq3nhvSK/5Ne/Y515LPpW96Wu3aQ91mt9FC0e1Cd6aPW9COTL/7hzLNnqHw9GJPlqVfNKQDiyIiq1XH062WP6xPV1kOJg55I0aFA4BDYwHiGXaAFbQFacAGIlNoujAESU6VsyM6fLxSuMAZ0g//rwuPvqRz8RO6Om9NX5FjKlFbg2cyLovKqveRnX/+kk+JEPS8rT03t+8rEE4/aw1djdrtlH6hctKTFkUNU2xr6+N3jymO0ecRGvT315ZA1zwrrX63mmaiBs7RUXCAvKFByq33706CtpEoZABytTGSsmZ2pFfth/D3TD9xTuvxDudt3pDYyf1dpw+BnzisGYwWVyO1o2FM48VfjT/5F+eAGlt0p9HOVC1OixJA5Pk/0+Bj5WdYdXfGCtDk1XgrggJH3cE5oS7WAAQNY0e7nEBNqns2I+mLFBYpb/trZNGhLgYFJcn/p4qCVvS418BXz2H3Wqf+Svv49uZvXaysECQESAVtqgmpGSCLR5APuPkN2pjzy4OTz/2n2OQC8FrKjpcn91iwQcFbFlPfUXELZGd+eY3Qc+9q6l2rLg5vc9Kfug9sxfDt7sB43u22sWF+s3IDL2zkXr7W5/hUxbbhI8ioa8lFRGikUt+i9Pan+3y+98P3yoX+bveOtuV29LBPZQ9FwtLLJsYpw5cTpaJiwZ5+c2vM/p544KKZ3YjZv5veZU0SCIYMqE1N4IJ38a00DYOdU5VZ/2jPxEXmDWgz6V7VKAsEcoFAWMTJcM9UARFxsRSUExFPWjG4Xthv9eV37aOHR95f3f7TnjpvTlxuoB8bNGi7tmkPvPgAYTK9I+4XpA1+fePzvKscvY8uuFPy4eaEkKgwZc7bLYKTfHpRR8uQiHdBSBArEteQJAigwi+9n6VDXkN/TQogbBEuOphZZENxKEYC63AWK8YiYBDpSGeu381cbA0/Qhe9N/eBzqWve13P75cYacAIDxPm9LLejgRAOF89+b/znf5rfnWPpndRzvjgxIQoIyJHX9/OSq3jR4+SHynlUX8BZa3xADIUK6DbsAEU2B1FQKuoi45OxFo3AEnGBwngKtabfxeECxYiBNiPNqdKFtVpul9H/h+X9X60c+YPsrb/Sc8NabcCStpi/VCkBcWQc9QvmxE8mnv/s9FNA5k7MTVZm91szQJIjI6x68FHYsxioVvkcI/S572F+w6h9UOgFu4q6TPQ0OoC3vNYKuy9KF6gZTBEppX9HGMAibLNBQA1x2C5cEKVtem/a0H67+MTbKgfuyb7p1uyVvdVxs0u6OOdXDGYUROnJqZe/MPFPz1sXtrNeYcNhc9iStjMgGe9ZNEDRCq+rIAq1Lrvz+L7mZnQDWvSp/vAPYdDMR+ECeSfClhoqRJfg+y3QiTsbHU+YUxm7cJUxcIym3jfzw0+Wd/xGz+0701sMYHMbN3MxGmyQL88c/sbYP327/NogZq+k7FBpdFZUnEoFBWfmG9/nYKjqaeKpRr/BOeRguIwhiKsI5U8Ofjuhd5VeHUSFEpbhtbMUsIDNcC3MA+Bi7zcGDVmF7EPlkZU8s8vo/5p5/GuTx/9b6uZ3Lbtlsz5IJG1oYdzM7Wg4Vbrw92O/+K+zTwPwq6FnrDLzml1AIAcVi5pAoKvl6sktXmFMEofq3XBxLlDIHUJvHFFviwN0GyXqX8QmFssmTAYvPhcorhcoAheIFrcMuCPgGuK4LI+VL2zUlvUZy/5z6blvVg7+h9wdv5y7vp/nbBINeygkEAdmMH3Mmn5s/KXPTDxWkYUdbFnRKh62LgoSDhQERd0yCg+oYxCEimIhFQl9fr4/YY+RDQ4YjjDqXI9BO9NQ57VtJ0BnXKAEwVgyRAAOBOJZa2bYLlyh95Fe+cTsT95b2vexnjfemr0yXU2VRjRXO6yXZkZBlH8xse/e0Z8+Zp7axHsNSp0pjZVEhTHGkVFtvrwxVDpG7HXH5O84Gio05lgdFAvttgtfh3f7BflLbH4hoo60vnV4TWo0SsriDIIbekQEdNSc6BWpq/S+x+HiP0x971OFqz7S++bt6Q0M0PIHBkTkwO/smz3xndGffTn/os5yO3DZxfL0lCgjAEe3rIuRCck4sAU3uYP+6UUMbjirtuvUErgUN+obw+2+sjGG/CXwAWklYYO22Q50Bhw3GB4sfhcoTgzy0jxUGVnNs5v0vq+Yh78yfuzzmTe8d9kb1uvVHgoA4Mg0pp8rjz449sx/mPwnIHkl65uyikftPBFxRAou5G71fmFzAbK79dEXyXpjYhfqp+byu3UGSsSrdsSD6mnWRiiO895l2C0zwQ4oYnjR+1L1iBBQAxwRpVFR3qwtS+nZ/1h8+tulfb/X85a3Lruul2UQccouPDH+7P8Ye/SQffFyPmAJ81hlzCbBwElxejM9mJh/CQS+iTPtccGC3//3GgKEcFk5qgRcswIuOEp9PRJ5MqbUrAu0RNChA3kuz0DMEicnMCCA09Z0RhSu0PtmeOmjM//wa6W9H+u9Ey3xFxcf/WFp/wrefzn2DpenCtJkgNxxF0LwgXHbWb1M70llUiKvRha/vAKGEBptqUNceZKjlJwsCk/BdE0XTAdigDp8JyG8PsiTKpVHK+PLefpKvff79tnvT34XLBvswhXQP14pnZBlp+Oo0eIlguRbF/TcMVpqgpCeFEZ5wND4IkZAoKOvzygwR+xISl1iqLn1ym3amN0xaESE1wv3B/hNQzYpK5OV0fVaLqPlUkYO9NxoYXJmxpRSMMbj+YMSNnSjf4QrqPARIH6ZgJO4D9cIXJ6utojWXXzyBr/BZGjdeIQWw7vRMrSwDmOpQSMu4TRok2LAABFgyMqn7FKvls1o2Z6e3lQqM5ufminOCqefeQ7b6anOif4ehypuJ1Fc7QA9bXHBSRisLngJ9Rf56roeMJTIAUn01cwiLEzUDMCiXJKXAAcUznMhLvVAOLGHwgYas2dHKhMFs8i5NtC3cs2KtT3pnCQiSLT7kTcZI4pQvgqVP+gi3xS7G/JSZLcnUpQNJ0wQSp8liLJeTXpCC6oxWdsw/TxNoPVo4PVsDJxL58BMskesqbHKREVUjFR6xfLBwYFVhmYIKaI3bjUMIikClcpNJiFEFIepPgYT3w7qn6P0Zj+9C5OjoA6ckcl6Ogshohmu4a71pdAMV091LYlmuPlKlSJAQVaKptkrMj1aNpvtMVLpQmF2pjgjZMAjwoRb5vNo6hq4nuf01mfD44k1nCyMmHOnBmlrDJfHAmUBT5k5WCOgugx4e0LbAJXVDmS4QFhcW8b2uuX5OFuMADAtikVZ6eXZjJbuXdafyWRnCzP5UgGIsCoGSb3PSKH6bbCpByNVe2hczJffDPs/hIDBjgyKnA7D6MYLCgBjdaQRaGFdoLgXvmAAXqcxQBxxQJvkuD07Zk6V7Yqm6f29K1b2r0oZaaouIEscq8IQj7mOP0WkQYmiR3sj8QoIAoN8FJY+d/NV7R2s97tU8XGTuiuaWdG5RFohIss8ihwtygAr0hqVUzmR7tEyqVRGN4xyqThbnLFsi3HeIH7EQCEs6HRT1JC8F92EfICJHsTEgFLHqPpXvb+afLOUtRkaarQjDJZqN6h3EMyzMBiVPxTXm5CX5ZJpLuPpjJbJ5nqMVKpYLOTLeSll4775Rrj9nrY3CC11R2psmn31Lwy5YYie6NszEV/Dkws1aiRuEFysMUC4LhYuCSuOTwgMCGhKFIvS7OGZNE8t6+lLpdKFUr5UKQWZIwzJ6cfqAYpy0AMdor4+0/qmAO/Bazl/StBc9c9E4IAmBzLQNkiIhYoBGl4AolL4rYmBRfakPTtlzZjS1PVUf+/ygd7luqZLkqEBFaCG61r8MUBtLQyR06ESKGxBxE4AjEm3RpoN8uVGG6dxfcmSBc6Eagu5AiwWHNfrC6Hyfppb/Q0AJWmWpZXjqQxPp9NZXTfKlWK+WJBSIGIQ4DYw/EsJfdLeyBSjH0pk9ghrgNLuWiXXgaNwxTd67VIHUbEWxALMDXdNUfNiMCvKE9ZsyS4BYjazbKB/eSadBQAimbzQiwImwl+pqklPCBwXI20J1g6JQdAVrPMvJWVCu2KvCmtzCSz6HWUDWvSIBMlpuzBtzZrC1Li2rKevf9lyXTc8i+rD8FcUrlV5Wxm81TI/9Ge0r4/xjpbru6B/SwxGTnPG7wdYxFmgyGxup1bGL0VTAABokm3Z+bQ0Mjyl60afNlCplIvlghC2Z5mv19OJxP8PNxkFFhkhQDgsoASnBiPzWliHkmjmybdnYxJbOH0fnuuJ5XglCJcUGFSmrHxJlAEgk8729Q5kMzlAlNQMvwd6P8kBCI0sgKGvAoBue11kvcw/Ll8ftaR6aonCnT/hUsBCdwS1rxCWNCegXKBLEwMCyotSWZpZntJRz2aX6UaqXC5WrDIQOqi3PqzoiDiXvOMqYWQ4jLAUtb3CobUXFAduihAJWO1qzPanB1n7O+FCM0eoLMC8iIFNYsYu5e2iLS1N03tyvctyfZqmE0kPsAkEXBhfeycBEhIGlXrUkDtgVba80bW3lBZyrJCQIkYzIxryYEnsCY7LfhKRcoAWziOqkGXadpoZKaYbelrjumlVSpWiFBIRw7DPXgRdp2UHA7IS0bwT0QWEGBxZi2yNjrYlzTnSC9Er0T4LEO/JKQdoQQKDWVGqiAoiplOZZT19qVQG0P8UQoUzDLK5Z1AmWF1zvX+kACOHAOTQnw1CfzdoMnsEYJUXkwvkBYBITHgpC7AgYiBJFmQ5L0qWtDnjuUyuJ9ur6Xo1qsRQg6dnDUZgBSqGZayKg4X17QJRCIi1meAwijo28+AX5UBM60uBlAVYQDGwyLaFMKSWYrqu6VzrNa1KpVIWwkaG6MGLoPo+i7rO9s8M+1CJauki3wBMNB6RGylH1tXiO1sX5UxwgiRERFKqEtyuwCAvyhVpAlBKT+Wyy1KpjOcZYW2TL7pb9bzcTxQ55UtJDUDBLaxVqBeKgTXtVHtYW3GBmo9+FC1EqrQoKxrZBuoaskw6o+tGxSxblglYCy49W4IJvLLhw7Ulb5tnvYQc4dn6EVGasvVtlgTWkYGY1zlAUEdTpbIkKyVp2lJwzjOZbDab40yjmoauDUAi+haoRvSD+isKFBnSYTDdGbskOxlOajEBYyU0gYb3ZuOSQ4deDD0UYJFtkzBI05mmcZ1luG2blmWSlEBRvcoUt/KxPv3iFn8DC4FrDg55oaRbCv6WSDOcFx69/o7KA3U0MCiKiiVtBNT1VDqT0/WUP1VKFI1KV59aq8Ot+LOqAXRdTx0aMSKz2jGniLUt/R9X6Fbav7OBQYWskjSFlAjMSKVT6RzXNKpqp5rbgt6FBORp+KRIAN1oAN7EOeYlGATHLYYJ9ggpTuw0SZBlMjXgGnDONWRM2LZtm1IIj732ro33rIELlwswKsajLoWBal87dHgoXgXBXUUWCUFSQ86RaZrOOBe2Zdumi6ob3m7qhV3H2N2rsb2PGAUJsUSyQJHzDTHxsbIB3RIfE5BJtiktQQIRNd0w0hmm6eHlHBTiZIoZWqhruVDZh7pghVy7m+Gi+iOUBeguMZBAJtkMmAYMkWsGk1wTtiWl8Ownw0gsIkzSbkhICWnQhrp/kTXDKeiHxR0YkDTJtskGIsa4ZqQ03UAXyLO288t95d2JDRBYTEZuN4RnK7G/thA/DODNoywmePRoSNC2QP4qmi8SJC0SkiQCMK5xI4W65qT/qYaDiHUERhc10TdVTLUVlP5sEXUDOjRr5/B7zNSPkgfobpg6skFYJAgIkHFN5ymDce5BsKPAdHBgT4Z3SZ67XSwa3drf/OwNixfIoWDQLdVJRV0vBiQkCSJCZEzXuW4gc5ZY1ou7FNfpRdhwdj7OxV/Q4LgD8OgqC7SYKwYEQIwQEZEzxgySNgmB5JkJQ//amZryR0KozZu19OAXdyU4DI8eEgNlARafGMgqVjsg01DTgfEwS6PvfwwvEMPmuHxBJ4PbsR8g+UrUPMAixa+WQATS2WWGmga6BozFDHq5O8YoQe8v9EbUbkGFUFmgpSQGBA7mBCEy0DTQeKAo7GaC6oBBFOsCeUulgeznookBEtz90IyYcoKWVJQMAMAYMAZSghAQSAqFSmXYFTiTC18Fix/4b3o6WtHiIsZA08C3wqMBuEoT4AmLzQVqct2xYv6lSYjAOWiaA6JFUYvKMLS6uJ0J0I6NRHoKHIAAKJULtKTFQNOAs9riGU81AAEkuewQVpft6Q/tHDSiWw60lA14fXhE3t1+jvcr3Boxth8Xuq0CENEf4UgAY32yFxw4b0VLXgw4B1bdFADC7qN+9MQJDZvhlsKCDO9FSpIZPf2W3DUwPdqLXBmC10lgQJz1cR3yF+/suTprpKVnsU37N8p1wAXyJs444J3rb4ZCzipUDMYUh7weSNc0u2xBsfdNa29ixKjtfn+b2qEjK8FuMdiJfExhXTGw6QtbPjx8/qUts6DVNjSo/5fq/zrBtlkYGnrm3q0f37F8iylM5m/5XPSb4sPX4Ja4A1ORVQmR9MEdd18sTXz+1P9c33+blktN60QMk4eLmhvwa9skoaJGLb4ETNAyC81i+dDUy/9x6+9+YPs7HX4I5H/C6aAFtQa4EOIVRkR0dT95yPmrkJIDFkXle0ce/q1j94F1EfTVUJtDVbViWNTr7j0r+kBYYI2Bsf7Ll3/01674Z1ktJUkyxrx9/4HXbVia3TEB8L6WUjJkgHhk4tTzF/c+Pr5nsjRB0qaGDXPxABvVdQ+tK+9mvngpn4/mEIy/HPKlzulSfqi1G9iE1W10/9HNdnN9ZWbFnct33bb2+iv6NjpYLAxZmOnDrxe3AAS4P2wEHKwUKSURGVwXJIt2WQoB9Y+4B/Qc2LvY04cyhnVosvr659ALT18KekGSfUcLA3mjr6gffQIBRg38aNSZgG9ZXdQWRQyO11Icc2K0AvYCeGJgZiXq/lSXmrrHCMlo5OVHqWtnixIy5JxntDRHZgoLEV3dH8n9ELNncbGiQgQCg3BU4GzvqQgTiNLMAObyP/kWz1axaJA8ePXuI0CMACaOiCHQ//gocKA6txOEuNcDGEuB3XHk+UrggJHMX28HRKrt4nU/5iJsBmAYolkx5kfB9/X6Ffh+LixKGGze8f4Euiccff+x/nO1Jjjn4SKALWwbgTOewNltrgi11QLEGQHyU/Ud8G19dtHoVTe1R3q6bpjCLfOjF1m62uvg0+thCxDQ+ovYAkQmgiKxsQJJIW8a2NGv9cypq3USV840sZAmtjoRD901FyjshPbG5J9o5RySYPXCt9o7k9TwJwJd+A2b8r0PLjKTE+fYhLm/neUwrZN6ImQ3GGOBBsC4e+He5fCLyL2C3gcf9+tehRQ+bPiAcT/nHsrn4DXHW5HOgPefwlcEUUPlzr869zPymIF72PAxBfg77v44PxoHCBLg9eTdwO3xi3CBPIrILdkJfwbcochu2IRTbThKl/DAFuLau7+1aQ6Dts1fV2QGM04Awl9pTwJ0YQUgjnHjuD+S9SEGXWuxMNlSTvLH3P84rnXZPWBpE5z+9giA1uYUUMAlSFbMkf7GfGEEJEQj8/Xd5n8ifIva8yAuPXBqRgAiTUFnkz8dSINGBpqRLnKydp/HIDhZqJL5tUmGcKOaho/5Ermh+bh2gZgvGREwOSToIKpsO1wgiB9yC3tEkS5T5JtxtYVm/N2GoW1cDB0XcTZztLjzafixS5yX9SqdcDouziY3Ez8k5CoSTEGC399+kcAFTasnY0NEcn9DSViIAGAeD3iJh0r4erKXeIm/Mo93IDl539Djb0Puv30CEJcOinztqqUEzReQjYAaC+cKm1ncHZlRTXbik/OYDaOUSJWckB2Og9hIFpWEzG+kjYq7gZGfiXwR51JG8nST/tiiF4BktNCEhI93ZUj4+SW7B+FcdfOLXJspVIUZsfkCU5zvHv71Zg7bEH4mTmhbOr0EkL+wF5TgTTUslrU/GMD2dBZE2oHIrTgJFqOlOYn25FJgXvcotzkRtNCY+HGpBWgOOKc9oXBnBKChRzRn7p/f8EBVG+ZrIVBCNfr1JQABDRQXJTdUVPN+2sktEu0RniYj4FaPvNCfn4MMNHy/bXoH29Zc2TxDJyQl4/youMabcADX0E+N+9Gwv9tkLqUZtk7ufWqYNo2L48MX0kzcHHeBkbFKpBZvKKsNSy5LUACaUdtNdvs0U/GZmz8dN9A8L2DXganouDA9ksOarHM1/GRL7ast3c+4skCrzL0U5gGa78RqJjZYuIiw/QH0gp5tQk7sEtvF53Y3IvuxocvWinbySc9L531cHaCl/GZcYvsShx9a5aQ59+Rc4jk3o/4TLmpBI4elLADthH+BJdd3mRAMJJSxLnEZ9Xx1lXdPbq27bP0l9icqEeoGTwyanoxTAjB3tLmFqxM1L4ftKV11lcy3lIdYHHKrtKai1zMpPFpFSgAUKVICoEiREgBFipQAKFKkBECRIiUAihQpAVCkSAmAIkVKABQpUgKgSJESAEWKlAAoUqQEQJEiJQCKFCkBUKRICYAiRUoAFClSAqBIkRIARYqUAChSpARAkSIlAIoUdRn9/7lFXVMc3lzHAAAAAElFTkSuQmCC","ext":"png","scale":3},"connection-icon-notion":{"data":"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","ext":"png","scale":3},"connection-icon-paysign":{"data":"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","ext":"png","scale":3},"connection-icon-slack":{"data":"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","ext":"png","scale":3},"connection-icon-x":{"data":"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","ext":"png","scale":3},"encryption-icon-key-created":{"data":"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","ext":"png","scale":3},"encryption-icon-key-large":{"data":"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","ext":"png","scale":3},"encryption-icon-lock-small":{"data":"iVBORw0KGgoAAAANSUhEUgAAACcAAAAnCAYAAACMo1E1AAAACXBIWXMAACxKAAAsSgF3enRNAAAAGXRFWHRTb2Z0d2FyZQB3d3cuaW5rc2NhcGUub3Jnm+48GgAAAfNJREFUWIXtmD0vREEUhp/ZXZEoJL4SEmSFRqEREZWCH6Gn91HpqPwBFRJ6UfgFlAgREtlKBFEolmYL4muP4t7L7Lj3mh32o7hvMsk9s+fM++Ru9szsKBGhXpX56wJKqWZgAsgCHUAeuAH2RaTwp8VFxGkAg8AO8AJIyHjxPx909nAEWwTeI6DM8QYsVgUOWLeEMsdaReGAhRDTM2Aa6AdagAFgBjgPyZ2vCBzQCzxrRkVgCUhF5KeAZT8vqHkGeioBt2G8hRXLuhXXr9cWLAM8agaXQINlbQNwpdU+AGmb2lRcm9E0DLRq8aaIvNkU+nlb2lSbv96vsoXrNeJDy7pAB7+sFypbuHYjfrCsC5Q34g6bIls4M6/cDbno4msLVxMlcK5Sfi/yAqUmgVWgy8hrBJq0uAB8lOGTBpq1+Anv1KLrHpgVkb2vGaNh5nDb1P9r5OKasNkyqq0S/7iT8B1wpMVZvP50Tfl9LjDu4/ukHGgM6AkriIM7FJEpB4iypJTaJgKurn+tCZyrEjhXJXCuSuBclcC5yoR71Z4bq8Sg++j+Pzb+C6Dbf55QSo37c5XSEN7dnu7/LeOwOU9tD5tzkdcReG/ypEZgJ0Am9q4E6AR2qwy2C3SaLCV/cHQppUaAUSyvDhx1CxyLyGkoQxRcPegTbodwY2NfjfEAAAAASUVORK5CYII=","ext":"png","scale":3},"product-gmail":{"data":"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","ext":"png","scale":3},"product-google-calendar":{"data":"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","ext":"png","scale":3},"product-google-drive":{"data":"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","ext":"png","scale":3},"vault-icon-save-lock":{"data":"iVBORw0KGgoAAAANSUhEUgAAAEIAAABCCAYAAADjVADoAAAACXBIWXMAACxKAAAsSgF3enRNAAAAGXRFWHRTb2Z0d2FyZQB3d3cuaW5rc2NhcGUub3Jnm+48GgAAA0JJREFUeJztm89LVUEUxz8nWpQF0Q8oS6IfVFDQQkEMITethFCS1hVGRa1q4d8gLduW0CpatgpbWhsVNwUltDCzl0lFRaU8QTwt7jxMe/fe9+bNnXnBfGAWzsw5c+7XeTPzztwnqkoENoUOoFmIQhiiEIYohCEKYdgcamAROQocANpMVQkoqepMkHh8bp8icgoYBPqBwyndZoAnwIiqvvEVG6paeAH2AyPACqA1lhXgAdDqJUYPIpwBFuoQYGP5AvT810IAA0C5AREqpQxcKDLWwtYIEWkHXgAtjlyWSWbGpCN/6yhECBHZAbwm2RVcUgJOqepPx34LO0cMkS/CKHAN6DHlOvAsx6bN+HZPAevCPmCR9M/7R+Bshn0PMJ9hvwjsdR13ETNigPR14TPQrarP04xVdQzoJtktqtFixnBKEUL0Z7TdUNXZPAeq+g64mdGlr96g8nC+WIrIErC1StO0qp6sw48A08CJKs1LqrrNMsSqOJ0RIrKL6iIAPK3Hlyb/oTSbFhHZWY+/PFx/NFoz2t5b+Ju1HKtuXAuxJaNt2cJfOaMtbeZZEfMRhiiEIQphiEIYohCGKIQhCmGIQhgaSueLyG6gE9huqo5kdO8QkYt1DtGR0XZORCrj/QYmVPVbnf7XaCDvcIfktNhoPtJVWQZuWz+PpQh9TfDgaeW8z8TMFUs7H1jFZitEW36XYBy0MYq7hiEKYQh2Gw78Ah4CE+bvLuAya1uxXyx3jSkaW9nHqXK5S3JZPNmg76lmSefnUQJ6VfXTxgZVnQd6Se41vBJCiOGsE6CqfgWGPcYDhBFi1FEfp4QQIishW8H5JW8eIYTorKHPscKj2EAIIYZEJG/cQS+R/EUIIbqAe2liiMhV4JLfkMKdLG8BYxsrRWQUuA+I74BCHrH3VKk75DuICiGFeFljnRdCCvGqxjovxBlhiDPCEEqIHyRfvtahqnPAd//hhMtHzAHtydtB//ABcPo2TC2EEuI0SU6jaYipOkMUwmArxILTKNxiFZutEI8t7XzwyMqqgbvPu8Aq4a/4KmWVJA1o9TwNvXkrIsdJvlZnvVbogzIwrqpvbR14/XFbMxN3DUMUwhCFMEQhDFEIwx+iZPJ8W7cRNwAAAABJRU5ErkJggg==","ext":"png","scale":3}},"motion":{"dim-fade":{"curves":{"enter":{"duration":0.25,"kind":"out","type":"ease"},"exit":{"duration":0.18,"kind":"in","type":"ease"}},"kind":"curve"},"glass-interactive":{"curves":{"fade":{"damping":1,"response":0.42,"type":"spring"},"glow":{"damping":1,"response":0.12,"type":"spring"},"lift":{"damping":0.64,"response":0.26,"type":"spring"},"settle":{"damping":0.63,"response":0.34,"type":"spring"}},"kind":"curve","reduce_motion":"disable","scalars":{"glow_opacity":0.4,"glow_radius":110,"growth":16,"rim_far_opacity":0.18,"rim_opacity":0.4,"rim_width":1}},"key-transfer-received":{"curves":{"main":{"duration":0.35,"kind":"in_out","type":"ease"}},"haptic":"success_notification","kind":"curve"},"popover-in":{"curves":{"main":{"c1x":0.22,"c1y":1,"c2x":0.36,"c2y":1,"duration":0.2,"type":"timing_curve"}},"kind":"appear_scale","scalars":{"from_scale":0.95}},"press-scale":{"curves":{"enter":{"duration":0.15,"kind":"in_out","type":"ease"},"main":{"duration":0.23,"kind":"in_out","type":"ease"}},"kind":"press","scalars":{"min_hold":0.14,"opacity":0.7,"scale":0.96,"tint_opacity":0.1,"tint_opacity_on_dark":0.15}},"screen-crossfade":{"curves":{"main":{"duration":0.35,"kind":"in_out","type":"ease"}},"kind":"curve"},"sheet-present":{"curves":{"enter":{"c1x":0.22,"c1y":1,"c2x":0.36,"c2y":1,"duration":0.48,"type":"timing_curve"},"exit":{"c1x":0.4,"c1y":0,"c2x":1,"c2y":1,"duration":0.32,"type":"timing_curve"}},"kind":"appear_slide","scalars":{"enter_offset":360}},"toast-rise":{"curves":{"enter":{"c1x":0.25,"c1y":0.1,"c2x":0.25,"c2y":1,"duration":0.31,"type":"timing_curve"},"exit":{"c1x":0.25,"c1y":0.1,"c2x":0.25,"c2y":1,"duration":0.59,"type":"timing_curve"}},"kind":"phase","phases":[{"hold":2.5}]}},"protected_screens":["access_log","key_create","key_transfer","mail_app_password","vault_card","vault_login","vault_secret","vault_secret_add"],"styles":{},"tokens":{"color":{"accentBlue":"#4797EF/#78AAFF","accentDanger":"#F96E6E","actionPrimary":"#000000/#F4F5F7","borderHairline":"#000000@0.1/#FFFFFF@0.14","surfaceCard":"#FFFFFF/#1B1D22","surfaceCardSoft":"#FAFAFA/#FFFFFF@0.05","surfaceControl":"#EBEBEB/#FFFFFF@0.14","surfaceFillFaint":"#000000@0.03/#FFFFFF@0.05","surfaceFillSoft":"#000000@0.05/#FFFFFF@0.08","surfaceFlatButton":"#F7F7F7/#FFFFFF@0.06","surfaceRaised":"#F4F4F4/#FFFFFF@0.09","surfaceScreen":"#FFFFFF/#101114","surfaceSheet":"#FFFFFF/#33363F","textDisabled":"#000000@0.2/#6C727E","textInverse":"#FFFFFF/#101114","textOnGlass":"adaptive","textOnGlassMedium":"adaptive@0.5","textOnGlassSecondary":"adaptive@0.7","textPrimary":"#000000/#F4F5F7","textSecondary":"#000000@0.5/#B6BAC4","textTertiary":"#000000@0.302/#9197A3"},"glass":{"variants":{"buttonCircleSystem":{"android":{"effect":"shadowControlSurface","fill":"#FFFFFF/#161719","foreground":"#000000/#F4F5F7"},"material":{"kind":"ultra_thin"},"native":{"style":"regular"},"shadows":[]},"surfaceSystem":{"android":{"effect":"shadowControlRim","fill":"#FFFFFF/#161719","foreground":"#000000/#F4F5F7"},"material":{"kind":"ultra_thin"},"native":{"material":false,"style":"regular"},"shadows":[]}}},"radius":{"radiusCard":20},"shadow":{"shadowControlRim":[{"color":"#000000@0.1/#FFFFFF@0.14","radius":0,"spread":0.5,"x":0,"y":0}],"shadowControlSurface":[{"color":"#000000@0.04/#000000@0.24","radius":4,"x":0,"y":1},{"color":"#000000@0.1/#FFFFFF@0.14","radius":0,"spread":0.5,"x":0,"y":0}]},"typography":{"styles":{},"tracking":{}}}};

  // The protected screen this runtime opened and did not close (a session of showScreen), or null.
  let openScreen = null;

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
  async function showScreen(name, values, actions) {
    if (openScreen !== null || appState().foreground !== true) throw fail("screen_busy", name);
    const session = { name: name, id: null, armedAt: null, values: values, ended: false, outcome: null };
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
    openScreen = session;
    let opened = null;
    try {
      opened = await native.screenOpen({
        screen: name, values: values, actions: handlers,
        onClose: function (told) { screenEnded(session, member(told, "reason") === "closed"); },
      });
    } catch (error) {
      if (openScreen === session) openScreen = null;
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

  /** The screen of a session is gone. byProgram is whether the program closed it. */
  function screenEnded(session, byProgram) {
    if (openScreen === session) openScreen = null;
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

  /** Closes the screen of a session and ends the procedure that opened it with result. */
  function endScreen(session, result) {
    closeSession(session, { result: result, failure: null });
  }

  /** Closes the screen of a session and ends the procedure that opened it with a failure (cancelled
   *  without one). */
  function cancelScreen(session, failure) {
    closeSession(session, { result: null, failure: failure === undefined ? fail("cancelled", session.name) : failure });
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
  }

  /** Closes the protected screen this runtime has open, when the session of the account ended. */
  function closeOpenScreen() {
    if (openScreen !== null) cancelScreen(openScreen);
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
  const REQUEST_VALUE_BYTES_MIN = 8;
  // How often the id of a one-time value the nodes took is registered at the backend before the
  // deposit ends with the failure of the registration.
  const ONE_TIME_REGISTER_TRIES = 3;
  const VAULT_SITES_MAX = 8;
  const VAULT_SLOTS_MAX = 4;
  const VAULT_SLOT_NAME_BYTES = 64;
  // The request headers no slot names: the headers a node of the send role leaves out, and the
  // headers it refuses a call for.
  const VAULT_RESERVED_HEADERS = [
    "host", "content-length", "transfer-encoding", "connection", "keep-alive", "proxy-connection",
    "upgrade", "te", "trailer", "expect", "accept-encoding", "proxy-authorization", "range",
    "if-range", "accept-charset",
    "x-http-method-override", "x-http-method", "x-method-override", "forwarded", "x-forwarded-host",
    "x-forwarded-server", "x-forwarded-uri", "x-forwarded-prefix", "x-original-url",
    "x-original-uri", "x-original-host", "x-rewrite-url", "x-host", "x-http-host-override",
  ];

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

  /** Whether a slot is one of a value a node hands out to the process that asked for it: field (an
   *  input of a web page) and keypad (the keypad of a phone call). Every other slot is a slot of a
   *  request. */
  function isHandedOutSlot(slot) {
    return slot === "field" || slot === "keypad";
  }

  /** Whether a code point is a control character or a white space character. */
  function isBlank(code) {
    return code <= 0x20 || (code >= 0x7f && code <= 0xa0) || code === 0x1680 || (code >= 0x2000 && code <= 0x200a) ||
      code === 0x2028 || code === 0x2029 || code === 0x202f || code === 0x205f || code === 0x3000;
  }

  /** Whether a name holds neither a control character nor a white space character. */
  function plainName(name) {
    for (const symbol of name) {
      if (isBlank(symbol.codePointAt(0))) return false;
    }
    return true;
  }

  /** Whether a text is a slot: field (an input of a web page), keypad (the keypad of a phone call),
   *  path, basic:user, basic:password, header:<name> (1 to 64 characters of a to z, 0 to 9 and "-",
   *  and no reserved header), query:<name> and form:<name> (1 to 64 unreserved characters), or
   *  json:<name> (1 to 64 bytes without a control or white space character: object keys joined by
   *  "."). */
  function isSlot(slot) {
    if (typeof slot !== "string") return false;
    if (isHandedOutSlot(slot) || slot === "path" || slot === "basic:user" || slot === "basic:password") return true;
    const colon = slot.indexOf(":");
    if (colon < 0) return false;
    const kind = slot.slice(0, colon);
    const name = slot.slice(colon + 1);
    const size = utf8(name).length;
    if (size < 1 || size > VAULT_SLOT_NAME_BYTES) return false;
    if (kind === "header") return /^[a-z0-9-]+$/.test(name) && VAULT_RESERVED_HEADERS.indexOf(name) < 0;
    if (kind === "query" || kind === "form") return /^[A-Za-z0-9._~-]+$/.test(name);
    if (kind === "json") return plainName(name) && name.split(".").every(function (key) { return key !== ""; });
    return false;
  }

  /** Reads the places a value may go to: the text "any" (every place), or 1 to VAULT_SITES_MAX
   *  places, none twice. A place is a host or a phone number. Returns "any", the places, or null for
   *  any other form. */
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

  /** Reads where a value may be used: sites (readSites) and slots, 1 to VAULT_SLOTS_MAX slots, none
   *  twice, that are slots of a value that is handed out (field, keypad) or slots of a request, and
   *  never some of both. The places and the slots belong together: a value with slots of a request
   *  names hosts only and not "any"; a value that is handed out and names its places names a host
   *  exactly when it has the slot field and a phone number exactly when it has the slot keypad; a
   *  value of every place is handed out. Returns {sites, slots}, or null for any other form. */
  function readReach(sites, slots) {
    const places = readSites(sites);
    if (places === null) return null;
    if (!Array.isArray(slots) || slots.length < 1 || slots.length > VAULT_SLOTS_MAX) return null;
    const read = [];
    for (const slot of slots) {
      if (!isSlot(slot) || read.indexOf(slot) >= 0) return null;
      read.push(slot);
    }
    const handedOut = read.every(isHandedOutSlot);
    if (!handedOut && read.some(isHandedOutSlot)) return null;
    if (places === "any") return handedOut ? { sites: places, slots: read } : null;
    const phones = places.some(isSitePhone);
    const hosts = places.some(function (place) { return !isSitePhone(place); });
    if (handedOut) {
      if (hosts !== (read.indexOf("field") >= 0) || phones !== (read.indexOf("keypad") >= 0)) return null;
    } else if (phones) {
      return null;
    }
    return { sites: places, slots: read };
  }

  /** Whether two lists of hosts or of slots name the same members in whatever order; the text "any"
   *  equals itself alone. */
  function sameMembers(one, other) {
    if (!Array.isArray(one) || !Array.isArray(other)) return one === "any" && other === "any";
    return one.every(function (item) { return other.indexOf(item) >= 0; }) &&
      other.every(function (item) { return one.indexOf(item) >= 0; });
  }

  /** The plaintext of a record of kind vault_secret: value, name, sites, slots, source and pad, in
   *  this order. pad is a text of "." that brings the plaintext to the shortest step of
   *  VAULT_PADDED_BYTES it fits. reach names hosts (a value for every host is no record). A value
   *  that is empty or holds U+0000 is invalid_input; one beyond the limit of a value, and a
   *  plaintext beyond the longest step, is too_large. */
  function secretPlaintext(value, name, reach, source) {
    if (typeof value !== "string" || value === "" || value.indexOf(String.fromCharCode(0)) >= 0 ||
        !Array.isArray(reach.sites)) {
      throw fail("invalid_input", "value");
    }
    if (utf8(value).length > VAULT_VALUE_BYTES) throw fail("too_large", "value");
    const written = function (pad) {
      return jsonBytes({ value: value, name: name, sites: reach.sites, slots: reach.slots, source: source, pad: pad });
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

  /** Refuses a value the user entered for places of requests when no node would send it: fewer than
   *  REQUEST_VALUE_BYTES_MIN bytes are left of it without the white space characters, the control
   *  characters and U+FEFF at its ends. A node searches the response of a request for the value it
   *  put in, and it looks for no shorter form. A value that is handed out (for an input of a web
   *  page, for the keypad of a call) has no such limit. */
  function checkRequestValue(value, reach) {
    if (typeof value !== "string" || reach.slots.every(isHandedOutSlot)) return;
    const symbols = Array.from(value);
    const stripped = function (symbol) {
      const code = symbol.codePointAt(0);
      return isBlank(code) || code === 0xfeff;
    };
    let from = 0;
    let to = symbols.length;
    while (from < to && stripped(symbols[from])) from += 1;
    while (to > from && stripped(symbols[to - 1])) to -= 1;
    if (utf8(symbols.slice(from, to).join("")).length < REQUEST_VALUE_BYTES_MIN) throw fail("invalid_input", "value");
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

  /** Reads the plaintext object of a record of kind vault_secret: {value, name, sites, slots,
   *  source}, or null when it has not the form of a named secret: a value that is a text, a name,
   *  hosts and slots that are places a stored value may be used, and where the value came from
   *  (device or operator). Members this program does not know are passed over. */
  function readSecretPlaintext(plain) {
    if (!isObject(plain)) return null;
    const reach = readReach(plain.sites, plain.slots);
    if (typeof plain.value !== "string" || typeof plain.name !== "string" || !SECRET_NAME.test(plain.name) ||
        reach === null || !Array.isArray(reach.sites) || (plain.source !== "device" && plain.source !== "operator")) {
      return null;
    }
    return { value: plain.value, name: plain.name, sites: reach.sites, slots: reach.slots, source: plain.source };
  }

  // ---- The one-time values ----

  /** Reads a one-time value {id, name, sites, slots, value} as a deposit command carries it: an id
   *  of 16 bytes, a name, the places it may be used (every host with the one slot field, or hosts
   *  with their slots) and a value of 1 to ONE_TIME_VALUE_BYTES bytes without a control character.
   *  Returns the value with its places as they are written, or null. */
  function readOneTime(oneTime) {
    if (!isObject(oneTime) || b64uOfLength(oneTime.id, 16) === null || typeof oneTime.name !== "string" ||
        !SECRET_NAME.test(oneTime.name)) {
      return null;
    }
    const reach = readReach(oneTime.sites, oneTime.slots);
    const value = oneTime.value;
    if (reach === null || typeof value !== "string" || value === "" || hasControl(value) ||
        utf8(value).length > ONE_TIME_VALUE_BYTES) {
      return null;
    }
    return { id: oneTime.id, name: oneTime.name, sites: reach.sites, slots: reach.slots, value: value };
  }

  /** The deposit command of a one-time value for one node. It carries no user key. */
  function depositCommand(key, base, one) {
    const command = commandHead("deposit", base, key);
    command.one_time = { id: one.id, name: one.name, sites: one.sites, slots: one.slots, value: one.value };
    return command;
  }

  /** Deposits a one-time value with the nodes of the assignment of the account that verify, and
   *  registers its id on the item. oneTime is {name, sites, slots, value}: the name and the places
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
    const one = readOneTime({ id: id, name: oneTime.name, sites: oneTime.sites, slots: oneTime.slots, value: oneTime.value });
    if (one === null) {
      const long = typeof oneTime.value === "string" && utf8(oneTime.value).length > ONE_TIME_VALUE_BYTES;
      throw fail(long ? "too_large" : "invalid_input", "one-time value");
    }
    const reach = { sites: one.sites, slots: one.slots };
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
    const body = { one_time_id: id, sites: reach.sites, slots: reach.slots };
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

  /** open_login: the screen on which the user enters the user name, the password and the TOTP seed
   *  of a site, and sees a password the vault made. It ends with {name} once it saved. */
  async function openLoginProcedure(args, turn) {
    const judged = await presentKey(turn);
    const name = textOf(args.name);
    if (!isVaultItemName(name)) throw fail("invalid_input", "name");
    const username = declaredText(args.username, 320);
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

  /** The places of a value as a screen shows them: [{slot, kind, name}]. kind is field, path,
   *  basic_user, basic_password, or header, query, form, json with the name of the place. */
  function shownPlaces(slots) {
    return slots.map(function (slot) {
      if (slot === "basic:user") return { slot: slot, kind: "basic_user", name: "" };
      if (slot === "basic:password") return { slot: slot, kind: "basic_password", name: "" };
      const colon = slot.indexOf(":");
      if (colon < 0) return { slot: slot, kind: slot, name: "" };
      return { slot: slot, kind: slot.slice(0, colon), name: slot.slice(colon + 1) };
    });
  }

  /** The places a value may go to as a screen shows them: [{site, kind, text}]. kind is host or
   *  phone, and text what a screen writes of the place: the host, or the phone number without
   *  "tel:". */
  function shownSites(sites) {
    return sites.map(function (site) {
      return isSitePhone(site) ? { site: site, kind: "phone", text: site.slice(4) } : { site: site, kind: "host", text: site };
    });
  }

  /** What the screen of a named secret shows of where its value may be used. use is request for a
   *  value that is put into requests, call for one that is pressed on the keypad of a call and
   *  typed into no page, and page for every other; page and call say each for itself whether the
   *  value is typed into pages and whether it is pressed on a keypad. reach is null for a value
   *  whose places the device does not know. */
  function shownReach(reach) {
    if (reach === null) {
      return { use: "page", page: true, call: false, sites: [], site_items: [], any_site: false, places: [] };
    }
    const handedOut = reach.slots.every(isHandedOutSlot);
    const page = reach.slots.indexOf("field") >= 0;
    const call = reach.slots.indexOf("keypad") >= 0;
    const sites = Array.isArray(reach.sites) ? reach.sites : [];
    return {
      use: !handedOut ? "request" : call && !page ? "call" : "page", page: page, call: call,
      sites: sites, site_items: shownSites(sites), any_site: reach.sites === "any", places: shownPlaces(reach.slots),
    };
  }

  /** Whether a failure is the answer of the backend that it has no such item. */
  function isNotFound(error) {
    return error !== null && typeof error === "object" && error.status === 404;
  }

  /** Reads the item of a named secret for its screen: {state, one_time, label, reach, plain}. state
   *  is absent when the backend has no such item. reach is the places the screen shows, or null:
   *  those of the opened record for an item that holds a record (plain is its plaintext, and null
   *  when the record does not open with the key of this device), those the backend names for an
   *  item without a value (null when they have not the form of places: of a stored value, or of a
   *  one-time value for an item of a one-time value), and none for a one-time value that is
   *  deposited: the nodes hold it, and the device keeps nothing of it. */
  async function readSecretItem(judged, name, turn) {
    const answered = await settled(api("GET", VAULT_PATH + "/secret/" + name, null, null, null, turn));
    if (!answered.ok) {
      if (!isNotFound(answered.error)) throw answered.error;
      return { state: "absent", one_time: false, label: "", reach: null, plain: null };
    }
    const item = answered.value;
    const read = {
      state: item.state === "ready" ? "ready" : "empty", one_time: item.one_time === true,
      label: declaredText(item.label, 80), reach: null, plain: null,
    };
    if (read.state === "empty") {
      const reach = readReach(item.sites, item.slots);
      if (reach !== null && (read.one_time || Array.isArray(reach.sites))) read.reach = reach;
    } else if (!read.one_time && isObject(item.record)) {
      try {
        const plain = openVaultRecord(judged.key, item.record, "vault_secret");
        if (plain.name === name) read.plain = plain;
      } catch (error) {
        read.plain = null;
      }
      if (read.plain !== null) read.reach = { sites: read.plain.sites, slots: read.plain.slots };
    }
    return read;
  }

  /** open_secret: the screen of one named secret. An item without a value takes one there; an item
   *  with a value shows it and the places it may be used, and has its hosts changed. The procedure
   *  ends when the screen closed, with {name, state, deleted}: state is the state of the item then. */
  async function openSecretProcedure(args, turn) {
    const judged = await presentKey(turn);
    const name = textOf(args.name);
    if (!SECRET_NAME.test(name)) throw fail("invalid_input", "name");
    let read = await readSecretItem(judged, name, turn);
    if (read.state === "empty" && read.reach === null) throw fail("invalid_state", "places");
    // A one-time value is deposited with nodes that hold a delegation. The user learns that the
    // delegation is off before entering a value, not after.
    if (read.one_time && read.state === "empty") await ensureOn(judged.key, turn);
    let session = null;
    const shownItem = function () {
      return Object.assign({
        label: read.label === "" ? name : read.label, state: read.state, one_time: read.one_time,
        source: read.plain === null ? "" : read.plain.source, openable: read.plain !== null,
      }, shownReach(read.reach));
    };
    const closed = function (deleted) {
      return { name: name, state: deleted ? "absent" : read.state, deleted: deleted };
    };
    // Seals the value of the item anew with other hosts. The value, the name, the slots and where
    // the value came from stay; the record gets a new id and a new nonce.
    const rebind = async function (sites, actionTurn) {
      const plain = read.plain;
      const reach = readReach(sites, plain.slots);
      if (reach === null || !Array.isArray(reach.sites)) throw fail("invalid_input", "host");
      const record = sealVaultRecord(judged, "vault_secret", secretPlaintext(plain.value, name, reach, plain.source));
      await api("POST", VAULT_PATH + "/secret/" + name + "/binding", { record: record, sites: reach.sites, slots: reach.slots },
        null, null, actionTurn);
      read.plain = { value: plain.value, name: name, sites: reach.sites, slots: reach.slots, source: plain.source };
      read.reach = reach;
      updateScreen(session, { sites: reach.sites, site_items: shownSites(reach.sites) });
      return {};
    };
    const actions = {
      save: { confirm: true, run: async function (given, actionTurn) {
        const reach = read.reach;
        if (read.state !== "empty" || reach === null) throw fail("invalid_state", read.state);
        // The name and the places bound to the value are the ones this screen showed.
        try {
          if (read.one_time) {
            checkRequestValue(given.value, reach);
            await depositOneTime(judged, { name: name, sites: reach.sites, slots: reach.slots, value: given.value }, actionTurn, false);
          } else {
            const plaintext = secretPlaintext(given.value, name, reach, "device");
            checkRequestValue(given.value, reach);
            await api("PUT", VAULT_PATH + "/secret/" + name, {
              record: sealVaultRecord(judged, "vault_secret", plaintext), sites: reach.sites, slots: reach.slots,
            }, null, null, actionTurn);
          }
        } catch (error) {
          // The places of the item are no more the ones the screen showed: the screen shows the item
          // as it is now, and the user enters the value once more.
          if (failureCode(error) === "binding_changed") {
            const anew = await settled(readSecretItem(judged, name, actionTurn));
            if (anew.ok) {
              read = anew.value;
              updateScreen(session, shownItem());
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
        // place of a kind the slots of the value do not use (a phone number for a value that is
        // typed into pages only) is refused where the new places are read.
        if (!(isSiteHost(host) || isSitePhone(host)) || read.plain.sites.indexOf(host) >= 0 ||
            read.plain.sites.length >= VAULT_SITES_MAX) {
          throw fail("invalid_input", "host");
        }
        return rebind(read.plain.sites.concat([host]), actionTurn);
      } },
      remove_site: { confirm: true, run: async function (given, actionTurn) {
        if (read.plain === null) throw fail("invalid_state", "no record of this device");
        const left = read.plain.sites.filter(function (host) { return host !== given.host; });
        if (left.length === read.plain.sites.length || left.length === 0) throw fail("invalid_input", "host");
        return rebind(left, actionTurn);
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

  /** open_secret_add: the screen on which the user makes a named secret: its label, the host and the
   *  place its value may be used, and the value. It ends with {name, state} once it saved. The
   *  places that go into the record are the ones the user set on this screen. */
  async function openSecretAddProcedure(args, turn) {
    const judged = await presentKey(turn);
    let session = null;
    const actions = {
      save: { confirm: true, run: async function (given, actionTurn) {
        const label = textOf(given.label).trim();
        const place = textOf(given.place);
        const slot = place === "basic_user" ? "basic:user" : place === "basic_password" ? "basic:password"
          : ["header", "query", "form", "json"].indexOf(place) >= 0 ? place + ":" + textOf(given.place_name) : place;
        const reach = readReach([given.host], [slot]);
        if (label === "" || Array.from(label).length > 80 || hasControl(label) || reach === null) {
          throw fail("invalid_input", "secret");
        }
        // The value is checked before the item is made, whatever name the item gets.
        secretPlaintext(given.value, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", reach, "device");
        checkRequestValue(given.value, reach);
        const made = await api("POST", VAULT_PATH + "/secret", { label: label, sites: reach.sites, slots: reach.slots },
          null, null, actionTurn);
        const name = textOf(made.name);
        const named = SECRET_NAME.test(name);
        try {
          if (!named) throw fail("unavailable", "name");
          await api("PUT", VAULT_PATH + "/secret/" + name, {
            record: sealVaultRecord(judged, "vault_secret", secretPlaintext(given.value, name, reach, "device")),
            sites: reach.sites, slots: reach.slots,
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
    session = await showScreen("vault_secret_add", {
      character_name: declaredName(args.character_name), character_name_subject: declaredName(args.character_name_subject),
    }, Object.assign(actions, closingActions(function () { cancelScreen(session); })));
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

  // What separates the names of a list an action of the UI definition gives as one text: commas and
  // white space between hosts, white space alone between slots (a json slot may hold a comma).
  const COMPAT_HOST_SEPARATOR = /[\s,]+/;
  const COMPAT_SLOT_SEPARATOR = /\s+/;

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
   *  showed (binding_changed otherwise). Without a name an item is made from the label, the sites
   *  and the slots given, and removed again when the value could not be stored in it. */
  async function compatStoreSecret(args, turn) {
    const given = textOf(args.name);
    const name = given.trim();
    if (given !== "" && !SECRET_NAME.test(name)) throw fail("invalid_input", "name");
    const judged = await presentKey(turn);
    if (name === "") return compatStoreNewSecret(args, judged, turn);
    const item = await api("GET", VAULT_PATH + "/secret/" + name, null, null, null, turn);
    const reach = readReach(item.sites, item.slots);
    if (item.name !== name || reach === null) throw fail("unavailable", "secret");
    for (const part of ["sites", "slots"]) {
      if (!compatListGiven(args[part])) continue;
      const shown = compatList(args[part], part === "sites" ? COMPAT_HOST_SEPARATOR : COMPAT_SLOT_SEPARATOR);
      if (shown === null) throw fail("invalid_input", part);
      if (!sameMembers(shown, reach[part])) throw fail("binding_changed", part);
    }
    if (item.one_time === true) {
      checkRequestValue(args.value, reach);
      const kept = await depositOneTime(judged, { name: name, sites: reach.sites, slots: reach.slots, value: args.value },
        turn, true);
      return { name: name, state: compatSavedState(kept) };
    }
    const plaintext = secretPlaintext(args.value, name, reach, "operator");
    checkRequestValue(args.value, reach);
    const saved = await api("PUT", VAULT_PATH + "/secret/" + name, {
      record: sealVaultRecord(judged, "vault_secret", plaintext), sites: reach.sites, slots: reach.slots, source: "operator",
    }, null, null, turn);
    return { name: name, state: compatSavedState(saved) };
  }

  async function compatStoreNewSecret(args, judged, turn) {
    const label = textOf(args.label).trim();
    if (label === "" || Array.from(label).length > 80 || hasControl(label)) throw fail("invalid_input", "label");
    const wanted = readReach(compatList(args.sites, COMPAT_HOST_SEPARATOR), compatList(args.slots, COMPAT_SLOT_SEPARATOR));
    if (wanted === null || !Array.isArray(wanted.sites)) throw fail("invalid_input", "sites and slots");
    // The value is checked before the item is made, whatever name the item gets.
    secretPlaintext(args.value, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", wanted, "operator");
    checkRequestValue(args.value, wanted);
    const made = await api("POST", VAULT_PATH + "/secret", { label: label, sites: wanted.sites, slots: wanted.slots },
      null, null, turn);
    const name = textOf(made.name);
    const named = SECRET_NAME.test(name);
    try {
      if (!named) throw fail("unavailable", "name");
      const reach = readReach(made.sites, made.slots);
      if (reach === null || !sameMembers(wanted.sites, reach.sites) || !sameMembers(wanted.slots, reach.slots)) {
        throw fail("binding_changed", "secret");
      }
      const record = sealVaultRecord(judged, "vault_secret", secretPlaintext(args.value, name, wanted, "operator"));
      const saved = await api("PUT", VAULT_PATH + "/secret/" + name, {
        record: record, sites: wanted.sites, slots: wanted.slots, source: "operator",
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
    return { name: name, value: plain.value, sites: plain.sites, slots: plain.slots, source: plain.source };
  }

  /** update_secret: changes the hosts the value of an item may go to. An item with a record has it
   *  opened and a new record with the new hosts made; the value, the name, the slots and where the
   *  value came from stay. An item without a value has the hosts of its copy changed only. A
   *  one-time value that was deposited is held by the nodes with the places it was deposited for,
   *  and the device cannot change them: invalid_state. */
  async function compatUpdateSecret(args, turn) {
    const name = compatSecretName(args);
    const sites = readSites(compatList(args.sites, COMPAT_HOST_SEPARATOR));
    if (sites === null || !Array.isArray(sites)) throw fail("invalid_input", "sites");
    const judged = await presentKey(turn);
    const item = await api("GET", VAULT_PATH + "/secret/" + name, null, null, null, turn);
    const filled = item.record !== undefined && item.record !== null;
    if (item.one_time === true && item.state === "ready") throw fail("invalid_state", "one-time value");
    const plain = filled ? compatOpenSecret(judged, item, name) : null;
    const slots = plain !== null ? plain.slots : item.slots;
    const given = compatListGiven(args.slots) ? compatList(args.slots, COMPAT_SLOT_SEPARATOR) : null;
    if (compatListGiven(args.slots) && (given === null || (plain !== null && !sameMembers(given, slots)))) {
      throw fail("invalid_input", "slots");
    }
    const reach = readReach(sites, plain === null && given !== null ? given : slots);
    if (reach === null) throw fail("invalid_input", "sites and slots");
    await compatOwnerAuth(turn, "change");
    const body = { sites: reach.sites, slots: reach.slots };
    if (plain !== null) {
      body.record = sealVaultRecord(judged, "vault_secret", secretPlaintext(plain.value, name, reach, plain.source));
    }
    const saved = await api("POST", VAULT_PATH + "/secret/" + name + "/binding", body, null, null, turn);
    return {
      name: name, sites: Array.isArray(saved.sites) ? saved.sites : reach.sites,
      slots: Array.isArray(saved.slots) ? saved.slots : reach.slots,
    };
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
    protectedScreens: SCREENS,
  };
})();
