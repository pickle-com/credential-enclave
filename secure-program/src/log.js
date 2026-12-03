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
