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
