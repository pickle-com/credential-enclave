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
