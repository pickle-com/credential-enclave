// The rows of the access log: what an event of a record shows, the names and the images of the
// providers and their services, and the grouping of the requests.

// Display values only. An event of a provider outside the two tables shows the id of the provider
// as its name and no image, so a row here is no condition of adding a provider. The provider of a
// hidden definition has no row here: its event shows its host (shownName).
const PROVIDER_NAMES = new Map([
  ["google_workspace", "Google"], ["microsoft", "Microsoft"], ["slack", "Slack"],
  ["notion", "Notion"], ["x", "X"], ["link", "Link"], ["granola", "Granola"],
  ["mercury", "Mercury"], ["naver_mail", "NAVER Mail"], ["github", "GitHub"],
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

// The name of the provider of a hidden definition: hidden_ and 64 hexadecimal characters in lower
// case. A definition release states such a definition by that name, the hash of its opening, and
// not by its text, so this source holds no display name for it.
const HIDDEN_NAME = /^hidden_[0-9a-f]{64}$/;

function isHiddenName(id) {
  return HIDDEN_NAME.test(id);
}

/** The name a row shows for the id of a provider or of a service. For the provider of a hidden
 *  definition it is the host the node wrote into the event: every address of such a definition is
 *  on that one host. An event of such a provider without a host shows the id, as every provider
 *  outside the tables does. named gives the name of every other id. */
function shownName(id, host, named) {
  return isHiddenName(id) && host !== "" ? host : named(id);
}

/** The request of a token event of the provider of a hidden definition: the address the node
 *  sent the token to, which its event names (the token address at an exchange and a refresh, the
 *  revocation address at a revocation that sent a request). The row of such an event lists it as
 *  its one request, so the user reads where a token of that provider went in the detail of every
 *  row, though no file anyone else reads states that address. An event that sent no request (a
 *  merge, a revocation of a definition without a revocation address) lists none. */
function hiddenTokenRequest(item, event, sent) {
  if (!sent || !isHiddenName(item.provider) || item.host === "") return;
  item.method = "POST";
  item.target = item.host + textOf(event.path);
  item.request = true;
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

/** An item: what one row shows before the rows of a page are grouped. host is the host of the
 *  event, for the events that have one; method and target describe the one request of an item
 *  that lists one (a request item, and a token event of the provider of a hidden definition);
 *  merge names the items that are one row (the discards of one value several nodes wrote). */
function newItem(id, timeMs, kind) {
  return {
    id: id, time_ms: timeMs, kind: kind, action: "", provider: "", service: "", host: "", context: "", name: "",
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
  item.host = textOf(event.host);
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
    hiddenTokenRequest(item, event, true);
  } else if (kind === "token_revoke") {
    item.kind = "disconnected";
    hiddenTokenRequest(item, event, event.sent === true);
  } else if (kind === "token_refresh" || kind === "token_merge") {
    item.kind = "signed_in";
    hiddenTokenRequest(item, event, kind === "token_refresh");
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
      provider: item.provider,
      provider_name: item.provider === "" ? "" : shownName(item.provider, item.host, providerName),
      service: item.service, service_name: item.service === "" ? "" : shownName(item.service, item.host, serviceName),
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
