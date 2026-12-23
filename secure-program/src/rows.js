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

// The labels of hidden definitions that have a name and an image in the two tables. An event of a
// hidden definition states the host of the definition as its provider and the label of the
// definition beside it (labelOf). A label is a name the operator gave a server, so a label
// outside this list shows as it is, without an image: a row of a hidden definition never shows
// the name or the image of a provider whose definition is public.
//
// A name of this list is also the name of the definition that server had while its text was
// public. A reader cannot look such a name up in the definition file, so a row of an event of
// that definition shows the host its event states under the name, as a row of a hidden
// definition does (hostOf).
const LABELS = new Set(["paysign", "paysign_test"]);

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

/** The label an event of a hidden definition states, or the empty text for every other event.
 *  The text of a hidden definition is in no public file, so a node writes the one host of the
 *  definition as the provider of its events, and beside it the label of the definition: the name
 *  the operator gave that server (1 to 64 characters of a to z, 0 to 9 and _, the first of them a
 *  letter). What a node established of the server is the host. */
function labelOf(event) {
  return typeof event.label === "string" && /^[a-z][a-z0-9_]{0,63}$/.test(event.label) ? event.label : "";
}

/** The host a row shows under its name, or the empty text for a row that shows none. An event of
 *  a hidden definition (one with a label) states that host as its provider. An event of a
 *  definition whose name is one of LABELS states it as the host of its request, and such an event
 *  that names no host (a merge, a revocation without an address) shows none. */
function hostOf(event, provider, label) {
  if (label !== "") return provider;
  return LABELS.has(provider) ? textOf(event.host) : "";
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
    merge: "", label: "", host: "",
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
  // Only an event of a call under a provider definition has a label and a host under its name.
  if (kind === "provider_request" || kind === "token_exchange" || kind === "token_revoke" ||
      kind === "token_refresh" || kind === "token_merge") {
    item.label = labelOf(event);
    item.host = hostOf(event, provider, item.label);
  }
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
 *  so one setting is one row for as long as it lasts. An off that follows an off, in the order of
 *  the generations of the records given, is no item of its own: a node records an off of a new
 *  generation for every off command it takes, also where off came first already, so one turning
 *  off can leave several generations of off. The delegation went off at the earliest of them.
 *  An on of the generation after an on of the same period is no item of its own either, where
 *  that earlier on is the setting that leads among the records of its generation: the first
 *  turning on of a key leaves the same on in two generations (firstOn in delegation.js), and so
 *  does a change that sets the period the key has. The delegation is on for that period since
 *  the earlier of the two. Where the records of the earlier generation hold an off, or an on of a
 *  shorter period, that one leads there, and the on of the later generation may be a turning on
 *  from that off or a longer period set on that on: it is an item of its own, so that no turning
 *  on and no longer period goes without a row. */
function settingRows(records) {
  const groups = new Map();
  for (const record of records) {
    const name = String(record.gen) + "." + record.state + "." + String(record.days);
    const first = groups.get(name);
    if (first === undefined || record.time_ms < first.time_ms) groups.set(name, record);
  }
  // In the order of the generations; within one generation off comes last, as it leads there.
  const ordered = Array.from(groups.values()).sort(function (a, b) {
    return a.gen !== b.gen ? a.gen - b.gen : a.state === b.state ? 0 : a.state === "off" ? 1 : -1;
  });
  // The setting that leads among the records of each generation.
  const leading = new Map();
  for (const record of ordered) {
    const top = leading.get(record.gen);
    if (top === undefined || leads(record, top)) leading.set(record.gen, record);
  }
  const items = [];
  // The item of each on, by its generation and its period.
  const ons = new Map();
  let off = null;
  for (const record of ordered) {
    if (record.state === "off" && off !== null) {
      if (record.time_ms < off.time_ms) off.time_ms = record.time_ms;
      continue;
    }
    if (record.state === "on") {
      off = null;
      const top = leading.get(record.gen - 1);
      const before = top !== undefined && top.state === "on" && top.days === record.days
        ? ons.get(String(record.gen - 1) + "." + String(record.days)) : undefined;
      if (before !== undefined) {
        if (record.time_ms < before.time_ms) before.time_ms = record.time_ms;
        ons.set(String(record.gen) + "." + String(record.days), before);
        continue;
      }
    }
    const item = newItem(record.tail, record.time_ms, record.state === "on" ? "access_on" : "access_off");
    item.detail = record.state === "on" ? String(record.days) : "";
    items.push(item);
    if (record.state === "on") ons.set(String(record.gen) + "." + String(record.days), item);
    off = record.state === "off" ? item : null;
  }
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
 *  and share the day, the provider, the label, the host under the name, the service, the action,
 *  the declared text and the definitions are one row: count is their number and requests are
 *  their requests, earliest first. Every other item is a row of its own. nowMs is the time of the
 *  node at the read; today and yesterday are judged by it and not by the clock of the device.
 *
 *  A row of a hidden definition (an item with a label) has the host of the definition as its
 *  provider, its service and their names, so a definition that reads those names shows the host.
 *  label_name is the name of its label: the name of the table of the providers when the label is
 *  one of LABELS, otherwise the label as it is. The image of such a row is the one of its label,
 *  when the label is one of LABELS. label_name is the empty text on every other row. host is the
 *  host a row shows under its name (hostOf). A definition that knows the two values shows
 *  label_name, where a row has one, as the name of the row, and host under the name. */
function groupRows(items, nowMs) {
  const today = formatTime(nowMs, "date");
  const yesterday = yesterdayKey(nowMs, today);
  const rows = [];
  for (const item of items) {
    const last = rows.length === 0 ? null : rows[rows.length - 1];
    const dayKey = formatTime(item.time_ms, "date");
    if (last !== null && item.kind === "request" && last.kind === "request" && item.opened && last.opened &&
        last.day_key === dayKey && last.provider === item.provider && last.label === item.label &&
        last.host === item.host && last.service === item.service && last.action === item.action &&
        last.context === item.context && last.definitions === item.definitions) {
      last.count += 1;
      last.requests.unshift(requestOf(item));
      continue;
    }
    const hidden = item.label !== "";
    const known = hidden && LABELS.has(item.label);
    const service = SERVICES.get(hidden ? (known ? item.label : "") : item.service);
    const drawn = item.kind === "request" && service !== undefined;
    rows.push({
      id: item.id, time_ms: item.time_ms, time_text: formatTime(item.time_ms, "time"),
      day_key: dayKey, day_offset: dayKey === today ? 0 : dayKey === yesterday ? 1 : 2,
      kind: item.kind, action: item.action,
      provider: item.provider, provider_name: item.provider === "" ? "" : providerName(item.provider),
      service: item.service, service_name: item.service === "" ? "" : serviceName(item.service),
      label: item.label, label_name: known ? providerName(item.label) : item.label, host: item.host,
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
