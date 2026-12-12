// The reading of the credential log: the names that are records, the rows, the pages, the uses of
// the last seven days, and what the device shows when the backend gives no contents.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";

import * as c from "./crypto.mjs";
import { DAY_MS, World, buildSource, failureOf, logPrefix, register } from "./harness.mjs";
import { EarlierDevice, earlierEntry } from "./earlier.mjs";

const SOURCE = buildSource();
const DEFINITIONS = "ab".repeat(32);

/** A device of an app build without protected screens that holds the key the account uses and
 *  knows that no setting is recorded. */
function reader(world, options) {
  const device = new EarlierDevice(world, Object.assign({ userId: "user-1" }, options || {}));
  const keys = device.holdEarlierKey();
  register(world, device.userId, keys);
  device.store.set("delegation." + keys.keyId, JSON.stringify({ v: 1, setting: null, off_pending: false, period_days: 30 }));
  device.load(SOURCE);
  return { device: device, keys: keys, node: { keyId: keys.keyId, nameKey: keys.nameKey, logPk: keys.logPk } };
}

function request(timeMs, more) {
  return Object.assign({
    t: "provider_request", time_ms: timeMs, record_id: "r", provider: "google_workspace", definitions: "definitions-v1",
    definitions_sha256: DEFINITIONS, method: "GET", host: "gmail.googleapis.com", path: "/gmail/v1/users/me/messages",
    query: "", body_bytes: 0, body_sha256: "", context: "cli:task",
  }, more || {});
}

function groupsOf(log) {
  return log.days.reduce((all, day) => all.concat(day.groups), []);
}

test("the rows are made from the contents of the records, and requests that follow one another are one row", async () => {
  const world = new World();
  const { device, node } = reader(world);
  const now = world.clock.now;
  world.putEvents(node, [request(now - 3000), request(now - 2000, { path: "/gmail/v1/users/me/messages/abc/def" })], now - 2000);
  world.putEvents(node, [request(now - 1000, { method: "POST", path: "/gmail/v1/users/me/messages/send" })], now - 1000);
  world.putEvents(node, [{ t: "token_refresh", time_ms: now - 500, provider: "slack", host: "slack.com", path: "/api/oauth.v2.access" }], now - 500);
  world.putEvents(node, [{ t: "brand_new_kind", time_ms: now - 400 }], now - 400);
  world.putSetting(node, { gen: 5, state: "on", days: 14 }, now - 100);
  const log = await device.run("read_log", { limit: 50 });
  assert.equal(log.status, "verified");
  assert.equal(log.verified_ms, now);
  assert.equal(log.has_more, false);
  const groups = groupsOf(log);
  assert.deepEqual(groups.map((group) => group.kind), ["grant_renewed", "other", "signed_in", "request", "request"]);
  const sent = groups[3];
  assert.equal(sent.action, "send_mail");
  assert.equal(sent.service, "gmail");
  assert.equal(sent.service_name, "Gmail");
  assert.equal(sent.icon_image, "ui_image/product-gmail");
  assert.equal(sent.context_kind, "task");
  assert.equal(sent.verified, true);
  const read = groups[4];
  assert.equal(read.action, "read");
  assert.equal(read.count, 2);
  assert.deepEqual(read.requests.map((one) => one.time_ms), [now - 3000, now - 2000]);
  assert.equal(read.requests[0].target, "gmail.googleapis.com/gmail/v1/users/me/messages");
  assert.equal(read.requests[1].target_short, String.fromCharCode(0x2026) + "/abc/def");
  assert.equal(groups[2].provider_name, "Slack");
  assert.equal(groups[0].detail, "");
  // The uses of the last seven days: the requests, and not the refresh of a token.
  assert.deepEqual(log.summary, { uses: 3, truncated: false });
  assert.equal(device.state.log.status, "verified");
});

test("the row of the provider of a hidden definition names the host of its event", async () => {
  const world = new World();
  const { device, node } = reader(world);
  const now = world.clock.now;
  // The name of such a provider is the hash of its opening, and no table holds it.
  const hidden = "hidden_" + "5c".repeat(32);
  const stated = { provider: hidden, definitions: "definitions-v9", definitions_sha256: DEFINITIONS };
  const at = { provider: hidden, method: "POST", host: "mcp.example.com", path: "/mcp" };
  const token = { host: "mcp.example.com", path: "/oauth/token" };
  world.putEvents(node, [Object.assign({ t: "token_exchange", time_ms: now - 6000, record_id: "r" }, token, stated)], now - 6000);
  world.putEvents(node, [request(now - 5000, at), request(now - 4000, at)], now - 4000);
  world.putEvents(node, [Object.assign({ t: "token_refresh", time_ms: now - 3000, record_id: "r" }, token, stated)], now - 3000);
  world.putEvents(node, [Object.assign({ t: "token_merge", time_ms: now - 2000, record_id: "r", previous_record_id: "q", host: "mcp.example.com" }, stated)], now - 2000);
  world.putEvents(node, [Object.assign({ t: "token_revoke", time_ms: now - 1000, record_id: "r", host: "mcp.example.com", path: "", sent: false }, stated)], now - 1000);
  const groups = groupsOf(await device.run("read_log", { limit: 50 }));
  assert.deepEqual(groups.map((group) => group.kind), ["disconnected", "signed_in", "signed_in", "request", "connected"]);
  const [revoked, merged, refreshed, requests, connected] = groups;
  // The requests are one row of the provider: the rows are grouped by its name, as every provider.
  assert.equal(requests.count, 2);
  assert.deepEqual([requests.provider, requests.service], [hidden, hidden]);
  assert.deepEqual([requests.provider_name, requests.service_name, requests.icon_image], ["mcp.example.com", "mcp.example.com", ""]);
  assert.equal(requests.requests[0].target, "mcp.example.com/mcp");
  // Every row of the provider names the host, and a token event that sent a request lists the
  // address the token went to: the token address at the exchange and at the refresh.
  assert.deepEqual(groups.map((group) => group.provider_name), Array(5).fill("mcp.example.com"));
  for (const row of [connected, refreshed]) {
    assert.deepEqual(row.requests.map((one) => [one.method, one.target]), [["POST", "mcp.example.com/oauth/token"]]);
  }
  // A merge and a revocation that sent no request list no request.
  assert.deepEqual([merged.requests, revoked.requests], [[], []]);
});

test("a token event lists its request only for the provider of a hidden definition", async () => {
  const world = new World();
  const { device, node } = reader(world);
  const now = world.clock.now;
  const hidden = "hidden_" + "5c".repeat(32);
  const revoke = { t: "token_revoke", time_ms: now - 3000, record_id: "r", host: "mcp.example.com", path: "/oauth/revoke", sent: true };
  const refresh = { t: "token_refresh", time_ms: now - 2000, record_id: "r", host: "slack.com", path: "/api/oauth.v2.access" };
  // A name that only begins like the name of a hidden definition is a name as every other.
  const near = { t: "token_refresh", time_ms: now - 1000, record_id: "r", host: "mcp.example.com", path: "/oauth/token" };
  world.putEvents(node, [Object.assign({ provider: hidden }, revoke)], now - 3000);
  world.putEvents(node, [Object.assign({ provider: "slack" }, refresh)], now - 2000);
  world.putEvents(node, [Object.assign({ provider: "hidden_slack" }, near)], now - 1000);
  const [named, full, revoked] = groupsOf(await device.run("read_log", { limit: 50 }));
  assert.deepEqual(revoked.requests.map((one) => [one.method, one.target]), [["POST", "mcp.example.com/oauth/revoke"]]);
  assert.deepEqual([full.provider_name, full.requests], ["Slack", []]);
  assert.deepEqual([named.provider_name, named.requests], ["hidden_slack", []]);
});

test("an event of a provider outside the tables shows the name of the provider and no image", async () => {
  const world = new World();
  const { device, node } = reader(world);
  const now = world.clock.now;
  world.putEvents(node, [request(now - 1000, { provider: "acme", method: "POST", host: "mcp.example.org", path: "/mcp" })], now - 1000);
  const row = groupsOf(await device.run("read_log", { limit: 50 }))[0];
  assert.equal(row.kind, "request");
  assert.deepEqual([row.provider_name, row.service_name, row.icon_image], ["acme", "acme", ""]);
});

test("the vault events are rows with the name and the place of the value", async () => {
  const world = new World();
  const { device, node } = reader(world);
  const now = world.clock.now;
  world.putEvents(node, [{ t: "secret_release", time_ms: now - 900, record_id: "r", kind: "vault_secret", field: "value", origin: "https://pay.shop.example/checkout", name: "SHOP_KEY" }], now - 900);
  world.putEvents(node, [{ t: "secret_release", time_ms: now - 950, one_time_id: "two", kind: "one_time", field: "value", origin: "tel:+8215881234", name: "RESIDENT_NUMBER", context: "phone:keypad" }], now - 950);
  world.putEvents(node, [{ t: "totp_code", time_ms: now - 800, record_id: "r", origin: "https://login.example" }], now - 800);
  world.putEvents(node, [{ t: "secret_release", time_ms: now - 700, record_id: "r", kind: "vault_secret", field: "value", origin: "shell", name: "API_KEY", context: "shell:command" }], now - 700);
  world.putEvents(node, [{ t: "secret_store", time_ms: now - 600, record_id: "r", kind: "vault_password", provider: "vault" }], now - 600);
  world.putEvents(node, [{ t: "one_time_deposit", time_ms: now - 500, one_time_id: "one", name: "OTP_VALUE", sites: "any" }], now - 500);
  world.putEvents(node, [{ t: "one_time_deposit", time_ms: now - 480, one_time_id: "one", name: "OTP_VALUE", sites: "any" }], now - 480);
  world.putEvents(node, [{ t: "one_time_deposit", time_ms: now - 490, one_time_id: "one", name: "OTP_VALUE", sites: "any" }], now - 490);
  world.putEvents(node, [{ t: "one_time_discard", time_ms: now - 300, one_time_id: "one", name: "OTP_VALUE" }], now - 300);
  world.putEvents(node, [{ t: "one_time_discard", time_ms: now - 400, one_time_id: "one", name: "OTP_VALUE" }], now - 400);
  const log = await device.run("read_log", { limit: 50 });
  const groups = groupsOf(log);
  assert.deepEqual(groups.map((group) => group.kind),
    ["one_time_discarded", "one_time_kept", "secret_saved", "handed", "code", "filled", "pressed"]);
  // A value that was handed out for the keypad of a call names the number of the call.
  assert.deepEqual([groups[6].name, groups[6].detail], ["RESIDENT_NUMBER", "+8215881234"]);
  // The text the caller declared for that use is not shown as it is: the row says it by its kind.
  assert.deepEqual([groups[6].context, groups[6].context_kind], ["phone:keypad", ""]);
  assert.equal(groups[0].time_ms, now - 400);
  // The three nodes of the account each recorded the deposit: one row, at the earliest time.
  assert.equal(groups[1].time_ms, now - 500);
  // A value that was handed to a command of the shell names no place, and the text its caller
  // declared is not shown as it is.
  assert.deepEqual([groups[3].name, groups[3].detail, groups[3].context_kind], ["API_KEY", "", ""]);
  assert.equal(groups[2].field, "vault_password");
  assert.equal(groups[5].name, "SHOP_KEY");
  assert.equal(groups[5].detail, "pay.shop.example");
  assert.deepEqual(log.summary, { uses: 4, truncated: false });
});

test("the row of a value that was filled in shows the host of the origin as its event wrote it", async () => {
  const world = new World();
  const { device, node, keys } = reader(world);
  const now = world.clock.now;
  // The origin and what the row shows of it: the text between the scheme and the port, whatever
  // characters it holds, within a length and without line breaks.
  const origins = [
    ["https://shop.example", "shop.example"],
    ["https://pay.shop.example:8443", "pay.shop.example"],
    ["https://my_shop.example", "my_shop.example"],
    ["https://my_shop.example:443", "my_shop.example"],
    ["https://[2001:db8::1]:8443", "[2001:db8::1]"],
    ["https://[2001:db8::1]", "[2001:db8::1]"],
    ["https://10.0.0.1:8080", "10.0.0.1"],
    ["https://" + "a".repeat(300) + ".example", "a".repeat(256)],
    ["https://line\nbreak.example", "linebreak.example"],
    ["https://Shop.example", "Shop.example"],
    // What follows the colon, or the brackets, is no port: the text stays as it is.
    ["https://shop.example:80a", "shop.example:80a"],
    ["https://[::1]other.example:443", "[::1]other.example:443"],
  ];
  origins.forEach((pair, at) => {
    const event = at % 2 === 0
      ? { t: "secret_release", time_ms: now - 1000 * (at + 1), record_id: "r", kind: "vault_password", field: "password", origin: pair[0], name: "" }
      : { t: "totp_code", time_ms: now - 1000 * (at + 1), record_id: "r", origin: pair[0] };
    world.putEvents(node, [event], now - 1000 * (at + 1));
  });
  // The records the nodes before the rebuild wrote show their origins the same way.
  world.earlier.entries.set("user-1", [
    earlierEntry(keys, "user-1", [{ t: "secret_released", time_ms: now - 60000, field: "password", origin: "https://old_shop.example:8443" }], now - 60000, 1),
    earlierEntry(keys, "user-1", [{ t: "totp_issued", time_ms: now - 61000, origin: "https://[::1]:9000" }], now - 61000, 2),
  ]);
  const log = await device.run("read_log", { limit: 50 });
  const groups = groupsOf(log);
  assert.deepEqual(groups.map((group) => group.detail), origins.map((pair) => pair[1]).concat(["old_shop.example", "[::1]"]));
  assert.deepEqual(groups.map((group) => group.kind),
    ["filled", "code", "filled", "code", "filled", "code", "filled", "code", "filled", "code", "filled", "code", "filled", "code"]);
});

test("a backend that gives no contents takes no record off the screen and changes no count", async () => {
  const build = (withhold) => {
    const world = new World();
    world.withholdBodies = withhold;
    const made = reader(world);
    const now = world.clock.now;
    for (let i = 0; i < 12; i += 1) world.putEvents(made.node, [request(now - 1000 * (i + 1)), request(now - 1000 * (i + 1))], now - 1000 * (i + 1));
    world.putEvents(made.node, [{ t: "token_refresh", time_ms: now - 50, provider: "slack" }], now - 50);
    return made;
  };
  const full = await build(false).device.run("read_log", { limit: 50 });
  const bare = await build(true).device.run("read_log", { limit: 50 });
  assert.deepEqual(bare.summary, full.summary);
  assert.equal(full.summary.uses, 24);
  const count = (log) => groupsOf(log).reduce((sum, group) => sum + group.count, 0);
  assert.equal(count(bare), count(full));
  assert.equal(groupsOf(bare).length, 13);
  assert.ok(groupsOf(bare).every((group) => group.kind === "other" && group.provider === ""));
});

test("a content with another hash and a content that does not open are rows from the name", async () => {
  const world = new World();
  const { device, node, keys } = reader(world);
  const now = world.clock.now;
  const tail = world.putEvents(node, [request(now - 1000)], now - 1000);
  const name = logPrefix(keys.keyId) + "/e/" + tail;
  world.records.set(name, crypto.randomBytes(80));
  const other = world.putEvents({ keyId: keys.keyId, nameKey: keys.nameKey, logPk: c.x25519PublicKey(crypto.randomBytes(32)) }, [request(now - 500)], now - 500);
  assert.equal(typeof other, "string");
  const log = await device.run("read_log", { limit: 50 });
  const groups = groupsOf(log);
  assert.equal(groups.length, 2);
  assert.ok(groups.every((group) => group.kind === "other"));
  assert.equal(log.summary.uses, 2);
});

test("names without the tag of the key are no records: not shown, not counted, no problem", async () => {
  const world = new World();
  const { device, node, keys } = reader(world);
  const now = world.clock.now;
  world.putEvents(node, [request(now - 1000)], now - 1000);
  const head = logPrefix(keys.keyId);
  for (let i = 0; i < 5000; i += 1) {
    const rtime = String(9999999999999 - (now - 2000 - i)).padStart(13, "0");
    world.records.set(head + "/e/" + rtime + ".provider_request-9." + c.b64u(crypto.randomBytes(32)) + "." + c.b64u(crypto.randomBytes(32)), Buffer.alloc(1));
  }
  world.records.set(head + "/s/" + String(9999999999999 - now).padStart(13, "0") + ".99.on.30." + c.b64u(crypto.randomBytes(32)) + "." + c.b64u(crypto.randomBytes(32)), Buffer.alloc(1));
  world.records.set(head + "/e/not-a-name", Buffer.alloc(1));
  const log = await device.run("read_log", { limit: 50 });
  assert.equal(groupsOf(log).length, 1);
  assert.equal(log.summary.uses, 1);
  assert.equal(device.state.log.status, "verified");
  assert.equal(device.state.grant.state, "off");
  assert.equal(JSON.stringify(device.state).indexOf("attention"), -1);
});

/** Puts count names that are no records of the key before its records in the list: their times
 *  are later than the time of any record a test of this file writes. */
function putOthers(world, keys, count) {
  const head = logPrefix(keys.keyId);
  const now = world.clock.now;
  for (let i = 0; i < count; i += 1) {
    const rtime = String(9999999999999 - (now - 1000 - i)).padStart(13, "0");
    world.records.set(head + "/e/" + rtime + ".provider_request-1." + c.b64u(crypto.randomBytes(32)) + "." + c.b64u(crypto.randomBytes(32)), Buffer.alloc(1));
  }
}

/** The requests for a list of the event records that the reading of the rows made (the count of
 *  the last seven days asks with a time the list ends at). */
function rowLists(world) {
  return world.lists.filter((entry) => entry.family === "e" && entry.until_ms === 0);
}

test("the reading goes on by itself past the pages whose names are no records", async () => {
  for (const plain of [false, true]) {
    const world = new World();
    world.plainLists = plain;
    const { device, node, keys } = reader(world);
    const now = world.clock.now;
    // 2,500 names that are no records lie before the one record in the list. No node holds the
    // delegation of the key, so the list carries them and the device tells them from the record.
    world.putEvents(node, [request(now - 9000000)], now - 9000000);
    putOthers(world, keys, 2500);
    const first = await device.run("read_log", { limit: 50 });
    assert.equal(groupsOf(first).length, 1);
    assert.equal(first.has_more, false);
    assert.equal(first.status, "verified");
    assert.deepEqual(first.summary, { uses: 1, truncated: false });
    assert.equal(rowLists(world).length, 3);
    assert.ok(rowLists(world).every((entry) => entry.sifted === false));
    assert.equal(device.runtime.log_pages.length, 0);
    assert.equal(JSON.stringify(device.state).indexOf("attention"), -1);
  }
});

test("more such names than one reading passes leave the list unended, and the reading goes on from its place", async () => {
  const world = new World();
  const { device, node, keys } = reader(world);
  const now = world.clock.now;
  world.putEvents(node, [request(now - 9000000)], now - 9000000);
  putOthers(world, keys, 15000);
  // The first content reads its first page and twelve more: 13,000 names, none of them a record.
  const first = await device.run("read_log", { limit: 50 });
  assert.equal(groupsOf(first).length, 0);
  assert.equal(first.has_more, true);
  assert.equal(first.status, "verified");
  assert.equal(rowLists(world).length, 13);
  // The screen of such a build reads on from a place, also behind a page without a row.
  assert.equal(device.runtime.log_pages.length, 1);
  const second = await device.run("read_log_page", { before_ms: device.runtime.log_pages[0].before_ms });
  assert.equal(second.has_more, false);
  assert.equal(second.days.reduce((sum, day) => sum + day.groups.length, 0), 1);
  assert.equal(rowLists(world).length, 16);
  assert.equal(JSON.stringify(device.state).indexOf("attention"), -1);
});

test("a node that holds the delegation leaves the names that are no records out of the list", async () => {
  const world = new World();
  const { device, node, keys } = reader(world);
  const now = world.clock.now;
  world.putSetting(node, { gen: 5, state: "on", days: 14 }, now - 5000);
  for (const one of world.nodes) {
    one.delegations.set(keys.keyId, {
      userId: "user-1", signPk: c.b64u(keys.signPk), logPk: c.b64u(keys.logPk), userKey: c.b64u(keys.userKey), days: 14,
      deadline: now + 14 * DAY_MS, oneTimes: new Map(),
    });
  }
  world.putEvents(node, [request(now - 9000000)], now - 9000000);
  // 20,000 names that are no records: the node passes 8,000 of them with one request and states
  // the name it came to, so the three requests of the first content reach the record.
  putOthers(world, keys, 20000);
  const first = await device.run("read_log", { limit: 50 });
  assert.equal(groupsOf(first).filter((group) => group.kind === "request").length, 1);
  assert.equal(first.has_more, false);
  assert.equal(first.status, "verified");
  assert.deepEqual(first.summary, { uses: 1, truncated: false });
  assert.equal(rowLists(world).length, 3);
  assert.ok(rowLists(world).every((entry) => entry.sifted === true));
  assert.equal(JSON.stringify(device.state).indexOf("attention"), -1);
});

test("a page without a name that does not say the list ended is a page that was not read", async () => {
  const world = new World();
  const { device, node, keys } = reader(world);
  const now = world.clock.now;
  world.putSetting(node, { gen: 5, state: "on", days: 14 }, now - 5000);
  for (let i = 0; i < 150; i += 1) world.putEvents(node, [request(now - 60000 * (i + 1), { path: "/gmail/v1/users/me/messages/" + i })], now - 60000 * (i + 1));
  const kept = device.kept("delegation." + keys.keyId);
  // The node lists no name and says that the list goes on.
  world.listLimit = 0;
  assert.equal(await failureOf(device.run("read_log", { limit: 50 })), "log_store_unreachable");
  assert.deepEqual(device.kept("delegation." + keys.keyId), kept);
  assert.equal(device.kept("log." + keys.keyId), null);
  // The same answer for an older page leaves the reading where it stood.
  world.listLimit = 100;
  const first = await device.run("read_log", { limit: 50 });
  assert.equal(first.has_more, true);
  assert.equal(device.kept("delegation." + keys.keyId).setting.state, "on");
  world.listLimit = 0;
  const place = device.runtime.log_pages[0];
  assert.equal(await failureOf(device.run("read_log_page", { before_ms: place.before_ms })), "log_store_unreachable");
  world.listLimit = 100;
  const second = await device.run("read_log_page", { before_ms: place.before_ms });
  assert.equal(second.days.reduce((sum, day) => sum + day.groups.length, 0) > 0, true);
  assert.equal(JSON.stringify(device.state).indexOf("attention"), -1);
});

test("the uses of the last seven days are judged by the time of the node", async () => {
  for (const skew of [-2 * 365 * DAY_MS, 2 * 365 * DAY_MS]) {
    const world = new World();
    const { device, node } = reader(world, { clockSkewMs: skew });
    const now = world.clock.now;
    world.putEvents(node, [request(now - 6 * DAY_MS)], now - 6 * DAY_MS);
    world.putEvents(node, [request(now - 8 * DAY_MS), request(now - 8 * DAY_MS)], now - 8 * DAY_MS);
    world.putEvents(node, [{ t: "mail_request", time_ms: now - DAY_MS, provider: "naver_mail", action: "search", host: "imap.naver.com", port: 993, recipients: 0 }], now - DAY_MS);
    const log = await device.run("read_log", { limit: 50 });
    assert.deepEqual(log.summary, { uses: 2, truncated: false });
    assert.equal(groupsOf(log).length, 3);
    // Today and yesterday are judged by the time of the node as well.
    assert.equal(log.days[0].offset, 1);
  }
});

test("the uses beyond the first page are read with more requests, three at most", async () => {
  const world = new World();
  const { device, node } = reader(world);
  const now = world.clock.now;
  for (let i = 0; i < 40; i += 1) world.putEvents(node, [request(now - 60000 * (i + 1))], now - 60000 * (i + 1));
  world.listLimit = 10;
  const log = await device.run("read_log", { limit: 50 });
  // The first page counts 10 names and three more requests 10 each.
  assert.deepEqual(log.summary, { uses: 40, truncated: false });
  const short = new World();
  const made = reader(short);
  for (let i = 0; i < 60; i += 1) short.putEvents(made.node, [request(short.clock.now - 60000 * (i + 1))], short.clock.now - 60000 * (i + 1));
  short.listLimit = 10;
  const cut = await made.device.run("read_log", { limit: 50 });
  assert.deepEqual(cut.summary, { uses: 40, truncated: true });
});

test("the older records are read page by page from where the reading stands", async () => {
  const world = new World();
  const { device, node } = reader(world);
  const now = world.clock.now;
  for (let i = 0; i < 250; i += 1) {
    world.putEvents(node, [{ t: "token_refresh", time_ms: now - 60000 * (i + 1), provider: "slack" }], now - 60000 * (i + 1));
  }
  const first = await device.run("read_log", { limit: 50 });
  assert.equal(first.has_more, true);
  assert.equal(groupsOf(first).length, 100);
  assert.equal(device.runtime.log_pages.length, 1);
  const place = device.runtime.log_pages[0];
  assert.equal(place.opened, false);
  assert.equal(place.rows, 100);
  const calling = device.call("read_log_page", { before_ms: String(place.before_ms) });
  assert.equal(device.runtime.log_pages[0].opened, true);
  const second = await world.clock.until(calling);
  assert.equal(second.has_more, true);
  assert.equal(second.days.reduce((sum, day) => sum + day.groups.length, 0), 100);
  assert.equal(device.runtime.log_pages.length, 2);
  // The same page asked for again is given as it was read, with no request.
  const requests = world.requests.length;
  assert.deepEqual(await device.run("read_log_page", { before_ms: place.before_ms }), second);
  assert.equal(world.requests.length, requests);
  const third = await device.run("read_log_page", { before_ms: device.runtime.log_pages[1].before_ms });
  assert.equal(third.has_more, false);
  assert.equal(third.days.reduce((sum, day) => sum + day.groups.length, 0), 50);
  assert.equal(device.runtime.log_pages.length, 2);
  const times = groupsOf(first).concat(groupsOf(second), groupsOf(third)).map((group) => group.time_ms);
  assert.equal(new Set(times).size, 250);
  assert.deepEqual(times, times.slice().sort((a, b) => b - a));
});

test("the records the nodes before the rebuild wrote are rows among the others, in the order of their time", async () => {
  const world = new World();
  const { device, node, keys } = reader(world);
  const now = world.clock.now;
  world.putEvents(node, [request(now - 1000)], now - 1000);
  world.earlier.entries.set("user-1", [
    earlierEntry(keys, "user-1", [{ t: "provider_request", time_ms: now - 5000, provider: "slack", method: "POST", host: "slack.com", path: "/api/chat.postMessage", context: "cli:x" }], now - 5000, 2),
    earlierEntry(keys, "user-1", [{ t: "grant_accepted", not_after_ms: now - 9000 + 14 * DAY_MS }], now - 9000, 1),
    earlierEntry(keys, "user-1", [{ t: "credential_opened", time_ms: now - 7000, provider: "notion" }], now - 7000, 3),
    earlierEntry(c.deriveKeys(crypto.randomBytes(32)), "user-1", [{ t: "grant_revoked" }], now - 6000, 1),
    { time_ms: now - 4000, body: "not a record" },
  ]);
  const log = await device.run("read_log", { limit: 50 });
  const groups = groupsOf(log);
  assert.deepEqual(groups.map((group) => group.kind), ["request", "request", "used", "grant_renewed"]);
  assert.equal(groups[1].action, "send_message");
  assert.equal(groups[1].provider_name, "Slack");
  assert.equal(groups[3].detail, "");
  // The uses of the last seven days count the names the node listed only.
  assert.deepEqual(log.summary, { uses: 1, truncated: false });
  // A failure of that route shows the log without those rows.
  const failing = new World();
  const made = reader(failing);
  failing.putEvents(made.node, [request(failing.clock.now - 1000)], failing.clock.now - 1000);
  failing.fault({ path: "/api/secure/earlier-log" }, { status: 503, detail: "unavailable" });
  const without = await made.device.run("read_log", { limit: 50 });
  assert.equal(groupsOf(without).length, 1);
  assert.equal(without.status, "verified");
});

test("what the nodes before the rebuild recorded about the delegation from the first setting record of the key on is no row", async () => {
  const world = new World();
  const { device, node, keys } = reader(world);
  const now = world.clock.now;
  const moved = now - 10 * 60000;
  // The setting record of the move, and the grants the nodes before the rebuild revoked right
  // after it: two nodes, one record each.
  world.putSetting(node, { gen: 5, state: "on", days: 14 }, moved);
  world.earlier.entries.set("user-1", [
    earlierEntry(keys, "user-1", [{ t: "grant_revoked" }], moved + 900, 2, 7),
    earlierEntry(keys, "user-1", [{ t: "grant_revoked" }], moved + 400, 2, 6),
    // A use one of those nodes recorded after the move stays a row.
    earlierEntry(keys, "user-1", [{ t: "provider_request", time_ms: moved + 200, provider: "slack", method: "POST", host: "slack.com", path: "/api/chat.postMessage", context: "cli:x" }], moved + 200, 2, 5),
    // A grant within the slack before the setting record: the program before the rebuild renewed
    // it when the app opened, right before this program moved the setting.
    earlierEntry(keys, "user-1", [{ t: "grant_accepted", not_after_ms: moved - 5000 + 14 * DAY_MS }], moved - 5000, 2, 4),
    // What the user did before the move stays: turned the access off, and on before that.
    earlierEntry(keys, "user-1", [{ t: "grant_revoked" }], moved - 3600000, 2, 3),
    earlierEntry(keys, "user-1", [{ t: "grant_accepted", not_after_ms: moved - 7200000 + 30 * DAY_MS }], moved - 7200000, 2, 2),
  ]);
  const log = await device.run("read_log", { limit: 50 });
  const groups = groupsOf(log);
  assert.deepEqual(groups.map((group) => [group.kind, group.time_ms]), [
    ["request", moved + 200],
    ["grant_renewed", moved],
    ["grant_revoked", moved - 3600000],
    ["grant_renewed", moved - 7200000],
  ]);

  // A reading that did not learn the setting records cannot tell which grant events came after
  // the move: it shows none of them, and the uses stay.
  const unread = new World();
  const other = reader(unread);
  const then = unread.clock.now;
  unread.putEvents(other.node, [request(then - 1000)], then - 1000);
  unread.earlier.entries.set("user-1", [
    earlierEntry(other.keys, "user-1", [{ t: "grant_revoked" }], then - 2000, 2, 2),
    earlierEntry(other.keys, "user-1", [{ t: "provider_request", time_ms: then - 3000, provider: "slack", method: "POST", host: "slack.com", path: "/api/chat.postMessage", context: "cli:x" }], then - 3000, 2, 1),
  ]);
  // The list of the setting records is the first request of the read; the list of the event
  // records follows it and is answered.
  unread.fault({ path: "/api/secure/v4/log/list" }, { status: 503, detail: "unavailable" }, 1);
  const partial = await other.device.run("read_log", { limit: 50 });
  assert.deepEqual(groupsOf(partial).map((group) => group.kind), ["request", "request"]);
});

test("a list that cannot be read is a failure of the read and no state of a problem", async () => {
  const world = new World();
  const { device } = reader(world);
  await device.event("session_ready");
  world.fault({ path: "/api/secure/v4/log/list" }, { status: 429, detail: "too_many_requests" });
  assert.equal(await failureOf(device.run("read_log", { limit: 50 })), "log_store_unreachable");
  world.clearFaults();
  world.fault({ path: "/api/secure/v4/log/list" }, { transport: true });
  assert.equal(await failureOf(device.run("read_log", { limit: 50 })), "log_store_unreachable");
  assert.equal(device.state.log.status, "pending");
  assert.equal(JSON.stringify(device.state).indexOf("attention"), -1);
  assert.deepEqual(Array.from(device.store.keys()).sort(), ["account", "delegation." + device.state.key_id].sort());
});

test("a read whose answers do not come ends by its time and holds no procedure of the user back", async () => {
  const world = new World();
  const { device, keys } = reader(world);
  await device.event("session_ready");
  world.fault({ path: "/api/secure/v4/log/list" }, { delayMs: 60000 });
  const started = world.clock.now;
  const reading = device.call("read_log", { limit: 50 });
  await world.clock.flush();
  // The turning on and off of the delegation does not wait for the read.
  await device.run("set_delegation", { enabled: true });
  await device.run("set_delegation", { enabled: false });
  assert.equal(world.clock.now, started);
  assert.equal(device.kept("delegation." + keys.keyId).setting.state, "off");
  assert.equal(await failureOf(world.clock.until(reading)), "log_store_unreachable");
  assert.ok(world.clock.now - started <= 10000);
});

test("a list a node signed for another request is not read", async () => {
  const world = new World();
  const { device, node } = reader(world);
  world.putEvents(node, [request(world.clock.now - 1000)], world.clock.now - 1000);
  // The backend gives the list of an earlier request again.
  let kept = null;
  const original = world.nodes[0].list.bind(world.nodes[0]);
  world.nodes[0].list = (asked) => {
    if (kept === null) kept = original(asked);
    return kept;
  };
  await device.run("read_log", { limit: 50 }).catch(() => null);
  assert.equal(await failureOf(device.run("read_log", { limit: 50 })), "log_store_unreachable");
});
