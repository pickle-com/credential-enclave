// The protected screens of an app build that has them: what the program hands each screen and
// takes from it, the confirmation that comes too early, the screen that goes away, the access log
// screen, the screen that makes the key, the screen of the mail app password and the screens of
// the transfer of a master key.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";

import * as c from "./crypto.mjs";
import {
  CONTRACT, DAY_MS, Device, World, act, arm, bareScreens, buildSource, emptyScreens, failureOf, gate, open, openFails,
  register,
} from "./harness.mjs";

const SOURCE = buildSource({ screens: bareScreens() });

/** A device that holds the key the account uses. */
function keyed(world, options) {
  const device = new Device(world, Object.assign({ userId: "user-1" }, options || {}));
  const keys = device.holdKey((options || {}).masterKey);
  register(world, device.userId, keys);
  device.load(SOURCE);
  return { device: device, keys: keys };
}

function nodeKeys(keys) {
  return { keyId: keys.keyId, nameKey: keys.nameKey, logPk: keys.logPk };
}

function setting(gen, state, days) {
  return { gen: gen, state: state, days: days };
}

/** A device that holds the key the account uses and knows that its delegation is on. */
async function delegated(world, days, options) {
  const made = keyed(world, options);
  world.putSetting(nodeKeys(made.keys), setting(41, "on", days === undefined ? 7 : days), world.clock.now - DAY_MS);
  await made.device.event("start");
  return made;
}

function request(timeMs, more) {
  return Object.assign({
    t: "provider_request", time_ms: timeMs, record_id: "r", provider: "google_workspace", definitions: "definitions-v1",
    definitions_sha256: "ab".repeat(32), method: "GET", host: "gmail.googleapis.com", path: "/gmail/v1/users/me/messages",
    query: "", body_bytes: 0, body_sha256: "", context: "cli:task",
  }, more || {});
}

function rowsOf(screen) {
  return screen.values.days.reduce((all, day) => all.concat(day.rows), []);
}

function keyIdOf(entry) {
  return c.keyIdOf(c.bytes(entry.command.sign_pk));
}

/** Holds the answer to the second commands request of a world back until the gate returned is
 *  opened: the request of the second command of a first turning on. late: the nodes handle the
 *  commands of that request only then, too (a test sets world.lateNodes to [] once the request
 *  arrived, for the requests after it). before, when given, runs when that request arrives, before
 *  a node handles it. */
function holdSecondCommands(world, options) {
  const given = options || {};
  const held = gate();
  let arrived = 0;
  world.fault((request) => {
    if (request.path !== "/api/secure/v4/commands") return false;
    arrived += 1;
    if (arrived !== 2) return false;
    if (given.late === true) world.lateNodes = world.nodes.map((node) => node.route);
    if (given.before !== undefined) given.before();
    return true;
  }, { gate: held }, 1);
  return held;
}

// ---- What every screen is handed and takes ----

test("every screen is opened with the values and the actions the contract names", async () => {
  const seen = {};
  const look = async (prepare, name, args) => {
    const world = new World();
    const device = await prepare(world);
    const procedure = await open(device, name, args);
    assert.notEqual(device.screen, null, name + " opened no screen");
    seen[device.screen.screen] = {
      values: Object.keys(device.screen.values).sort(), actions: Object.keys(device.screen.actions).sort(),
    };
    device.closeScreen("dismissed");
    await world.clock.advance(0);
    return procedure.ended;
  };
  const withKey = async (world) => (await delegated(world)).device;
  const waiting = async (world) => {
    const device = new Device(world, { userId: "user-1" });
    register(world, "user-1", c.deriveKeys(crypto.randomBytes(32)));
    device.load(SOURCE);
    return device;
  };
  const fresh = async (world) => {
    const device = new Device(world, { userId: "user-1" });
    device.load(SOURCE);
    return device;
  };
  assert.deepEqual(await look(withKey, "open_access_log", { character_name: "Pickle" }), {});
  assert.equal(await failureOf(look(fresh, "create_key", {})), "cancelled");
  assert.equal(await failureOf(look(withKey, "enter_app_password", { identity: "someone@naver.com" })), "cancelled");
  assert.equal(await failureOf(look(waiting, "begin_transfer", {})), "cancelled");
  assert.equal(await failureOf(look(fresh, "create_key_without_delegation", {})), "cancelled");
  const inChannel = async (world) => {
    const device = await withKey(world);
    device.identityKeyChannels.set("S0CHANNEL", {
      user_id: "user-1", image: new Array(64).fill(1),
      accounts: [{ user_id: "user-1", fingerprint: new Array(16).fill("0A").join(":") }],
    });
    return device;
  };
  assert.deepEqual(await look(inChannel, "open_identity_keys", { channel: "S0CHANNEL" }), {});
  assert.equal(await failureOf(look(withKey, "open_login", { name: "shop.example" })), "cancelled");
  assert.equal(await failureOf(look(withKey, "open_card", { name: "" })), "cancelled");
  assert.deepEqual(await look(withKey, "open_secret", { name: "API_KEY" }), { name: "API_KEY", state: "absent", deleted: false });
  assert.equal(await failureOf(look(withKey, "open_secret_add", {})), "cancelled");
  // The panels: a screen opened at a place of an ordinary screen, on a build that draws panels.
  const lookAt = async (name, args) => {
    const world = new World();
    const device = await withKey(world);
    device.drawsPanels = true;
    const procedure = await open(device, name, Object.assign({ anchor: "place" }, args));
    const panel = device.panels.get("place");
    assert.notEqual(panel, undefined, name + " opened no panel");
    seen[panel.screen] = { values: Object.keys(panel.values).sort(), actions: Object.keys(panel.actions).sort() };
    device.closePanel("place", "dismissed");
    await world.clock.advance(0);
    return procedure.ended;
  };
  assert.equal(await failureOf(lookAt("open_login", { name: "shop.example" })), "cancelled");
  assert.equal(await failureOf(lookAt("open_secret", { name: "API_KEY", sites: "any" })), "cancelled");
  const wanted = {};
  for (const screen of Object.keys(CONTRACT)) {
    wanted[screen] = { values: CONTRACT[screen].values.slice().sort(), actions: CONTRACT[screen].actions.slice().sort() };
  }
  assert.deepEqual(seen, wanted);
});

test("a confirmation within 500 of the moment a screen came to the display does nothing", async () => {
  const world = new World();
  const device = new Device(world, { userId: "user-1" });
  device.load(SOURCE);
  const procedure = await open(device, "create_key", {});
  assert.equal(await failureOf(act(device, "confirm")), "too_early");
  await world.clock.advance(499);
  assert.equal(await failureOf(act(device, "confirm")), "too_early");
  assert.equal(world.sent("/api/secure/v4/account/key").length, 0);
  assert.equal(world.commands.length, 0);
  assert.deepEqual(Array.from(device.keyStore.keys()), []);
  // The app comes back to the screen: the same time is counted once more.
  await world.clock.advance(60000);
  await device.event("foreground");
  assert.equal(await failureOf(act(device, "confirm")), "too_early");
  assert.equal(world.sent("/api/secure/v4/account/key").length, 0);
  await world.clock.advance(500);
  await act(device, "confirm");
  assert.equal((await procedure.ended).key_state, "present");
  // The two set commands of the first turning on of the key, to three nodes each.
  assert.equal(world.received("set").length, 6);
});

test("closing is no confirmation, and a screen the app took away ends its procedure as cancelled", async () => {
  const world = new World();
  const { device, keys } = await delegated(world);
  const before = world.commands.length;
  // A confirmation of the access log screen that comes too early sends no command.
  const log = await open(device, "open_access_log", {});
  assert.equal(await failureOf(act(device, "set_delegation", { enabled: false })), "too_early");
  assert.equal(await failureOf(act(device, "set_days", { days: 3 })), "too_early");
  assert.equal(world.commands.length, before);
  assert.equal(device.kept("delegation." + keys.keyId).setting.state, "on");
  // close and back are taken at once.
  await act(device, "back");
  assert.equal(device.screens[0].closed, "closed");
  assert.deepEqual(await log.ended, {});
  const login = await open(device, "open_login", { name: "shop.example" });
  await act(device, "close");
  assert.equal(await failureOf(login.ended), "cancelled");
  // The end of the session closes the open screen.
  const card = await open(device, "open_card", { name: "" });
  device.signedIn = false;
  await device.event("session", { signed_in: false });
  await world.clock.advance(0);
  assert.equal(device.screen, null);
  assert.equal(await failureOf(card.ended), "cancelled");
});

test("the action that closed a screen decides how its procedure ends", async () => {
  const world = new World();
  const { device } = await delegated(world);
  // The app tells of the closing a moment after the program asked for it.
  device.screenCloseMs = 50;
  const login = await open(device, "open_login", { name: "shop.example", username: "me" });
  await arm(device);
  const saving = device.action("save", { username: "me", password: "pw one-1", totp: "" });
  const closing = device.action("close");
  closing.catch(() => {});
  await world.clock.until(saving);
  assert.equal(await failureOf(world.clock.until(closing)), "screen_closed");
  assert.deepEqual(await world.clock.until(login.ended), { name: "shop.example" });
  assert.equal(world.sent("/api/secure/v4/vault/login", "PUT").length, 1);
});

test("one protected screen is open at a time, and an app build without the screen says so", async () => {
  const world = new World();
  const { device } = await delegated(world);
  const log = await open(device, "open_access_log", {});
  assert.equal(await openFails(device, "open_login", { name: "shop.example" }), "screen_busy");
  await act(device, "close");
  await log.ended;
  // The app is not on the screen: the screen cannot come to the display now. It is the failure an
  // ordinary screen shows nothing for, and not the one of an app build that cannot draw the screen.
  device.foreground = false;
  assert.equal(await openFails(device, "open_access_log", {}), "screen_busy");
  // A program whose definition holds no screen opens none.
  const plain = new Device(world, { userId: "user-1" });
  plain.keyStore.set(Array.from(device.keyStore.keys())[0], Array.from(device.keyStore.values())[0]);
  plain.load(buildSource({ screens: emptyScreens() }));
  assert.equal(await openFails(plain, "open_access_log", {}), "screen_unavailable");
});

// ---- access_log ----

test("the access log screen is drawn from what the device keeps and filled as the records are read", async () => {
  const world = new World();
  const { device, keys } = await delegated(world, 14);
  const now = world.clock.now;
  world.putEvents(nodeKeys(keys), [request(now - 3000)], now - 3000);
  world.putEvents(nodeKeys(keys), [request(now - 1000, { method: "POST", path: "/gmail/v1/users/me/messages/send" })], now - 1000);
  const hold = gate();
  world.fault({ path: "/api/secure/v4/log/list" }, { gate: hold }, 1);
  const procedure = await open(device, "open_access_log", { character_name: "Pickle\nA", character_name_subject: "피클이" });
  const screen = device.screen;
  assert.equal(screen.screen, "access_log");
  assert.deepEqual(screen.values.keys, [{ key_id: keys.keyId, short: keys.keyId.slice(0, 4), current: true }]);
  assert.equal(screen.values.selected, keys.keyId);
  assert.equal(screen.values.selected_current, true);
  assert.equal(screen.values.read_state, "reading");
  assert.deepEqual(screen.values.setting, { state: "on", days: 14 });
  assert.equal(screen.values.setting_read, false);
  assert.equal(screen.values.off_pending, false);
  assert.deepEqual(screen.values.days, []);
  assert.equal(screen.values.summary, null);
  assert.equal(screen.values.character_name, "PickleA");
  assert.equal(screen.values.character_name_subject, "피클이");
  hold.open();
  await world.clock.advance(0);
  assert.equal(screen.values.read_state, "read");
  assert.equal(screen.values.setting_read, true);
  assert.equal(typeof screen.values.read_text, "string");
  assert.deepEqual(rowsOf(screen).map((row) => row.kind), ["request", "request", "access_on"]);
  assert.equal(rowsOf(screen)[0].icon_image, "definition_image/product-gmail");
  assert.deepEqual(screen.values.summary, { uses: 2, truncated: false });
  assert.equal(screen.values.has_more, false);
  assert.equal(device.kept("log." + keys.keyId).read_ms, world.clock.now);
  // The refresh reads the first content anew.
  world.putEvents(nodeKeys(keys), [request(world.clock.now)], world.clock.now);
  await act(device, "refresh");
  await world.clock.advance(0);
  assert.equal(rowsOf(screen).filter((row) => row.kind === "request").length, 3);
  assert.deepEqual(screen.values.summary, { uses: 3, truncated: false });
  await act(device, "close");
  assert.deepEqual(await procedure.ended, {});
});

test("a row of a hidden definition has the host of the definition as its provider and names its label", async () => {
  const world = new World();
  const { device, keys } = await delegated(world, 14);
  const now = world.clock.now;
  const host = "mcp.provider.example";
  const put = (ago, event) => world.putEvents(nodeKeys(keys), [Object.assign({ time_ms: now - ago, record_id: "r" }, event)], now - ago);
  // The events of a hidden definition: the provider is its host, and the label is the name the
  // operator gave the server. A label of the list of the labels has its name and its image.
  put(12000, { t: "token_exchange", provider: host, label: "paysign", host: host, path: "/oauth/token" });
  put(11000, request(now - 11000, { provider: host, label: "paysign", host: host, path: "/mcp" }));
  put(10000, { t: "token_merge", provider: host, label: "paysign", previous_record_id: "p" });
  put(9000, { t: "token_revoke", provider: host, label: "paysign", host: "", path: "", sent: false });
  // A label outside the list shows as it is, without an image, also when it is the name of a
  // provider whose definition is public or of a product of one.
  put(8000, request(now - 8000, { provider: host, label: "partner_test", host: host, path: "/mcp" }));
  put(7000, request(now - 7000, { provider: host, label: "slack", host: host, path: "/mcp" }));
  put(6000, request(now - 6000, { provider: host, label: "gmail", host: host, path: "/mcp" }));
  // An event of a definition whose text is public has no label. One whose name is a label of the
  // list shows the host its event states under the name, and none when the event names no host.
  put(5000, request(now - 5000, { provider: "paysign", host: "api.provider.example", path: "/mcp" }));
  put(4000, { t: "token_refresh", provider: "paysign", host: host, path: "/oauth/token" });
  put(3000, { t: "token_merge", provider: "paysign", previous_record_id: "p" });
  // A value that is no label is none: the row is the one of its provider.
  put(2000, { t: "token_refresh", provider: host, label: "Pay Sign" });
  put(1000, { t: "token_refresh", provider: "slack", label: 7, host: "slack.com", path: "/api/oauth.v2.access" });
  await open(device, "open_access_log", {});
  const rows = rowsOf(device.screen).filter((row) => row.kind !== "access_on");
  assert.deepEqual(rows.map((row) => [row.kind, row.provider_name, row.service_name, row.label_name, row.host, row.icon_image]), [
    ["signed_in", "Slack", "Slack", "", "", ""],
    ["signed_in", host, host, "", "", ""],
    ["signed_in", "PaySign", "PaySign", "", "", ""],
    ["signed_in", "PaySign", "PaySign", "", host, ""],
    ["request", "PaySign", "PaySign", "", "api.provider.example", "definition_image/connection-icon-paysign"],
    ["request", host, host, "gmail", host, ""],
    ["request", host, host, "slack", host, ""],
    ["request", host, host, "partner_test", host, ""],
    ["disconnected", host, host, "PaySign", host, ""],
    ["signed_in", host, host, "PaySign", host, ""],
    ["request", host, host, "PaySign", host, "definition_image/connection-icon-paysign"],
    ["connected", host, host, "PaySign", host, ""],
  ]);
  // Requests to one host under several labels are a row each.
  assert.deepEqual(rows.slice(5, 8).map((row) => [row.count, row.requests[0].target]), [[1, host + "/mcp"], [1, host + "/mcp"], [1, host + "/mcp"]]);
});

test("the older records are read into the screen page by page", async () => {
  const world = new World();
  const { device, keys } = await delegated(world);
  const now = world.clock.now;
  for (let i = 0; i < 130; i += 1) {
    world.putEvents(nodeKeys(keys), [{ t: "token_refresh", time_ms: now - 1000 * (i + 1), provider: "slack", host: "slack.com", path: "/api/oauth.v2.access" }], now - 1000 * (i + 1));
  }
  await open(device, "open_access_log", {});
  const screen = device.screen;
  assert.equal(screen.values.read_state, "read");
  assert.equal(screen.values.has_more, true);
  assert.equal(rowsOf(screen).length, 100);
  await act(device, "load_older");
  await world.clock.advance(0);
  assert.equal(screen.values.older_state, "idle");
  assert.equal(screen.values.has_more, false);
  assert.equal(rowsOf(screen).length, 131);
  assert.ok(screen.updates.some((values) => values.older_state === "reading"));
  // A page that cannot be read says so and leaves the rows.
  world.fault({ path: "/api/secure/v4/log/list" }, { status: 503, detail: "unavailable" });
  await act(device, "refresh");
  await world.clock.advance(0);
  assert.equal(screen.values.read_state, "unread");
});

test("the setting is changed on the access log screen, and the screen follows what the device keeps", async () => {
  const world = new World();
  const { device, keys } = await delegated(world, 7);
  await open(device, "open_access_log", {});
  const screen = device.screen;
  await arm(device);
  assert.equal(await failureOf(act(device, "set_days", { days: 31 })), "invalid_input");
  // A screen definition sends the period as the decimal digits of the number.
  for (const refused of ["31", "0", "03", "3.0", " 3", ""]) {
    assert.equal(await failureOf(act(device, "set_days", { days: refused })), "invalid_input");
  }
  await act(device, "set_days", { days: "3" });
  assert.deepEqual(screen.values.setting, { state: "on", days: 3 });
  assert.equal(screen.values.setting_read, true);
  assert.deepEqual(device.kept("delegation." + keys.keyId).setting, setting(42, "on", 3));
  assert.equal(world.received("set").length, 3);
  // Turning off: the device keeps off before the commands are carried.
  await act(device, "set_delegation", { enabled: false });
  assert.deepEqual(screen.values.setting, { state: "off", days: 3 });
  assert.equal(screen.values.off_pending, false);
  assert.equal(world.received("off").length, 3);
  assert.equal(device.kept("delegation." + keys.keyId).setting.state, "off");
  assert.equal(await failureOf(act(device, "set_days", { days: 5 })), "invalid_state");
  // Turning on again with the period the screen shows. The three nodes took the off command one
  // after another: the first recorded the first off of the key, with a generation of the upper
  // half (2^52 and half the first_gen), and the two after it an off of the next generation each.
  const firstOff = 2 ** 52 + Math.floor(world.received("off")[0].command.first_gen / 2);
  await act(device, "set_delegation", { enabled: true });
  assert.deepEqual(screen.values.setting, { state: "on", days: 3 });
  assert.deepEqual(device.kept("delegation." + keys.keyId).setting, setting(firstOff + 3, "on", 3));
  await world.clock.advance(0);
  // The rows of the setting records are read anew after an operation. The three generations of
  // off of the one turning off are one row.
  assert.deepEqual(rowsOf(screen).map((row) => row.kind), ["access_on", "access_off", "access_on", "access_on"]);
  assert.equal(screen.values.setting_read, true);
  // On such a build no procedure changes the setting: an ordinary screen cannot turn the delegation on.
  const sent = world.commands.length;
  for (const name of ["set_delegation", "set_grant_days", "reset_key", "store_secret", "approve_transfer"]) {
    assert.equal(await failureOf(device.call(name, { enabled: true, days: 30 })), "unknown_procedure");
  }
  assert.equal(world.commands.length, sent);
});

test("a first turning on on the access log screen is one row, and its period is changed from the second generation", async () => {
  const world = new World();
  const { device, keys } = keyed(world);
  await device.event("start");
  await open(device, "open_access_log", {});
  const screen = device.screen;
  await arm(device);
  // The key has no setting record: the screen shows off and the period a turning on offers.
  assert.deepEqual(screen.values.setting, { state: "off", days: 30 });
  await act(device, "set_delegation", { enabled: true });
  const sets = world.received("set");
  assert.equal(sets.length, 6);
  const firstGen = sets[0].command.first_gen;
  assert.ok(sets.slice(0, 3).every((entry) => entry.command.seen === null));
  for (const entry of sets.slice(3)) assert.deepEqual(entry.command.seen, setting(firstGen, "on", 30));
  assert.deepEqual(screen.values.setting, { state: "on", days: 30 });
  assert.equal(screen.values.setting_read, true);
  assert.deepEqual(device.kept("delegation." + keys.keyId).setting, setting(firstGen + 1, "on", 30));
  await world.clock.advance(0);
  // The on of the two generations of the one turning on is one row.
  assert.deepEqual(rowsOf(screen).map((row) => [row.kind, row.detail]), [["access_on", "30"]]);
  // A shorter period is the generation after the second, and a row of its own.
  await world.clock.advance(60000);
  await act(device, "set_days", { days: "7" });
  assert.deepEqual(device.kept("delegation." + keys.keyId).setting, setting(firstGen + 2, "on", 7));
  assert.equal(world.received("set").length, 9);
  await world.clock.advance(0);
  assert.deepEqual(rowsOf(screen).map((row) => [row.kind, row.detail]), [["access_on", "7"], ["access_on", "30"]]);
});

test("a first turning on on the access log screen ends when its first command is confirmed", async () => {
  // The answers to the second command come late.
  {
    const world = new World();
    const { device, keys } = keyed(world);
    await device.event("start");
    await open(device, "open_access_log", {});
    const screen = device.screen;
    await arm(device);
    const held = holdSecondCommands(world);
    const began = world.clock.now;
    await act(device, "set_delegation", { enabled: true });
    // No time of the model passed: the action waited for no timer, and so for no answer.
    assert.equal(world.clock.now, began);
    assert.deepEqual(screen.values.setting, { state: "on", days: 30 });
    assert.equal(screen.values.setting_read, true);
    // The second command left the device all the same, with no time of the model between the two
    // requests, and the nodes recorded it.
    const sets = world.received("set");
    assert.equal(sets.length, 6);
    const first = setting(sets[0].command.first_gen, "on", 30);
    for (const entry of sets.slice(3)) assert.deepEqual(entry.command.seen, first);
    const carried = world.sent("/api/secure/v4/commands");
    assert.equal(carried.length, 2);
    assert.equal(carried[1].at, carried[0].at);
    assert.deepEqual(device.kept("delegation." + keys.keyId).setting, first);
    await world.clock.advance(0);
    assert.deepEqual(rowsOf(screen).map((row) => [row.kind, row.detail]), [["access_on", "30"]]);
    // The answers come: the device keeps the on of the second generation, and the screen shows
    // what it showed.
    held.open();
    await world.clock.advance(0);
    assert.deepEqual(device.kept("delegation." + keys.keyId).setting, setting(first.gen + 1, "on", 30));
    assert.deepEqual(screen.values.setting, { state: "on", days: 30 });
    assert.equal(screen.values.setting_read, true);
    assert.deepEqual(rowsOf(screen).map((row) => [row.kind, row.detail]), [["access_on", "30"]]);
    assert.equal(world.received("set").length, 6);
  }
  // No answer to the second command ever comes.
  {
    const world = new World();
    const { device, keys } = keyed(world);
    await device.event("start");
    await open(device, "open_access_log", {});
    const screen = device.screen;
    await arm(device);
    holdSecondCommands(world);
    const began = world.clock.now;
    await act(device, "set_delegation", { enabled: true });
    assert.equal(world.clock.now, began);
    assert.deepEqual(screen.values.setting, { state: "on", days: 30 });
    const first = device.kept("delegation." + keys.keyId).setting;
    // A period set right away leaves when the wait for that answer ends: the two operations
    // together take the time the turning on alone took while it waited for the answer.
    await act(device, "set_days", { days: "7" });
    assert.equal(world.clock.now - began, 40000);
    assert.equal(world.received("set").length, 9);
    assert.deepEqual(screen.values.setting, { state: "on", days: 7 });
    assert.deepEqual(device.kept("delegation." + keys.keyId).setting, setting(first.gen + 2, "on", 7));
  }
});

test("a first turning on waits for its second command on a runtime that handed a program over", async () => {
  // The backend of these devices (env local) serves another source of the running version: the
  // program hands it to the app binary at the first event, and the app binary would put the
  // runtime away once no procedure is in progress and no protected screen is open.
  const served = (world) => {
    const other = SOURCE + "// another source\n";
    const version = Number(/\n {2}const VERSION = ([0-9]+);\n/.exec(SOURCE)[1]);
    world.programs = [{
      version: version, sha256: c.sha256(c.utf8(other)).toString("hex"), source: other, proof: null, operator_signature: null,
    }];
  };
  // The answers to the second command come late: the action ends when they came, not before.
  {
    const world = new World();
    served(world);
    const { device, keys } = keyed(world);
    await device.event("start");
    assert.equal(device.accepted.length, 1);
    await open(device, "open_access_log", {});
    const screen = device.screen;
    await arm(device);
    const held = holdSecondCommands(world);
    const began = world.clock.now;
    let ended = false;
    const acting = device.action("set_delegation", { enabled: true });
    acting.then(() => { ended = true; }, () => { ended = true; });
    await world.clock.advance(0);
    // The first command is confirmed, the second is with the backend, and the action goes on.
    assert.equal(world.sent("/api/secure/v4/commands").length, 2);
    assert.equal(ended, false);
    const first = device.kept("delegation." + keys.keyId).setting;
    assert.equal(first.state, "on");
    held.open();
    await world.clock.until(acting);
    assert.equal(world.clock.now, began);
    assert.deepEqual(device.kept("delegation." + keys.keyId).setting, setting(first.gen + 1, "on", 30));
    assert.deepEqual(screen.values.setting, { state: "on", days: 30 });
    assert.equal(world.received("set").length, 6);
  }
  // No answer to the second command ever comes: the action ends as confirmed when the time of
  // that request is over.
  {
    const world = new World();
    served(world);
    const { device, keys } = keyed(world);
    await device.event("start");
    assert.equal(device.accepted.length, 1);
    await open(device, "open_access_log", {});
    const screen = device.screen;
    await arm(device);
    holdSecondCommands(world);
    const began = world.clock.now;
    await act(device, "set_delegation", { enabled: true });
    assert.equal(world.clock.now - began, 40000);
    assert.deepEqual(screen.values.setting, { state: "on", days: 30 });
    assert.equal(device.kept("delegation." + keys.keyId).setting.state, "on");
    assert.equal(world.received("set").length, 6);
  }
});

test("a turning off pressed while the second command of a first turning on is on its way leaves at once and stands", async () => {
  // late: the nodes receive the second command only after the off command. Otherwise they recorded
  // it before the off command came, and its answers are the ones that come late.
  for (const late of [true, false]) {
    const world = new World();
    const { device, keys } = keyed(world);
    await device.event("start");
    await open(device, "open_access_log", {});
    const screen = device.screen;
    await arm(device);
    const held = holdSecondCommands(world, { late: late });
    const began = world.clock.now;
    await act(device, "set_delegation", { enabled: true });
    world.lateNodes = [];
    assert.deepEqual(screen.values.setting, { state: "on", days: 30 });
    await act(device, "set_delegation", { enabled: false });
    // No time of the model passed since before the turning on: neither the turning on nor the off
    // command waited for an answer to the second command.
    assert.equal(world.clock.now, began);
    assert.equal(world.received("off").length, 3);
    assert.deepEqual(screen.values.setting, { state: "off", days: 30 });
    assert.equal(screen.values.off_pending, false);
    // What comes of the second command afterwards changes nothing.
    held.open();
    await world.clock.advance(0);
    assert.deepEqual(screen.values.setting, { state: "off", days: 30 });
    assert.equal(screen.values.off_pending, false);
    assert.equal(device.kept("delegation." + keys.keyId).setting.state, "off");
    assert.equal(device.state.delegation.state, "off");
    assert.equal(world.currentSetting(nodeKeys(keys), world.clock.now).state, "off");
    for (const node of world.nodes) assert.equal(node.delegations.has(keys.keyId), false);
  }
});

test("a period set while the second command of a first turning on is on its way leaves when that command is over", async () => {
  const world = new World();
  const { device, keys } = keyed(world);
  await device.event("start");
  await open(device, "open_access_log", {});
  const screen = device.screen;
  await arm(device);
  const held = holdSecondCommands(world);
  await act(device, "set_delegation", { enabled: true });
  const first = device.kept("delegation." + keys.keyId).setting;
  const changing = device.action("set_days", { days: "7" });
  await world.clock.flush();
  // No command of the change left while the second command is with the nodes.
  assert.equal(world.received("set").length, 6);
  held.open();
  await world.clock.until(changing);
  // One command, which names the on the second command left: the nodes refused nothing.
  const later = world.received("set").slice(6);
  assert.equal(later.length, 3);
  for (const entry of later) assert.deepEqual(entry.command.seen, setting(first.gen + 1, "on", 30));
  assert.deepEqual(screen.values.setting, { state: "on", days: 7 });
  assert.deepEqual(device.kept("delegation." + keys.keyId).setting, setting(first.gen + 2, "on", 7));
});

test("a setting recorded between the two commands of a first turning on comes to the screen, and a confirmation waits for the screen that shows it", async () => {
  // reads: whether the list requests of the screen are answered after the turning on. With them
  // the read that follows the turning on shows the off another device recorded; without them the
  // answers to the second command do.
  for (const reads of [true, false]) {
    const world = new World();
    const { device, keys } = keyed(world);
    await device.event("start");
    await open(device, "open_access_log", {});
    const screen = device.screen;
    await arm(device);
    const off = setting(2 ** 52 + 9, "off", 0);
    const held = holdSecondCommands(world, { before: () => {
      world.putSetting(nodeKeys(keys), off, world.clock.now, "off");
      if (!reads) world.fault({ path: "/api/secure/v4/log/list" }, { transport: true });
    } });
    const began = world.clock.now;
    await act(device, "set_delegation", { enabled: true });
    // The turning on is the first command: it ended as confirmed, and in no time of the model.
    assert.equal(world.clock.now, began);
    assert.equal(device.kept("delegation." + keys.keyId).setting.state, "on");
    await world.clock.advance(0);
    if (reads) {
      assert.deepEqual(screen.values.setting, { state: "off", days: 30 });
      held.open();
      await world.clock.advance(0);
    } else {
      // The screen shows the on the device keeps. A period set now waits for the second command,
      // and is not taken once the screen shows the off: no command leaves for it.
      assert.deepEqual(screen.values.setting, { state: "on", days: 30 });
      const changing = device.action("set_days", { days: "7" });
      await world.clock.flush();
      held.open();
      assert.equal(await failureOf(world.clock.until(changing)), "too_early");
    }
    assert.equal(world.clock.now, began);
    assert.deepEqual(screen.values.setting, { state: "off", days: 30 });
    assert.deepEqual(device.kept("delegation." + keys.keyId).setting, off);
    assert.equal(device.state.delegation.state, "off");
    assert.equal(world.received("set").length, 6);
    // The nodes recorded no second on: the setting they read was not the first on.
    assert.equal(world.settingRecords(nodeKeys(keys)).filter((record) => record.state === "on").length, 1);
    // A turning on pressed within 500 of the moment the screen came to show the off is not taken.
    // After that it is a turning on from the off the screen shows.
    assert.equal(await failureOf(act(device, "set_delegation", { enabled: true })), "too_early");
    assert.equal(world.received("set").length, 6);
    await arm(device);
    await act(device, "set_delegation", { enabled: true });
    const later = world.received("set").slice(6);
    assert.equal(later.length, 3);
    for (const entry of later) assert.deepEqual(entry.command.seen, off);
    assert.deepEqual(device.kept("delegation." + keys.keyId).setting, setting(off.gen + 1, "on", 30));
  }
});

test("an on of the generation after an off, or after an on of a shorter period, is a row of its own", async () => {
  // The setting records of a key: an on of 30 days and an off of one generation (the off leads
  // there), a turning on from that off with the same 30 days, an on of 7 days of the generation
  // of that turning on (the shorter period leads there), and 30 days set on those 7.
  const world = new World();
  const { device, keys } = keyed(world);
  const at = world.clock.now - DAY_MS;
  world.putSetting(nodeKeys(keys), setting(41, "on", 30), at, "set");
  world.putSetting(nodeKeys(keys), setting(41, "off", 0), at + 1000, "off");
  world.putSetting(nodeKeys(keys), setting(42, "on", 30), at + 2000, "set");
  world.putSetting(nodeKeys(keys), setting(42, "on", 7), at + 3000, "set");
  world.putSetting(nodeKeys(keys), setting(43, "on", 30), at + 4000, "set");
  await device.event("start");
  await open(device, "open_access_log", {});
  await world.clock.advance(0);
  assert.deepEqual(device.screen.values.setting, { state: "on", days: 30 });
  // Latest first. The turning on from the off and the longer period are rows, although an on of
  // 30 days stands one generation before each of them.
  assert.deepEqual(rowsOf(device.screen).map((row) => [row.kind, row.detail]),
    [["access_on", "30"], ["access_on", "7"], ["access_on", "30"], ["access_off", ""], ["access_on", "30"]]);
});

test("an operation another device overtook ends as setting_changed and shows the setting of the answer", async () => {
  const world = new World();
  const { device, keys } = await delegated(world, 7);
  await open(device, "open_access_log", {});
  const screen = device.screen;
  await arm(device);
  // Another device recorded a shorter period in the meantime.
  world.putSetting(nodeKeys(keys), setting(42, "on", 1), world.clock.now);
  assert.equal(await failureOf(act(device, "set_days", { days: 5 })), "setting_changed");
  assert.deepEqual(screen.values.setting, { state: "on", days: 1 });
  assert.equal(screen.values.setting_read, true);
  assert.deepEqual(device.kept("delegation." + keys.keyId).setting, setting(42, "on", 1));
  // An operation no answer confirmed: the screen shows what the device keeps, and the command is
  // not sent again by itself.
  world.loseReplies = true;
  const sent = world.received("set").length;
  assert.equal(await failureOf(act(device, "set_days", { days: 9 })), "change_unconfirmed");
  world.loseReplies = false;
  assert.equal(world.received("set").length, sent + 3);
  await world.clock.advance(11 * 60000);
  await device.event("foreground");
  assert.equal(world.received("set").length, sent + 3);
});

test("a read that a turning off overtook does not turn the screen or the device on again", async () => {
  const world = new World();
  const { device, keys } = await delegated(world, 7);
  const hold = gate();
  world.fault({ path: "/api/secure/v4/log/list" }, { gate: hold }, 1);
  await open(device, "open_access_log", {});
  const screen = device.screen;
  assert.equal(screen.values.read_state, "reading");
  await arm(device);
  await act(device, "set_delegation", { enabled: false });
  assert.equal(screen.values.setting.state, "off");
  // The list the first read asked for says on: it was made before the turning off.
  hold.open();
  await world.clock.advance(0);
  assert.equal(screen.values.setting.state, "off");
  assert.equal(device.kept("delegation." + keys.keyId).setting.state, "off");
  assert.equal(device.state.delegation.state, "off");
  assert.equal(screen.values.read_state, "read");
});

test("the screen shows every master key of the device, whatever key the backend names", async () => {
  const world = new World();
  const device = new Device(world, { userId: "user-1" });
  const one = device.holdKey();
  const other = device.holdKey();
  // The backend names a key that is on no device.
  register(world, "user-1", c.deriveKeys(crypto.randomBytes(32)));
  device.load(SOURCE);
  const now = world.clock.now;
  for (const keys of [one, other]) {
    world.putSetting(nodeKeys(keys), setting(7, "on", 7), now - DAY_MS);
    world.putEvents(nodeKeys(keys), [request(now - 2000)], now - 2000);
  }
  await device.event("start");
  assert.equal(world.commands.length, 0);
  await open(device, "open_access_log", {});
  const screen = device.screen;
  const ordered = [one.keyId, other.keyId].sort();
  assert.deepEqual(screen.values.keys.map((key) => key.key_id), ordered);
  assert.ok(screen.values.keys.every((key) => key.current === false));
  assert.equal(screen.values.selected, ordered[0]);
  assert.equal(screen.values.selected_current, false);
  assert.equal(screen.values.read_state, "read");
  assert.equal(rowsOf(screen).filter((row) => row.kind === "request").length, 1);
  assert.deepEqual(screen.values.setting, { state: "on", days: 7 });
  await act(device, "select_key", { key_id: ordered[1] });
  await world.clock.advance(0);
  assert.equal(screen.values.selected, ordered[1]);
  assert.equal(screen.values.read_state, "read");
  assert.equal(rowsOf(screen).filter((row) => row.kind === "request").length, 1);
  assert.equal(await failureOf(act(device, "select_key", { key_id: "0000000000000000" })), "invalid_input");
  // The delegation of a key the account does not use is not turned on and its period not changed;
  // it is turned off.
  await arm(device);
  assert.equal(await failureOf(act(device, "set_delegation", { enabled: true })), "invalid_state");
  assert.equal(await failureOf(act(device, "set_days", { days: 3 })), "invalid_state");
  assert.equal(world.commands.length, 0);
  await act(device, "set_delegation", { enabled: false });
  assert.equal(world.received("off").length, 3);
  assert.ok(world.received("off").every((entry) => keyIdOf(entry) === ordered[1]));
  assert.equal(world.received("renew").length + world.received("set").length, 0);
  assert.equal(screen.values.setting.state, "off");
  // No master key was removed or changed.
  assert.equal(device.keyStore.size, 2);
});

test("a screen on a device without a master key shows no key and reads nothing", async () => {
  const world = new World();
  const device = new Device(world, { userId: "user-1" });
  device.load(SOURCE);
  const procedure = await open(device, "open_access_log", {});
  assert.deepEqual(device.screen.values.keys, []);
  assert.equal(device.screen.values.selected, null);
  assert.equal(device.screen.values.read_state, "read");
  assert.equal(world.sent("/api/secure/v4/log/").length, 0);
  await act(device, "refresh");
  await act(device, "close");
  assert.deepEqual(await procedure.ended, {});
});

test("a read whose answers do not come says so within 10 seconds and holds no operation back", async () => {
  const world = new World();
  const { device, keys } = await delegated(world, 7);
  world.fault({ path: "/api/secure/v4/log/" }, { delayMs: 60000 });
  await open(device, "open_access_log", {});
  const screen = device.screen;
  assert.equal(screen.values.read_state, "reading");
  // The operations of the user do not wait for the read.
  await arm(device);
  const started = world.clock.now;
  device.webAuth = (args) => "pickle://secure/callback?status=connected&provider=slack&connection_id=c-1&state=" +
    world.authorizations[world.authorizations.length - 1].state;
  const connected = await device.run("connect", { target: "slack" });
  assert.equal(connected.connection_id, "c-1");
  await act(device, "set_days", { days: 3 });
  assert.deepEqual(device.kept("delegation." + keys.keyId).setting, setting(42, "on", 3));
  assert.ok(world.clock.now - started < 1000);
  assert.equal(screen.values.read_state, "reading");
  await world.clock.advance(10000 - (world.clock.now - started) - 500);
  assert.equal(screen.values.read_state, "unread");
  assert.deepEqual(screen.values.setting, { state: "on", days: 3 });
  // Nothing the device shows or keeps tells of a problem.
  assert.equal(JSON.stringify(device.state).indexOf("attention"), -1);
});

// ---- key_create ----

test("the confirmation of the key screen makes the key and turns its delegation on", async () => {
  const world = new World();
  const device = new Device(world, { userId: "user-1" });
  device.load(SOURCE);
  await device.event("start");
  const procedure = await open(device, "create_key", { character_name: "Pickle", character_name_subject: "피클이" });
  assert.deepEqual(device.screen.values, {
    mode: "first", period_days: 30, identity_key: false, character_name: "Pickle", character_name_subject: "피클이",
  });
  assert.equal(world.commands.length, 0);
  await arm(device);
  // A registration that fails leaves the screen open and makes no item.
  world.fault({ method: "PUT", path: "/api/secure/v4/account/key" }, { status: 503, detail: "unavailable" }, 1);
  assert.equal(await failureOf(act(device, "confirm")), "unavailable");
  assert.notEqual(device.screen, null);
  assert.equal(device.keyStore.size, 0);
  await act(device, "confirm");
  const made = await procedure.ended;
  assert.equal(made.key_state, "present");
  assert.equal(made.delegation, "on");
  assert.deepEqual(Array.from(device.keyStore.keys()), ["k." + made.key_id]);
  assert.equal(world.account("user-1").keyId, made.key_id);
  // The first set command shows no setting; the second shows the on the first one set, and the
  // device keeps the on of the second generation.
  const sets = world.received("set");
  assert.equal(sets.length, 6);
  assert.ok(sets.every((entry) => entry.command.days === 30));
  assert.ok(sets.slice(0, 3).every((entry) => entry.command.seen === null));
  const firstGen = sets[0].command.first_gen;
  for (const entry of sets.slice(3)) assert.deepEqual(entry.command.seen, setting(firstGen, "on", 30));
  assert.deepEqual(device.kept("delegation." + made.key_id).setting, setting(firstGen + 1, "on", 30));
  assert.deepEqual(device.state, {
    key_state: "present", delegation: { state: "on", days: 30 }, key_pending: false, named_secrets: false,
    secret_site_switch: true,
  });
  assert.equal(device.screens[0].closed, "closed");
  // A device that holds the key of the account makes no other.
  assert.equal(await openFails(device, "create_key", {}), "invalid_state");
});

test("the confirmation of the key screen ends when the first command is confirmed, and the access log screen follows the second", async () => {
  const world = new World();
  const device = new Device(world, { userId: "user-1" });
  device.load(SOURCE);
  await device.event("start");
  const procedure = await open(device, "create_key", {});
  await arm(device);
  // The second command reaches the nodes late, and so do its answers.
  let ended = false;
  let endedAtSecond = null;
  procedure.ended.then(() => { ended = true; }, () => { ended = true; });
  const held = holdSecondCommands(world, { late: true, before: () => { endedAtSecond = ended; } });
  const began = world.clock.now;
  await act(device, "confirm");
  const made = await procedure.ended;
  world.lateNodes = [];
  // No time of the model passed: the screen closed without waiting for the second command.
  assert.equal(world.clock.now, began);
  assert.equal(made.delegation, "on");
  assert.equal(device.screens[0].closed, "closed");
  // The request of the second command was with the backend before the procedure ended.
  assert.equal(endedAtSecond, false);
  const sets = world.received("set");
  assert.equal(sets.length, 3);
  const first = setting(sets[0].command.first_gen, "on", 30);
  assert.deepEqual(device.kept("delegation." + made.key_id).setting, first);
  // The access log screen opens while the second command is on its way, and shows what the device
  // keeps.
  await open(device, "open_access_log", {});
  const screen = device.screen;
  assert.deepEqual(screen.values.setting, { state: "on", days: 30 });
  held.open();
  await world.clock.advance(0);
  assert.equal(world.received("set").length, 6);
  assert.deepEqual(device.kept("delegation." + made.key_id).setting, setting(first.gen + 1, "on", 30));
  // The screen followed the second command: a period set on it names the on of the second
  // generation, and one command sets it.
  await arm(device);
  await act(device, "set_days", { days: "7" });
  const later = world.received("set").slice(6);
  assert.equal(later.length, 3);
  for (const entry of later) assert.deepEqual(entry.command.seen, setting(first.gen + 1, "on", 30));
  assert.deepEqual(device.kept("delegation." + made.key_id).setting, setting(first.gen + 2, "on", 7));
});

test("a key that replaces the key of the account removes no item, and an unconfirmed delegation says so", async () => {
  const world = new World();
  const device = new Device(world, { userId: "user-1" });
  const old = device.holdKey();
  register(world, "user-1", c.deriveKeys(crypto.randomBytes(32)));
  device.load(SOURCE);
  const procedure = await open(device, "create_key", {});
  assert.equal(device.screen.values.mode, "replace");
  // An account the backend names no account identity key of sees the screen without those words.
  assert.equal(device.screen.values.identity_key, false);
  await arm(device);
  world.loseReplies = true;
  await act(device, "confirm");
  const made = await procedure.ended;
  assert.equal(made.delegation, "unconfirmed");
  assert.equal(world.account("user-1").keyId, made.key_id);
  assert.deepEqual(Array.from(device.keyStore.keys()).sort(), ["k." + old.keyId, "k." + made.key_id].sort());
  assert.equal(device.keyStore.get("k." + old.keyId), c.b64u(old.masterKey));
  // The program does not send that set command again by itself.
  world.loseReplies = false;
  const sent = world.received("set").length;
  await world.clock.advance(11 * 60000);
  await device.event("foreground");
  assert.equal(world.received("set").length, sent);
});

// ---- mail_app_password ----

test("the mail app password comes from its screen and leaves the device as a record only", async () => {
  const world = new World();
  const { device, keys } = await delegated(world);
  const procedure = await open(device, "enter_app_password", { identity: "someone@naver.com" });
  assert.deepEqual(device.screen.values, { identity: "someone@naver.com" });
  await arm(device);
  assert.equal(await failureOf(act(device, "submit", { username: "someone", password: "" })), "invalid_input");
  world.mailRefuses = true;
  assert.equal(await failureOf(act(device, "submit", { username: " Someone ", password: "abcd efgh ijkl mnop" })), "authentication_failed");
  assert.notEqual(device.screen, null);
  world.mailRefuses = false;
  await act(device, "submit", { username: " Someone ", password: "abcd efgh ijkl mnop" });
  assert.deepEqual(await procedure.ended, { provider: "naver_mail", connection_id: "mail-1", identity: "someone@naver.com" });
  const record = world.account("user-1").connections[0].record;
  assert.deepEqual(c.openRecord(keys, record), { username: "someone", password: "abcd efgh ijkl mnop" });
  const outside = JSON.stringify([world.requests, device.state, Array.from(device.store.values()), device.logs]);
  assert.equal(outside.indexOf("abcd efgh"), -1);
  // An account name that is too long or holds a line break is not shown.
  await open(device, "enter_app_password", { identity: "a\nb@naver.com" });
  assert.equal(device.screen.values.identity, "");
});

test("a delegation that is off is told before the mail screen opens", async () => {
  const world = new World();
  const { device, keys } = keyed(world);
  world.putSetting(nodeKeys(keys), setting(8, "off", 0), world.clock.now - DAY_MS);
  await device.event("start");
  assert.equal(await openFails(device, "enter_app_password", {}), "delegation_off");
  assert.equal(device.screens.length, 0);
  const without = new Device(world, { userId: "user-2" });
  without.load(SOURCE);
  assert.equal(await openFails(without, "enter_app_password", {}), "key_required");
});

// ---- key_transfer ----

/** Two devices of one account: giver holds the key the account uses, taker does not. */
async function pair(world) {
  const giver = new Device(world, { userId: "user-1", model: "Giver" });
  const keys = giver.holdKey();
  register(world, "user-1", keys);
  giver.store.set("delegation." + keys.keyId, JSON.stringify({ v: 1, setting: null, off_pending: false, period_days: 30 }));
  giver.load(SOURCE);
  await giver.event("start");
  const taker = new Device(world, { userId: "user-1", model: "Taker" });
  taker.load(SOURCE);
  await taker.event("start");
  return { giver: giver, taker: taker, keys: keys };
}

test("the key moves between two devices through their transfer screens", async () => {
  const world = new World();
  const { giver, taker, keys } = await pair(world);
  const procedure = await open(taker, "begin_transfer", {});
  assert.deepEqual(taker.screen.values, { role: "requesting", stage: "requested", code: null, failure: null, device: null });
  assert.equal(world.sent("/api/secure/v4/transfers", "POST").length, 1);
  // The device with the key learns of the request and opens the screen of the approval.
  await giver.event("push");
  await world.clock.advance(0);
  assert.deepEqual(giver.screen.values, { role: "approving", stage: "pending_approval", code: null, failure: null, device: "Taker" });
  assert.equal(await failureOf(act(giver, "approve")), "too_early");
  assert.equal(giver.ownerAuths.length, 0);
  await arm(giver);
  giver.ownerAuth = false;
  assert.equal(await failureOf(act(giver, "approve")), "auth_failed");
  assert.equal(giver.screen.values.code, null);
  giver.ownerAuth = true;
  await act(giver, "approve");
  assert.equal(giver.screen.values.stage, "approved");
  const code = giver.screen.values.code;
  assert.match(code, /^[0-9]{6}$/);
  await world.clock.advance(2500);
  assert.equal(taker.screen.values.stage, "code_entry");
  assert.equal(await failureOf(act(taker, "submit_code", { code: "12" })), "invalid_input");
  await act(taker, "submit_code", { code: code });
  assert.equal(taker.screen.values.stage, "done");
  assert.equal(taker.keyStore.get("k." + keys.keyId), c.b64u(keys.masterKey));
  await act(taker, "close");
  assert.deepEqual(await procedure.ended, { key_state: "present" });
  await world.clock.advance(2500);
  assert.equal(giver.screen.values.stage, "done");
  assert.equal(giver.screen.values.code, null);
  await act(giver, "close");
  assert.equal(giver.screen, null);
  // The code is nowhere but on the screen of the device that gave the key.
  const outside = JSON.stringify([world.requests, giver.state, taker.state, Array.from(giver.store.values()), Array.from(taker.store.values()), taker.screens]);
  assert.equal(outside.indexOf(code), -1);
  assert.equal(JSON.stringify(world.requests).indexOf(c.b64u(keys.masterKey)), -1);
});

test("a wrong code ends the transfer on both screens, and leaving a screen ends the transfer", async () => {
  const world = new World();
  const { giver, taker } = await pair(world);
  const procedure = await open(taker, "begin_transfer", {});
  await giver.event("push");
  await world.clock.advance(500);
  await act(giver, "approve");
  const code = giver.screen.values.code;
  await world.clock.advance(2500);
  await act(taker, "submit_code", { code: code === "000000" ? "000001" : "000000" });
  assert.equal(taker.screen.values.stage, "failed");
  assert.equal(taker.screen.values.failure, "code_mismatch");
  await world.clock.advance(2500);
  assert.equal(giver.screen.values.stage, "failed");
  assert.equal(giver.screen.values.failure, "code_mismatch");
  assert.equal(giver.screen.values.code, null);
  await act(taker, "close");
  assert.equal(await failureOf(procedure.ended), "cancelled");
  assert.equal(taker.keyStore.size, 0);
  await act(giver, "close");
  // A new request that the device with the key declines.
  const again = await open(taker, "begin_transfer", {});
  await giver.event("push");
  await world.clock.advance(0);
  assert.equal(giver.screen.values.stage, "pending_approval");
  await act(giver, "decline");
  assert.equal(giver.screen, null);
  await world.clock.advance(2500);
  assert.equal(taker.screen.values.stage, "declined");
  assert.equal(taker.screen.values.failure, "declined");
  await act(taker, "back");
  assert.equal(await failureOf(again.ended), "cancelled");
  // A request the asking device cancels is gone at the backend.
  const third = await open(taker, "begin_transfer", {});
  await act(taker, "cancel");
  assert.equal(await failureOf(third.ended), "cancelled");
  assert.equal(Array.from(world.transfers.values()).filter((transfer) => transfer.phase === "requested").length, 0);
});

test("a request that finds another screen open is taken up at the next wake", async () => {
  const world = new World();
  const { giver, taker } = await pair(world);
  const log = await open(giver, "open_access_log", {});
  await open(taker, "begin_transfer", {});
  await giver.event("push");
  await world.clock.advance(0);
  assert.equal(giver.screen.screen, "access_log");
  await act(giver, "close");
  await log.ended;
  await giver.event("foreground");
  await world.clock.advance(0);
  assert.equal(giver.screen.screen, "key_transfer");
  assert.equal(giver.screen.values.stage, "pending_approval");
  // A screen of the approval that the app took away is opened again at the next wake.
  giver.closeScreen("dismissed");
  await world.clock.advance(0);
  await giver.event("foreground");
  await world.clock.advance(0);
  assert.equal(giver.screen.values.stage, "pending_approval");
  // A device that cannot show the screen asks for no transfer.
  const hidden = new Device(world, { userId: "user-1", foreground: false });
  hidden.load(SOURCE);
  const before = world.sent("/api/secure/v4/transfers", "POST").length;
  assert.equal(await openFails(hidden, "begin_transfer", {}), "screen_busy");
  assert.equal(world.sent("/api/secure/v4/transfers", "POST").length, before);
});
