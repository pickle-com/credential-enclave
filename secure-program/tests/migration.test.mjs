// What the user set before the rebuild becomes the first setting of the key (compat_migrate.js),
// and "no record of a setting" is kept on a device that never kept a setting only after that move
// was tried (delegation.js keepNoRecord).
import assert from "node:assert/strict";
import test from "node:test";

import * as c from "./crypto.mjs";
import { Device, World, act, arm, bareScreens, buildSource, failureOf, open, register } from "./harness.mjs";
import { EarlierDevice, EarlierNode, earlierLedger, sealLedger } from "./earlier.mjs";

const SOURCE = buildSource();
// The same program, naming the definition of the protected screens the device of the tests holds.
const SCREEN_SOURCE = buildSource({ screens: bareScreens() });

/** A user of an app build without protected screens whose key a program before the rebuild made. */
function earlierUser(world, options) {
  const given = options || {};
  const device = new EarlierDevice(world, { userId: given.userId || "user-1" });
  const keys = device.holdEarlierKey();
  register(world, device.userId, keys);
  if (given.ledger !== undefined) device.keepLedger(given.ledger);
  device.load(SOURCE);
  return { device: device, keys: keys };
}

function keptSetting(device, keys) {
  return device.kept("delegation." + keys.keyId);
}

test("a setting of on before the rebuild goes out as a set command that shows no setting", async () => {
  const world = new World();
  world.earlier.nodes.push(new EarlierNode("nitro"));
  const { device, keys } = earlierUser(world, { ledger: earlierLedger({ ttl_days: 14, ttl_set_ms: 5 }) });
  await device.event("session_ready");
  const sets = world.received("set");
  assert.equal(sets.length, 3);
  for (const entry of sets) {
    assert.equal(entry.command.seen, null);
    assert.equal(entry.command.days, 14);
  }
  assert.equal(new Set(sets.map((entry) => entry.command.first_gen)).size, 1);
  const kept = keptSetting(device, keys);
  assert.deepEqual(kept.setting, { gen: sets[0].command.first_gen, state: "on", days: 14 });
  assert.equal(kept.period_days, 14);
  assert.equal(device.state.grant.state, "active");
  assert.equal(device.state.grant_days, 14);
  // The nodes of the earlier pool are told to revoke only after a node answered that it holds the
  // delegation.
  assert.equal(world.earlier.revokes.length, 1);
  assert.equal(world.earlier.revokes[0].command.type, "revoke");
  assert.equal(world.earlier.revokes[0].signed, true);
  const order = world.requests.map((request) => request.path);
  assert.ok(order.indexOf("/api/secure/v4/commands") < order.indexOf("/api/secure/nodes"));
  // The move is made once: the next opening of the app sends a renewal and no set command.
  await world.clock.advance(11 * 60000);
  await device.event("foreground");
  assert.equal(world.received("set").length, 3);
  assert.equal(world.received("renew").length, 3);
});

test("a setting of off before the rebuild is recorded as the first setting of the key, with a command that carries no user key", async () => {
  const world = new World();
  world.earlier.nodes.push(new EarlierNode("nitro"));
  const ledger = earlierLedger({ revoked_ms: 200, resumed_ms: 100, ttl_days: 7, ttl_set_ms: 5 });
  const { device, keys } = earlierUser(world, { ledger: ledger });
  await device.event("session_ready");
  // The off goes out as off commands and as nothing else.
  const offs = world.received("off");
  assert.equal(offs.length, 3);
  assert.equal(world.commands.length, 3);
  assert.ok(offs.every((entry) => entry.command.user_key === undefined));
  assert.equal(new Set(offs.map((entry) => entry.command.first_gen)).size, 1);
  // The first off of a key gets a generation of the upper half, 2^52 and half the first_gen, and
  // the two nodes that took the command after the first recorded an off of the next generation.
  const off = { gen: 2 ** 52 + Math.floor(offs[0].command.first_gen / 2) + 2, state: "off", days: 0 };
  assert.deepEqual(keptSetting(device, keys), { v: 1, setting: off, off_pending: false, period_days: 7 });
  assert.equal(device.state.grant.state, "off");
  assert.equal(device.state.grant_days, 7);
  // The nodes before the rebuild are told once.
  await world.clock.flush();
  assert.equal(world.earlier.revokes.length, 1);
  // Another device of the account whose own ledger says on finds the record of off: it follows
  // it and moves nothing, whatever the backend gives it as the shared ledger.
  const other = new EarlierDevice(world, { userId: "user-1" });
  other.keychain.set("com.pickle.client.secure.master-key\nuser-1", { value: Buffer.from(keys.masterKey).toString("base64url"), synchronizable: true });
  other.keepLedger(earlierLedger({}));
  other.load(SOURCE);
  await other.event("session_ready");
  assert.equal(world.received("set").length, 0);
  assert.deepEqual(keptSetting(other, keys).setting, off);
  assert.equal(other.state.grant.state, "off");
  // Turning it on from the first device uses the kept period.
  await device.run("set_delegation", { enabled: true });
  assert.equal(world.received("set")[0].command.days, 7);
  assert.deepEqual(world.received("set")[0].command.seen, off);
  assert.equal(device.state.grant.state, "active");
});

test("an off of before the rebuild that no node could record keeps nothing and is sent at the next read that finds no record", async () => {
  const world = new World();
  const { device, keys } = earlierUser(world, { ledger: earlierLedger({ revoked_ms: 200, resumed_ms: 100, ttl_days: 7, ttl_set_ms: 5 }) });
  for (const node of world.nodes) node.writeDown = true;
  await device.event("session_ready");
  assert.equal(world.received("off").length, 3);
  assert.equal(keptSetting(device, keys), null);
  // The screen of such a build shows what the ledger of the device says meanwhile.
  assert.equal(device.state.grant.state, "off");
  for (const node of world.nodes) node.writeDown = false;
  await world.clock.advance(60000);
  await device.event("foreground");
  assert.equal(world.received("off").length, 6);
  assert.equal(keptSetting(device, keys).setting.state, "off");
  assert.equal(keptSetting(device, keys).period_days, 7);
  // From then on the device reads the setting and sends no off by itself.
  await world.clock.advance(11 * 60000);
  await device.event("foreground");
  assert.equal(world.received("off").length, 6);
});

test("the ledger the devices shared through the backend decides with the ledger of the device", async () => {
  const world = new World();
  const { device, keys } = earlierUser(world, { ledger: earlierLedger({}) });
  // Another device turned the delegation off; this device learns it from the shared ledger alone.
  world.earlier.ledgers.set(device.userId, sealLedger(keys, device.userId, earlierLedger({ revoked_ms: 500, resumed_ms: 0 })));
  await device.event("session_ready");
  assert.equal(world.received("set").length + world.received("renew").length, 0);
  assert.equal(world.received("off").length, 3);
  assert.equal(keptSetting(device, keys).setting.state, "off");
  assert.equal(device.state.grant.state, "off");
});

test("a read of the access log that comes before wake moves the setting before it keeps anything", async () => {
  const world = new World();
  const { device, keys } = earlierUser(world, { ledger: earlierLedger({ ttl_days: 30 }) });
  // No event yet: the first thing the runtime does is the read of the log.
  const log = await device.run("read_log", { limit: 50 });
  assert.equal(log.status, "verified");
  assert.equal(world.received("set").length, 3);
  assert.equal(keptSetting(device, keys).setting.state, "on");
  assert.equal(device.state.grant.state, "active");
});

test("the read of the access log and the wake that overlap move the setting once", async () => {
  const world = new World();
  const { device, keys } = earlierUser(world, { ledger: earlierLedger({}) });
  world.fault({ path: "/api/secure/ledger" }, { delayMs: 3000 });
  device.program.onEvent("session_ready", null);
  const reading = device.call("read_log", { limit: 50 });
  await world.clock.until(reading);
  await world.clock.advance(5000);
  assert.equal(world.sent("/api/secure/ledger").length, 1);
  assert.equal(world.received("set").length, 3);
  assert.equal(keptSetting(device, keys).setting.state, "on");
});

test("nothing is kept while the request of the shared ledger is not answered with 200 or 404", async () => {
  const world = new World();
  const { device, keys } = earlierUser(world, { ledger: earlierLedger({}) });
  world.earlier.status = 503;
  await device.event("session_ready");
  assert.equal(world.commands.length, 0);
  assert.equal(keptSetting(device, keys), null);
  assert.equal(device.state.grant.state, "none");
  // The read of the access log keeps nothing either.
  await device.run("read_log", { limit: 50 });
  assert.equal(keptSetting(device, keys), null);
  // A request that needs the delegation does not say that the user turned it off: the device
  // did not learn the setting.
  assert.equal(await failureOf(device.run("connect", { target: "gmail" })), "unavailable");
  assert.equal(world.sent("/api/secure/v4/connections/").length, 0);
  assert.equal(keptSetting(device, keys), null);
  // Once the backend answers, the next opening of the app moves the setting.
  world.earlier.status = 200;
  await world.clock.advance(11 * 60000);
  await device.event("foreground");
  assert.equal(world.received("set").length, 3);
  assert.equal(keptSetting(device, keys).setting.state, "on");
});

test("a transport failure of the shared ledger keeps nothing, and 404 counts as no shared ledger", async () => {
  const world = new World();
  const { device, keys } = earlierUser(world, { ledger: earlierLedger({}) });
  world.fault({ path: "/api/secure/ledger" }, { transport: true }, 1);
  await device.event("session_ready");
  assert.equal(keptSetting(device, keys), null);
  world.earlier.status = 404;
  await world.clock.advance(11 * 60000);
  await device.event("foreground");
  assert.equal(world.received("set").length, 3);
});

test("a key without a ledger and a ledger without a grant or a setting move nothing", async () => {
  for (const ledger of [undefined, earlierLedger({ granted: false })]) {
    const world = new World();
    const { device, keys } = earlierUser(world, { ledger: ledger });
    await device.event("session_ready");
    assert.equal(world.commands.length, 0);
    assert.deepEqual(keptSetting(device, keys), { v: 1, setting: null, off_pending: false, period_days: 30 });
    assert.equal(device.state.grant.state, "off");
  }
});

test("a set command that no node confirmed keeps nothing and is tried at the next opening", async () => {
  const world = new World();
  const { device, keys } = earlierUser(world, { ledger: earlierLedger({}) });
  world.loseReplies = true;
  await device.event("session_ready");
  assert.equal(world.received("set").length, 3);
  // The nodes recorded the setting; the device did not learn it.
  assert.equal(keptSetting(device, keys), null);
  world.loseReplies = false;
  await world.clock.advance(11 * 60000);
  await device.event("foreground");
  // The list now shows the setting the nodes recorded, and the device follows it and renews.
  assert.equal(keptSetting(device, keys).setting.state, "on");
  assert.equal(world.received("set").length, 3);
  assert.equal(world.received("renew").length, 3);
});

test("the move of an on and a first on the user presses carry one first_gen", async () => {
  const world = new World();
  const { device } = earlierUser(world, { ledger: earlierLedger({ ttl_days: 14, ttl_set_ms: 5 }) });
  // The log store confirms no record: neither the move at the start nor the press is confirmed.
  for (const node of world.nodes) node.writeDown = true;
  await device.event("session_ready");
  assert.equal(world.received("set").length, 3);
  assert.equal(await failureOf(device.run("set_delegation", { enabled: true })), "change_unconfirmed");
  const sets = world.received("set");
  assert.ok(sets.length > 3);
  assert.ok(sets.every((entry) => entry.command.seen === null));
  assert.equal(new Set(sets.map((entry) => entry.command.first_gen)).size, 1);
});

test("the off command of the move and a first on the user presses carry one first_gen", async () => {
  const world = new World();
  const ledger = earlierLedger({ revoked_ms: 200, resumed_ms: 100, ttl_days: 7, ttl_set_ms: 5 });
  const { device, keys } = earlierUser(world, { ledger: ledger });
  // The log store confirms no record: the off of the move at the start is not confirmed, and
  // neither is the on the user presses after it.
  for (const node of world.nodes) node.writeDown = true;
  await device.event("session_ready");
  assert.equal(world.received("off").length, 3);
  const firstGen = device.kept("first_gen." + keys.keyId).gen;
  assert.equal(await failureOf(device.run("set_delegation", { enabled: true })), "change_unconfirmed");
  assert.ok(world.received("off").every((entry) => entry.command.first_gen === firstGen));
  const sets = world.received("set");
  assert.equal(sets.length, 3);
  assert.ok(sets.every((entry) => entry.command.seen === null && entry.command.first_gen === firstGen));
});

test("the off command of the move leaves a device whose store does not take the first_gen", async () => {
  const world = new World();
  const ledger = earlierLedger({ revoked_ms: 200, resumed_ms: 100, ttl_days: 7, ttl_set_ms: 5 });
  const { device, keys } = earlierUser(world, { ledger: ledger });
  device.storeRefuses = (key) => key.startsWith("first_gen.");
  await device.event("session_ready");
  const offs = world.received("off");
  assert.equal(offs.length, 3);
  assert.equal(new Set(offs.map((entry) => entry.command.first_gen)).size, 1);
  assert.equal(device.kept("first_gen." + keys.keyId), null);
  assert.equal(keptSetting(device, keys).setting.state, "off");
});

test("a setting another device recorded in the meantime is followed instead of the move", async () => {
  const world = new World();
  const first = earlierUser(world, { ledger: earlierLedger({ ttl_days: 30 }) });
  await first.device.event("session_ready");
  await first.device.run("set_delegation", { enabled: false });
  // A second device of the account whose ledger still says on.
  const second = new EarlierDevice(world, { userId: "user-1" });
  second.keychain.set("com.pickle.client.secure.master-key\nuser-1", { value: Buffer.from(first.keys.masterKey).toString("base64url"), synchronizable: true });
  second.keepLedger(earlierLedger({}));
  second.load(SOURCE);
  await second.event("session_ready");
  assert.equal(world.received("set").length, 3);
  assert.equal(keptSetting(second, first.keys).setting.state, "off");
  assert.equal(second.state.grant.state, "off");
});

test("nothing is moved after the time of a node passed the end of the move", async () => {
  const world = new World({ now: Date.UTC(2027, 10, 1, 0, 0, 1) });
  const { device, keys } = earlierUser(world, { ledger: earlierLedger({}) });
  await device.event("session_ready");
  assert.equal(world.commands.length, 0);
  assert.equal(world.sent("/api/secure/ledger").length, 0);
  assert.deepEqual(keptSetting(device, keys), { v: 1, setting: null, off_pending: false, period_days: 30 });
});

test("nothing is moved and nothing is kept while the app is not on the screen", async () => {
  const world = new World();
  const { device, keys } = earlierUser(world, { ledger: earlierLedger({}) });
  await device.event("background");
  await device.run("read_log", { limit: 50 });
  assert.equal(world.commands.length, 0);
  assert.equal(keptSetting(device, keys), null);
});

/** Another device of the account of earlierUser, which holds the same master key and its own
 *  ledger of before the rebuild. */
function otherDevice(world, keys, ledger) {
  const device = new EarlierDevice(world, { userId: "user-1" });
  device.keychain.set("com.pickle.client.secure.master-key\nuser-1", { value: Buffer.from(keys.masterKey).toString("base64url"), synchronizable: true });
  device.keepLedger(ledger);
  device.load(SOURCE);
  return device;
}

test("a turning off that had not reached the shared ledger is moved by the device that knows it, after another device moved on", async () => {
  const world = new World();
  world.earlier.nodes.push(new EarlierNode("nitro"));
  const moved = earlierUser(world, { ledger: earlierLedger({ ttl_days: 7, ttl_set_ms: 5 }) });
  await moved.device.event("session_ready");
  assert.equal(world.received("set").length, 3);
  // The user turned the delegation off on this device before the rebuild, and that never reached
  // the shared ledger. The device sends the off command, and no command that carries the user key.
  const knowing = otherDevice(world, moved.keys, earlierLedger({ ttl_days: 7, ttl_set_ms: 5, revoked_ms: 900 }));
  await knowing.event("session_ready");
  await world.clock.flush();
  assert.equal(world.received("off").length, 3);
  assert.equal(world.received("renew").length, 0);
  assert.equal(world.received("set").length, 3);
  // Its off commands carry the first_gen it keeps for the key.
  const carried = knowing.kept("first_gen." + moved.keys.keyId).gen;
  assert.ok(world.received("off").every((entry) => entry.command.first_gen === carried));
  assert.equal(keptSetting(knowing, moved.keys).setting.state, "off");
  assert.equal(knowing.state.grant.state, "off");
  // The device that moved still knows on: its renewal at the next opening is answered with the
  // setting of off, which it follows.
  await world.clock.advance(11 * 60000);
  await moved.device.event("foreground");
  assert.equal(keptSetting(moved.device, moved.keys).setting.state, "off");
  assert.equal(moved.device.state.grant.state, "off");
});

test("a shorter period that had not reached the shared ledger is set by the device that knows it, and a longer one is not", async () => {
  const world = new World();
  const moved = earlierUser(world, { ledger: earlierLedger({ ttl_days: 30 }) });
  await moved.device.event("session_ready");
  const gen = keptSetting(moved.device, moved.keys).setting.gen;
  const knowing = otherDevice(world, moved.keys, earlierLedger({ ttl_days: 7, ttl_set_ms: 50 }));
  await knowing.event("session_ready");
  const sets = world.received("set").slice(3);
  assert.equal(sets.length, 3);
  for (const entry of sets) {
    assert.deepEqual(entry.command.seen, { gen: gen, state: "on", days: 30 });
    assert.equal(entry.command.days, 7);
  }
  assert.deepEqual(keptSetting(knowing, moved.keys).setting, { gen: gen + 1, state: "on", days: 7 });
  // The setting was changed since the move, so a third device follows the records whatever its
  // ledger says: an old ledger does not undo a setting of the rebuilt structure.
  const late = otherDevice(world, moved.keys, earlierLedger({ ttl_days: 3, ttl_set_ms: 70, revoked_ms: 900 }));
  await late.event("session_ready");
  await world.clock.flush();
  assert.equal(world.received("set").length, 6);
  assert.equal(world.received("off").length, 0);
  assert.deepEqual(keptSetting(late, moved.keys).setting, { gen: gen + 1, state: "on", days: 7 });
});

test("a device that knows of a turning off keeps nothing and sends no user key while the shared ledger is not answered", async () => {
  const world = new World();
  const moved = earlierUser(world, { ledger: earlierLedger({}) });
  await moved.device.event("session_ready");
  const knowing = otherDevice(world, moved.keys, earlierLedger({ revoked_ms: 900 }));
  world.earlier.status = 503;
  await knowing.event("session_ready");
  assert.equal(keptSetting(knowing, moved.keys), null);
  assert.equal(world.received("off").length + world.received("renew").length, 0);
  assert.equal(await failureOf(knowing.run("connect", { target: "gmail" })), "unavailable");
  // A later turning on that reached the shared ledger leads: the device follows the records.
  world.earlier.status = 200;
  world.earlier.ledgers.set("user-1", sealLedger(moved.keys, "user-1", earlierLedger({ revoked_ms: 900, resumed_ms: 950 })));
  await world.clock.advance(11 * 60000);
  await knowing.event("foreground");
  assert.equal(world.received("off").length, 0);
  assert.equal(keptSetting(knowing, moved.keys).setting.state, "on");
  assert.equal(world.received("renew").length, 3);
});

/** A device of an app build with protected screens on which the user confirms the key screen: the
 *  program makes the key of the account and records its first on, of 30 days. No ledger of before
 *  the rebuild is of that key. */
async function keyScreenUser(world) {
  const device = new Device(world, { userId: "user-1" });
  device.load(SCREEN_SOURCE);
  await device.event("start");
  const procedure = await open(device, "create_key", {});
  await arm(device);
  await act(device, "confirm");
  const made = await procedure.ended;
  assert.equal(made.delegation, "on");
  return { device: device, keys: c.deriveKeys(c.bytes(device.keyStore.get("k." + made.key_id))) };
}

/** Another device of that account, of an app build with protected screens: it holds the master
 *  key, never kept a setting of the key, and its device store holds a ledger a program before the
 *  rebuild wrote there. */
function ledgerHolder(world, keys, ledger) {
  const device = new Device(world, { userId: "user-1" });
  device.holdKey(keys.masterKey);
  device.store.set("ledger", JSON.stringify(ledger));
  device.load(SCREEN_SOURCE);
  return device;
}

function nodeKeys(keys) {
  return { keyId: keys.keyId, nameKey: keys.nameKey, logPk: keys.logPk };
}

test("the off of a ledger in the store of a device is moved onto a key whose only setting record is the on of the key screen", async () => {
  const world = new World();
  const first = await keyScreenUser(world);
  const on = keptSetting(first.device, first.keys).setting;
  assert.deepEqual({ state: on.state, days: on.days }, { state: "on", days: 30 });
  assert.equal(world.received("set").length, 3);
  assert.ok(world.settingRecords(nodeKeys(first.keys)).every((record) => record.gen === on.gen && record.state === "on"));
  assert.ok(world.nodes.every((node) => node.delegations.has(first.keys.keyId)));
  // The backend holds no shared ledger. The ledger in the store of the other device says off, and
  // the program does not ask which key that ledger is of.
  assert.equal(world.earlier.ledgers.size, 0);
  const other = ledgerHolder(world, first.keys, earlierLedger({ revoked_ms: 900 }));
  // The app of that device comes to the screen; no screen is opened and no action is sent on it.
  await other.event("start");
  await world.clock.flush();
  assert.equal(other.screens.length, 0);
  assert.equal(world.received("off").length, 3);
  assert.equal(world.received("set").length, 3);
  assert.equal(world.currentSetting(nodeKeys(first.keys), world.clock.now).state, "off");
  assert.ok(world.nodes.every((node) => !node.delegations.has(first.keys.keyId)));
  assert.deepEqual(other.state.delegation, { state: "off", days: 30 });
  // The device of the key screen follows that off at its next opening.
  await world.clock.advance(11 * 60000);
  await first.device.event("foreground");
  assert.equal(keptSetting(first.device, first.keys).setting.state, "off");
  assert.deepEqual(first.device.state.delegation, { state: "off", days: 30 });
});

test("the shorter period of a ledger in the store of a device is set on a key whose only setting record is the on of the key screen", async () => {
  const world = new World();
  const first = await keyScreenUser(world);
  const on = keptSetting(first.device, first.keys).setting;
  assert.deepEqual({ state: on.state, days: on.days }, { state: "on", days: 30 });
  assert.equal(world.earlier.ledgers.size, 0);
  const other = ledgerHolder(world, first.keys, earlierLedger({ ttl_days: 7, ttl_set_ms: 50 }));
  await other.event("start");
  await world.clock.flush();
  assert.equal(other.screens.length, 0);
  assert.equal(world.received("off").length, 0);
  const sets = world.received("set").slice(3);
  assert.equal(sets.length, 3);
  for (const entry of sets) {
    assert.deepEqual(entry.command.seen, on);
    assert.equal(entry.command.days, 7);
  }
  const now = world.currentSetting(nodeKeys(first.keys), world.clock.now);
  assert.deepEqual({ gen: now.gen, state: now.state, days: now.days }, { gen: on.gen + 1, state: "on", days: 7 });
  for (const node of world.nodes) assert.equal(node.delegations.get(first.keys.keyId).days, 7);
  // The device of the key screen follows the 7 days at its next opening.
  await world.clock.advance(11 * 60000);
  await first.device.event("foreground");
  assert.deepEqual(first.device.state.delegation, { state: "on", days: 7 });
});

test("a device that knows that the delegation is off revokes the delegations of the earlier pool at each opening", async () => {
  const world = new World();
  world.earlier.nodes.push(new EarlierNode("nitro"));
  const { device } = earlierUser(world, { ledger: earlierLedger({}) });
  await device.event("session_ready");
  await device.run("set_delegation", { enabled: false });
  await world.clock.flush();
  const revoked = world.earlier.revokes.length;
  // Another device that still runs a program before the rebuild may hand the earlier pool a
  // delegation again, so the revoke command goes out at every opening while the setting is off.
  await world.clock.advance(11 * 60000);
  await device.event("foreground");
  await world.clock.flush();
  assert.equal(world.earlier.revokes.length, revoked + 1);
  await world.clock.advance(11 * 60000);
  await device.event("foreground");
  await world.clock.flush();
  assert.equal(world.earlier.revokes.length, revoked + 2);
  // A delegation that is on revokes nothing.
  await device.run("set_delegation", { enabled: true });
  await world.clock.flush();
  const on = world.earlier.revokes.length;
  await world.clock.advance(11 * 60000);
  await device.event("foreground");
  await world.clock.flush();
  assert.equal(world.earlier.revokes.length, on);
});

test("an app build with protected screens moves the setting from the shared ledger alone", async () => {
  const world = new World();
  const device = new Device(world, { userId: "user-1" });
  const keys = device.holdKey();
  register(world, device.userId, keys);
  world.earlier.ledgers.set(device.userId, sealLedger(keys, device.userId, earlierLedger({ ttl_days: 3, ttl_set_ms: 9 })));
  device.load(SOURCE);
  await device.event("start");
  assert.equal(world.received("set").length, 3);
  assert.equal(world.received("set")[0].command.days, 3);
  assert.deepEqual(device.state.delegation, { state: "on", days: 3 });
});

test("turning the delegation off revokes the delegations of the earlier pool", async () => {
  const world = new World();
  world.earlier.nodes.push(new EarlierNode("nitro"), new EarlierNode("local"));
  const { device } = earlierUser(world, {});
  // A device that finds nothing to move tells the nodes before the rebuild as well: no delegation
  // of the account is moved, and the backend learns that it is off.
  await device.event("session_ready");
  await world.clock.flush();
  assert.equal(world.commands.length, 0);
  assert.equal(world.earlier.revokes.length, 2);
  await device.run("set_delegation", { enabled: true });
  await device.run("set_delegation", { enabled: false });
  await world.clock.flush();
  assert.equal(world.earlier.revokes.length, 4);
  assert.ok(world.earlier.revokes.every((entry) => entry.signed && entry.command.user_id === "user-1"));
  // Once the earlier pool is gone the backend answers 404 and nothing is sent.
  world.earlier.gone = true;
  await device.run("set_delegation", { enabled: true });
  await device.run("set_delegation", { enabled: false });
  await world.clock.flush();
  assert.equal(world.earlier.revokes.length, 4);
});

test("a device that learns from a node that the delegation is off revokes the delegations of the earlier pool", async () => {
  const world = new World();
  world.earlier.nodes.push(new EarlierNode("nitro"));
  const first = earlierUser(world, { ledger: earlierLedger({}) });
  await first.device.event("session_ready");
  await world.clock.flush();
  assert.equal(world.earlier.revokes.length, 1);
  // The user turned the delegation off on another device, which revoked; a device that still ran
  // a program before the rebuild handed the earlier pool a delegation after that.
  world.putSetting({ keyId: first.keys.keyId, nameKey: first.keys.nameKey, logPk: first.keys.logPk },
    { gen: keptSetting(first.device, first.keys).setting.gen + 1, state: "off", days: 0 }, world.clock.now);
  await world.clock.advance(11 * 60000);
  await first.device.event("foreground");
  await world.clock.flush();
  assert.equal(keptSetting(first.device, first.keys).setting.state, "off");
  assert.equal(world.earlier.revokes.length, 2);
  // While the device knows that the delegation is off, each opening revokes once more
  // (compatKeepRevoked). A read of the access log revokes nothing.
  await world.clock.advance(11 * 60000);
  await first.device.event("foreground");
  await world.clock.flush();
  assert.equal(world.earlier.revokes.length, 3);
  await first.device.run("read_log", { limit: 50 });
  await world.clock.flush();
  assert.equal(world.earlier.revokes.length, 3);
});
