// What the user set before the rebuild becomes the first setting of the key (compat_migrate.js),
// and "no record of a setting" is kept on a device that never kept a setting only after that move
// was tried (delegation.js keepNoRecord).
import assert from "node:assert/strict";
import test from "node:test";

import { Device, World, buildSource, failureOf, register } from "./harness.mjs";
import { EarlierDevice, EarlierNode, earlierLedger, sealLedger } from "./earlier.mjs";

const SOURCE = buildSource();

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

test("a setting of off before the rebuild sends no command and keeps off with its period", async () => {
  const world = new World();
  world.earlier.nodes.push(new EarlierNode("nitro"));
  const ledger = earlierLedger({ revoked_ms: 200, resumed_ms: 100, ttl_days: 7, ttl_set_ms: 5 });
  const { device, keys } = earlierUser(world, { ledger: ledger });
  await device.event("session_ready");
  assert.equal(world.commands.length, 0);
  assert.deepEqual(keptSetting(device, keys), { v: 1, setting: null, off_pending: false, period_days: 7 });
  assert.equal(device.state.grant.state, "off");
  assert.equal(device.state.grant_days, 7);
  assert.equal(world.earlier.revokes.length, 1);
  // Turning it on from this device uses the kept period.
  await device.run("set_delegation", { enabled: true });
  assert.equal(world.received("set")[0].command.days, 7);
  assert.equal(device.state.grant.state, "active");
});

test("the ledger the devices shared through the backend decides with the ledger of the device", async () => {
  const world = new World();
  const { device, keys } = earlierUser(world, { ledger: earlierLedger({}) });
  // Another device turned the delegation off; this device learns it from the shared ledger alone.
  world.earlier.ledgers.set(device.userId, sealLedger(keys, device.userId, earlierLedger({ revoked_ms: 500, resumed_ms: 0 })));
  await device.event("session_ready");
  assert.equal(world.commands.length, 0);
  assert.equal(keptSetting(device, keys).setting, null);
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
  await device.event("session_ready");
  await device.run("set_delegation", { enabled: false });
  await world.clock.flush();
  assert.equal(world.earlier.revokes.length, 2);
  assert.ok(world.earlier.revokes.every((entry) => entry.signed && entry.command.user_id === "user-1"));
  // Once the earlier pool is gone the backend answers 404 and nothing is sent.
  world.earlier.gone = true;
  await device.run("set_delegation", { enabled: true });
  await device.run("set_delegation", { enabled: false });
  await world.clock.flush();
  assert.equal(world.earlier.revokes.length, 2);
});
