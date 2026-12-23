// The delegation: when a command that carries the user key leaves a device, what a device that
// does not know the setting does, the turning off, the verdict of a change, and the kept setting.
import assert from "node:assert/strict";
import test from "node:test";

import * as c from "./crypto.mjs";
import { DAY_MS, Device, World, buildSource, failureOf, gate, register } from "./harness.mjs";
import { EarlierDevice, earlierLedger } from "./earlier.mjs";

const SOURCE = buildSource();

/** A device of an app build with protected screens that holds the key the account uses. */
function keyed(world, options) {
  const device = new Device(world, Object.assign({ userId: "user-1" }, options || {}));
  const keys = device.holdKey((options || {}).masterKey);
  register(world, device.userId, keys);
  device.load(SOURCE);
  return { device: device, keys: keys };
}

/** A device of an app build without protected screens with the same key. Its procedures change
 *  the setting without a protected screen. */
function earlierKeyed(world, keys, options) {
  const device = new EarlierDevice(world, Object.assign({ userId: "user-1" }, options || {}));
  device.keychain.set("com.pickle.client.secure.master-key\nk." + keys.keyId, { value: c.b64u(keys.masterKey), synchronizable: true });
  device.store.set("compat.key_names", JSON.stringify({ v: 1, names: ["k." + keys.keyId] }));
  device.load(SOURCE);
  return device;
}

function nodeKeys(keys) {
  return { keyId: keys.keyId, nameKey: keys.nameKey, logPk: keys.logPk };
}

function setting(gen, state, days) {
  return { gen: gen, state: state, days: days };
}

test("a device that does not know the setting reads the list first and renews only when it is on", async () => {
  const world = new World();
  const { device, keys } = keyed(world);
  world.putSetting(nodeKeys(keys), setting(41, "on", 7), world.clock.now - DAY_MS);
  await device.event("start");
  const paths = world.requests.map((request) => request.path);
  assert.ok(paths.indexOf("/api/secure/v4/log/list") < paths.indexOf("/api/secure/v4/commands"));
  assert.equal(world.received("renew").length, 3);
  assert.equal(world.received("set").length, 0);
  assert.deepEqual(device.kept("delegation." + keys.keyId), { v: 1, setting: setting(41, "on", 7), off_pending: false, period_days: 7 });
  assert.deepEqual(device.state.delegation, { state: "on", days: 7 });
  for (const node of world.nodes) assert.ok(node.delegations.has(keys.keyId));
});

test("a device that reads off or no setting record sends no command", async () => {
  for (const recorded of [setting(8, "off", 0), null]) {
    const world = new World();
    const { device, keys } = keyed(world);
    if (recorded !== null) world.putSetting(nodeKeys(keys), recorded, world.clock.now - DAY_MS);
    await device.event("start");
    assert.equal(world.sent("/api/secure/v4/log/list").length, 1);
    assert.equal(world.commands.length, 0);
    assert.equal(device.kept("delegation." + keys.keyId).setting === null ? null : device.kept("delegation." + keys.keyId).setting.state, recorded === null ? null : "off");
    assert.equal(device.state.delegation.state, "off");
  }
});

test("a runtime whose app is not on the screen sends no command that carries the user key", async () => {
  const world = new World();
  const { device, keys } = keyed(world, { foreground: false });
  world.putSetting(nodeKeys(keys), setting(41, "on", 7), world.clock.now - DAY_MS);
  device.store.set("delegation." + keys.keyId, JSON.stringify({ v: 1, setting: setting(41, "on", 7), off_pending: false, period_days: 7 }));
  await device.event("start");
  await device.event("push", { reason: "transfer_request" });
  assert.equal(world.commands.length, 0);
  // The app comes to the screen: the renewal goes out.
  device.foreground = true;
  await device.event("foreground");
  assert.equal(world.received("renew").length, 3);
});

test("the renewal is not repeated within its interval and is sent again after it", async () => {
  const world = new World();
  const { device, keys } = keyed(world);
  world.putSetting(nodeKeys(keys), setting(41, "on", 7), world.clock.now - DAY_MS);
  await device.event("start");
  await device.event("foreground");
  await world.clock.advance(9 * 60000);
  await device.event("foreground");
  assert.equal(world.received("renew").length, 3);
  await world.clock.advance(2 * 60000);
  await device.event("foreground");
  assert.equal(world.received("renew").length, 6);
  // A renewal that reached no node is tried again at the next event.
  world.loseReplies = true;
  await world.clock.advance(11 * 60000);
  await device.event("foreground");
  world.loseReplies = false;
  await device.event("foreground");
  assert.equal(world.received("renew").length, 12);
});

test("a push makes no command that carries the user key on either kind of app build", async () => {
  const world = new World();
  const { device, keys } = keyed(world);
  world.putSetting(nodeKeys(keys), setting(41, "on", 7), world.clock.now - DAY_MS);
  const earlier = earlierKeyed(world, keys);
  await device.event("push", { reason: "transfer_request" });
  await earlier.event("push", { reason: "transfer_request" });
  await earlier.event("push", { reason: "other" });
  assert.equal(world.commands.length, 0);
  assert.equal(world.sent("/api/secure/v4/transfers", "GET").length, 3);
});

test("turning off keeps the press before a command leaves and resends off until it is confirmed", async () => {
  const world = new World();
  const { keys } = keyed(world);
  const device = earlierKeyed(world, keys);
  await device.event("session_ready");
  await device.run("set_delegation", { enabled: true });
  // The two set commands of a first turning on, to three nodes each.
  assert.equal(world.received("set").length, 6);
  world.loseReplies = true;
  // The kept value says off_pending before a request for the command leaves the device.
  const keptAtRequest = [];
  world.fault((request) => {
    if (request.path === "/api/secure/v4/nodes") keptAtRequest.push(device.kept("delegation." + keys.keyId).off_pending);
    return false;
  }, {});
  // No node confirmed it: the procedure says so, after it published that the delegation is off.
  assert.equal(await failureOf(device.run("set_delegation", { enabled: false })), "revoke_incomplete");
  world.clearFaults();
  assert.deepEqual(keptAtRequest, [true]);
  assert.equal(device.kept("delegation." + keys.keyId).off_pending, true);
  assert.equal(device.state.grant.state, "off");
  const offs = world.received("off");
  assert.equal(offs.length, 3);
  assert.ok(offs.every((entry) => entry.command.user_key === undefined && typeof entry.command.name_key === "string"));
  // Every opening of the app sends off again and no renewal.
  for (let round = 0; round < 2; round += 1) {
    await world.clock.advance(60000);
    await device.event("foreground");
  }
  assert.equal(world.received("off").length, 9);
  assert.equal(world.received("renew").length, 0);
  // An answer that states off clears it.
  world.loseReplies = false;
  await world.clock.advance(60000);
  await device.event("foreground");
  assert.equal(device.kept("delegation." + keys.keyId).off_pending, false);
  assert.equal(device.kept("delegation." + keys.keyId).setting.state, "off");
  await world.clock.advance(60000);
  await device.event("foreground");
  assert.equal(world.received("off").length, 12);
});

test("a turning off no node could record is not confirmed by an answer that states no record", async () => {
  const world = new World();
  const { keys } = keyed(world);
  const device = earlierKeyed(world, keys);
  const kept = () => device.kept("delegation." + keys.keyId);
  device.store.set("delegation." + keys.keyId, JSON.stringify({ v: 1, setting: null, off_pending: false, period_days: 30 }));
  await device.event("session_ready");
  // The nodes read that the key has no setting record, and the log store confirms no record they
  // write: their answers state "no record".
  for (const node of world.nodes) node.writeDown = true;
  assert.equal(await failureOf(device.run("set_delegation", { enabled: false })), "revoke_incomplete");
  assert.equal(world.received("off").length, 3);
  assert.deepEqual(kept(), { v: 1, setting: null, off_pending: true, period_days: 30 });
  assert.equal(device.state.grant.state, "off");
  // A read of the list that finds no record does not confirm it either, and every opening of
  // the app sends off again.
  await device.run("read_log", { limit: 50 });
  assert.equal(kept().off_pending, true);
  await world.clock.advance(60000);
  await device.event("foreground");
  assert.equal(world.received("off").length, 6);
  assert.equal(kept().off_pending, true);
  // Another device of the account moves what it kept before the rebuild in the meantime: no
  // record of off stood against its set command, and the delegation is on.
  for (const node of world.nodes) node.writeDown = false;
  const other = earlierKeyed(world, keys);
  other.keepLedger(earlierLedger({}));
  await other.event("session_ready");
  assert.equal(world.currentSetting(nodeKeys(keys), world.clock.now).state, "on");
  // The device whose user turned the delegation off records the off at its next opening.
  await world.clock.advance(60000);
  await device.event("foreground");
  assert.equal(world.currentSetting(nodeKeys(keys), world.clock.now).state, "off");
  assert.equal(kept().off_pending, false);
  assert.equal(kept().setting.state, "off");
  for (const node of world.nodes) assert.equal(node.delegations.has(keys.keyId), false);
});

test("a change the nodes could not record is not confirmed, and is not told as a change of another device", async () => {
  const world = new World();
  const { keys } = keyed(world);
  const device = earlierKeyed(world, keys);
  await device.event("session_ready");
  await device.run("set_delegation", { enabled: true });
  const before = device.kept("delegation." + keys.keyId);
  // Every node reads the setting the screen showed and cannot store the record of the change.
  for (const node of world.nodes) node.writeDown = true;
  assert.equal(await failureOf(device.run("set_grant_days", { days: 3 })), "change_unconfirmed");
  assert.deepEqual(device.kept("delegation." + keys.keyId), before);
  // One node that records it is enough.
  world.nodes[1].writeDown = false;
  assert.equal((await device.run("set_grant_days", { days: 3 })).days, 3);
  assert.deepEqual(device.kept("delegation." + keys.keyId).setting, { gen: before.setting.gen + 1, state: "on", days: 3 });
});

test("a first on a device repeats carries the first_gen of the one before, and its record that arrives late lengthens no period", async () => {
  const world = new World();
  const { keys } = keyed(world);
  const device = earlierKeyed(world, keys);
  await device.event("session_ready");
  // The first on: every node reads no setting, and the log store confirms no record of it.
  for (const node of world.nodes) node.writeDown = true;
  assert.equal(await failureOf(device.run("set_delegation", { enabled: true })), "change_unconfirmed");
  const held = world.received("set").slice();
  assert.equal(held.length, 3);
  const firstGen = held[0].command.first_gen;
  const days = held[0].command.days;
  assert.deepEqual(device.kept("first_gen." + keys.keyId).gen, firstGen);
  // The user presses on once more a minute later, and the nodes record it. The command that shows
  // no setting carries the first_gen of the one before; the second command of the turning on
  // shows the on it set.
  for (const node of world.nodes) node.writeDown = false;
  await world.clock.advance(60000);
  await device.run("set_delegation", { enabled: true });
  const sets = world.received("set");
  assert.equal(sets.length, 9);
  assert.ok(sets.slice(0, 6).every((entry) => entry.command.seen === null && entry.command.first_gen === firstGen));
  for (const entry of sets.slice(6)) assert.deepEqual(entry.command.seen, setting(firstGen, "on", days));
  assert.deepEqual(device.kept("delegation." + keys.keyId).setting, setting(firstGen + 1, "on", days));
  // A shorter period, set on the setting the device knows.
  await device.run("set_grant_days", { days: 7 });
  assert.deepEqual(device.kept("delegation." + keys.keyId).setting, setting(firstGen + 2, "on", 7));
  // The record of the first command reaches the log store now: its write was held back.
  world.putSetting(nodeKeys(keys), setting(firstGen, "on", days), held[0].at, "set");
  const current = world.currentSetting(nodeKeys(keys), world.clock.now);
  assert.deepEqual(setting(current.gen, current.state, current.days), setting(firstGen + 2, "on", 7));
});

/** The setting records of a key in the log store of the model, as [gen, state, days] in the order
 *  of their generations. */
function recorded(world, keys) {
  return world.settingRecords(nodeKeys(keys)).map((record) => [record.gen, record.state, record.days])
    .sort((a, b) => a[0] - b[0]);
}

/** Lets the commands requests of a world pass until the one of a number (1 for the first), and
 *  runs act when that one arrives, before the nodes handle it. */
function atCommandsRequest(world, number, act) {
  let arrived = 0;
  world.fault((request) => {
    if (request.path !== "/api/secure/v4/commands") return false;
    arrived += 1;
    if (arrived === number) act();
    return false;
  }, {});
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

test("the first turning on of a key leaves the on of two generations", async () => {
  const world = new World();
  const { keys } = keyed(world);
  const device = earlierKeyed(world, keys);
  await device.event("session_ready");
  const turned = await device.run("set_delegation", { enabled: true });
  assert.equal(turned.grant.state, "active");
  const sets = world.received("set");
  assert.equal(sets.length, 6);
  const firstGen = sets[0].command.first_gen;
  const days = sets[0].command.days;
  // The first command shows no setting. The second shows the on the first one set and sets the
  // same period.
  assert.ok(sets.slice(0, 3).every((entry) => entry.command.seen === null && entry.command.first_gen === firstGen));
  for (const entry of sets.slice(3)) {
    assert.deepEqual(entry.command.seen, setting(firstGen, "on", days));
    assert.equal(entry.command.days, days);
  }
  assert.deepEqual(recorded(world, keys), [[firstGen, "on", days], [firstGen + 1, "on", days]]);
  assert.deepEqual(device.kept("delegation." + keys.keyId).setting, setting(firstGen + 1, "on", days));
  for (const node of world.nodes) assert.ok(node.delegations.has(keys.keyId));
  // The list of the nodes of the second command was asked for before the first command left.
  const paths = world.requests.map((request) => request.path).filter((path) => path === "/api/secure/v4/nodes" || path === "/api/secure/v4/commands");
  assert.deepEqual(paths, ["/api/secure/v4/nodes", "/api/secure/v4/nodes", "/api/secure/v4/commands", "/api/secure/v4/commands"]);
  // A turning on from a setting of off is one command: its screen showed a setting.
  await device.run("set_delegation", { enabled: false });
  const before = world.received("set").length;
  await device.run("set_delegation", { enabled: true });
  assert.equal(world.received("set").length, before + 3);
});

test("what the second command of a first turning on comes to changes nothing of the turning on", async () => {
  // No node receives the second command: the turning on is confirmed, the key holds the on of one
  // generation, and the program sends the command no more by itself.
  {
    const world = new World();
    const { keys } = keyed(world);
    const device = earlierKeyed(world, keys);
    await device.event("session_ready");
    atCommandsRequest(world, 2, () => { for (const node of world.nodes) node.down = true; });
    const turned = await device.run("set_delegation", { enabled: true });
    assert.equal(turned.grant.state, "active");
    for (const node of world.nodes) node.down = false;
    const sets = world.received("set");
    assert.equal(sets.length, 3);
    const first = setting(sets[0].command.first_gen, "on", sets[0].command.days);
    assert.deepEqual(recorded(world, keys), [[first.gen, "on", first.days]]);
    assert.deepEqual(device.kept("delegation." + keys.keyId).setting, first);
    for (let round = 0; round < 2; round += 1) {
      await world.clock.advance(11 * 60000);
      await device.event("foreground");
    }
    assert.equal(world.received("set").length, 3);
    assert.equal(world.received("renew").length, 6);
    // The next change of the user leaves the second generation.
    await device.run("set_grant_days", { days: 7 });
    assert.deepEqual(recorded(world, keys), [[first.gen, "on", first.days], [first.gen + 1, "on", 7]]);
  }
  // The nodes record the second command and no answer reaches the device: the turning on is
  // confirmed, and the device keeps the first on until a node states the second.
  {
    const world = new World();
    const { keys } = keyed(world);
    const device = earlierKeyed(world, keys);
    await device.event("session_ready");
    atCommandsRequest(world, 2, () => { world.loseReplies = true; });
    const turned = await device.run("set_delegation", { enabled: true });
    world.loseReplies = false;
    assert.equal(turned.grant.state, "active");
    const sets = world.received("set");
    assert.equal(sets.length, 6);
    const first = setting(sets[0].command.first_gen, "on", sets[0].command.days);
    assert.deepEqual(recorded(world, keys), [[first.gen, "on", first.days], [first.gen + 1, "on", first.days]]);
    assert.deepEqual(device.kept("delegation." + keys.keyId).setting, first);
    // A change made from the on the device keeps: the nodes state that on, one generation on, and
    // the command is made once more with it. The user is told of no change of another device.
    const shorter = await device.run("set_grant_days", { days: 7 });
    assert.equal(shorter.days, 7);
    assert.deepEqual(device.kept("delegation." + keys.keyId).setting, setting(first.gen + 2, "on", 7));
    const later = world.received("set").slice(6);
    assert.equal(later.length, 6);
    for (const entry of later.slice(0, 3)) assert.deepEqual(entry.command.seen, first);
    for (const entry of later.slice(3)) assert.deepEqual(entry.command.seen, setting(first.gen + 1, "on", first.days));
  }
  // Another device turned the delegation off between the two commands: the turning on is the
  // first command and ends as confirmed, and once the answers to the second command came the
  // device keeps and publishes the off.
  {
    const world = new World();
    const { keys } = keyed(world);
    const device = earlierKeyed(world, keys);
    await device.event("session_ready");
    const off = setting(2 ** 52 + 9, "off", 0);
    const held = holdSecondCommands(world, { before: () => { world.putSetting(nodeKeys(keys), off, world.clock.now, "off"); } });
    const turned = await device.run("set_delegation", { enabled: true });
    assert.equal(turned.grant.state, "active");
    assert.equal(device.state.grant.state, "active");
    held.open();
    await world.clock.flush();
    assert.deepEqual(device.kept("delegation." + keys.keyId).setting, off);
    assert.equal(device.state.grant.state, "off");
    assert.equal(recorded(world, keys).length, 2);
    for (const node of world.nodes) assert.equal(node.delegations.has(keys.keyId), false);
  }
});

test("a first turning on ends when its first command is confirmed and waits for no answer to the second", async () => {
  // The answers to the second command come late.
  {
    const world = new World();
    const { keys } = keyed(world);
    const device = earlierKeyed(world, keys);
    await device.event("session_ready");
    let ended = false;
    let endedAtSecond = null;
    const held = holdSecondCommands(world, { before: () => { endedAtSecond = ended; } });
    const began = world.clock.now;
    const turning = device.call("set_delegation", { enabled: true });
    turning.then(() => { ended = true; }, () => { ended = true; });
    const turned = await world.clock.until(turning);
    // No time of the model passed: the procedure waited for no timer, and so for no answer.
    assert.equal(world.clock.now, began);
    assert.equal(turned.grant.state, "active");
    assert.ok(turned.grant.not_after_ms > world.clock.now);
    // The request of the second command was with the backend before the procedure ended.
    assert.equal(endedAtSecond, false);
    // The nodes recorded the second command.
    const sets = world.received("set");
    assert.equal(sets.length, 6);
    const first = setting(sets[0].command.first_gen, "on", sets[0].command.days);
    for (const entry of sets.slice(3)) assert.deepEqual(entry.command.seen, first);
    assert.deepEqual(recorded(world, keys), [[first.gen, "on", first.days], [first.gen + 1, "on", first.days]]);
    assert.deepEqual(device.kept("delegation." + keys.keyId).setting, first);
    held.open();
    await world.clock.flush();
    assert.deepEqual(device.kept("delegation." + keys.keyId).setting, setting(first.gen + 1, "on", first.days));
    assert.equal(device.state.grant.state, "active");
    assert.equal(world.received("set").length, 6);
  }
  // No answer to the second command ever comes: the turning on ended all the same, and the wait
  // for the answer ends with the time of the change, in the back.
  {
    const world = new World();
    const { keys } = keyed(world);
    const device = earlierKeyed(world, keys);
    await device.event("session_ready");
    holdSecondCommands(world);
    const began = world.clock.now;
    const turned = await device.run("set_delegation", { enabled: true });
    assert.equal(world.clock.now, began);
    assert.equal(turned.grant.state, "active");
    const first = device.kept("delegation." + keys.keyId).setting;
    await world.clock.advance(46000);
    assert.equal(world.received("set").length, 6);
    assert.deepEqual(device.kept("delegation." + keys.keyId).setting, first);
    // The next change of the user is made from the on the device keeps and is told as no change of
    // another device: the nodes state that on, one generation on.
    const shorter = await device.run("set_grant_days", { days: 7 });
    assert.equal(shorter.days, 7);
    assert.deepEqual(device.kept("delegation." + keys.keyId).setting, setting(first.gen + 2, "on", 7));
  }
  // The list of the nodes that was asked for ahead for the second command has not come: the
  // turning on waits for that list no more than for an answer, and the second command leaves once
  // the list came.
  {
    const world = new World();
    const { keys } = keyed(world);
    const device = earlierKeyed(world, keys);
    await device.event("session_ready");
    const list = gate();
    let lists = 0;
    world.fault((request) => {
      if (request.path !== "/api/secure/v4/nodes") return false;
      lists += 1;
      return lists === 1;
    }, { gate: list }, 1);
    const began = world.clock.now;
    const turned = await device.run("set_delegation", { enabled: true });
    assert.equal(world.clock.now, began);
    assert.equal(turned.grant.state, "active");
    assert.equal(world.received("set").length, 3);
    const first = device.kept("delegation." + keys.keyId).setting;
    list.open();
    await world.clock.flush();
    assert.equal(world.received("set").length, 6);
    assert.deepEqual(recorded(world, keys), [[first.gen, "on", first.days], [first.gen + 1, "on", first.days]]);
    assert.deepEqual(device.kept("delegation." + keys.keyId).setting, setting(first.gen + 1, "on", first.days));
  }
});

test("a turning off pressed while the second command of a first turning on is on its way leaves at once and stands", async () => {
  // late: the nodes receive the second command only after the off command. Otherwise they recorded
  // it before the off command came, and its answers are the ones that come late.
  for (const late of [true, false]) {
    const world = new World();
    const { keys } = keyed(world);
    const device = earlierKeyed(world, keys);
    await device.event("session_ready");
    const held = holdSecondCommands(world, { late: late });
    const began = world.clock.now;
    await device.run("set_delegation", { enabled: true });
    world.lateNodes = [];
    const first = device.kept("delegation." + keys.keyId).setting;
    const off = await device.run("set_delegation", { enabled: false });
    // No time of the model passed since before the turning on: neither the turning on nor the off
    // command waited for an answer to the second command.
    assert.equal(world.clock.now, began);
    assert.equal(off.grant.state, "off");
    assert.equal(world.received("off").length, 3);
    const kept = device.kept("delegation." + keys.keyId);
    assert.equal(kept.setting.state, "off");
    assert.equal(kept.off_pending, false);
    // What comes of the second command afterwards changes nothing: the device keeps and publishes
    // the off, the setting of the key is the off, and no node holds the delegation.
    held.open();
    await world.clock.flush();
    assert.deepEqual(device.kept("delegation." + keys.keyId), kept);
    assert.equal(device.state.grant.state, "off");
    const now = world.currentSetting(nodeKeys(keys), world.clock.now);
    assert.equal(now.state, "off");
    assert.deepEqual(recorded(world, keys).filter((record) => record[1] === "on").map((record) => record[0]),
      late ? [first.gen] : [first.gen, first.gen + 1]);
    for (const node of world.nodes) assert.equal(node.delegations.has(keys.keyId), false);
    await world.clock.advance(11 * 60000);
    await device.event("foreground");
    assert.equal(world.received("set").length, 6);
    assert.equal(world.received("renew").length, 0);
  }
});

test("a change of the period made while the second command of a first turning on is on its way leaves when that command is over", async () => {
  const world = new World();
  const { keys } = keyed(world);
  const device = earlierKeyed(world, keys);
  await device.event("session_ready");
  const held = holdSecondCommands(world);
  await device.run("set_delegation", { enabled: true });
  const first = device.kept("delegation." + keys.keyId).setting;
  const changing = device.call("set_grant_days", { days: 7 });
  await world.clock.flush();
  // No command of the change left while the second command is with the nodes.
  assert.equal(world.received("set").length, 6);
  held.open();
  const changed = await world.clock.until(changing);
  assert.equal(changed.days, 7);
  // One command, which names the on the second command left: the nodes refused nothing.
  const later = world.received("set").slice(6);
  assert.equal(later.length, 3);
  for (const entry of later) assert.deepEqual(entry.command.seen, setting(first.gen + 1, "on", first.days));
  assert.deepEqual(device.kept("delegation." + keys.keyId).setting, setting(first.gen + 2, "on", 7));
});

test("a change made on a screen that showed the on of a first turning on before its second record is not told as a change of another device", async () => {
  const world = new World();
  const { keys } = keyed(world);
  const first = earlierKeyed(world, keys);
  const second = earlierKeyed(world, keys);
  await first.event("session_ready");
  // The nodes handle the second command of the first device only when its request is let go.
  const held = gate();
  let arrived = 0;
  world.fault((request) => {
    if (request.path !== "/api/secure/v4/commands") return false;
    arrived += 1;
    if (arrived !== 2) return false;
    world.lateNodes = world.nodes.map((node) => node.route);
    return true;
  }, { gate: held }, 1);
  const turning = first.call("set_delegation", { enabled: true });
  await world.clock.flush();
  world.lateNodes = [];
  // The other device opens the app between the two records: it reads the on of one generation.
  await second.event("session_ready");
  const one = second.kept("delegation." + keys.keyId).setting;
  assert.deepEqual(recorded(world, keys), [[one.gen, "on", one.days]]);
  held.open();
  await world.clock.until(turning);
  assert.deepEqual(first.kept("delegation." + keys.keyId).setting, setting(one.gen + 1, "on", one.days));
  // A shorter period set on the second device from the on it keeps is recorded, one generation
  // further on.
  const before = world.received("set").length;
  const shorter = await second.run("set_grant_days", { days: 7 });
  assert.equal(shorter.days, 7);
  assert.deepEqual(second.kept("delegation." + keys.keyId).setting, setting(one.gen + 2, "on", 7));
  assert.equal(world.received("set").length, before + 6);
  // A setting that differs in more than its generation still ends the change: the first device
  // keeps the on of 30 days, and the key is on for 7.
  assert.equal(await failureOf(first.run("set_grant_days", { days: 14 })), "setting_changed");
  assert.deepEqual(first.kept("delegation." + keys.keyId).setting, setting(one.gen + 2, "on", 7));
});

test("the kept first_gen is carried while the clock of the device is within thirty days of its making", async () => {
  const LIFE_MS = 30 * DAY_MS;
  const world = new World();
  const { keys } = keyed(world);
  const device = earlierKeyed(world, keys);
  await device.event("session_ready");
  for (const node of world.nodes) node.writeDown = true;
  const name = "first_gen." + keys.keyId;
  /** A first on no node records: the first_gen its commands carried. */
  const press = async () => {
    const before = world.received("set").length;
    assert.equal(await failureOf(device.run("set_delegation", { enabled: true })), "change_unconfirmed");
    const carried = new Set(world.received("set").slice(before).map((entry) => entry.command.first_gen));
    assert.equal(carried.size, 1);
    return Array.from(carried)[0];
  };
  const moveTo = (timeMs) => world.clock.advance(timeMs - world.clock.now);
  const first = await press();
  const made = device.kept(name);
  assert.deepEqual(Object.keys(made).sort(), ["gen", "made_ms", "v"]);
  assert.equal(made.gen, first);
  // One millisecond short of thirty days after the making: the same value, and the kept one as it was.
  await moveTo(made.made_ms + LIFE_MS - 1);
  assert.equal(await press(), first);
  assert.deepEqual(device.kept(name), made);
  // Thirty days after the making: another value, made now.
  await moveTo(made.made_ms + LIFE_MS);
  const second = await press();
  assert.notEqual(second, first);
  const remade = device.kept(name);
  assert.deepEqual(remade, { v: 1, gen: second, made_ms: world.clock.now });
  // A clock of the device that stands one millisecond short of thirty days before the making: the
  // same value. Thirty days before it: another value.
  device.clockSkewMs = -(world.clock.now - remade.made_ms) - LIFE_MS + 1;
  assert.equal(await press(), second);
  device.clockSkewMs = -(world.clock.now - remade.made_ms) - LIFE_MS;
  assert.notEqual(await press(), second);
  device.clockSkewMs = 0;
  // A kept value outside its form is no value, and the value of another key is not carried.
  device.store.set(name, JSON.stringify({ v: 1, gen: 2 ** 52, made_ms: world.clock.now }));
  assert.notEqual(await press(), 2 ** 52);
  device.store.set("first_gen." + "0".repeat(16), JSON.stringify({ v: 1, gen: 88, made_ms: world.clock.now }));
  device.store.delete(name);
  assert.notEqual(await press(), 88);
});

test("an off command carries the first_gen the device keeps for the key, and a first on that arrives late lengthens no period set on top of that off", async () => {
  const world = new World({ nodes: 0 });
  // Two nodes of the assignment mark a change; one is of a release without the marking rule.
  const marking = [world.addNode({ role: "call" }), world.addNode({ role: "reserve" })];
  world.addNode({ role: "call", mark: 0 });
  const { keys } = keyed(world);
  const device = earlierKeyed(world, keys);
  await device.event("session_ready");
  // A first on: every node reads no setting, and the log store confirms no record of it.
  for (const node of world.nodes) node.writeDown = true;
  assert.equal(await failureOf(device.run("set_delegation", { enabled: true })), "change_unconfirmed");
  const held = world.received("set")[0];
  const firstGen = held.command.first_gen;
  assert.equal(device.kept("first_gen." + keys.keyId).gen, firstGen);
  // The off command reaches the node without the marking rule alone. The key has no setting
  // record, so that node gives the off the first_gen of the command as its generation.
  for (const node of world.nodes) node.writeDown = false;
  for (const node of marking) node.down = true;
  assert.equal(await failureOf(device.run("set_delegation", { enabled: false })), "revoke_incomplete");
  const offs = world.received("off");
  assert.equal(offs.length, 1);
  assert.equal(offs[0].command.first_gen, firstGen);
  assert.deepEqual(device.kept("delegation." + keys.keyId).setting, setting(firstGen, "off", 0));
  // The user turns the delegation on from that off and sets a shorter period. The nodes that
  // mark a change confirm both.
  for (const node of marking) node.down = false;
  await device.run("set_delegation", { enabled: true });
  await device.run("set_grant_days", { days: 7 });
  assert.deepEqual(device.kept("delegation." + keys.keyId).setting, setting(firstGen + 2, "on", 7));
  // The record of the first on reaches the log store now: its write was held back.
  world.putSetting(nodeKeys(keys), setting(firstGen, "on", held.command.days), held.at, "set");
  const current = world.currentSetting(nodeKeys(keys), world.clock.now);
  assert.deepEqual(setting(current.gen, current.state, current.days), setting(firstGen + 2, "on", 7));
  // The off commands of a later turning off carry the same first_gen.
  await device.run("set_delegation", { enabled: false });
  assert.equal(world.received("off").length, 4);
  assert.ok(world.received("off").every((entry) => entry.command.first_gen === firstGen));
});

test("an off command leaves a device whose store does not take the first_gen, and a first on does not", async () => {
  const world = new World();
  const { keys } = keyed(world);
  const device = earlierKeyed(world, keys);
  await device.event("session_ready");
  const name = "first_gen." + keys.keyId;
  device.storeRefuses = (key) => key === name;
  // A first on makes the value and keeps it before a command leaves: no command leaves.
  assert.equal(await failureOf(device.run("set_delegation", { enabled: true })), "store_failed");
  assert.equal(world.commands.length, 0);
  // A turning off the user presses leaves all the same, and no node answers it.
  world.loseReplies = true;
  assert.equal(await failureOf(device.run("set_delegation", { enabled: false })), "revoke_incomplete");
  const pressed = world.received("off");
  assert.equal(pressed.length, 3);
  assert.equal(new Set(pressed.map((entry) => entry.command.first_gen)).size, 1);
  assert.ok(pressed.every((entry) => Number.isSafeInteger(entry.command.first_gen) && entry.command.first_gen >= 1 && entry.command.first_gen < 2 ** 52));
  assert.equal(device.kept(name), null);
  assert.equal(device.kept("delegation." + keys.keyId).off_pending, true);
  // So does the off command the device sends again at the next opening of the app.
  await world.clock.advance(60000);
  await device.event("foreground");
  assert.equal(world.received("off").length, 6);
  assert.equal(device.kept(name), null);
  // Once the store takes the value, the device keeps it and its off commands carry it.
  device.storeRefuses = null;
  world.loseReplies = false;
  await world.clock.advance(60000);
  await device.event("foreground");
  const sent = world.received("off").slice(6);
  assert.equal(sent.length, 3);
  assert.ok(sent.every((entry) => entry.command.first_gen === device.kept(name).gen));
});

test("a renewal no node took is sent again at the next opening, without waiting for the interval", async () => {
  const world = new World();
  const { device, keys } = keyed(world);
  world.putSetting(nodeKeys(keys), setting(41, "on", 7), world.clock.now - DAY_MS);
  device.store.set("delegation." + keys.keyId, JSON.stringify({ v: 1, setting: setting(41, "on", 7), off_pending: false, period_days: 7 }));
  // Every node answers, and none can read the setting: no node holds the delegation.
  for (const node of world.nodes) node.storeDown = true;
  await device.event("start");
  assert.equal(world.received("renew").length, 3);
  for (const node of world.nodes) assert.equal(node.delegations.has(keys.keyId), false);
  for (const node of world.nodes) node.storeDown = false;
  await world.clock.advance(1000);
  await device.event("foreground");
  assert.equal(world.received("renew").length, 6);
  for (const node of world.nodes) assert.ok(node.delegations.has(keys.keyId));
  // A renewal after which a node holds the delegation is not repeated within its interval.
  await world.clock.advance(60000);
  await device.event("foreground");
  assert.equal(world.received("renew").length, 6);
});

test("pressing on at the device clears a turning off that was not confirmed", async () => {
  const world = new World();
  const { keys } = keyed(world);
  const device = earlierKeyed(world, keys);
  await device.event("session_ready");
  await device.run("set_delegation", { enabled: true });
  world.loseReplies = true;
  assert.equal(await failureOf(device.run("set_delegation", { enabled: false })), "revoke_incomplete");
  world.loseReplies = false;
  await device.run("set_delegation", { enabled: true });
  const kept = device.kept("delegation." + keys.keyId);
  assert.equal(kept.off_pending, false);
  assert.equal(kept.setting.state, "on");
});

test("of two periods set at the same time the shorter one is the setting, and the other device follows it", async () => {
  const world = new World();
  const { keys } = keyed(world);
  const first = earlierKeyed(world, keys);
  const second = earlierKeyed(world, keys);
  await first.event("session_ready");
  await first.run("set_delegation", { enabled: true });
  await second.event("session_ready");
  const before = second.kept("delegation." + keys.keyId).setting;
  assert.deepEqual(first.kept("delegation." + keys.keyId).setting, before);
  // node-1 and node-3 handle the command of the first device first; node-2 handles the command
  // of the second device first, before it sees the record the other nodes stored.
  world.lateNodes = ["node-2"];
  const held = gate();
  world.fault({ path: "/api/secure/v4/commands" }, { gate: held }, 1);
  const names = new Set(world.records.keys());
  const seven = first.call("set_grant_days", { days: 7 });
  await world.clock.flush();
  world.lateNodes = [];
  for (const name of world.records.keys()) {
    if (!names.has(name)) world.nodes[1].blind.add(name);
  }
  const one = await second.run("set_grant_days", { days: 1 });
  world.nodes[1].blind.clear();
  held.open();
  assert.equal(await failureOf(world.clock.until(seven)), "setting_changed");
  const shorter = { gen: before.gen + 1, state: "on", days: 1 };
  assert.equal(one.days, 1);
  assert.deepEqual(second.kept("delegation." + keys.keyId).setting, shorter);
  assert.deepEqual(first.kept("delegation." + keys.keyId).setting, shorter);
  assert.equal(first.state.grant_days, 1);
});

test("a change no node answered is not confirmed and is not sent again by the program", async () => {
  const world = new World();
  const { keys } = keyed(world);
  const device = earlierKeyed(world, keys);
  await device.event("session_ready");
  await device.run("set_delegation", { enabled: true });
  const before = device.kept("delegation." + keys.keyId);
  for (const node of world.nodes) node.down = true;
  world.nodes[0].down = false;
  world.loseReplies = true;
  assert.equal(await failureOf(device.run("set_grant_days", { days: 3 })), "change_unconfirmed");
  assert.deepEqual(device.kept("delegation." + keys.keyId), before);
  world.loseReplies = false;
  for (const node of world.nodes) node.down = false;
  const sets = world.received("set").length;
  await world.clock.advance(11 * 60000);
  await device.event("foreground");
  await world.clock.advance(11 * 60000);
  await device.event("foreground");
  assert.equal(world.received("set").length, sets);
});

test("an answer to an earlier command is dropped when the backend gives it for a later one", async () => {
  const world = new World();
  const { keys } = keyed(world);
  const device = earlierKeyed(world, keys);
  await device.event("session_ready");
  let earlierReplies = null;
  world.editReplies = (replies) => {
    if (earlierReplies === null) earlierReplies = replies;
    return replies;
  };
  await device.run("set_delegation", { enabled: true });
  const on = device.kept("delegation." + keys.keyId).setting;
  // The answers of the set command come back for the off command: they state on.
  world.editReplies = () => earlierReplies;
  assert.equal(await failureOf(device.run("set_delegation", { enabled: false })), "revoke_incomplete");
  const kept = device.kept("delegation." + keys.keyId);
  assert.deepEqual(kept.setting, on);
  assert.equal(kept.off_pending, true);
});

test("the kept setting follows what a node states, also to a lower gen and to no record", async () => {
  const world = new World();
  const { device, keys } = keyed(world);
  const name = world.putSetting(nodeKeys(keys), setting(900, "on", 30), world.clock.now - DAY_MS);
  await device.event("start");
  assert.deepEqual(device.kept("delegation." + keys.keyId).setting, setting(900, "on", 30));
  // The records are gone and a record of a lower gen states off.
  world.records.clear();
  world.putSetting(nodeKeys(keys), setting(12, "off", 0), world.clock.now);
  await world.clock.advance(11 * 60000);
  await device.event("foreground");
  assert.deepEqual(device.kept("delegation." + keys.keyId).setting, setting(12, "off", 0));
  assert.equal(device.state.delegation.state, "off");
  // No record at all: the device keeps that there is none.
  world.records.clear();
  await world.clock.advance(11 * 60000);
  await device.event("foreground");
  assert.equal(device.kept("delegation." + keys.keyId).setting, null);
  assert.equal(typeof name, "string");
});

test("a renewal answered with off turns the kept setting off", async () => {
  const world = new World();
  const { device, keys } = keyed(world);
  world.putSetting(nodeKeys(keys), setting(5, "on", 30), world.clock.now - DAY_MS);
  await device.event("start");
  assert.equal(device.state.delegation.state, "on");
  // Another device turned it off; this device still believes on and sends a renewal.
  world.putSetting(nodeKeys(keys), setting(6, "off", 0), world.clock.now);
  await world.clock.advance(11 * 60000);
  await device.event("foreground");
  assert.deepEqual(device.kept("delegation." + keys.keyId).setting, setting(6, "off", 0));
  for (const node of world.nodes) assert.equal(node.delegations.has(keys.keyId), false);
  // From then on the device reads the list and sends no renewal.
  const renewals = world.received("renew").length;
  await world.clock.advance(11 * 60000);
  await device.event("foreground");
  assert.equal(world.received("renew").length, renewals);
});

test("a read of the setting that a command overlapped does not turn the kept setting back", async () => {
  const world = new World();
  const { keys } = keyed(world);
  const device = earlierKeyed(world, keys);
  await device.event("session_ready");
  await device.run("set_delegation", { enabled: true });
  // The list of the setting records of the read is held back until the turning off ended.
  const held = gate();
  world.fault((request) => request.path === "/api/secure/v4/log/list" && world.lists.length === world.lists.filter((entry) => entry.family === "e").length, { gate: held }, 1);
  const reading = device.call("read_log", { limit: 50 });
  await world.clock.flush();
  await device.run("set_delegation", { enabled: false });
  assert.equal(device.kept("delegation." + keys.keyId).setting.state, "off");
  held.open();
  await world.clock.until(reading);
  assert.equal(device.kept("delegation." + keys.keyId).setting.state, "off");
  assert.equal(device.state.grant.state, "off");
});

test("a record of on counts by the time of the node, whatever the clock of the device says", async () => {
  // The clock of the device runs two years behind and two years ahead; the judgement is the same.
  for (const skew of [-2 * 365 * DAY_MS, 2 * 365 * DAY_MS]) {
    const fresh = new World();
    const young = keyed(fresh, { clockSkewMs: skew });
    fresh.putSetting(nodeKeys(young.keys), setting(7, "on", 30), fresh.clock.now - 363 * DAY_MS);
    await young.device.event("start");
    assert.equal(young.device.state.delegation.state, "on");
    assert.equal(fresh.received("renew").length, 3);

    const stale = new World();
    const old = keyed(stale, { clockSkewMs: skew });
    stale.putSetting(nodeKeys(old.keys), setting(7, "on", 30), stale.clock.now - 364 * DAY_MS);
    await old.device.event("start");
    assert.deepEqual(old.device.kept("delegation." + old.keys.keyId).setting, setting(7, "off", 0));
    assert.equal(stale.commands.length, 0);
  }
});

test("a turning off is confirmed by the answer of a node that marks a change and by no other", async () => {
  const world = new World({ nodes: 0 });
  // The assignment holds nodes of a release without the marking rule only. They verify, take
  // the commands and record what the user sets.
  world.addNode({ role: "call", mark: 0 });
  world.addNode({ role: "reserve", mark: 0 });
  const { keys } = keyed(world);
  const device = earlierKeyed(world, keys);
  await device.event("session_ready");
  // Turning on: the nodes record it and hold the delegation, the kept setting follows it, and the
  // change is not confirmed.
  assert.equal(await failureOf(device.run("set_delegation", { enabled: true })), "change_unconfirmed");
  assert.equal(world.received("set").length, 2);
  assert.equal(device.kept("delegation." + keys.keyId).setting.state, "on");
  // Their answers to the off command state off and confirm nothing: the device keeps off, sends
  // no user key, and its turning off goes on waiting.
  assert.equal(await failureOf(device.run("set_delegation", { enabled: false })), "revoke_incomplete");
  assert.equal(device.kept("delegation." + keys.keyId).setting.state, "off");
  assert.equal(device.kept("delegation." + keys.keyId).off_pending, true);
  assert.equal(device.state.grant.state, "off");
  // Neither does a list of the setting records that states the off.
  await world.clock.advance(60000);
  await device.event("foreground");
  assert.equal(world.received("off").length, 4);
  assert.equal(world.received("renew").length, 0);
  assert.equal(device.kept("delegation." + keys.keyId).off_pending, true);
  // A node that marks a change joins the assignment: its answer to the next off command
  // confirms the turning off, and the device sends off no more.
  world.addNode({ role: "call" });
  await world.clock.advance(60000);
  await device.event("foreground");
  assert.equal(world.received("off").length, 7);
  assert.equal(device.kept("delegation." + keys.keyId).off_pending, false);
  await world.clock.advance(60000);
  await device.event("foreground");
  assert.equal(world.received("off").length, 7);
});

test("a change of the setting is confirmed by the answer of a node that marks a change and by no other", async () => {
  const world = new World({ nodes: 0 });
  world.addNode({ role: "call", mark: 0 });
  world.addNode({ role: "reserve", mark: 0 });
  const { keys } = keyed(world);
  const device = earlierKeyed(world, keys);
  await device.event("session_ready");
  // Turning on: the nodes record it, the kept setting follows it, and the change is not
  // confirmed.
  assert.equal(await failureOf(device.run("set_delegation", { enabled: true })), "change_unconfirmed");
  const first = device.kept("delegation." + keys.keyId).setting;
  assert.equal(first.state, "on");
  // A shorter period, and the same period once more: recorded, followed and not confirmed.
  assert.equal(await failureOf(device.run("set_grant_days", { days: 7 })), "change_unconfirmed");
  assert.deepEqual(device.kept("delegation." + keys.keyId).setting, setting(first.gen + 1, "on", 7));
  // A longer period is not confirmed either: the period the nodes that read the change marker go
  // by may be the longer one the device showed before.
  assert.equal(await failureOf(device.run("set_grant_days", { days: 14 })), "change_unconfirmed");
  assert.deepEqual(device.kept("delegation." + keys.keyId).setting, setting(first.gen + 2, "on", 14));
  // With a node that marks a change in the assignment the change is confirmed.
  world.addNode({ role: "call" });
  const shorter = await device.run("set_grant_days", { days: 3 });
  assert.equal(shorter.days, 3);
  assert.deepEqual(device.kept("delegation." + keys.keyId).setting, setting(first.gen + 3, "on", 3));
});

test("a command states that the other nodes mark a change only when every node the backend named does", async () => {
  const world = new World();
  const { device, keys } = keyed(world);
  world.putSetting(nodeKeys(keys), setting(41, "on", 7), world.clock.now - DAY_MS);
  await device.event("start");
  const first = world.received("renew");
  assert.equal(first.length, 3);
  assert.ok(first.every((entry) => entry.command.peers_mark === true));
  assert.ok(first.every((entry) => Object.keys(entry.command).pop() === "peers_mark"));
  // A node of a release without the marking rule joins the assignment: no command states it.
  world.addNode({ role: "call", mark: 0 });
  await world.clock.advance(11 * 60000);
  await device.event("foreground");
  const second = world.received("renew").slice(3);
  assert.equal(second.length, 4);
  assert.ok(second.every((entry) => !("peers_mark" in entry.command)));
  // Neither does a command when the backend named a node that does not verify.
  const other = new World();
  other.addNode({ role: "other" });
  const { device: alone, keys: held } = keyed(other);
  other.putSetting(nodeKeys(held), setting(41, "on", 7), other.clock.now - DAY_MS);
  await alone.event("start");
  assert.equal(other.received("renew").length, 3);
  assert.ok(other.received("renew").every((entry) => !("peers_mark" in entry.command)));
  // The off command carries no such statement.
  await device.event("foreground");
  assert.ok(world.received("off").every((entry) => !("peers_mark" in entry.command)));
});

test("a node that does not verify receives no command", async () => {
  const world = new World({ nodes: 0 });
  // The document of the node states a role that is none; the backend offers it all the same.
  const node = world.addNode({ role: "other" });
  node.role = "call";
  const { device, keys } = keyed(world);
  device.store.set("delegation." + keys.keyId, JSON.stringify({ v: 1, setting: setting(41, "on", 7), off_pending: false, period_days: 7 }));
  await device.event("start");
  assert.equal(world.sent("/api/secure/v4/nodes").length, 1);
  assert.equal(world.sent("/api/secure/v4/commands").length, 0);
});
