// The master keys of a device, the key the account uses, the values the program keeps, and the
// verification of the nodes a device gives the user key to.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";

import * as c from "./crypto.mjs";
import { DAY_MS, Device, LOG_STORES, World, buildSource, register } from "./harness.mjs";
import * as party from "./parties.mjs";

const SOURCE = buildSource();

function nodeKeys(keys) {
  return { keyId: keys.keyId, nameKey: keys.nameKey, logPk: keys.logPk };
}

function on(world, keys, days) {
  world.putSetting(nodeKeys(keys), { gen: 77, state: "on", days: days || 30 }, world.clock.now - DAY_MS);
}

test("the key state follows the key_id the backend names and the keys the device holds", async () => {
  const world = new World();
  const device = new Device(world, { userId: "user-1" });
  device.load(SOURCE);
  await device.event("start");
  assert.equal(device.state.key_state, "absent");
  assert.equal(device.kept("account"), null);
  const keys = device.holdKey();
  register(world, "user-1", c.deriveKeys(crypto.randomBytes(32)));
  assert.deepEqual(await device.run("sync"), { key_state: "absent" });
  await world.clock.advance(61000);
  assert.deepEqual(await device.run("sync"), { key_state: "waiting" });
  register(world, "user-1", keys);
  await world.clock.advance(61000);
  assert.deepEqual(await device.run("sync"), { key_state: "present" });
  assert.deepEqual(device.kept("account"), { v: 1, key_id: keys.keyId, user_id: device.userId });
  assert.equal(device.state.key_state, "present");
  assert.equal(device.state.key_pending, false);
});

test("an item whose value is not the master key of its name is no key", async () => {
  const world = new World();
  const device = new Device(world, { userId: "user-1" });
  const keys = c.deriveKeys(crypto.randomBytes(32));
  register(world, "user-1", keys);
  device.keyStore.set("k." + keys.keyId, c.b64u(crypto.randomBytes(32)));
  device.keyStore.set("k.ffffffffffffffff", c.b64u(crypto.randomBytes(31)));
  device.keyStore.set("another-item", c.b64u(crypto.randomBytes(16)));
  device.load(SOURCE);
  await device.event("start");
  assert.equal(device.state.key_state, "waiting");
  // An item of another name whose value is 32 bytes is a master key a program before the rebuild
  // made: the key_id is computed from the value.
  device.keyStore.set("user-1", c.b64u(keys.masterKey));
  await world.clock.advance(61000);
  assert.deepEqual(await device.run("sync"), { key_state: "present" });
});

test("a failed judgement leaves what was published, and the program registers no key by itself", async () => {
  const world = new World();
  const device = new Device(world, { userId: "user-1" });
  const keys = device.holdKey();
  register(world, "user-1", keys);
  on(world, keys);
  device.load(SOURCE);
  await device.event("start");
  assert.equal(device.state.key_state, "present");
  world.fault({ path: "/api/secure/v4/account" }, { status: 503, detail: "unavailable" });
  await world.clock.advance(11 * 60000);
  await device.event("foreground");
  assert.equal(device.state.key_state, "present");
  world.clearFaults();
  // An account without a registered key: the key of the device is not registered.
  const unregistered = new World();
  const other = new Device(unregistered, { userId: "user-2" });
  other.holdKey();
  other.load(SOURCE);
  await other.event("start");
  assert.equal(other.state.key_state, "absent");
  assert.equal(unregistered.sent("/api/secure/v4/account/key").length, 0);
});

test("nothing the device keeps names a node, and nothing published tells of a problem", async () => {
  const scenes = {
    "the nodes of the assignment are all other nodes": async (world, device) => {
      for (const node of world.nodes) node.assigned = false;
      for (let i = 0; i < 3; i += 1) world.addNode({ role: "call" });
    },
    "kept values another version of the program wrote": async (world, device, keys) => {
      device.store.set("delegation." + keys.keyId, JSON.stringify({ v: 2, setting: "on", extra: true }));
      device.store.set("log." + keys.keyId, "not json");
      device.store.set("account", JSON.stringify({ v: 1, key_id: 5 }));
    },
    "every request answers 429": async (world) => { world.fault({}, { status: 429, detail: "too_many_requests" }); },
    "every request fails in transport": async (world) => { world.fault({}, { transport: true }); },
    "the log store of the nodes is down": async (world) => { for (const node of world.nodes) node.storeDown = true; },
  };
  for (const name of Object.keys(scenes)) {
    const world = new World();
    const device = new Device(world, { userId: "user-1" });
    const keys = device.holdKey();
    register(world, "user-1", keys);
    on(world, keys);
    device.load(SOURCE);
    await device.event("start");
    await scenes[name](world, device, keys);
    for (let round = 0; round < 3; round += 1) {
      await world.clock.advance(11 * 60000);
      await device.event("foreground");
    }
    const kept = JSON.stringify(Array.from(device.store.entries()));
    for (const node of world.nodes) {
      assert.equal(kept.indexOf(node.id), -1, name);
      assert.equal(kept.indexOf(node.route), -1, name);
    }
    for (const key of device.store.keys()) assert.match(key, /^(account|delegation\.[0-9a-f]{16}|log\.[0-9a-f]{16})$/, name);
    assert.deepEqual(Object.keys(device.state).sort(), ["delegation", "key_pending", "key_state", "named_secrets", "secret_site_switch"], name);
    assert.ok(device.state.delegation.state === "on" || device.state.delegation.state === "off", name);
    assert.deepEqual(Array.from(device.keyStore.keys()), ["k." + keys.keyId], name);
    assert.deepEqual(device.keyStoreWrites, [], name);
  }
});

test("the end of the session clears what was published and keeps the keys and the kept values", async () => {
  const world = new World();
  const device = new Device(world, { userId: "user-1" });
  const keys = device.holdKey();
  register(world, "user-1", keys);
  on(world, keys);
  device.load(SOURCE);
  await device.event("start");
  assert.equal(device.state.delegation.state, "on");
  device.signedIn = false;
  await device.event("session", { signed_in: false });
  assert.deepEqual(device.state, {});
  assert.equal(device.keyStore.size, 1);
  assert.notEqual(device.kept("delegation." + keys.keyId), null);
  const requests = world.requests.length;
  await device.event("foreground");
  assert.equal(world.requests.length, requests);
  device.signedIn = true;
  await device.event("session", { signed_in: true });
  assert.equal(device.state.key_state, "present");
});

test("in an env that is not local a node receives the user key only after it verified", async () => {
  const world = new World({ env: "dev", nodes: 0 });
  const good = world.addNode({ role: "call" });
  const reserve = world.addNode({ role: "reserve" });
  const refused = [
    world.addNode({ role: "call", stated: party.randomMeasurement() }),
    world.addNode({ role: "call", approvedEnv: "prod" }),
    world.addNode({ role: "call", approver: { key: party.ecKeyPair("prime256v1"), id: world.parties.operator.id } }),
    world.addNode({ role: "call", log: Object.assign({}, LOG_STORES.dev, { name: "another-log-store" }) }),
    world.addNode({ role: "call", format: 5 }),
    world.addNode({ role: "call", env: "alpha" }),
    world.addNode({ role: "other" }),
    world.addNode({ role: "call", document: { pcrs: new Map([[0, Buffer.alloc(48)], [1, crypto.randomBytes(48)], [2, crypto.randomBytes(48)]]) } }),
    world.addNode({ role: "call", document: { signer: party.ecKeyPair("secp384r1") } }),
    world.addNode({ role: "call", proof: { identity: { 14: "refs/heads/main" } } }),
  ];
  for (const node of refused) node.role = "call";
  const device = new Device(world, { userId: "user-1", env: "dev" });
  const keys = device.holdKey();
  register(world, "user-1", keys);
  on(world, keys);
  device.load(SOURCE);
  await device.event("start");
  assert.equal(world.sent("/api/secure/v4/nodes").length, 1);
  assert.deepEqual(world.commands.map((entry) => entry.node).sort(), [good.id, reserve.id].sort());
  for (const node of refused) assert.equal(node.delegations.size, 0);
  assert.equal(device.state.delegation.state, "on");
  // A device of prod does not take the same nodes: their env is dev.
  const prod = new Device(world, { userId: "user-1", env: "prod" });
  prod.holdKey(keys.masterKey);
  prod.load(SOURCE);
  const before = world.commands.length;
  await prod.event("start");
  assert.equal(world.commands.length, before);
});

test("a device whose env is local gives the user key to development nodes only", async () => {
  const world = new World({ env: "dev" });
  const device = new Device(world, { userId: "user-1", env: "local" });
  const keys = device.holdKey();
  register(world, "user-1", keys);
  device.store.set("delegation." + keys.keyId, JSON.stringify({ v: 1, setting: { gen: 77, state: "on", days: 30 }, off_pending: false, period_days: 30 }));
  device.load(SOURCE);
  await device.event("start");
  assert.equal(world.commands.length, 0);
});
