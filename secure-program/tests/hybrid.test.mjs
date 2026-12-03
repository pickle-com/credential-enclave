// The hybrid seal toward the nodes: which nodes a device takes as nodes that state a hybrid
// sealing key, what it sends to them and to the nodes that state none, the contents of the records
// the two kinds of node write, and what a device does for nodes that state none compared with the
// last program release that knew no hybrid seal.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";

import * as c from "./crypto.mjs";
import {
  DAY_MS, Device, HYBRID_KEM, World, act, arm, bareScreens, buildSource, hybridKeyPair, hybridSealer, logPrefix, open,
  register, releasedSource, withScreens,
} from "./harness.mjs";
import { EarlierDevice } from "./earlier.mjs";

const SOURCE = buildSource({ screens: bareScreens() });
// The last program release that knew the seal with X25519 alone, as its tag holds it.
const BEFORE_HYBRID = releasedSource(106);
const needsRelease = BEFORE_HYBRID === null ? { skip: "this checkout does not hold the tag secure-program-v106" } : {};

const SEALED_MEMBERS = ["v", "node", "enc", "ct"];
const HEAD_MEMBERS = ["v", "type", "user_id", "node", "challenge", "nonce", "sign_pk"];

function nodeKeys(keys) {
  return { keyId: keys.keyId, nameKey: keys.nameKey, logPk: keys.logPk };
}

/** The hybrid log public key of the keys of a master key, as a command states it. */
function logHybridPk(keys) {
  return c.b64u(hybridKeyPair(keys.logHybridSeed).publicKey);
}

/** A device of an app build with protected screens that holds the key the account uses, whose
 *  delegation a setting record of a day ago states as on. */
function keyed(world, source) {
  const device = new Device(world, { userId: "user-1" });
  const keys = device.holdKey();
  register(world, device.userId, keys);
  world.putSetting(nodeKeys(keys), { gen: 41, state: "on", days: 7 }, world.clock.now - DAY_MS);
  device.load(source);
  return { device: device, keys: keys };
}

/** A device of an app build without protected screens with the same key. Its procedures change
 *  the setting and read the log without a protected screen. */
function earlierKeyed(world, keys, source) {
  const device = new EarlierDevice(world, { userId: "user-1" });
  device.keychain.set("com.pickle.client.secure.master-key\nk." + keys.keyId, { value: c.b64u(keys.masterKey), synchronizable: true });
  device.store.set("compat.key_names", JSON.stringify({ v: 1, names: ["k." + keys.keyId] }));
  device.load(source);
  return device;
}

function request(timeMs, more) {
  return Object.assign({
    t: "provider_request", time_ms: timeMs, record_id: "r", provider: "google_workspace", definitions: "definitions-v1",
    definitions_sha256: "ab".repeat(32), method: "GET", host: "gmail.googleapis.com", path: "/gmail/v1/users/me/messages",
    query: "", body_bytes: 0, body_sha256: "", context: "cli:task",
  }, more || {});
}

function groupsOf(log) {
  return log.days.reduce((all, day) => all.concat(day.groups), []);
}

/** The envelopes of the last request for commands, by the route of their node. */
function lastEnvelopes(world) {
  const sent = world.sent("/api/secure/v4/commands");
  return new Map(sent[sent.length - 1].body.commands.map((item) => [item.route, item.envelope]));
}

/** Deposits a one-time value from its protected screen. */
async function deposit(world, device) {
  world.account("user-1").secrets.set("ONE_TIME", {
    name: "ONE_TIME", label: "", sites: "any", record: null, one_time: true, source: "",
  });
  const item = await open(device, "open_secret", { name: "ONE_TIME" });
  await arm(device);
  await act(device, "save", { value: "123456" });
  return item.ended;
}

test("the commands for a node that states a hybrid sealing key are hybrid seals and state the hybrid log public key", async () => {
  const world = new World({ nodes: 0 });
  const hybrid = world.addNode({ role: "call", hybrid: true });
  const classical = world.addNode({ role: "call" });
  // A node whose binding states no hybrid sealing key is no such node, whatever its material carries.
  const carrying = world.addNode({ role: "reserve" });
  carrying.sealHybrid = hybrid.sealHybrid;
  const { device, keys } = keyed(world, SOURCE);
  await device.event("start");
  assert.deepEqual(await deposit(world, device), { name: "ONE_TIME", state: "ready", deleted: false });
  const earlier = earlierKeyed(world, keys, SOURCE);
  await earlier.event("session_ready");
  assert.equal((await earlier.run("set_grant_days", { days: 3 })).days, 3);
  await earlier.run("set_delegation", { enabled: false });
  await earlier.run("set_delegation", { enabled: true });

  // The envelopes: the KEM is named for the node that states a hybrid sealing key and for no other.
  const envelopes = lastEnvelopes(world);
  assert.deepEqual(Object.keys(envelopes.get(hybrid.route)), SEALED_MEMBERS.concat(["kem"]));
  assert.equal(envelopes.get(hybrid.route).kem, HYBRID_KEM);
  assert.equal(c.bytes(envelopes.get(hybrid.route).enc).length, 1120);
  for (const node of [classical, carrying]) {
    assert.deepEqual(Object.keys(envelopes.get(node.route)), SEALED_MEMBERS);
    assert.equal(c.bytes(envelopes.get(node.route).enc).length, 32);
  }
  // The commands: renew, set and off state the hybrid log public key behind log_pk for that node
  // and for no other, and a deposit states no log key.
  const members = {
    renew: [["log_pk", "user_key"], ["log_pk", "log_hybrid_pk", "user_key"]],
    set: [["log_pk", "user_key", "seen", "days", "first_gen"], ["log_pk", "log_hybrid_pk", "user_key", "seen", "days", "first_gen"]],
    off: [["log_pk", "name_key", "first_gen"], ["log_pk", "log_hybrid_pk", "name_key", "first_gen"]],
    deposit: [["one_time"], ["one_time"]],
  };
  for (const type of Object.keys(members)) {
    const received = world.received(type);
    assert.equal(received.filter((entry) => entry.node === hybrid.id).length, received.length / 3, type);
    for (const entry of received) {
      const stated = entry.node === hybrid.id;
      assert.equal(entry.kem, stated ? HYBRID_KEM : null, type);
      assert.deepEqual(Object.keys(entry.command), HEAD_MEMBERS.concat(members[type][stated ? 1 : 0]), type);
      if (stated && type !== "deposit") assert.equal(entry.command.log_hybrid_pk, logHybridPk(keys), type);
    }
  }
  assert.equal(world.received("set").length, 6);
  for (const node of world.nodes) assert.ok(node.delegations.has(keys.keyId));
  assert.deepEqual(earlier.kept("delegation." + keys.keyId).setting.state, "on");
});

/** The life of an account with the nodes of a world: a device with protected screens renews the
 *  delegation and deposits a one-time value, and a device without them turns the delegation off
 *  and on and reads the log. Returns the world, the two devices, the keys and the log read. */
async function life(world, source) {
  const { device, keys } = keyed(world, source);
  await device.event("start");
  const deposited = await deposit(world, device);
  const earlier = earlierKeyed(world, keys, source);
  await earlier.event("session_ready");
  await world.clock.advance(60000);
  const off = await earlier.run("set_delegation", { enabled: false });
  await world.clock.advance(60000);
  const on = await earlier.run("set_delegation", { enabled: true });
  await world.clock.advance(60000);
  const log = await earlier.run("read_log", { limit: 50 });
  return { world: world, device: device, earlier: earlier, keys: keys, answers: { deposited: deposited, off: off, on: on, log: log } };
}

function isHybridContent(content) {
  return content.subarray(0, 32).equals(Buffer.alloc(32));
}

test("a device follows its delegation and reads its log with nodes that all state a hybrid sealing key", async () => {
  const hybrid = await life(new World({ hybrid: true }), SOURCE);
  const classical = await life(new World(), SOURCE);
  const { world, earlier, keys } = hybrid;
  assert.ok(world.commands.length > 0 && world.commands.every((entry) => entry.kem === HYBRID_KEM));
  assert.deepEqual(world.commands.map((entry) => entry.type), classical.world.commands.map((entry) => entry.type));
  assert.deepEqual(earlier.kept("delegation." + keys.keyId).setting, { gen: 43, state: "on", days: 7 });
  for (const node of world.nodes) assert.ok(node.delegations.has(keys.keyId));
  // The record the test wrote a day ago is sealed to the X25519 log key. The records these nodes
  // wrote (the three of the deposit, the off and the on) are hybrid contents, and the nodes of the
  // other world wrote none such.
  assert.deepEqual(Array.from(world.records.values()).map(isHybridContent).sort(), [false, true, true, true, true, true]);
  assert.ok(Array.from(classical.world.records.values()).every((content) => !isHybridContent(content)));
  // The rows of the log are the rows of the same life with nodes that state no hybrid sealing key.
  const rows = (lived) => groupsOf(lived.answers.log).map((group) => Object.assign({}, group, { id: "" }));
  assert.equal(hybrid.answers.log.status, "verified");
  assert.deepEqual(rows(hybrid).map((group) => [group.kind, group.name, group.verified]), [
    ["grant_renewed", "", true], ["grant_revoked", "", true], ["one_time_kept", "ONE_TIME", true], ["grant_renewed", "", true],
  ]);
  assert.deepEqual(rows(hybrid), rows(classical));
});

test("the contents sealed to the hybrid log key and the contents sealed to the X25519 log key are rows of one log", async () => {
  const world = new World();
  const { keys } = keyed(world, SOURCE);
  const device = earlierKeyed(world, keys, SOURCE);
  const now = world.clock.now;
  const classical = nodeKeys(keys);
  const hybrid = Object.assign({ sealer: hybridSealer(c.bytes(logHybridPk(keys))) }, classical);
  world.putEvents(hybrid, [request(now - 4000), request(now - 3500, { path: "/gmail/v1/users/me/messages/abc" })], now - 3500);
  world.putEvents(classical, [request(now - 3000, { method: "POST", path: "/gmail/v1/users/me/messages/send" })], now - 3000);
  world.putEvents(hybrid, [{ t: "token_refresh", time_ms: now - 2000, provider: "slack", host: "slack.com", path: "/api/oauth.v2.access" }], now - 2000);
  // A content sealed to the hybrid log key of another account does not open: a row from its name.
  const stranger = { sealer: hybridSealer(hybridKeyPair(crypto.randomBytes(32)).publicKey) };
  world.putEvents(Object.assign(stranger, classical), [request(now - 1000)], now - 1000);
  // A hybrid content whose bytes are not those of its name is a row from its name as well.
  const tail = world.putEvents(hybrid, [request(now - 500)], now - 500);
  const name = logPrefix(keys.keyId) + "/e/" + tail;
  world.records.set(name, Buffer.concat([world.records.get(name).subarray(0, 1200), crypto.randomBytes(40)]));
  const log = await device.run("read_log", { limit: 50 });
  assert.equal(log.status, "verified");
  const groups = groupsOf(log);
  assert.deepEqual(groups.map((group) => [group.kind, group.action, group.count]), [
    ["other", "", 1], ["other", "", 1], ["signed_in", "", 1], ["request", "send_mail", 1], ["request", "read", 2],
    ["grant_renewed", "", 1],
  ]);
  assert.deepEqual(log.summary, { uses: 5, truncated: false });
});

test("a run decapsulates once for the contents of one sealer", async () => {
  const world = new World();
  const device = new EarlierDevice(world, { userId: "user-1" });
  const keys = device.holdEarlierKey();
  register(world, device.userId, keys);
  device.store.set("delegation." + keys.keyId, JSON.stringify({ v: 1, setting: null, off_pending: false, period_days: 30 }));
  // Every decapsulation of the program makes one X25519 agreement through the bridge, and the
  // reading of a log makes no other.
  let agreements = 0;
  const bridge = device.bridge();
  device.load(SOURCE, Object.freeze(Object.assign({}, bridge, {
    x25519: (privateKey, publicKey) => {
      agreements += 1;
      return bridge.x25519(privateKey, publicKey);
    },
  })));
  const sealers = [0, 1, 2].map(() => hybridSealer(c.bytes(logHybridPk(keys))));
  const now = world.clock.now;
  for (let i = 0; i < 30; i += 1) {
    world.putEvents(Object.assign({ sealer: sealers[i % 3] }, nodeKeys(keys)), [request(now - 1000 * (i + 1))], now - 1000 * (i + 1));
  }
  assert.equal((await device.run("read_log", { limit: 50 })).summary.uses, 30);
  assert.equal(agreements, 3);
  // The body secrets stay in the memory of the run: another reading decapsulates nothing.
  await world.clock.advance(60000);
  assert.equal((await device.run("read_log", { limit: 50 })).summary.uses, 30);
  assert.equal(agreements, 3);
});

test("a node whose binding states a hybrid sealing key is a node only with that key in its material", async () => {
  for (const env of ["dev", "local"]) {
    const world = new World({ env: env, nodes: 0, hybrid: true });
    const good = world.addNode({ role: "call" });
    const plain = world.addNode({ role: "reserve", hybrid: false });
    const another = c.b64u(hybridKeyPair(crypto.randomBytes(32)).publicKey);
    // What the material of a node carries as seal_hybrid in place of the key its binding states.
    const carried = {
      "no member": () => null,
      "the key of another node": () => good.sealHybrid,
      "a key no node made": () => another,
      "the key without its last byte": (node) => c.b64u(node.hybrid.publicKey.subarray(0, 1215)),
      "the key and one byte more": (node) => c.b64u(Buffer.concat([node.hybrid.publicKey, Buffer.alloc(1)])),
      "the key with a padding character": (node) => node.sealHybrid + "=",
      "a number": () => 5,
    };
    const refused = Object.keys(carried).map((name) => {
      const node = world.addNode({ role: "call" });
      node.sealHybrid = carried[name](node);
      return node;
    });
    const device = new Device(world, { userId: "user-1", env: env });
    const keys = device.holdKey();
    register(world, device.userId, keys);
    world.putSetting(nodeKeys(keys), { gen: 41, state: "on", days: 7 }, world.clock.now - DAY_MS);
    device.load(SOURCE);
    await device.event("start");
    // What the device sealed since the last look: the node and the KEM of every envelope it sent.
    // A command holds the user key, so a device seals none for a key the binding does not state.
    let looked = 0;
    const taken = () => {
      const sent = world.sent("/api/secure/v4/commands");
      const envelopes = sent.slice(looked).flatMap((request) => request.body.commands.map((item) => item.envelope));
      looked = sent.length;
      return envelopes.map((envelope) => [envelope.node, envelope.kem === undefined ? null : envelope.kem]).sort();
    };
    assert.deepEqual(taken(), [[good.id, HYBRID_KEM], [plain.id, null]].sort(), env);
    assert.deepEqual(world.commands.map((entry) => entry.node).sort(), [good.id, plain.id].sort(), env);
    for (const node of refused) assert.equal(node.delegations.size, 0, env);
    assert.equal(device.state.delegation.state, "on", env);
    // The document of a node that verified is not verified again in a run, and the key beside it is
    // judged on every material: without the key that verified the node is no node, and a key in
    // the material of a node that states none stays unread.
    for (const value of [null, another]) {
      good.sealHybrid = value;
      plain.sealHybrid = another;
      await world.clock.advance(11 * 60000);
      await device.event("foreground");
      assert.deepEqual(taken(), [[plain.id, null]], env);
    }
    good.sealHybrid = c.b64u(good.hybrid.publicKey);
    await world.clock.advance(11 * 60000);
    await device.event("foreground");
    assert.deepEqual(taken(), [[good.id, HYBRID_KEM], [plain.id, null]].sort(), env);
  }
});

/** Runs work with the random bytes of the test models and of their bridges taken from one stream
 *  that is the same in every run: two runs that draw the same lengths in the same order get the
 *  same bytes, and are alike in every byte only if they do alike. */
async function withFixedRandom(work) {
  const random = crypto.randomBytes;
  let drawn = 0;
  crypto.randomBytes = (length) => {
    drawn += 1;
    return Buffer.from(crypto.hkdfSync("sha256", "the random bytes of a run", Buffer.alloc(0), "draw " + drawn + " of " + length, length));
  };
  try {
    return await work();
  } finally {
    crypto.randomBytes = random;
  }
}

/** Everything the backend and the nodes received and the log store holds in a life of an account
 *  with nodes that state no hybrid sealing key, and everything its devices keep, publish, log and
 *  answer. carrying: whether the material of every node carries a seal_hybrid all the same. */
function classicalLife(source, carrying) {
  return withFixedRandom(async () => {
    const world = new World();
    if (carrying) {
      for (const node of world.nodes) node.sealHybrid = c.b64u(Buffer.alloc(1216, 7));
    }
    const { device, earlier, answers } = await life(world, source);
    await world.clock.advance(11 * 60000);
    await device.event("foreground");
    const days = await earlier.run("set_grant_days", { days: 3 });
    const told = (one) => ({
      kept: Array.from(one.store.entries()), state: one.state, runtime: one.runtime, logs: one.logs,
    });
    // A program states its version number when it asks the backend for the releases: the one value
    // a later release sends otherwise, by its number alone.
    const requests = world.requests.map((request) => (request.query.running === undefined ? request
      : Object.assign({}, request, { query: Object.assign({}, request.query, { running: "" }) })));
    return {
      requests: requests, commands: world.commands, lists: world.lists,
      records: Array.from(world.records.entries()).map((entry) => [entry[0], c.b64u(entry[1])]),
      device: told(device), earlier: told(earlier), answers: Object.assign({ days: days }, answers),
    };
  });
}

test("with nodes that state no hybrid sealing key a device does in every byte what the program of version 106 does", needsRelease, async () => {
  const before = await classicalLife(withScreens(BEFORE_HYBRID, bareScreens()), false);
  // The life sends every command, and every envelope of it is the seal with X25519 alone.
  assert.deepEqual(Array.from(new Set(before.commands.map((entry) => entry.type))).sort(), ["deposit", "off", "renew", "set"]);
  assert.ok(before.requests.length > 20 && before.records.length > 5);
  for (const carrying of [false, true]) {
    const now = await classicalLife(SOURCE, carrying);
    for (const part of Object.keys(before)) assert.deepEqual(now[part], before[part], part);
  }
});
