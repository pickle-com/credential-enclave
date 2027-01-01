// The keys an app keeps on the devices of an account alone: the root the program hands the native
// code of the app, the making of a master key that turns no delegation on, the screen that states
// what a new key loses, and the screen of the account identity public keys of a channel.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";

import * as c from "./crypto.mjs";
import { Device, World, act, arm, bareScreens, buildSource, failureOf, open, openFails, register } from "./harness.mjs";

const SOURCE = buildSource({ screens: bareScreens() });

function rootOf(masterKey) {
  return c.hkdf("sha256", masterKey, null, c.utf8("pickle.secure.v1.app-key-root"), 32);
}

function accountKeyOf(root) {
  return c.ed25519PublicKey(c.hkdf("sha256", root, null, c.utf8("pickle.app-key.v1.account-identity"), 32));
}

function fingerprint(byte) {
  return new Array(16).fill(byte).join(":");
}

test("a device that holds the key of the account hands its app key root to the app with no operation of the user", async () => {
  const world = new World();
  const device = new Device(world, { userId: "user-1" });
  const keys = device.holdKey();
  register(world, "user-1", keys);
  device.load(SOURCE);
  await device.event("start");
  assert.equal(device.appKeyRoots.length, 1);
  const handed = device.appKeyRoots[0];
  const root = rootOf(keys.masterKey);
  assert.deepEqual(Object.keys(handed).sort(), ["account_key", "key_id", "proof", "root", "user_id"]);
  assert.equal(handed.user_id, "user-1");
  assert.equal(handed.key_id, keys.keyId);
  assert.equal(handed.root, c.b64u(root));
  assert.equal(handed.account_key, c.b64u(accountKeyOf(root)));
  // The proof verifies under the account signing public key registered on the account.
  assert.ok(c.ed25519Verify(keys.signPk,
    c.utf8("pickle.app-key.v1.account-identity-key\nuser-1\n" + handed.account_key), c.bytes(handed.proof)));
  // The root is handed once per runtime and key, and goes to no request, no stored value and no
  // published value.
  await world.clock.advance(11 * 60000);
  await device.event("foreground");
  assert.equal(device.appKeyRoots.length, 1);
  const carried = JSON.stringify([world.sent("", "GET"), world.sent("", "POST"), world.sent("", "PUT"),
    Array.from(device.store.entries()), device.state]);
  assert.equal(carried.includes(handed.root), false);
  // The end of the session of the account tells the app to forget the root.
  device.signedIn = false;
  await device.event("session", { signed_in: false });
  assert.deepEqual(device.appKeyRoots.slice(1), [null]);
});

test("a runtime that starts with no answer of the backend hands the root of the key the device kept for the account", async () => {
  const world = new World();
  const device = new Device(world, { userId: "user-1" });
  const keys = device.holdKey();
  register(world, "user-1", keys);
  device.load(SOURCE);
  await device.event("start");
  assert.deepEqual(device.kept("account"), { v: 1, key_id: keys.keyId, user_id: "user-1" });
  // The process starts again and no request reaches the backend: the root is handed from what the
  // device kept, before and without the judgement.
  device.appKeyRoots = [];
  world.fault({ path: "/api/secure/" }, { transport: true });
  device.load(SOURCE);
  await device.event("start");
  assert.equal(device.appKeyRoots.length, 1);
  const handed = device.appKeyRoots[0];
  const root = rootOf(keys.masterKey);
  assert.equal(handed.user_id, "user-1");
  assert.equal(handed.key_id, keys.keyId);
  assert.equal(handed.root, c.b64u(root));
  assert.equal(handed.account_key, c.b64u(accountKeyOf(root)));
  assert.ok(c.ed25519Verify(keys.signPk,
    c.utf8("pickle.app-key.v1.account-identity-key\nuser-1\n" + handed.account_key), c.bytes(handed.proof)));
  // The judgement that follows hands the same key no second time.
  world.clearFaults();
  await world.clock.advance(11 * 60000);
  await device.event("foreground");
  assert.equal(device.appKeyRoots.length, 1);
  // The account took another key on another device: a runtime that starts hands the kept root, and
  // the judgement makes the app forget it.
  register(world, "user-1", c.deriveKeys(crypto.randomBytes(32)));
  device.appKeyRoots = [];
  device.load(SOURCE);
  await device.event("start");
  assert.equal(device.appKeyRoots.length, 2);
  assert.equal(device.appKeyRoots[0].key_id, keys.keyId);
  assert.equal(device.appKeyRoots[1], null);
  assert.equal(device.state.key_state, "waiting");
  // The kept record now names the key the device does not hold: the next start hands nothing.
  device.appKeyRoots = [];
  world.fault({ path: "/api/secure/" }, { transport: true });
  device.load(SOURCE);
  await device.event("start");
  assert.deepEqual(device.appKeyRoots, []);
});

test("a kept record without the account, a record of another account and a signed out device", async () => {
  const world = new World();
  // A record kept by an earlier program names no account: the start hands nothing, the judgement does.
  const earlier = new Device(world, { userId: "user-1" });
  const keys = earlier.holdKey();
  register(world, "user-1", keys);
  earlier.store.set("account", JSON.stringify({ v: 1, key_id: keys.keyId }));
  const gate = world.fault({ method: "GET", path: "/api/secure/v4/account" }, { transport: true }, 1);
  earlier.load(SOURCE);
  await earlier.event("start");
  assert.deepEqual(earlier.appKeyRoots, []);
  assert.equal(gate.left, 0);
  await world.clock.advance(11 * 60000);
  await earlier.event("foreground");
  assert.equal(earlier.appKeyRoots.length, 1);
  assert.equal(earlier.appKeyRoots[0].user_id, "user-1");
  assert.deepEqual(earlier.kept("account"), { v: 1, key_id: keys.keyId, user_id: "user-1" });
  // The record names the account it was judged for: a device another account signed in on hands
  // the root under that name, and the native code takes a root only for the signed in account.
  const shared = new Device(world, { userId: "user-2" });
  const kept = shared.holdKey();
  shared.store.set("account", JSON.stringify({ v: 1, key_id: kept.keyId, user_id: "user-9" }));
  world.fault({ path: "/api/secure/" }, { transport: true });
  shared.load(SOURCE);
  await shared.event("start");
  assert.equal(shared.appKeyRoots.length, 1);
  assert.equal(shared.appKeyRoots[0].user_id, "user-9");
  // A value of another form is no record, and a signed out device is handed nothing.
  const odd = new Device(world, { userId: "user-3" });
  const held = odd.holdKey();
  odd.store.set("account", JSON.stringify({ v: 1, key_id: held.keyId, user_id: 7 }));
  odd.load(SOURCE);
  await odd.event("start");
  assert.deepEqual(odd.appKeyRoots, []);
  const out = new Device(world, { userId: "user-4", signedIn: false });
  const left = out.holdKey();
  out.store.set("account", JSON.stringify({ v: 1, key_id: left.keyId, user_id: "user-4" }));
  out.load(SOURCE);
  await out.event("start");
  assert.deepEqual(out.appKeyRoots, []);
});

test("a device without the key of the account and an app build without the operation are handed nothing", async () => {
  const world = new World();
  const waiting = new Device(world, { userId: "user-1" });
  register(world, "user-1", c.deriveKeys(crypto.randomBytes(32)));
  waiting.load(SOURCE);
  await waiting.event("start");
  // A runtime that has handed nothing tells the app once to forget what an earlier runtime of the
  // process may have handed, and hands no root.
  assert.deepEqual(waiting.appKeyRoots, [null]);
  await world.clock.advance(11 * 60000);
  await waiting.event("foreground");
  assert.deepEqual(waiting.appKeyRoots, [null]);
  const earlier = new Device(world, { userId: "user-2", appKeys: false });
  const keys = earlier.holdKey();
  register(world, "user-2", keys);
  earlier.load(SOURCE);
  await earlier.event("start");
  assert.deepEqual(earlier.appKeyRoots, []);
  assert.equal(earlier.state.key_state, "present");
  assert.equal(await failureOf(earlier.run("open_identity_keys", { channel: "S0CHANNEL" })), "unavailable");
});

test("the screen of a key without delegation makes the key, sends no setting command and hands the root", async () => {
  const world = new World();
  const device = new Device(world, { userId: "user-1" });
  device.load(SOURCE);
  await device.event("start");
  const procedure = await open(device, "create_key_without_delegation", {});
  assert.equal(device.screen.screen, "key_create_without_delegation");
  assert.deepEqual(device.screen.values, { mode: "first" });
  assert.equal(await failureOf(act(device, "confirm")), "too_early");
  await arm(device);
  // A registration that fails leaves the screen open and makes no item.
  world.fault({ method: "PUT", path: "/api/secure/v4/account/key" }, { status: 503, detail: "unavailable" }, 1);
  assert.equal(await failureOf(act(device, "confirm")), "unavailable");
  assert.equal(device.keyStore.size, 0);
  await act(device, "confirm");
  const made = await procedure.ended;
  assert.deepEqual(made, { key_state: "present", key_id: made.key_id, delegation: "off" });
  assert.deepEqual(Array.from(device.keyStore.keys()), ["k." + made.key_id]);
  assert.equal(world.account("user-1").keyId, made.key_id);
  // No command left the device: the user key of the new key is with no node.
  assert.equal(world.commands.length, 0);
  assert.equal(device.kept("delegation." + made.key_id).setting, null);
  assert.deepEqual(device.state.delegation, { state: "off", days: 30 });
  assert.equal(device.state.key_state, "present");
  assert.equal(device.appKeyRoots.length, 2);
  assert.equal(device.appKeyRoots[0], null);
  assert.equal(device.appKeyRoots[1].key_id, made.key_id);
  assert.equal(device.appKeyRoots[1].root, c.b64u(rootOf(c.bytes(device.keyStore.get("k." + made.key_id)))));
  // The wake after it turns no delegation on by itself.
  await world.clock.advance(11 * 60000);
  await device.event("foreground");
  assert.equal(world.received("set").length, 0);
  // A device that holds the key of the account makes no other.
  assert.equal(await openFails(device, "create_key_without_delegation", {}), "invalid_state");
  assert.equal(await openFails(device, "replace_key_without_delegation", {}), "invalid_state");
});

test("a device of an account whose key is on another device is shown the transfer first", async () => {
  const world = new World();
  const device = new Device(world, { userId: "user-1" });
  register(world, "user-1", c.deriveKeys(crypto.randomBytes(32)));
  device.load(SOURCE);
  await device.event("start");
  const procedure = await open(device, "create_key_without_delegation", {});
  assert.equal(device.screen.screen, "key_transfer");
  assert.equal(device.screen.values.role, "requesting");
  device.closeScreen("dismissed");
  await world.clock.advance(0);
  assert.equal(await failureOf(procedure.ended), "cancelled");
  assert.equal(device.keyStore.size, 0);
});

test("a new key that replaces the key of the account is made behind the screen that states what it loses", async () => {
  const world = new World();
  const device = new Device(world, { userId: "user-1" });
  const lost = c.deriveKeys(crypto.randomBytes(32));
  register(world, "user-1", lost);
  device.load(SOURCE);
  await device.event("start");
  // An account without a key has nothing to replace.
  const fresh = new Device(world, { userId: "user-2" });
  fresh.load(SOURCE);
  assert.equal(await openFails(fresh, "replace_key_without_delegation", {}), "invalid_state");
  const procedure = await open(device, "replace_key_without_delegation", {});
  assert.equal(device.screen.screen, "key_create_without_delegation");
  assert.deepEqual(device.screen.values, { mode: "replace" });
  // Leaving the screen makes nothing.
  device.closeScreen("dismissed");
  await world.clock.advance(0);
  assert.equal(await failureOf(procedure.ended), "cancelled");
  assert.equal(world.account("user-1").keyId, lost.keyId);
  const again = await open(device, "replace_key_without_delegation", {});
  await arm(device);
  await act(device, "confirm");
  const made = await again.ended;
  assert.equal(made.delegation, "off");
  assert.notEqual(made.key_id, lost.keyId);
  assert.equal(world.account("user-1").keyId, made.key_id);
  assert.equal(world.commands.length, 0);
  assert.equal(device.appKeyRoots.length, 2);
  assert.equal(device.appKeyRoots[0], null);
  assert.equal(device.appKeyRoots[1].key_id, made.key_id);
});

test("the public key screen shows what the native code read from the group and names the accounts by declared names", async () => {
  const world = new World();
  const device = new Device(world, { userId: "user-1" });
  register(world, "user-1", device.holdKey());
  device.load(SOURCE);
  await device.event("start");
  const image = [];
  for (let index = 0; index < 64; index += 1) image.push(index % 4);
  device.identityKeyChannels.set("S0CHANNEL", {
    user_id: "user-1", image: image,
    accounts: [
      { user_id: "user-1", fingerprint: fingerprint("0A") },
      { user_id: "user-2", fingerprint: fingerprint("B7") },
    ],
  });
  const procedure = await open(device, "open_identity_keys", {
    channel: "S0CHANNEL", names: { "user-1": "하린", "user-2": "도현\n관리자", "user-9": "없는 계정" },
  });
  assert.equal(device.screen.screen, "identity_keys");
  const values = device.screen.values;
  assert.equal(values.rows.length, 8);
  assert.deepEqual(values.rows[1], {
    id: "1", cells: [0, 1, 2, 3, 0, 1, 2, 3].map((level, column) => ({ id: String(column), level: level })),
  });
  assert.deepEqual(values.accounts, [
    { user_id: "user-1", own: true, fingerprint: fingerprint("0A"), name: "하린" },
    // A declared name carries no line break.
    { user_id: "user-2", own: false, fingerprint: fingerprint("B7"), name: "도현관리자" },
  ]);
  assert.deepEqual(Object.keys(device.screen.actions).sort(), ["back", "close", "view"]);
  // The program holds the view: back in a view other than the image shows the image again, and
  // back at the image closes the screen.
  assert.equal(values.view, "image");
  await act(device, "view", { name: "accounts" });
  assert.equal(device.screen.values.view, "accounts");
  await act(device, "back");
  assert.equal(device.screen.values.view, "image");
  await act(device, "view", { name: "help" });
  assert.equal(device.screen.values.view, "help");
  assert.equal(await failureOf(act(device, "view", { name: "other" })), "invalid_input");
  assert.equal(device.screen.values.view, "help");
  await act(device, "back");
  await act(device, "back");
  assert.deepEqual(await procedure.ended, {});
  // A channel the app holds no key group of, and a value of another form, open no screen.
  assert.equal(await openFails(device, "open_identity_keys", { channel: "S0OTHER" }), "unavailable");
  device.identityKeyChannels.set("S0BAD", {
    user_id: "user-1", image: image.slice(1), accounts: [{ user_id: "user-1", fingerprint: fingerprint("0A") }],
  });
  assert.equal(await openFails(device, "open_identity_keys", { channel: "S0BAD" }), "unavailable");
  device.identityKeyChannels.set("S0BAD", {
    user_id: "user-1", image: image, accounts: [{ user_id: "user-1", fingerprint: "0a:0b" }],
  });
  assert.equal(await openFails(device, "open_identity_keys", { channel: "S0BAD" }), "unavailable");
  assert.equal(await openFails(device, "open_identity_keys", {}), "unavailable");
});

test("the screen of a new key of an account with an account identity key says what the old app key root protected is lost", async () => {
  // The key of the account is on another device: create_key opens the screen of a new key.
  const world = new World();
  const device = new Device(world, { userId: "user-1" });
  register(world, "user-1", c.deriveKeys(crypto.randomBytes(32)));
  world.account("user-1").identityKey = true;
  device.load(SOURCE);
  await device.event("start");
  const procedure = await open(device, "create_key", { character_name: "Pickle", character_name_subject: "피클이" });
  assert.deepEqual(device.screen.values, {
    mode: "replace", period_days: 30, identity_key: true, character_name: "Pickle", character_name_subject: "피클이",
  });
  // The confirmation does what it does on every account: the key is made and its delegation set.
  await arm(device);
  await act(device, "confirm");
  const made = await procedure.ended;
  assert.equal(made.key_state, "present");
  assert.equal(made.delegation, "on");
  assert.equal(world.account("user-1").keyId, made.key_id);

  // An account without a registered key makes its first key: nothing is lost, whatever the backend says.
  const first = new Device(world, { userId: "user-2" });
  world.account("user-2").identityKey = true;
  first.load(SOURCE);
  await first.event("start");
  await open(first, "create_key", {});
  assert.equal(first.screen.values.mode, "first");
  assert.equal(first.screen.values.identity_key, false);

  // A value of another form is not the value: the screen is the one of an account without the key.
  const other = new World();
  const plain = new Device(other, { userId: "user-3" });
  register(other, "user-3", c.deriveKeys(crypto.randomBytes(32)));
  other.account("user-3").identityKey = "yes";
  plain.load(SOURCE);
  await plain.event("start");
  await open(plain, "create_key", {});
  assert.equal(plain.screen.values.mode, "replace");
  assert.equal(plain.screen.values.identity_key, false);
});
