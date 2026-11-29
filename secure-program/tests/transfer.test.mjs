// The transfer of a master key between two devices of an account, on app builds without protected
// screens: the state the transfer screen of such a build reads, the code, and the key that arrives.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";

import * as c from "./crypto.mjs";
import { World, buildSource, failureOf, register } from "./harness.mjs";
import { EarlierDevice } from "./earlier.mjs";

const SOURCE = buildSource();

/** Two devices of one account: giver holds the key the account uses, taker does not. */
async function pair(world, options) {
  const given = options || {};
  const giver = new EarlierDevice(world, Object.assign({ userId: "user-1", model: "Giver" }, given.giver || {}));
  const keys = giver.holdEarlierKey();
  register(world, "user-1", keys);
  giver.store.set("delegation." + keys.keyId, JSON.stringify({ v: 1, setting: null, off_pending: false, period_days: 30 }));
  giver.load(SOURCE);
  await giver.event("session_ready");
  const taker = new EarlierDevice(world, Object.assign({ userId: "user-1", model: "Taker" }, given.taker || {}));
  taker.load(SOURCE);
  await taker.event("session_ready");
  return { giver: giver, taker: taker, keys: keys };
}

/** Runs the transfer up to the code the giver shows. */
async function approved(world, giver, taker) {
  const begun = await taker.run("begin_transfer");
  assert.equal(begun.transfer.phase, "requested");
  assert.deepEqual(world.pushes, [{ user: "user-1", secure: { reason: "transfer_request" } }]);
  await giver.event("push", { reason: "transfer_request" });
  assert.equal(giver.state.transfer.phase, "pending_approval");
  assert.equal(giver.state.transfer.device.model, "Taker");
  assert.equal(giver.runtime.transfer_code, undefined);
  const shown = await giver.run("approve_transfer", { request_id: giver.state.transfer.request_id });
  assert.equal(shown.transfer.phase, "approved");
  assert.match(giver.runtime.transfer_code, /^[0-9]{6}$/);
  await world.clock.advance(2500);
  assert.equal(taker.state.transfer.phase, "code_entry");
  assert.equal(taker.state.transfer.approver.model, "Giver");
  return giver.runtime.transfer_code;
}

test("the key arrives on the device that entered the code, and its item is made under its key_id", async () => {
  const world = new World();
  const { giver, taker, keys } = await pair(world);
  assert.equal(taker.state.key_state, "waiting");
  const code = await approved(world, giver, taker);
  assert.equal(giver.ownerAuths.length, 1);
  const entered = await taker.run("enter_transfer_code", { code: code.slice(0, 3) + " " + code.slice(3) });
  assert.equal(entered.transfer.phase, "done");
  assert.equal(taker.keyItems()["k." + keys.keyId], c.b64u(keys.masterKey));
  assert.equal(taker.state.key_state, "present");
  assert.equal(taker.state.transfer.phase, "done");
  await world.clock.advance(2500);
  assert.equal(giver.state.transfer.phase, "done");
  assert.equal(giver.runtime.transfer_code, undefined);
  // Nothing the backend carried holds the code or the key.
  const carried = JSON.stringify(world.requests.filter((request) => request.path.startsWith("/api/secure/v4/transfers")));
  assert.equal(carried.indexOf(code), -1);
  assert.equal(carried.indexOf(c.b64u(keys.masterKey)), -1);
  // Neither the published state nor the kept values hold the code.
  assert.equal(JSON.stringify([giver.state, taker.state, Array.from(giver.store.values()), Array.from(taker.store.values())]).indexOf(code), -1);
  // The device that received the key does not know the setting: it read the list of the settings.
  assert.ok(world.lists.some((entry) => entry.family === "s"));
  await taker.run("cancel_transfer");
  assert.equal(taker.state.transfer, undefined);
});

test("one approval is one try at the code", async () => {
  const world = new World();
  const { giver, taker, keys } = await pair(world);
  const code = await approved(world, giver, taker);
  const wrong = code === "000000" ? "000001" : "000000";
  const entered = await taker.run("enter_transfer_code", { code: wrong });
  assert.equal(entered.transfer.phase, "failed");
  assert.equal(entered.transfer.failure, "code_mismatch");
  assert.equal(giver.state.transfer.phase, "failed");
  assert.equal(giver.state.transfer.failure, "code_mismatch");
  assert.equal(giver.runtime.transfer_code, undefined);
  assert.deepEqual(Object.keys(taker.keyItems()), []);
  // The right code is taken no more.
  assert.equal(await failureOf(taker.run("enter_transfer_code", { code: code })), "invalid_state");
  assert.equal(world.sent("/api/secure/v4/transfers/", "PUT").filter((request) => request.path.endsWith("/envelope")).length, 0);
  assert.equal(typeof keys.keyId, "string");
});

test("a code that is no code and an approval without the owner of the device", async () => {
  const world = new World();
  const { giver, taker } = await pair(world);
  await taker.run("begin_transfer");
  await giver.event("push", { reason: "transfer_request" });
  giver.ownerAuth = false;
  assert.equal(await failureOf(giver.run("approve_transfer", {})), "auth_failed");
  assert.equal(giver.runtime.transfer_code, undefined);
  assert.equal(await failureOf(taker.run("enter_transfer_code", { code: "12345" })), "invalid_input");
  assert.equal(await failureOf(taker.run("enter_transfer_code", { code: "123456" })), "invalid_state");
  // Declining ends it on both devices.
  await giver.run("cancel_transfer");
  assert.equal(giver.state.transfer, undefined);
  await world.clock.advance(2500);
  assert.equal(taker.state.transfer.phase, "declined");
});

test("a device that holds the key of the account asks for no transfer, and a device without it approves none", async () => {
  const world = new World();
  const { giver, taker } = await pair(world);
  assert.equal(await failureOf(giver.run("begin_transfer")), "invalid_state");
  await taker.run("begin_transfer");
  const other = new EarlierDevice(world, { userId: "user-1" });
  other.load(SOURCE);
  await other.event("session_ready");
  await other.event("push", { reason: "transfer_request" });
  assert.equal(other.state.transfer, undefined);
  assert.equal(await failureOf(other.run("approve_transfer", {})), "invalid_state");
});

test("a key that is not the key registered on the account is dropped", async () => {
  const world = new World();
  const { giver, taker } = await pair(world);
  const code = await approved(world, giver, taker);
  // The backend names another key while the transfer runs.
  register(world, "user-1", c.deriveKeys(crypto.randomBytes(32)));
  const entered = await taker.run("enter_transfer_code", { code: code });
  assert.equal(entered.transfer.phase, "failed");
  assert.equal(entered.transfer.failure, "key_mismatch");
  assert.deepEqual(Object.keys(taker.keyItems()), []);
});

test("a transfer between devices of different envs does not open the key", async () => {
  const world = new World({ env: "prod" });
  const { giver, taker } = await pair(world, {
    giver: { env: "prod", debugBuild: false, serverTarget: "prod" }, taker: { env: "dev", debugBuild: false, serverTarget: "dev" },
  });
  const code = await approved(world, giver, taker);
  const entered = await taker.run("enter_transfer_code", { code: code });
  assert.equal(entered.transfer.phase, "failed");
  assert.deepEqual(Object.keys(taker.keyItems()), []);
});

test("a transfer that the backend holds no more ends as expired, and a failing read is read again", async () => {
  const world = new World();
  const { giver, taker } = await pair(world);
  await taker.run("begin_transfer");
  world.fault({ method: "GET", path: "/api/secure/v4/transfers/" }, { status: 503, detail: "unavailable" }, 2);
  await world.clock.advance(4500);
  assert.equal(taker.state.transfer.phase, "requested");
  await world.clock.advance(11 * 60000);
  assert.equal(taker.state.transfer.phase, "expired");
  assert.equal(giver.state.transfer, undefined);
});
