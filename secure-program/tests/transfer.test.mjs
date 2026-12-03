// The transfer of a master key between two devices of an account, on app builds without protected
// screens: the state the transfer screen of such a build reads, the code, the key that arrives,
// and the session key of two devices of this version and of a device of this version with one
// whose program knows no ML-KEM-768.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";

import * as c from "./crypto.mjs";
import { World, buildSource, failureOf, hybridKeyPair, register, releasedSource } from "./harness.mjs";
import { EarlierDevice } from "./earlier.mjs";

const SOURCE = buildSource();
// The last program release whose transfer knows CPace alone, as its tag holds it.
const BEFORE_HYBRID = releasedSource(106);
const needsRelease = BEFORE_HYBRID === null ? { skip: "this checkout does not hold the tag secure-program-v106" } : {};

const SESSION_LABEL = "pickle.secure.v1.transfer.session";

/** The bridge of a device that notes on the device what the program derives a session key from
 *  (sessions: {ikm, salt, info} of every HKDF whose info begins with the label of a session key)
 *  and the X25519 shared values the program computed (agreed). */
function notingBridge(device) {
  const bridge = device.bridge();
  device.sessions = [];
  device.agreed = [];
  return Object.freeze(Object.assign({}, bridge, {
    hkdf: (algorithm, ikm, salt, info, length) => {
      if (c.bytes(info).subarray(0, SESSION_LABEL.length).toString("utf8") === SESSION_LABEL) {
        device.sessions.push({ ikm: c.bytes(ikm), salt: salt, info: c.bytes(info), length: length });
      }
      return bridge.hkdf(algorithm, ikm, salt, info, length);
    },
    x25519: (privateKey, publicKey) => {
      const shared = bridge.x25519(privateKey, publicKey);
      device.agreed.push(shared);
      return shared;
    },
  }));
}

/** Two devices of one account: giver holds the key the account uses, taker does not. options:
 *  giver and taker (what the devices are), giverSource and takerSource (another program than the
 *  one of this version). */
async function pair(world, options) {
  const given = options || {};
  const giver = new EarlierDevice(world, Object.assign({ userId: "user-1", model: "Giver" }, given.giver || {}));
  const keys = giver.holdEarlierKey();
  register(world, "user-1", keys);
  giver.store.set("delegation." + keys.keyId, JSON.stringify({ v: 1, setting: null, off_pending: false, period_days: 30 }));
  giver.load(given.giverSource || SOURCE, notingBridge(giver));
  await giver.event("session_ready");
  const taker = new EarlierDevice(world, Object.assign({ userId: "user-1", model: "Taker" }, given.taker || {}));
  taker.load(given.takerSource || SOURCE, notingBridge(taker));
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

// ---- The ML-KEM-768 part of the session key ----

/** What the devices sent for a transfer, by its step: the bodies of begin (the request), approval,
 *  reply and envelope, and the request_id. */
function carried(world) {
  const sent = world.sent("/api/secure/v4/transfers");
  const step = (method, end) => sent.find((request) => request.method === method && request.path.endsWith(end));
  const body = (request) => (request === undefined ? null : request.body);
  const approval = step("PUT", "/approval");
  return {
    begin: body(step("POST", "/transfers")), approval: body(approval), reply: body(step("PUT", "/reply")),
    envelope: body(step("PUT", "/envelope")),
    requestId: approval === undefined ? null : approval.path.split("/")[5],
  };
}

/** The info of the session key of two devices of the tests (their env is local) for what the
 *  backend carried: with kem (the ML-KEM-768 values of the transfer entered the key) the label of
 *  the hybrid session key and the SHA-256 of ek and of kem_ct behind the transcript. */
function sessionInfo(sent, kem) {
  return Buffer.concat([
    c.utf8(kem ? SESSION_LABEL + "-hybrid" : SESSION_LABEL), c.utf8("user-1"), c.utf8(sent.requestId), c.bytes(sent.reply.ya),
    c.bytes(sent.approval.yb), kem ? c.sha256(c.bytes(sent.begin.ek)) : Buffer.alloc(0),
    kem ? c.sha256(c.bytes(sent.approval.kem_ct)) : Buffer.alloc(0), c.utf8("\nlocal"),
  ]);
}

/** Runs a transfer up to the entry of the code while the backend changes what it carries:
 *  relay.request(state) changes the state the approving device reads, relay.approval(state) the
 *  state the requesting device reads. Returns the code the giver shows. */
async function meddled(world, giver, taker, relay) {
  await taker.run("begin_transfer");
  const state = Array.from(world.transfers.values())[0];
  if (relay.request !== undefined) relay.request(state);
  await giver.event("push", { reason: "transfer_request" });
  await giver.run("approve_transfer", { request_id: giver.state.transfer.request_id });
  if (relay.approval !== undefined) relay.approval(state);
  await world.clock.advance(2500);
  return giver.runtime.transfer_code;
}

test("two devices of this version make the session key from the X25519 and the ML-KEM-768 shared secret", async () => {
  const world = new World();
  const { giver, taker, keys } = await pair(world);
  const code = await approved(world, giver, taker);
  assert.equal((await taker.run("enter_transfer_code", { code: code })).transfer.phase, "done");
  assert.equal(taker.keyItems()["k." + keys.keyId], c.b64u(keys.masterKey));
  // The request offers an encapsulation key and the approval answers with an encapsulation to it.
  const sent = carried(world);
  assert.deepEqual(Object.keys(sent.begin), ["device", "ek"]);
  assert.equal(c.bytes(sent.begin.ek).length, 1184);
  assert.deepEqual(Object.keys(sent.approval), ["yb", "device", "kem_ct"]);
  assert.equal(c.bytes(sent.approval.kem_ct).length, 1088);
  assert.deepEqual(Object.keys(sent.reply), ["ya", "ta"]);
  assert.deepEqual(Object.keys(sent.envelope), ["ciphertext", "tb"]);
  // Each device derives the session key once: from the X25519 shared value followed by 32 bytes
  // that are no X25519 value (the ML-KEM-768 shared secret), without a salt, with the info that
  // binds ek and kem_ct behind the transcript.
  for (const device of [giver, taker]) {
    assert.equal(device.sessions.length, 1);
    const made = device.sessions[0];
    assert.deepEqual([made.ikm.length, made.salt, made.length], [64, null, 32]);
    assert.deepEqual(made.info, sessionInfo(sent, true));
    assert.ok(device.agreed.indexOf(c.b64u(made.ikm.subarray(0, 32))) >= 0);
    assert.equal(device.agreed.indexOf(c.b64u(made.ikm.subarray(32))), -1);
  }
  assert.deepEqual(giver.sessions[0].ikm, taker.sessions[0].ikm);
});

test("a backend that changes or drops one of the ML-KEM-768 values of a transfer ends it without the key", async () => {
  const another = () => c.b64u(hybridKeyPair(crypto.randomBytes(32)).publicKey.subarray(0, 1184));
  const changed = (text) => {
    const bytes = c.bytes(text);
    bytes[bytes.length - 1] ^= 1;
    return c.b64u(bytes);
  };
  // What the backend does, and how the transfer ends for the device that asked for the key.
  const cases = {
    "the approving device reads another encapsulation key": [{ request: (state) => { state.ek = another(); } }, "code_mismatch"],
    "the requesting device reads another kem_ct": [{ approval: (state) => { state.kem_ct = changed(state.kem_ct); } }, "code_mismatch"],
    "the requesting device reads no kem_ct": [{ approval: (state) => { state.kem_ct = null; } }, "code_mismatch"],
    "the requesting device reads a kem_ct of 1,087 bytes": [{ approval: (state) => { state.kem_ct = c.b64u(c.bytes(state.kem_ct).subarray(0, 1087)); } }, "bad_message"],
    "the requesting device reads a kem_ct that is no text": [{ approval: (state) => { state.kem_ct = 5; } }, "bad_message"],
  };
  for (const name of Object.keys(cases)) {
    const world = new World();
    const { giver, taker } = await pair(world);
    const code = await meddled(world, giver, taker, cases[name][0]);
    if (cases[name][1] === "bad_message") {
      // The approval is no approval this device can answer: the transfer ended before a code is taken.
      assert.equal(await failureOf(taker.run("enter_transfer_code", { code: code })), "invalid_state", name);
    } else {
      // The code is the right one, and the two devices hold different session keys.
      assert.equal((await taker.run("enter_transfer_code", { code: code })).transfer.phase, "failed", name);
    }
    assert.deepEqual([taker.state.transfer.phase, taker.state.transfer.failure], ["failed", cases[name][1]], name);
    assert.deepEqual(Object.keys(taker.keyItems()), [], name);
    assert.equal(carried(world).envelope, null, name);
  }
});

test("a transfer without an encapsulation key the approving device can use agrees with CPace alone", async () => {
  // What the approving device reads as ek of the request: no value, as from a backend that carries
  // none, and values that are no ML-KEM-768 encapsulation key.
  const read = {
    "no value": () => null,
    "1,183 bytes": (ek) => c.b64u(c.bytes(ek).subarray(0, 1183)),
    "1,184 bytes that do not pass the check of a key": () => c.b64u(Buffer.alloc(1184, 255)),
    "a number": () => 5,
  };
  for (const name of Object.keys(read)) {
    const world = new World();
    const { giver, taker, keys } = await pair(world);
    const code = await meddled(world, giver, taker, { request: (state) => { state.ek = read[name](state.ek); } });
    assert.equal((await taker.run("enter_transfer_code", { code: code })).transfer.phase, "done", name);
    assert.equal(taker.keyItems()["k." + keys.keyId], c.b64u(keys.masterKey), name);
    const sent = carried(world);
    assert.deepEqual(Object.keys(sent.approval), ["yb", "device"], name);
    for (const device of [giver, taker]) {
      assert.deepEqual([device.sessions.length, device.sessions[0].ikm.length], [1, 32], name);
      assert.deepEqual(device.sessions[0].info, sessionInfo(sent, false), name);
    }
  }
  // A backend that keeps neither value of a transfer: the same.
  const world = new World();
  world.plainTransfers = true;
  const { giver, taker, keys } = await pair(world);
  const code = await approved(world, giver, taker);
  assert.equal((await taker.run("enter_transfer_code", { code: code })).transfer.phase, "done");
  assert.equal(taker.keyItems()["k." + keys.keyId], c.b64u(keys.masterKey));
  assert.deepEqual(taker.sessions[0].info, sessionInfo(carried(world), false));
  assert.deepEqual(giver.sessions[0].ikm, taker.sessions[0].ikm);
});

test("a device of this version and a device whose program is version 106 transfer the key with CPace alone", needsRelease, async () => {
  for (const older of ["giver", "taker"]) {
    const world = new World();
    const { giver, taker, keys } = await pair(world, older === "giver" ? { giverSource: BEFORE_HYBRID } : { takerSource: BEFORE_HYBRID });
    assert.deepEqual([giver.program.version === 106, taker.program.version === 106], [older === "giver", older === "taker"]);
    const code = await approved(world, giver, taker);
    assert.equal((await taker.run("enter_transfer_code", { code: code })).transfer.phase, "done", older);
    assert.equal(taker.keyItems()["k." + keys.keyId], c.b64u(keys.masterKey), older);
    await world.clock.advance(2500);
    assert.equal(giver.state.transfer.phase, "done", older);
    // A requesting device of this version offers its encapsulation key, and an approving device
    // of this version answers a request without one as the program of version 106 answers it.
    const sent = carried(world);
    assert.deepEqual(Object.keys(sent.begin), older === "giver" ? ["device", "ek"] : ["device"], older);
    assert.deepEqual(Object.keys(sent.approval), ["yb", "device"], older);
    for (const device of [giver, taker]) {
      assert.deepEqual([device.sessions.length, device.sessions[0].ikm.length], [1, 32], older);
      assert.deepEqual(device.sessions[0].info, sessionInfo(sent, false), older);
    }
  }
});
