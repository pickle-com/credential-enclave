// The connections: the authorization a node began is opened only when it is bound to the key the
// account uses, and a request that needs a delegation at a node is sent again after a renewal.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";

import * as c from "./crypto.mjs";
import { DAY_MS, Device, World, buildSource, failureOf, register } from "./harness.mjs";

const SOURCE = buildSource();

/** A device of an app build with protected screens that knows that the delegation of its key is on. */
async function connected(world) {
  const device = new Device(world, { userId: "user-1" });
  const keys = device.holdKey();
  register(world, "user-1", keys);
  world.putSetting({ keyId: keys.keyId, nameKey: keys.nameKey, logPk: keys.logPk }, { gen: 9, state: "on", days: 30 }, world.clock.now - DAY_MS);
  device.load(SOURCE);
  await device.event("start");
  return { device: device, keys: keys };
}

function returning(world, query) {
  return () => "pickle://secure/callback?" + query + "&state=" + world.authorizations[world.authorizations.length - 1].state;
}

test("connect opens the signed address and reads the result from the address the window returns", async () => {
  const world = new World();
  const { device } = await connected(world);
  device.webAuth = returning(world, "status=connected&provider=slack&connection_id=c-9");
  assert.deepEqual(await device.run("connect", { target: "slack", new_account: true }), { connection_id: "c-9", provider: "slack" });
  const begun = world.sent("/api/secure/v4/connections/begin")[0].body;
  assert.deepEqual(begun, { target: "slack", new_account: true, return: "secure" });
  assert.equal(device.webAuths[0].ephemeral, true);
  assert.equal(await failureOf(device.run("connect", { target: "  " })), "invalid_input");
});

test("a request answered with grant_required is sent once more after one renew command", async () => {
  const world = new World();
  const { device, keys } = await connected(world);
  const renewed = world.received("renew").length;
  for (const node of world.nodes) node.delegations.delete(keys.keyId);
  device.webAuth = returning(world, "status=connected&provider=slack&connection_id=c-1");
  assert.deepEqual(await device.run("connect", { target: "slack" }), { connection_id: "c-1", provider: "slack" });
  assert.equal(world.sent("/api/secure/v4/connections/begin").length, 2);
  assert.equal(world.received("renew").length, renewed + 3);
  // Nodes that keep answering so end the procedure with grant_required, after one more request.
  world.fault({ path: "/api/secure/v4/connections/begin" }, { status: 409, detail: "grant_required" });
  assert.equal(await failureOf(device.run("connect", { target: "slack" })), "grant_required");
  assert.equal(world.sent("/api/secure/v4/connections/begin").length, 4);
  assert.equal(world.received("renew").length, renewed + 6);
});

test("grant_required with the delegation turned off elsewhere ends with delegation_off", async () => {
  const world = new World();
  const { device, keys } = await connected(world);
  world.putSetting({ keyId: keys.keyId, nameKey: keys.nameKey, logPk: keys.logPk }, { gen: 10, state: "off", days: 0 }, world.clock.now);
  for (const node of world.nodes) node.delegations.delete(keys.keyId);
  assert.equal(await failureOf(device.run("connect", { target: "slack" })), "delegation_off");
  assert.equal(world.sent("/api/secure/v4/connections/begin").length, 1);
  assert.equal(device.webAuths.length, 0);
  assert.equal(device.state.delegation.state, "off");
});

test("an authorization that is not bound to the key of the account is not opened", async () => {
  const cases = {
    "the key of another account signing key": (world) => { world.beginStatement = { sign_pk: c.b64u(c.ed25519PublicKey(crypto.randomBytes(32))) }; },
    "a key whose first eight bytes of the key_id would agree but that is cut short": (world) => { world.beginStatement = { sign_pk: "AAAA" }; },
    "another type": (world) => { world.beginStatement = { type: "oauth_complete" }; },
    "an address that is not https": (world) => { world.beginStatement = { authorization_url: "http://provider.example/authorize" }; },
    "an end before its time": (world) => { world.beginStatement = { expires_ms: 5 }; },
    "the statement names another node": (world) => { world.beginStatement = { node: world.nodes[1].id }; },
    "a node that does not verify": (world) => {
      const node = world.addNode({ role: "other", assigned: false });
      world.beginNode = node;
    },
  };
  for (const name of Object.keys(cases)) {
    const world = new World();
    const { device } = await connected(world);
    cases[name](world);
    assert.equal(await failureOf(device.run("connect", { target: "slack" })), "unverified_authorization", name);
    assert.equal(device.webAuths.length, 0, name);
  }
});

test("a statement signed by a node other than the one whose material came with it is not opened", async () => {
  const world = new World();
  const { device } = await connected(world);
  const original = world.nodes[0].signed.bind(world.nodes[0]);
  world.nodes[0].signed = (purposeLine, object) => (object.type === "oauth_begin" ? world.nodes[1].signed(purposeLine, object) : original(purposeLine, object));
  assert.equal(await failureOf(device.run("connect", { target: "slack" })), "unverified_authorization");
  assert.equal(device.webAuths.length, 0);
});

test("a closed window, a refusal and another state", async () => {
  const world = new World();
  const { device } = await connected(world);
  device.webAuth = () => null;
  assert.equal(await failureOf(device.run("connect", { target: "slack" })), "cancelled");
  // The window was closed after the authorization ended.
  device.webAuth = () => {
    const begun = world.authorizations[world.authorizations.length - 1];
    world.completions.set(begun.state, { user: "user-1", completion: { status: "connected", provider: "slack", connection_id: "c-7" } });
    return null;
  };
  assert.deepEqual(await device.run("connect", { target: "slack" }), { connection_id: "c-7", provider: "slack" });
  device.webAuth = returning(world, "status=failed&provider=slack&error=access_denied");
  assert.equal(await failureOf(device.run("connect", { target: "slack" })), "cancelled");
  device.webAuth = returning(world, "status=failed&provider=slack&error=connect_failed");
  assert.equal(await failureOf(device.run("connect", { target: "slack" })), "connect_failed");
  // An address with another state is not the result of this authorization.
  device.webAuth = () => "pickle://secure/callback?status=connected&provider=slack&connection_id=c-0&state=another";
  assert.equal(await failureOf(device.run("connect", { target: "slack" })), "cancelled");
});

test("a device whose key is not the key of the account connects nothing", async () => {
  const world = new World();
  const device = new Device(world, { userId: "user-1" });
  device.holdKey();
  register(world, "user-1", c.deriveKeys(crypto.randomBytes(32)));
  device.load(SOURCE);
  assert.equal(await failureOf(device.run("connect", { target: "slack" })), "key_required");
  assert.equal(await failureOf(device.run("begin_app_password_setup", { identity: "a", request_id: "" })), "key_required");
});

test("the write switch and the setting up of the mail", async () => {
  const world = new World();
  const { device } = await connected(world);
  assert.deepEqual(await device.run("set_connection_writes", { provider: "github", connection_id: "c1", kind: "issues", enabled: true }),
    { provider: "github", connection_id: "c1", kind: "issues", enabled: true });
  assert.deepEqual(world.account("user-1").writes, [{ provider: "github", connection_id: "c1", kind: "issues", enabled: true }]);
  assert.equal(await failureOf(device.run("set_connection_writes", { provider: "github", connection_id: "", kind: "issues" })), "invalid_input");
  assert.deepEqual(await device.run("begin_app_password_setup", { identity: "", request_id: "r" }), { setup_id: "setup-0000000000000000001" });
  assert.deepEqual(await device.run("cancel_app_password_setup"), {});
  assert.deepEqual(world.sent("/api/integrations/github/installation-url").length, 0);
  device.webAuth = () => null;
  assert.deepEqual(await device.run("manage_repositories", { provider: "github" }), {});
  // An app build with webAuthCapability reads the outcome from the address of the host secure.
  assert.deepEqual(world.sent("/api/integrations/github/installation-url")[0].body, { return: "secure" });
});

test("the time the user spends in the authentication window is not counted in the time of a procedure", async () => {
  const world = new World();
  const { device } = await connected(world);
  // The authentication window stays open for ten minutes of the user.
  device.webAuth = async () => {
    await world.clock.sleep(10 * 60000);
    return returning(world, "status=connected&provider=slack&connection_id=c-2")();
  };
  assert.deepEqual(await device.run("connect", { target: "slack" }), { connection_id: "c-2", provider: "slack" });
  // A request that needs more than the time of a procedure ends it with timeout.
  device.webAuth = returning(world, "status=connected&provider=slack&connection_id=c-3");
  world.fault({ path: "/api/secure/v4/connections/begin" }, { delayMs: 100000 }, 1);
  assert.equal(await failureOf(device.run("connect", { target: "slack" })), "timeout");
});
