// The program on an app build without protected screens: the values it publishes, the master key
// items it reads and makes, its procedures of the key, the connections and the vault.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";

import * as c from "./crypto.mjs";
import { World, buildSource, failureOf, gate, register } from "./harness.mjs";
import { EarlierDevice } from "./earlier.mjs";

const SOURCE = buildSource();

function fresh(world, options) {
  const device = new EarlierDevice(world, Object.assign({ userId: "user-1" }, options || {}));
  device.load(SOURCE);
  return device;
}

/** A device whose user made the key with this program: the delegation is on. */
async function withKey(world, options) {
  const device = fresh(world, options);
  await device.event("session_ready");
  const made = await device.run("create_key");
  const masterKey = c.bytes(device.keyItems()["k." + made.key_id]);
  return { device: device, keys: c.deriveKeys(masterKey), made: made };
}

const openRecord = c.openRecord;
const sealRecord = c.sealRecord;

test("the start of a runtime publishes every value anew: nothing a program before it left stays", async () => {
  const world = new World();
  const device = fresh(world);
  device.state = {
    key_state: "mismatch", key_id: "0000000000000000", grant: { state: "partial", not_after_ms: 5 }, grant_days: 3,
    log: { status: "attention", unverified_nodes: 2, missing: 4 }, error: "attestation_failed",
    transfer: { role: "approving", phase: "approved" }, mail_setup: { phase: "captured", error: "x" },
  };
  await device.event("session_ready");
  assert.deepEqual(device.state, {
    key_state: "absent", grant: { state: "none", not_after_ms: 0 }, grant_days: 30,
    log: { status: "pending", verified_ms: 0 }, named_secrets: false,
  });
  assert.deepEqual(device.runtime, { ready: true, log_pages: [], named_secrets: false });
});

test("the key a program before the rebuild made is the key of the account, and its records open", async () => {
  const world = new World();
  const device = new EarlierDevice(world, { userId: "user-1" });
  const keys = device.holdEarlierKey();
  register(world, "user-1", keys);
  world.account("user-1").namedSecrets = true;
  world.account("user-1").secrets.set("API_KEY", {
    name: "API_KEY", label: "", sites: ["api.example.com"], one_time: false,
    record: sealRecord(keys, "user-1", "vault_secret", { value: "s3cret-value", name: "API_KEY", sites: ["api.example.com"], source: "operator" }),
  });
  device.load(SOURCE);
  await device.event("session_ready");
  assert.equal(device.state.key_state, "present");
  assert.equal(device.state.key_id, keys.keyId);
  assert.equal(device.state.named_secrets, true);
  assert.equal(device.runtime.named_secrets, true);
  const shown = await device.run("reveal_secret", { name: "API_KEY" });
  assert.deepEqual(shown, { name: "API_KEY", value: "s3cret-value", sites: ["api.example.com"], source: "operator" });
  assert.equal(device.ownerAuths.length, 1);
});

test("create_key registers the key, makes its item under the name of its key_id and turns the delegation on", async () => {
  const world = new World();
  const { device, keys, made } = await withKey(world);
  assert.deepEqual(made, { key_state: "present", key_id: keys.keyId, delegation: "on" });
  assert.equal(world.account("user-1").keyId, keys.keyId);
  assert.deepEqual(Object.keys(device.keyItems()), ["k." + keys.keyId]);
  // The first set command shows no setting; the second shows the on the first one set.
  const sets = world.received("set");
  assert.equal(sets.length, 6);
  assert.ok(sets.every((entry) => entry.command.days === 30));
  assert.ok(sets.slice(0, 3).every((entry) => entry.command.seen === null));
  for (const entry of sets.slice(3)) assert.deepEqual(entry.command.seen, { gen: sets[0].command.first_gen, state: "on", days: 30 });
  assert.equal(device.state.key_state, "present");
  assert.equal(device.state.grant.state, "active");
  assert.ok(device.state.grant.not_after_ms > world.clock.now);
  assert.equal(device.runtime.ready, true);
  // A key that exists is not made again.
  assert.deepEqual(await device.run("create_key"), { key_state: "present", key_id: keys.keyId });
  assert.equal(await failureOf(device.run("reset_key")), "invalid_state");
});

test("create_key ends when its first set command is confirmed and waits for no answer to the second", async () => {
  const world = new World();
  const device = fresh(world);
  await device.event("session_ready");
  // The second commands request gets no answer.
  let arrived = 0;
  let ended = false;
  let endedAtSecond = null;
  world.fault((request) => {
    if (request.path !== "/api/secure/v4/commands") return false;
    arrived += 1;
    if (arrived !== 2) return false;
    endedAtSecond = ended;
    return true;
  }, { gate: gate() }, 1);
  const began = world.clock.now;
  const making = device.call("create_key");
  making.then(() => { ended = true; }, () => { ended = true; });
  const made = await world.clock.until(making);
  // No time of the model passed: the procedure waited for no timer, and so for no answer.
  assert.equal(world.clock.now, began);
  assert.equal(made.delegation, "on");
  assert.equal(device.state.grant.state, "active");
  assert.ok(device.state.grant.not_after_ms > world.clock.now);
  // The second command left the device all the same, and its request was with the backend before
  // the procedure ended.
  assert.equal(world.received("set").length, 6);
  assert.equal(endedAtSecond, false);
});

test("a key whose first set command no node confirmed is made, and the delegation is unconfirmed", async () => {
  const world = new World();
  const device = fresh(world);
  await device.event("session_ready");
  world.loseReplies = true;
  const made = await device.run("create_key");
  assert.equal(made.delegation, "unconfirmed");
  assert.equal(device.state.key_state, "present");
  assert.equal(device.state.grant.state, "off");
  // The program does not send the set command again; the next opening reads what the nodes recorded.
  world.loseReplies = false;
  await world.clock.advance(11 * 60000);
  await device.event("foreground");
  assert.equal(world.received("set").length, 3);
  assert.equal(device.state.grant.state, "active");
});

test("a registration that fails makes no item, and a key another device registered meanwhile is not replaced", async () => {
  const world = new World();
  const device = fresh(world);
  await device.event("session_ready");
  world.fault({ method: "PUT", path: "/api/secure/v4/account/key" }, { status: 503, detail: "unavailable" }, 1);
  assert.equal(await failureOf(device.run("create_key")), "unavailable");
  assert.deepEqual(device.keyItems(), {});
  world.fault({ method: "PUT", path: "/api/secure/v4/account/key" }, { status: 409, detail: "key_exists" }, 1);
  const other = c.deriveKeys(crypto.randomBytes(32));
  const judged = device.call("create_key");
  register(world, "user-1", other);
  assert.deepEqual(await world.clock.until(judged), { key_state: "waiting", key_id: other.keyId });
  assert.deepEqual(device.keyItems(), {});
});

test("a second device finds the item of the key by the key_id the backend names", async () => {
  const world = new World();
  const platform = new Map();
  const { keys } = await withKey(world, { platformStore: platform });
  // The second device received the item through the platform account store and never noted its name.
  const second = fresh(world, { platformStore: platform });
  await second.event("session_ready");
  assert.equal(second.state.key_state, "present");
  assert.equal(second.state.key_id, keys.keyId);
  assert.deepEqual(second.kept("compat.key_names"), { v: 1, names: ["k." + keys.keyId] });
  // A device without the item waits for the key.
  const third = fresh(world);
  await third.event("session_ready");
  assert.equal(third.state.key_state, "waiting");
});

test("reset_key replaces the key of an account whose key is not on the device and removes no item", async () => {
  const world = new World();
  const device = new EarlierDevice(world, { userId: "user-1" });
  const old = device.holdEarlierKey();
  register(world, "user-1", c.deriveKeys(crypto.randomBytes(32)));
  device.load(SOURCE);
  await device.event("session_ready");
  assert.equal(device.state.key_state, "waiting");
  const made = await device.run("reset_key");
  assert.equal(made.key_state, "present");
  assert.equal(world.account("user-1").keyId, made.key_id);
  const items = device.keyItems();
  assert.equal(items["user-1"], c.b64u(old.masterKey));
  assert.equal(Object.keys(items).length, 2);
  await device.event("account_end", { reason: "account_deleted" });
  assert.deepEqual(device.keychainDeletes, []);
  assert.equal(Object.keys(device.keyItems()).length, 2);
});

test("after the end of the session no request is sent", async () => {
  const world = new World();
  const { device } = await withKey(world);
  await device.event("account_end", { reason: "signed_out" });
  const requests = world.requests.length;
  await world.clock.advance(11 * 60000);
  await device.event("foreground");
  assert.equal(world.requests.length, requests);
});

test("connect opens the address a verified node signed and asks the backend for the return of such a build", async () => {
  const world = new World();
  const { device } = await withKey(world);
  device.webAuth = (args) => "pickle://oauth?status=connected&provider=google_workspace&connection_id=conn-1&state=" + world.authorizations[0].state;
  const connected = await device.run("connect", { target: "gmail", login_hint: "a@example.com", reward_notice: true });
  assert.deepEqual(connected, { connection_id: "conn-1", provider: "google_workspace" });
  const begun = world.sent("/api/secure/v4/connections/begin")[0];
  assert.deepEqual(begun.body, { target: "gmail", login_hint: "a@example.com", return: "oauth" });
  assert.equal(device.webAuths[0].url, "https://provider.example/authorize?state=" + world.authorizations[0].state);
  assert.equal(device.webAuths[0].callbackScheme, "pickle");
  // The repositories of github: the same key in the body, and only an address of github.com is opened.
  device.webAuth = () => "pickle://oauth?status=connected";
  assert.deepEqual(await device.run("manage_repositories", { provider: "github" }), { provider: "github" });
  assert.deepEqual(world.sent("/api/integrations/github/installation-url")[0].body, { return: "oauth" });
  world.installationUrl = "https://github.com.evil.example/apps";
  assert.equal(await failureOf(device.run("manage_repositories", { provider: "github" })), "connect_failed");
  assert.equal(device.webAuths.length, 2);
});

test("the mail procedures encrypt the app password on the device and note the setting up", async () => {
  const world = new World();
  const { device, keys } = await withKey(world);
  const saved = await device.run("connect_app_password", { username: " Someone@Naver.com ", password: "abcd efgh", request_id: "r1" });
  assert.deepEqual(saved, { provider: "naver_mail", connection_id: "mail-1", identity: "someone@naver.com" });
  const body = world.sent("/api/secure/v4/connections/naver_mail/app-password")[0].body;
  assert.equal(body.request_id, "r1");
  assert.equal(body.record.kind, "app_password");
  assert.deepEqual(openRecord(keys, body.record), { username: "someone@naver.com", password: "abcd efgh" });
  assert.equal(await failureOf(device.run("connect_app_password", { username: "", password: "x" })), "invalid_input");
  // An address of another mail service and a password of another form than a node takes make no
  // record: nothing goes to the backend.
  assert.equal(await failureOf(device.run("connect_app_password", { username: "someone@gmail.com", password: "abcd efgh" })), "invalid_input");
  assert.equal(await failureOf(device.run("connect_app_password", { username: "some one", password: "abcd efgh" })), "invalid_input");
  assert.equal(await failureOf(device.run("connect_app_password", { username: "someone", password: "short" })), "invalid_input");
  assert.equal(await failureOf(device.run("connect_app_password", { username: "someone", password: "abcd\nefgh" })), "invalid_input");
  assert.equal(world.sent("/api/secure/v4/connections/naver_mail/app-password").length, 1);
  world.mailRefuses = true;
  assert.equal(await failureOf(device.run("connect_app_password", { username: "a@naver.com", password: "abcd efgh" })), "authentication_failed");
  assert.deepEqual(await device.run("begin_app_password_setup", { identity: "Someone", request_id: "" }), { setup_id: "setup-0000000000000000001" });
  assert.deepEqual(world.account("user-1").mailSetup, { identity: "someone@naver.com", request_id: "" });
  assert.deepEqual(device.state.mail_setup, { phase: "pending", error: null });
  assert.equal(await failureOf(device.run("begin_app_password_setup", { identity: "not an address" })), "invalid_input");
  await device.run("cancel_app_password_setup");
  assert.equal(device.state.mail_setup, undefined);
  assert.equal(world.account("user-1").mailSetup, null);
});

test("a delegation that is off is told before a value is asked for", async () => {
  const world = new World();
  const { device } = await withKey(world);
  await device.run("set_delegation", { enabled: false });
  assert.equal(await failureOf(device.run("connect", { target: "gmail" })), "delegation_off");
  assert.equal(await failureOf(device.run("connect_app_password", { username: "a@naver.com", password: "x" })), "delegation_off");
  assert.equal(world.sent("/api/secure/v4/connections/").length, 0);
});

test("store_login and store_card make the records of the vault in their forms", async () => {
  const world = new World();
  const { device, keys } = await withKey(world);
  assert.deepEqual(await device.run("store_login", { name: "shop.example", username: " me ", password: "pw 1", totp: "jbsw y3dp" }), { name: "shop.example" });
  const login = world.account("user-1").logins.get("shop.example");
  assert.equal(login.username, "me");
  assert.equal(login.password.kind, "vault_password");
  assert.deepEqual(openRecord(keys, login.password), { value: "pw 1" });
  assert.deepEqual(openRecord(keys, login.totp), { value: "JBSWY3DP" });
  assert.equal(await failureOf(device.run("store_login", { name: "shop.example", username: "me", password: "", totp: "not base32!" })), "invalid_input");
  const card = await device.run("store_card", { name: "", cardholder: "A B", number: "4242 4242 4242 4242", expiry: "12/29", cvc: "123", postal: "12345", request_id: "q" });
  const kept = world.account("user-1").cards.get(card.name);
  assert.equal(kept.brand, "visa");
  assert.equal(kept.last4, "4242");
  assert.equal(kept.exp_month, 12);
  assert.equal(kept.exp_year, 2029);
  assert.equal(kept.label, undefined);
  assert.deepEqual(openRecord(keys, kept.value), { number: "4242424242424242", cvc: "123" });
  assert.equal(await failureOf(device.run("store_card", { name: "", cardholder: "A", number: "4242424242424241", expiry: "1229", cvc: "123", postal: "" })), "invalid_input");
});

test("store_secret seals a value an ordinary screen took as one that came through the operator domain", async () => {
  const world = new World();
  const { device, keys } = await withKey(world);
  const account = world.account("user-1");
  account.secrets.set("API_KEY", { name: "API_KEY", label: "Key", sites: ["api.example.com", "b.example.com"], record: null, one_time: false, source: "" });
  const saved = await device.run("store_secret", { name: "API_KEY", value: "v-123456789", sites: "b.example.com, api.example.com" });
  assert.deepEqual(saved, { name: "API_KEY", state: "ready" });
  const put = world.sent("/api/secure/v4/vault/secret/API_KEY", "PUT")[0].body;
  assert.equal(put.source, "operator");
  assert.deepEqual(put.sites, ["api.example.com", "b.example.com"]);
  const plain = openRecord(keys, put.record);
  assert.equal(plain.value, "v-123456789");
  assert.equal(plain.name, "API_KEY");
  assert.equal(plain.source, "operator");
  assert.deepEqual(plain.sites, ["api.example.com", "b.example.com"]);
  assert.equal(JSON.stringify(plain).length, 256);
  assert.match(plain.pad, /^\.+$/);
  // The places the screen showed must be the places of the item.
  assert.equal(await failureOf(device.run("store_secret", { name: "API_KEY", value: "v", sites: "other.example.com" })), "binding_changed");
  assert.equal(await failureOf(device.run("store_secret", { name: "API_KEY", value: "", sites: "" })), "invalid_input");
  assert.equal(await failureOf(device.run("store_secret", { name: "NOPE", value: "v" })), "not_found");
  // No value reaches a published value, a kept value or a log line.
  assert.equal(JSON.stringify([device.state, device.runtime, Array.from(device.store.values()), device.logs]).indexOf("v-123456789"), -1);
});

test("store_secret without a name makes the item and removes it when the value is not stored", async () => {
  const world = new World();
  const { device, keys } = await withKey(world);
  const saved = await device.run("store_secret", { name: "", label: " Shop key ", sites: "shop.example.com", value: "pass-phrase" });
  assert.deepEqual(saved, { name: "SHOP_KEY", state: "ready" });
  const item = world.account("user-1").secrets.get("SHOP_KEY");
  assert.equal(item.source, "operator");
  assert.deepEqual(openRecord(keys, item.record).sites, ["shop.example.com"]);
  assert.equal(await failureOf(device.run("store_secret", { name: "", label: "x", sites: "not a host", value: "v" })), "invalid_input");
  // A value for every place.
  const anywhere = await device.run("store_secret", { name: "", label: "Pin", sites: "any", value: "482913" });
  assert.deepEqual(anywhere, { name: "PIN", state: "ready" });
  const everywhere = openRecord(keys, world.account("user-1").secrets.get("PIN").record);
  assert.deepEqual([everywhere.sites, everywhere.source], ["any", "operator"]);
  assert.equal(await failureOf(device.run("store_secret", { name: "", label: "x", value: "v" })), "invalid_input");
  world.fault({ method: "PUT", path: "/api/secure/v4/vault/secret/" }, { status: 503, detail: "unavailable" }, 1);
  assert.equal(await failureOf(device.run("store_secret", { name: "", label: "Other", sites: "a.example.com", value: "v" })), "unavailable");
  assert.equal(world.account("user-1").secrets.has("OTHER"), false);
});

test("store_secret deposits a one-time value with the nodes instead of making a record", async () => {
  const world = new World();
  const { device, keys } = await withKey(world);
  const account = world.account("user-1");
  account.secrets.set("ONE_TIME", { name: "ONE_TIME", label: "", sites: "any", record: null, one_time: true, source: "" });
  const saved = await device.run("store_secret", { name: "ONE_TIME", value: "123456", sites: "any" });
  assert.deepEqual(saved, { name: "ONE_TIME", state: "ready" });
  const deposits = world.received("deposit");
  assert.equal(deposits.length, 3);
  assert.deepEqual(deposits[0].command.one_time, { id: deposits[0].command.one_time.id, name: "ONE_TIME", sites: "any", value: "123456" });
  assert.equal(deposits[0].command.user_key, undefined);
  assert.equal(new Set(deposits.map((entry) => entry.command.one_time.id)).size, 1);
  const put = world.sent("/api/secure/v4/vault/secret/ONE_TIME", "PUT")[0].body;
  assert.deepEqual(put, { one_time_id: deposits[0].command.one_time.id, sites: "any", source: "operator" });
  assert.equal(world.nodes.filter((node) => node.delegations.get(keys.keyId).oneTimes.size === 1).length, 3);
  // A value that was deposited cannot be shown or bound anew.
  assert.equal(await failureOf(device.run("reveal_secret", { name: "ONE_TIME" })), "secret_empty");
  assert.equal(await failureOf(device.run("update_secret", { name: "ONE_TIME", sites: "a.example.com" })), "invalid_state");
});

test("a deposit to nodes without a delegation sends the renew command once and deposits again", async () => {
  const world = new World();
  const { device, keys } = await withKey(world);
  world.account("user-1").secrets.set("ONE_TIME", { name: "ONE_TIME", label: "", sites: ["a.example.com"], record: null, one_time: true, source: "" });
  for (const node of world.nodes) node.delegations.delete(keys.keyId);
  await device.run("store_secret", { name: "ONE_TIME", value: "123456", sites: "a.example.com" });
  assert.equal(world.received("renew").length, 3);
  assert.equal(world.received("deposit").length, 6);
  // With the delegation turned off nothing is deposited.
  await device.run("set_delegation", { enabled: false });
  assert.equal(await failureOf(device.run("store_secret", { name: "ONE_TIME", value: "123456", sites: "a.example.com" })), "delegation_off");
  assert.equal(world.received("deposit").length, 6);
});

test("the registration of a deposited value that the backend did not take is sent again with the same id", async () => {
  const world = new World();
  const { device } = await withKey(world);
  const account = world.account("user-1");
  account.secrets.set("ONE_TIME", { name: "ONE_TIME", label: "", sites: ["a.example.com"], record: null, one_time: true, source: "" });
  const path = "/api/secure/v4/vault/secret/ONE_TIME";
  const entered = { name: "ONE_TIME", value: "123456", sites: "a.example.com" };
  // The backend answers 503 once and is not reached once: the third registration is taken.
  world.fault({ method: "PUT", path: path }, { status: 503, detail: "unavailable" }, 1);
  world.fault({ method: "PUT", path: path }, { transport: true }, 1);
  const started = world.clock.now;
  assert.deepEqual(await device.run("store_secret", entered), { name: "ONE_TIME", state: "ready" });
  const puts = world.sent(path, "PUT");
  assert.equal(puts.length, 3);
  assert.equal(new Set(puts.map((put) => put.body.one_time_id)).size, 1);
  assert.deepEqual(puts[2].body, puts[0].body);
  assert.equal(world.clock.now - started >= 3000, true);
  // The value went to the nodes once.
  assert.equal(world.received("deposit").length, 3);
  assert.equal(account.oneTimes.get("ONE_TIME").id, world.received("deposit")[0].command.one_time.id);
  // A backend that takes none of three registrations ends the procedure with its failure.
  world.fault({ method: "PUT", path: path }, { status: 503, detail: "unavailable" });
  assert.equal(await failureOf(device.run("store_secret", entered)), "unavailable");
  assert.equal(world.sent(path, "PUT").length, 6);
  assert.equal(new Set(world.sent(path, "PUT").slice(3).map((put) => put.body.one_time_id)).size, 1);
  world.clearFaults();
  // A registration the backend refuses is not sent again.
  world.fault({ method: "PUT", path: path }, { status: 409, detail: "binding_changed" }, 1);
  assert.equal(await failureOf(device.run("store_secret", entered)), "binding_changed");
  assert.equal(world.sent(path, "PUT").length, 7);
});

test("reveal_secret and update_secret leave a value of a protected screen alone", async () => {
  const world = new World();
  const { device, keys } = await withKey(world);
  const account = world.account("user-1");
  const seal = (name, source) => sealRecord(keys, "user-1", "vault_secret", { value: "value-" + name, name: name, sites: ["a.example.com"], source: source });
  account.secrets.set("FROM_DEVICE", { name: "FROM_DEVICE", label: "", sites: ["a.example.com"], record: seal("FROM_DEVICE", "device"), one_time: false });
  account.secrets.set("FROM_NODE", { name: "FROM_NODE", label: "", sites: ["a.example.com"], record: seal("FROM_NODE", "operator"), one_time: false });
  account.secrets.set("EMPTY", { name: "EMPTY", label: "", sites: ["a.example.com"], record: null, one_time: false });
  account.secrets.set("OTHER_KEY", { name: "OTHER_KEY", label: "", sites: ["a.example.com"], record: sealRecord(c.deriveKeys(crypto.randomBytes(32)), "user-1", "vault_secret", {}), one_time: false });
  assert.equal(await failureOf(device.run("reveal_secret", { name: "FROM_DEVICE" })), "screen_unavailable");
  assert.equal(await failureOf(device.run("update_secret", { name: "FROM_DEVICE", sites: "b.example.com" })), "screen_unavailable");
  assert.equal(await failureOf(device.run("reveal_secret", { name: "EMPTY" })), "secret_empty");
  assert.equal(await failureOf(device.run("reveal_secret", { name: "OTHER_KEY" })), "record_invalid");
  assert.equal(device.ownerAuths.length, 0);
  // A value that came through the operator domain is bound anew with a new record.
  const before = account.secrets.get("FROM_NODE").record;
  const updated = await device.run("update_secret", { name: "FROM_NODE", sites: "a.example.com,b.example.com" });
  assert.deepEqual(updated, { name: "FROM_NODE", sites: ["a.example.com", "b.example.com"] });
  const after = account.secrets.get("FROM_NODE").record;
  assert.notEqual(after.id, before.id);
  assert.deepEqual(openRecord(keys, after).sites, ["a.example.com", "b.example.com"]);
  assert.equal(openRecord(keys, after).source, "operator");
  assert.equal(openRecord(keys, after).value, "value-FROM_NODE");
  // The places become every place, and listed places again.
  const widened = await device.run("update_secret", { name: "FROM_NODE", sites: "any" });
  assert.deepEqual(widened, { name: "FROM_NODE", sites: "any" });
  assert.deepEqual(openRecord(keys, account.secrets.get("FROM_NODE").record).sites, "any");
  const narrowed = await device.run("update_secret", { name: "FROM_NODE", sites: ",,,b.example.com" });
  assert.deepEqual(narrowed, { name: "FROM_NODE", sites: ["b.example.com"] });
  // An item without a value has the hosts of its copy changed only.
  await device.run("update_secret", { name: "EMPTY", sites: "c.example.com" });
  assert.deepEqual(world.sent("/api/secure/v4/vault/secret/EMPTY/binding")[0].body, { sites: ["c.example.com"] });
  device.ownerAuth = false;
  assert.equal(await failureOf(device.run("update_secret", { name: "FROM_NODE", sites: "a.example.com" })), "auth_failed");
});

test("delete_secret takes an item that is gone already as deleted", async () => {
  const world = new World();
  const { device } = await withKey(world);
  world.account("user-1").secrets.set("GONE_SOON", { name: "GONE_SOON", label: "", sites: ["a.example.com"], record: null, one_time: false });
  assert.deepEqual(await device.run("delete_secret", { name: "GONE_SOON" }), { name: "GONE_SOON" });
  assert.deepEqual(await device.run("delete_secret", { name: "GONE_SOON" }), { name: "GONE_SOON" });
  world.fault({ method: "DELETE", path: "/api/secure/v4/vault/secret/" }, { status: 503, detail: "unavailable" }, 1);
  assert.equal(await failureOf(device.run("delete_secret", { name: "GONE_SOON" })), "unavailable");
});

test("reveal_login_password shows only a password a node made", async () => {
  const world = new World();
  const { device, keys } = await withKey(world);
  const account = world.account("user-1");
  account.logins.set("shop.example", { name: "shop.example", username: "me", madeBy: "vault", password: sealRecord(keys, "user-1", "vault_password", { value: "made-by-vault", source: "operator" }), totp: null });
  account.logins.set("typed.example", { name: "typed.example", username: "me", madeBy: "vault", password: sealRecord(keys, "user-1", "vault_password", { value: "typed" }), totp: null });
  account.logins.set("user.example", { name: "user.example", username: "me", password: sealRecord(keys, "user-1", "vault_password", { value: "typed" }), totp: null });
  assert.deepEqual(await device.run("reveal_login_password", { site: "shop.example" }), { site: "shop.example", value: "made-by-vault" });
  assert.equal(await failureOf(device.run("reveal_login_password", { site: "typed.example" })), "record_invalid");
  assert.equal(await failureOf(device.run("reveal_login_password", { site: "user.example" })), "password_unavailable");
});

test("no scenario of such a build deletes a keychain item or publishes a state of a problem", async () => {
  const world = new World();
  const { device } = await withKey(world);
  world.fault({}, { status: 429, detail: "too_many_requests" });
  await world.clock.advance(11 * 60000);
  await device.event("foreground");
  await failureOf(device.run("read_log", { limit: 50 }));
  world.clearFaults();
  world.fault({}, { transport: true });
  await world.clock.advance(11 * 60000);
  await device.event("foreground");
  assert.equal(await failureOf(device.run("set_grant_days", { days: 5 })), "transport");
  world.clearFaults();
  assert.deepEqual(device.keychainDeletes, []);
  const published = JSON.stringify([device.state, device.runtime]);
  for (const word of ["attention", "unverified", "partial", "missing", "error", "program_stale"]) {
    assert.equal(published.indexOf(word), -1, word);
  }
  assert.equal(device.state.grant.state, "active");
});
