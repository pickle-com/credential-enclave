// The protected screens of the vault: where a value the user enters goes, when a saved value is
// shown, which places a value is bound to, and the one-time values.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";

import * as c from "./crypto.mjs";
import { DAY_MS, Device, World, act, arm, bareScreens, buildSource, failureOf, open, openFails, register } from "./harness.mjs";

const SOURCE = buildSource({ screens: bareScreens() });
const PAD_STEPS = [256, 512, 1024, 2048, 4096, 8192, 12272];

/** A device that holds the key the account uses; the setting of its delegation is state. */
async function keyed(world, state) {
  const device = new Device(world, { userId: "user-1" });
  const keys = device.holdKey();
  register(world, device.userId, keys);
  device.load(SOURCE);
  const recorded = state === "off" ? { gen: 8, state: "off", days: 0 } : { gen: 41, state: "on", days: 7 };
  world.putSetting({ keyId: keys.keyId, nameKey: keys.nameKey, logPk: keys.logPk }, recorded, world.clock.now - DAY_MS);
  await device.event("start");
  return { device: device, keys: keys, account: world.account("user-1") };
}

/** Everything a vault value must not reach: what the backend received, what the device published,
 *  keeps and logged. */
function outside(world, device) {
  return JSON.stringify([world.requests, device.state, Array.from(device.store.values()), device.logs]);
}

function secret(name, more) {
  return Object.assign({ name: name, label: "", sites: ["api.example.com"], slots: ["header:authorization"], record: null, one_time: false, source: "" }, more || {});
}

// ---- vault_login ----

test("a login is saved from its screen as records, and a screen nothing changed on saves nothing", async () => {
  const world = new World();
  const { device, keys, account } = await keyed(world);
  const given = { name: "shop.example", username: "me\n", has_password: true, has_totp: "yes", made_by_vault: false, character_name: "Pickle" };
  let login = await open(device, "open_login", given);
  assert.deepEqual(device.screen.values, {
    site: "shop.example", username: "me", has_password: true, has_totp: false, made_by_vault: false, revealed: null,
    character_name: "Pickle", character_name_subject: "",
  });
  await arm(device);
  await act(device, "save", { username: " me ", password: "", totp: "" });
  assert.equal(await failureOf(login.ended), "cancelled");
  assert.equal(world.sent("/api/secure/v4/vault/login", "PUT").length, 0);
  login = await open(device, "open_login", given);
  await arm(device);
  // A seed that is no seed leaves the screen open.
  assert.equal(await failureOf(act(device, "save", { username: "me", password: "", totp: "not base32!" })), "invalid_input");
  assert.notEqual(device.screen, null);
  await act(device, "save", { username: " me ", password: "pw one-1", totp: "jbsw y3dp" });
  assert.deepEqual(await login.ended, { name: "shop.example" });
  const kept = account.logins.get("shop.example");
  assert.equal(kept.username, "me");
  assert.equal(kept.password.kind, "vault_password");
  assert.equal(kept.password.provider, "vault");
  assert.deepEqual(c.openRecord(keys, kept.password), { value: "pw one-1" });
  assert.deepEqual(c.openRecord(keys, kept.totp), { value: "JBSWY3DP" });
  // A change of the user name alone sends no record: the backend keeps the ones it has.
  login = await open(device, "open_login", given);
  await arm(device);
  await act(device, "save", { username: "you", password: "", totp: "" });
  await login.ended;
  const last = world.sent("/api/secure/v4/vault/login", "PUT").pop().body;
  assert.deepEqual(last, { name: "shop.example", username: "you" });
  const seen = outside(world, device);
  assert.equal(seen.indexOf("pw one-1"), -1);
  assert.equal(seen.indexOf("JBSWY3DP"), -1);
  // A name that is no name of a login, and a device without the key of the account.
  assert.equal(await openFails(device, "open_login", { name: "Shop.Example" }), "invalid_input");
  assert.equal(await openFails(device, "open_login", { name: "a..b" }), "invalid_input");
  const other = new Device(world, { userId: "user-2" });
  other.load(SOURCE);
  assert.equal(await openFails(other, "open_login", { name: "shop.example" }), "key_required");
});

test("a password the vault made is shown after the owner of the device was asked, for one minute", async () => {
  const world = new World();
  const { device, keys, account } = await keyed(world);
  account.logins.set("shop.example", { name: "shop.example", username: "me", madeBy: "vault", totp: null,
    password: c.sealRecord(keys, "user-1", "vault_password", { value: "made-by-vault", source: "operator" }) });
  account.logins.set("typed.example", { name: "typed.example", username: "me", totp: null,
    password: c.sealRecord(keys, "user-1", "vault_password", { value: "typed" }) });
  account.logins.set("other.example", { name: "other.example", username: "me", madeBy: "vault", totp: null,
    password: c.sealRecord(c.deriveKeys(crypto.randomBytes(32)), "user-1", "vault_password", { value: "of another key" }) });
  await open(device, "open_login", { name: "shop.example", username: "me", has_password: true, made_by_vault: true });
  const screen = device.screen;
  device.ownerAuth = false;
  assert.equal(await failureOf(act(device, "show_password")), "auth_failed");
  assert.equal(screen.values.revealed, null);
  assert.equal(screen.updates.length, 0);
  device.ownerAuth = true;
  await act(device, "show_password");
  assert.equal(device.ownerAuths[device.ownerAuths.length - 1], "");
  assert.equal(screen.values.revealed, "made-by-vault");
  await world.clock.advance(59999);
  assert.equal(screen.values.revealed, "made-by-vault");
  await world.clock.advance(1);
  assert.equal(screen.values.revealed, null);
  await act(device, "show_password");
  await act(device, "hide");
  assert.equal(screen.values.revealed, null);
  assert.equal(outside(world, device).indexOf("made-by-vault"), -1);
  await act(device, "close");
  // A password the backend gives no record of, and a record of another key.
  await open(device, "open_login", { name: "typed.example" });
  assert.equal(await failureOf(act(device, "show_password")), "record_invalid");
  await act(device, "close");
  await open(device, "open_login", { name: "other.example" });
  assert.equal(await failureOf(act(device, "show_password")), "record_invalid");
  assert.equal(device.screen.values.revealed, null);
});

// ---- vault_card ----

test("a card is saved from its screen as one record, and a saved card is deleted there", async () => {
  const world = new World();
  const { device, keys, account } = await keyed(world);
  let card = await open(device, "open_card", { name: "", request_id: "q-1", brand: "diners", last4: "12", exp_month: 13, exp_year: 1999 });
  assert.deepEqual(device.screen.values, {
    existing: false, brand: "", last4: "", cardholder: "", postal: "", expiry: "", has_value: false,
    character_name: "", character_name_subject: "",
  });
  await arm(device);
  const entered = { cardholder: "A B", number: "4242 4242 4242 4242", expiry: "12/29", cvc: "123", postal: "12345" };
  assert.equal(await failureOf(act(device, "save", Object.assign({}, entered, { number: "4242 4242 4242 4241" }))), "invalid_input");
  assert.equal(await failureOf(act(device, "save", Object.assign({}, entered, { number: "", cvc: "" }))), "invalid_input");
  assert.equal(await failureOf(act(device, "save", Object.assign({}, entered, { expiry: "13/29" }))), "invalid_input");
  assert.equal(await failureOf(act(device, "delete")), "invalid_state");
  assert.equal(world.sent("/api/secure/v4/vault/card").length, 0);
  await act(device, "save", entered);
  assert.deepEqual(await card.ended, { name: "card-1" });
  const put = world.sent("/api/secure/v4/vault/card", "PUT")[0].body;
  assert.deepEqual(Object.keys(put).sort(), ["brand", "cardholder", "exp_month", "exp_year", "last4", "name", "postal", "request_id", "value"]);
  assert.deepEqual([put.name, put.request_id, put.brand, put.last4, put.exp_month, put.exp_year], ["", "q-1", "visa", "4242", 12, 2029]);
  assert.equal(put.value.kind, "vault_card");
  assert.deepEqual(c.openRecord(keys, put.value), { number: "4242424242424242", cvc: "123" });
  assert.equal(outside(world, device).indexOf("4242424242424242"), -1);
  // A saved card: the fields change without the number, and the record stays.
  card = await open(device, "open_card", {
    name: "card-1", brand: "visa", last4: "4242", cardholder: "A B", exp_month: 12, exp_year: 2029, postal: "12345", has_value: true,
  });
  assert.deepEqual(device.screen.values, {
    existing: true, brand: "visa", last4: "4242", cardholder: "A B", postal: "12345", expiry: "1229", has_value: true,
    character_name: "", character_name_subject: "",
  });
  await arm(device);
  await act(device, "save", { cardholder: "A C", number: "", expiry: "01/2031", cvc: "", postal: "54321" });
  assert.deepEqual(await card.ended, { name: "card-1" });
  const changed = world.sent("/api/secure/v4/vault/card", "PUT")[1].body;
  assert.deepEqual(changed, { name: "card-1", cardholder: "A C", exp_month: 1, exp_year: 2031, postal: "54321", request_id: "" });
  assert.deepEqual(c.openRecord(keys, account.cards.get("card-1").value), { number: "4242424242424242", cvc: "123" });
  card = await open(device, "open_card", { name: "card-1" });
  await arm(device);
  await act(device, "delete");
  assert.deepEqual(await card.ended, { name: "card-1", deleted: true });
  assert.equal(account.cards.has("card-1"), false);
  assert.equal(await openFails(device, "open_card", { name: "Card 1" }), "invalid_input");
  assert.equal(await openFails(device, "open_card", { name: "", request_id: "q".repeat(256) }), "invalid_input");
});

// ---- vault_secret ----

test("a value entered for an item is bound to the places its screen showed", async () => {
  const world = new World();
  const { device, keys, account } = await keyed(world);
  account.secrets.set("API_KEY", secret("API_KEY", { label: "Key" }));
  const item = await open(device, "open_secret", { name: "API_KEY", character_name: "Pickle" });
  const screen = device.screen;
  assert.deepEqual(screen.values, {
    name: "API_KEY", label: "Key", state: "empty", one_time: false, use: "request", page: false, call: false,
    sites: ["api.example.com"], site_items: [{ site: "api.example.com", kind: "host", text: "api.example.com" }],
    any_site: false, places: [{ slot: "header:authorization", kind: "header", name: "authorization" }], source: "",
    openable: false, revealed: null, character_name: "Pickle", character_name_subject: "",
  });
  await arm(device);
  // A value for requests that no node would send, an empty value and a value that is too long.
  assert.equal(await failureOf(act(device, "save", { value: "short" })), "invalid_input");
  assert.equal(await failureOf(act(device, "save", { value: " \t1234567\u00a0\ufeff\n" })), "invalid_input");
  assert.equal(await failureOf(act(device, "save", { value: "" })), "invalid_input");
  assert.equal(await failureOf(act(device, "save", { value: "x".repeat(12001) })), "too_large");
  assert.equal(await failureOf(act(device, "show")), "record_invalid");
  assert.equal(await failureOf(act(device, "add_site", { host: "b.example.com" })), "invalid_state");
  assert.equal(world.sent("/api/secure/v4/vault/secret/API_KEY", "PUT").length, 0);
  // The character agent defined the item anew for another host while the screen was open.
  account.secrets.get("API_KEY").sites = ["other.example.com"];
  assert.equal(await failureOf(act(device, "save", { value: "sk-secret-value" })), "binding_changed");
  assert.notEqual(device.screen, null);
  assert.deepEqual(screen.values.sites, ["other.example.com"]);
  assert.equal(account.secrets.get("API_KEY").record, null);
  await act(device, "save", { value: "sk-secret-value" });
  assert.deepEqual(await item.ended, { name: "API_KEY", state: "ready", deleted: false });
  const put = world.sent("/api/secure/v4/vault/secret/API_KEY", "PUT").pop().body;
  assert.deepEqual(Object.keys(put).sort(), ["record", "sites", "slots"]);
  assert.deepEqual(put.sites, ["other.example.com"]);
  const plain = c.openRecord(keys, put.record);
  assert.deepEqual([plain.value, plain.name, plain.sites, plain.slots, plain.source],
    ["sk-secret-value", "API_KEY", ["other.example.com"], ["header:authorization"], "device"]);
  assert.match(plain.pad, /^\.+$/);
  assert.ok(PAD_STEPS.indexOf(Buffer.byteLength(JSON.stringify(plain))) >= 0);
  assert.equal(put.record.kind, "vault_secret");
  assert.equal(outside(world, device).indexOf("sk-secret-value"), -1);
  // A value for an input of a web page has no shortest length.
  account.secrets.set("SHOP_PIN", secret("SHOP_PIN", { sites: ["shop.example"], slots: ["field"] }));
  const pin = await open(device, "open_secret", { name: "SHOP_PIN" });
  assert.equal(device.screen.values.use, "page");
  await arm(device);
  await act(device, "save", { value: "1" });
  assert.equal((await pin.ended).state, "ready");
  assert.equal(Buffer.byteLength(JSON.stringify(c.openRecord(keys, account.secrets.get("SHOP_PIN").record))), 256);
});

test("an item whose places are no places of a value opens no screen", async () => {
  const world = new World();
  const { device, account } = await keyed(world);
  account.secrets.set("EVERY_REQUEST", secret("EVERY_REQUEST", { sites: "any", slots: ["header:authorization"] }));
  account.secrets.set("BOTH", secret("BOTH", { slots: ["field", "header:authorization"] }));
  assert.equal(await openFails(device, "open_secret", { name: "EVERY_REQUEST" }), "invalid_state");
  assert.equal(await openFails(device, "open_secret", { name: "BOTH" }), "invalid_state");
  assert.equal(await openFails(device, "open_secret", { name: "lower" }), "invalid_input");
  assert.equal(device.screens.length, 0);
  // An item the backend does not have is shown as absent.
  const gone = await open(device, "open_secret", { name: "GONE" });
  assert.equal(device.screen.values.state, "absent");
  assert.equal(device.screen.values.label, "GONE");
  await arm(device);
  assert.equal(await failureOf(act(device, "save", { value: "some-value-1" })), "invalid_state");
  await act(device, "back");
  assert.deepEqual(await gone.ended, { name: "GONE", state: "absent", deleted: false });
});

test("a value of every place is stored, narrowed to a place and set to every place again", async () => {
  const world = new World();
  const { device, keys, account } = await keyed(world);
  account.secrets.set("EVERYWHERE", secret("EVERYWHERE", { sites: "any", slots: ["field", "keypad"] }));
  const item = await open(device, "open_secret", { name: "EVERYWHERE" });
  assert.deepEqual([device.screen.values.use, device.screen.values.any_site, device.screen.values.sites], ["page", true, []]);
  await arm(device);
  await act(device, "save", { value: "482913" });
  assert.deepEqual(await item.ended, { name: "EVERYWHERE", state: "ready", deleted: false });
  const stored = c.openRecord(keys, account.secrets.get("EVERYWHERE").record);
  assert.deepEqual([stored.value, stored.sites, stored.slots, stored.source], ["482913", "any", ["field", "keypad"], "device"]);
  // The stored value on its screen: a place makes it a value of that place alone, with the slot
  // of that place, and use_anywhere makes it a value of every place again.
  await open(device, "open_secret", { name: "EVERYWHERE" });
  const screen = device.screen;
  assert.deepEqual([screen.values.any_site, screen.values.page, screen.values.call], [true, true, true]);
  await arm(device);
  assert.equal(await failureOf(act(device, "remove_site", { host: "shop.example" })), "invalid_state");
  await act(device, "add_site", { host: "shop.example" });
  assert.deepEqual([screen.values.any_site, screen.values.sites, screen.values.page, screen.values.call], [false, ["shop.example"], true, false]);
  let bound = world.sent("/api/secure/v4/vault/secret/EVERYWHERE/binding", "POST").pop().body;
  assert.deepEqual([bound.sites, bound.slots], [["shop.example"], ["field"]]);
  assert.deepEqual(c.openRecord(keys, bound.record).sites, ["shop.example"]);
  await act(device, "add_site", { host: "tel:+8215881234" });
  assert.deepEqual([screen.values.sites, screen.values.page, screen.values.call], [["shop.example", "tel:+8215881234"], true, true]);
  await act(device, "use_anywhere");
  assert.deepEqual([screen.values.any_site, screen.values.sites, screen.values.page, screen.values.call], [true, [], true, true]);
  bound = world.sent("/api/secure/v4/vault/secret/EVERYWHERE/binding", "POST").pop().body;
  assert.deepEqual([bound.sites, bound.slots], ["any", ["field", "keypad"]]);
  const again = c.openRecord(keys, bound.record);
  assert.deepEqual([again.value, again.sites, again.slots, again.source], ["482913", "any", ["field", "keypad"], "device"]);
  assert.equal(outside(world, device).indexOf("482913"), -1);
  device.closeScreen("dismissed");
  // A value that is put into requests goes to the hosts it names, and to no other place.
  account.secrets.set("API_KEY", secret("API_KEY", {
    record: c.sealRecord(keys, "user-1", "vault_secret", { value: "key-12345678", name: "API_KEY", sites: ["api.example.com"], slots: ["header:authorization"], source: "device" }),
  }));
  await open(device, "open_secret", { name: "API_KEY" });
  await arm(device);
  assert.equal(await failureOf(act(device, "use_anywhere")), "invalid_input");
  assert.equal(await failureOf(act(device, "add_site", { host: "tel:+8215881234" })), "invalid_input");
});

test("a saved value is shown and its hosts are changed on its screen", async () => {
  const world = new World();
  const { device, keys, account } = await keyed(world);
  const record = c.sealRecord(keys, "user-1", "vault_secret", {
    value: "value-of-node", name: "FROM_NODE", sites: ["a.example.com"], slots: ["header:x-api-key", "query:key"], source: "operator",
  });
  // The copy of the backend names another host: the screen shows the places bound to the value.
  account.secrets.set("FROM_NODE", secret("FROM_NODE", { sites: ["wrong.example.com"], slots: ["field"], record: record, source: "operator" }));
  const item = await open(device, "open_secret", { name: "FROM_NODE" });
  const screen = device.screen;
  assert.equal(screen.values.state, "ready");
  assert.equal(screen.values.openable, true);
  assert.equal(screen.values.source, "operator");
  assert.equal(screen.values.use, "request");
  assert.deepEqual(screen.values.sites, ["a.example.com"]);
  assert.deepEqual(screen.values.places, [
    { slot: "header:x-api-key", kind: "header", name: "x-api-key" }, { slot: "query:key", kind: "query", name: "key" },
  ]);
  device.ownerAuth = false;
  assert.equal(await failureOf(act(device, "show")), "auth_failed");
  assert.equal(screen.updates.length, 0);
  device.ownerAuth = true;
  await act(device, "show");
  assert.equal(screen.values.revealed, "value-of-node");
  await world.clock.advance(60000);
  assert.equal(screen.values.revealed, null);
  // The hosts: a host is not mended, and the record that goes out keeps everything else.
  assert.equal(await failureOf(act(device, "add_site", { host: "B.example.com" })), "invalid_input");
  assert.equal(await failureOf(act(device, "add_site", { host: "a.example.com" })), "invalid_input");
  assert.equal(await failureOf(act(device, "remove_site", { host: "a.example.com" })), "invalid_input");
  await act(device, "add_site", { host: "b.example.com" });
  assert.deepEqual(screen.values.sites, ["a.example.com", "b.example.com"]);
  const bound = world.sent("/api/secure/v4/vault/secret/FROM_NODE/binding", "POST")[0].body;
  assert.deepEqual(bound.sites, ["a.example.com", "b.example.com"]);
  assert.deepEqual(bound.slots, ["header:x-api-key", "query:key"]);
  assert.notEqual(bound.record.id, record.id);
  assert.notEqual(bound.record.nonce, record.nonce);
  const plain = c.openRecord(keys, bound.record);
  assert.deepEqual([plain.value, plain.name, plain.slots, plain.source, plain.sites],
    ["value-of-node", "FROM_NODE", ["header:x-api-key", "query:key"], "operator", ["a.example.com", "b.example.com"]]);
  await act(device, "remove_site", { host: "a.example.com" });
  assert.deepEqual(screen.values.sites, ["b.example.com"]);
  assert.deepEqual(c.openRecord(keys, account.secrets.get("FROM_NODE").record).sites, ["b.example.com"]);
  assert.equal(outside(world, device).indexOf("value-of-node"), -1);
  // The item is deleted; an item another device deleted already counts as deleted.
  account.secrets.delete("FROM_NODE");
  await act(device, "delete");
  assert.deepEqual(await item.ended, { name: "FROM_NODE", state: "absent", deleted: true });
  // A record of a key this device does not hold.
  account.secrets.set("OTHER_KEY", secret("OTHER_KEY", {
    record: c.sealRecord(c.deriveKeys(crypto.randomBytes(32)), "user-1", "vault_secret", {
      value: "v", name: "OTHER_KEY", sites: ["a.example.com"], slots: ["field"], source: "device",
    }),
  }));
  const other = await open(device, "open_secret", { name: "OTHER_KEY" });
  assert.deepEqual([device.screen.values.state, device.screen.values.openable, device.screen.values.source], ["ready", false, ""]);
  assert.deepEqual([device.screen.values.sites, device.screen.values.places], [[], []]);
  await arm(device);
  assert.equal(await failureOf(act(device, "show")), "record_invalid");
  assert.equal(await failureOf(act(device, "add_site", { host: "b.example.com" })), "invalid_state");
  device.closeScreen("dismissed");
  assert.deepEqual(await other.ended, { name: "OTHER_KEY", state: "ready", deleted: false });
  // A value bound to eight hosts takes no ninth.
  const hosts = [1, 2, 3, 4, 5, 6, 7, 8].map((n) => "h" + n + ".example.com");
  account.secrets.set("FULL", secret("FULL", {
    record: c.sealRecord(keys, "user-1", "vault_secret", { value: "v", name: "FULL", sites: hosts, slots: ["field"], source: "device" }),
  }));
  await open(device, "open_secret", { name: "FULL" });
  await arm(device);
  assert.equal(await failureOf(act(device, "add_site", { host: "h9.example.com" })), "invalid_input");
});

test("a value for the keypad of a call is deposited with the phone number its screen showed", async () => {
  const world = new World();
  const { device, account } = await keyed(world);
  account.secrets.set("RESIDENT_NUMBER", secret("RESIDENT_NUMBER", { sites: ["tel:+8215881234"], slots: ["keypad"], one_time: true }));
  const item = await open(device, "open_secret", { name: "RESIDENT_NUMBER" });
  const screen = device.screen;
  assert.deepEqual(
    [screen.values.use, screen.values.page, screen.values.call, screen.values.any_site, screen.values.sites, screen.values.site_items],
    ["call", false, true, false, ["tel:+8215881234"], [{ site: "tel:+8215881234", kind: "phone", text: "+8215881234" }]]);
  await arm(device);
  await act(device, "save", { value: "9001011234567" });
  assert.deepEqual(await item.ended, { name: "RESIDENT_NUMBER", state: "ready", deleted: false });
  const deposits = world.received("deposit");
  assert.equal(deposits.length, 3);
  const id = deposits[0].command.one_time.id;
  assert.deepEqual(deposits[0].command.one_time,
    { id: id, name: "RESIDENT_NUMBER", sites: ["tel:+8215881234"], slots: ["keypad"], value: "9001011234567" });
  // A value of both slots shows a place of each kind, and places that do not fit the slots open no screen.
  account.secrets.set("BOTH", secret("BOTH", { sites: ["shop.example", "tel:+8215881234"], slots: ["field", "keypad"], one_time: true }));
  await open(device, "open_secret", { name: "BOTH" });
  assert.deepEqual([device.screen.values.use, device.screen.values.page, device.screen.values.call, device.screen.values.site_items], ["page", true, true, [
    { site: "shop.example", kind: "host", text: "shop.example" }, { site: "tel:+8215881234", kind: "phone", text: "+8215881234" },
  ]]);
});

test("a one-time value is deposited with the nodes and kept nowhere on the device", async () => {
  const world = new World();
  const { device, keys, account } = await keyed(world);
  account.secrets.set("ONE_TIME", secret("ONE_TIME", { sites: "any", slots: ["field"], one_time: true }));
  const item = await open(device, "open_secret", { name: "ONE_TIME" });
  const screen = device.screen;
  assert.deepEqual([screen.values.state, screen.values.one_time, screen.values.use, screen.values.any_site, screen.values.sites],
    ["empty", true, "page", true, []]);
  await arm(device);
  assert.equal(await failureOf(act(device, "save", { value: "line\nbreak" })), "invalid_input");
  assert.equal(await failureOf(act(device, "save", { value: "x".repeat(1025) })), "too_large");
  assert.equal(world.received("deposit").length, 0);
  await act(device, "save", { value: "123456" });
  assert.deepEqual(await item.ended, { name: "ONE_TIME", state: "ready", deleted: false });
  const deposits = world.received("deposit");
  assert.equal(deposits.length, 3);
  const id = deposits[0].command.one_time.id;
  assert.deepEqual(deposits[0].command.one_time, { id: id, name: "ONE_TIME", sites: "any", slots: ["field"], value: "123456" });
  assert.ok(deposits.every((entry) => entry.command.user_key === undefined && entry.command.one_time.id === id));
  assert.deepEqual(world.sent("/api/secure/v4/vault/secret/ONE_TIME", "PUT")[0].body, { one_time_id: id, sites: "any", slots: ["field"] });
  assert.equal(world.nodes.filter((node) => node.delegations.get(keys.keyId).oneTimes.size === 1).length, 3);
  // Neither the value nor its id is kept or published, and the value is in no request as it is.
  const kept = JSON.stringify([device.state, Array.from(device.store.values()), device.logs]);
  assert.equal(kept.indexOf("123456"), -1);
  assert.equal(kept.indexOf(id), -1);
  assert.equal(JSON.stringify(world.requests).indexOf("123456"), -1);
  // A value that was deposited is shown nowhere and takes no other value.
  await open(device, "open_secret", { name: "ONE_TIME" });
  assert.deepEqual([device.screen.values.state, device.screen.values.openable, device.screen.values.sites, device.screen.values.places],
    ["ready", false, [], []]);
  await arm(device);
  assert.equal(await failureOf(act(device, "show")), "record_invalid");
  assert.equal(await failureOf(act(device, "save", { value: "654321" })), "invalid_state");
  await act(device, "close");
  // A one-time value for requests has the shortest length of a value for requests.
  account.secrets.set("ONE_TOKEN", secret("ONE_TOKEN", { one_time: true }));
  await open(device, "open_secret", { name: "ONE_TOKEN" });
  assert.equal(device.screen.values.use, "request");
  await arm(device);
  assert.equal(await failureOf(act(device, "save", { value: "1234567" })), "invalid_input");
  assert.equal(world.received("deposit").length, 3);
});

test("a deposit to nodes without a delegation sends the renew command once and deposits again", async () => {
  const world = new World();
  const { device, keys, account } = await keyed(world);
  account.secrets.set("ONE_TIME", secret("ONE_TIME", { sites: ["shop.example"], slots: ["field"], one_time: true }));
  const renewed = world.received("renew").length;
  for (const node of world.nodes) node.delegations.delete(keys.keyId);
  const item = await open(device, "open_secret", { name: "ONE_TIME" });
  await arm(device);
  await act(device, "save", { value: "123456" });
  assert.equal((await item.ended).state, "ready");
  assert.equal(world.received("renew").length, renewed + 3);
  assert.equal(world.received("deposit").length, 6);
  // The places of the item changed while the value was entered: the value is not registered, and
  // the screen shows the item as it is now.
  account.oneTimes.delete("ONE_TIME");
  const again = await open(device, "open_secret", { name: "ONE_TIME" });
  await arm(device);
  account.secrets.get("ONE_TIME").sites = ["other.example"];
  assert.equal(await failureOf(act(device, "save", { value: "123456" })), "binding_changed");
  assert.deepEqual(device.screen.values.sites, ["other.example"]);
  assert.equal(account.oneTimes.has("ONE_TIME"), false);
  device.closeScreen("dismissed");
  assert.deepEqual(await again.ended, { name: "ONE_TIME", state: "empty", deleted: false });
});

test("a delegation that is off is told before the screen of a one-time value opens", async () => {
  const world = new World();
  const { device, account } = await keyed(world, "off");
  account.secrets.set("ONE_TIME", secret("ONE_TIME", { sites: "any", slots: ["field"], one_time: true }));
  account.secrets.set("STORED", secret("STORED"));
  assert.equal(await openFails(device, "open_secret", { name: "ONE_TIME" }), "delegation_off");
  assert.equal(device.screens.length, 0);
  assert.equal(world.commands.length, 0);
  // A value that is stored needs no delegation: the device encrypts it, and no node takes part.
  const stored = await open(device, "open_secret", { name: "STORED" });
  await arm(device);
  await act(device, "save", { value: "sk-secret-value" });
  assert.equal((await stored.ended).state, "ready");
  assert.equal(world.commands.length, 0);
});

// ---- vault_secret_add ----

test("a named secret is made on its screen for every place, or for the place the user set there", async () => {
  const world = new World();
  const { device, keys, account } = await keyed(world);
  const added = await open(device, "open_secret_add", { character_name: "Pickle", character_name_subject: "피클이" });
  assert.deepEqual(device.screen.values, { character_name: "Pickle", character_name_subject: "피클이" });
  await arm(device);
  const entered = { label: " Shop key ", host: "", value: "482913" };
  for (const wrong of [{ host: "not a host" }, { host: "Shop.example" }, { label: "  " }, { label: "x".repeat(81) }, { value: "" }]) {
    assert.equal(await failureOf(act(device, "save", Object.assign({}, entered, wrong))), "invalid_input");
  }
  assert.equal(await failureOf(act(device, "save", Object.assign({}, entered, { value: "x".repeat(12001) }))), "too_large");
  assert.equal(world.sent("/api/secure/v4/vault/secret", "POST").length, 0);
  // An item whose value could not be stored is removed again, and a limit of the account is told.
  world.fault({ method: "PUT", path: "/api/secure/v4/vault/secret/" }, { status: 503, detail: "unavailable" }, 1);
  assert.equal(await failureOf(act(device, "save", entered)), "unavailable");
  assert.equal(account.secrets.size, 0);
  world.fault({ method: "POST", path: "/api/secure/v4/vault/secret" }, { status: 409, detail: "limit_items" }, 1);
  assert.equal(await failureOf(act(device, "save", entered)), "limit_items");
  assert.notEqual(device.screen, null);
  await act(device, "save", entered);
  assert.deepEqual(await added.ended, { name: "SHOP_KEY", state: "ready" });
  // Without a place the value is used at every place: typed into pages and pressed on keypads.
  const made = world.sent("/api/secure/v4/vault/secret", "POST").pop().body;
  assert.deepEqual(made, { label: "Shop key", sites: "any", slots: ["field", "keypad"] });
  const item = account.secrets.get("SHOP_KEY");
  assert.equal(item.source, "device");
  const plain = c.openRecord(keys, item.record);
  assert.deepEqual([plain.value, plain.name, plain.sites, plain.slots, plain.source],
    ["482913", "SHOP_KEY", "any", ["field", "keypad"], "device"]);
  assert.equal(outside(world, device).indexOf("482913"), -1);
  // With a place the value is used at that place alone: a host for pages, a phone number for the
  // keypad of a call.
  for (const [host, slot] of [["shop.example", "field"], ["tel:+8215881234", "keypad"]]) {
    const next = await open(device, "open_secret_add", {});
    await arm(device);
    await act(device, "save", { label: "Item " + slot, host: host, value: "1" });
    const name = (await next.ended).name;
    const opened = c.openRecord(keys, account.secrets.get(name).record);
    assert.deepEqual([opened.sites, opened.slots], [[host], [slot]]);
  }
  // Closing without saving makes nothing.
  const size = account.secrets.size;
  const left = await open(device, "open_secret_add", {});
  await act(device, "close");
  assert.equal(await failureOf(left.ended), "cancelled");
  assert.equal(account.secrets.size, size);
});
