// The protected screens of the vault: where a value the user enters goes, when a saved value is
// shown, which places a value is bound to, and the one-time values.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";

import * as c from "./crypto.mjs";
import {
  DAY_MS, Device, World, act, actOn, arm, bareScreens, buildSource, failureOf, open, openFails, register,
} from "./harness.mjs";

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
  return Object.assign({ name: name, label: "", sites: ["shop.example"], record: null, one_time: false, source: "" }, more || {});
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

// ---- login_card_panel ----

test("a login panel saves at its place, ends its procedure and stays until the app takes it away", async () => {
  const world = new World();
  const { device, keys, account } = await keyed(world);
  device.drawsPanels = true;
  const given = {
    name: "shop.example", username: "me\n", anchor: "login-7", focus: "password", reveal: "false",
    asks_password: "true", elevated: "true", method: "naver", character_name: "Pickle",
  };
  const login = await open(device, "open_login", given);
  // The panel stands at its place, and no screen took the display.
  assert.equal(device.screen, null);
  const panel = device.panels.get("login-7");
  assert.equal(panel.screen, "login_card_panel");
  assert.deepEqual(panel.values, {
    username: "me", focus: "password", reveal: false, asks_password: true, elevated: true, method: "naver", saved: false,
  });
  assert.deepEqual(Object.keys(panel.actions), ["save"]);
  // The press that opened the panel began on an ordinary screen: it confirms nothing.
  assert.equal(await failureOf(actOn(device, "login-7", "save", { username: "me", password: "pw one-1" })), "too_early");
  await arm(device);
  assert.equal(await failureOf(actOn(device, "login-7", "save", { username: "me", password: "" })), "invalid_input");
  assert.equal(await failureOf(actOn(device, "login-7", "save", { username: " ", password: "pw one-1" })), "invalid_input");
  assert.equal(world.sent("/api/secure/v4/vault/login", "PUT").length, 0);
  // A screen over the whole display opens while the panel stands, and the panel is still there after it.
  const log = await open(device, "open_access_log", {});
  assert.notEqual(device.screen, null);
  await act(device, "close");
  await log.ended;
  assert.equal(device.panels.get("login-7"), panel);
  await actOn(device, "login-7", "save", { username: " me ", password: "pw one-1", totp: "JBSWY3DP" });
  assert.deepEqual(await login.ended, { name: "shop.example" });
  // The procedure ended, and the panel shows what was entered as saved.
  assert.equal(device.panels.get("login-7"), panel);
  assert.equal(panel.values.saved, true);
  assert.equal(panel.closed, undefined);
  const kept = account.logins.get("shop.example");
  assert.equal(kept.username, "me");
  assert.deepEqual(c.openRecord(keys, kept.password), { value: "pw one-1" });
  // The panel takes no seed of a code.
  assert.equal(world.sent("/api/secure/v4/vault/login", "PUT").pop().body.totp, undefined);
  // A saved panel takes no action.
  assert.equal(await failureOf(actOn(device, "login-7", "save", { username: "me", password: "again" })), "screen_closed");
  assert.equal(world.sent("/api/secure/v4/vault/login", "PUT").length, 1);
  assert.equal(outside(world, device).indexOf("pw one-1"), -1);
  // The app takes the panel away with its place.
  device.closePanel("login-7", "dismissed");
  await world.clock.advance(0);
  assert.equal(device.panels.size, 0);
  const again = await open(device, "open_login", given);
  assert.equal(device.panels.get("login-7").values.saved, false);
  device.closePanel("login-7", "dismissed");
  assert.equal(await failureOf(again.ended), "cancelled");
});

test("panels of several places stand together, and one place holds one panel", async () => {
  const world = new World();
  const { device, account } = await keyed(world);
  device.drawsPanels = true;
  const first = await open(device, "open_login", { name: "shop.example", username: "me", anchor: "login-1" });
  const second = await open(device, "open_login", {
    name: "other.example", anchor: "login-2", asks_password: "false", method: "Naver ${x}",
  });
  assert.equal(device.panels.size, 2);
  assert.equal(device.panels.get("login-2").values.asks_password, false);
  // A card that names no way of signing in, and one that names what is no name of a way.
  assert.equal(device.panels.get("login-1").values.method, "");
  assert.equal(device.panels.get("login-2").values.method, "");
  // A place whose panel did not save takes no other panel.
  assert.equal(await openFails(device, "open_login", { name: "shop.example", anchor: "login-1" }), "screen_busy");
  await arm(device);
  // A card of a site without a password saves the user name alone.
  await actOn(device, "login-2", "save", { username: "you", password: "not asked" });
  assert.deepEqual(await second.ended, { name: "other.example" });
  assert.deepEqual(world.sent("/api/secure/v4/vault/login", "PUT").pop().body, { name: "other.example", username: "you" });
  assert.equal(account.logins.get("other.example").username, "you");
  // An opening at the place of a saved panel takes that panel away first.
  const replaced = device.panels.get("login-2");
  const third = await open(device, "open_login", { name: "other.example", anchor: "login-2" });
  assert.equal(replaced.closed, "closed");
  assert.notEqual(device.panels.get("login-2"), replaced);
  assert.equal(device.panels.get("login-2").values.saved, false);
  // The end of the session takes every panel away.
  device.signedIn = false;
  await device.event("session", { signed_in: false });
  await world.clock.advance(0);
  assert.equal(device.panels.size, 0);
  assert.equal(await failureOf(first.ended), "cancelled");
  assert.equal(await failureOf(third.ended), "cancelled");
});

test("an ordinary screen takes the panel of a place away, and the procedure that opened it ends with cancelled", async () => {
  const world = new World();
  const { device } = await keyed(world);
  device.drawsPanels = true;
  const first = await open(device, "open_login", { name: "shop.example", username: "me", anchor: "login-1-kakao-0" });
  const second = await open(device, "open_login", { name: "other.example", anchor: "login-1" });
  // A place without a panel is passed over.
  assert.deepEqual(await world.clock.until(device.call("close_panel", { anchor: "login-9" })), {});
  assert.deepEqual(await world.clock.until(device.call("close_panel", {})), {});
  assert.equal(device.panels.size, 2);
  // The panel of the place goes, the one of the other place stays.
  const gone = device.panels.get("login-1-kakao-0");
  assert.deepEqual(await world.clock.until(device.call("close_panel", { anchor: "login-1-kakao-0" })), {});
  await world.clock.advance(0);
  assert.equal(gone.closed, "closed");
  assert.equal(await failureOf(first.ended), "cancelled");
  assert.deepEqual(Array.from(device.panels.keys()), ["login-1"]);
  // The place takes a panel again.
  const again = await open(device, "open_login", { name: "shop.example", anchor: "login-1-kakao-0" });
  assert.equal(device.panels.get("login-1-kakao-0").values.saved, false);
  // A panel that saved is taken away as well: its procedure ended with the result before.
  await arm(device);
  await actOn(device, "login-1", "save", { username: "you", password: "pw one-1" });
  assert.deepEqual(await second.ended, { name: "other.example" });
  const saved = device.panels.get("login-1");
  assert.deepEqual(await world.clock.until(device.call("close_panel", { anchor: "login-1" })), {});
  assert.equal(saved.closed, "closed");
  assert.deepEqual(Array.from(device.panels.keys()), ["login-1-kakao-0"]);
  device.closePanel("login-1-kakao-0", "dismissed");
  assert.equal(await failureOf(again.ended), "cancelled");
  // A build that draws no panels has none to take away.
  device.drawsPanels = false;
  assert.deepEqual(await world.clock.until(device.call("close_panel", { anchor: "login-1" })), {});
});

test("a panel opens without a request when the device holds the key it judged last, and saves with a judgement", async () => {
  const world = new World();
  const { device, keys, account } = await keyed(world);
  device.drawsPanels = true;
  const given = { name: "shop.example", username: "me", anchor: "login-7" };
  // The judgement of the start is older than its time to live: the opening still sends nothing.
  await world.clock.advance(5 * 60 * 1000);
  const before = world.sent("/api/secure/v4/account", "GET").length;
  const login = await open(device, "open_login", given);
  assert.notEqual(device.panels.get("login-7"), undefined);
  assert.equal(world.sent("/api/secure/v4/account", "GET").length, before);
  await arm(device);
  await actOn(device, "login-7", "save", { username: "me", password: "pw one-1" });
  assert.deepEqual(await login.ended, { name: "shop.example" });
  // The action that saved judged the key anew.
  assert.equal(world.sent("/api/secure/v4/account", "GET").length, before + 1);
  assert.deepEqual(c.openRecord(keys, account.logins.get("shop.example").password), { value: "pw one-1" });
  device.closePanel("login-7", "dismissed");
  // A runtime that starts anew knows the key it kept, and a device that never judged asks.
  device.load(SOURCE);
  const again = await open(device, "open_login", given);
  assert.notEqual(device.panels.get("login-7"), undefined);
  assert.equal(world.sent("/api/secure/v4/account", "GET").length, before + 1);
  device.closePanel("login-7", "dismissed");
  assert.equal(await failureOf(again.ended), "cancelled");
  const other = new Device(world, { userId: "user-2" });
  other.drawsPanels = true;
  other.load(SOURCE);
  assert.equal(await openFails(other, "open_login", given), "key_required");
  assert.equal(other.panels.size, 0);
});

test("a panel whose account has another key when it saves ends with key_required", async () => {
  const world = new World();
  const { device, account } = await keyed(world);
  device.drawsPanels = true;
  const login = await open(device, "open_login", { name: "shop.example", username: "me", anchor: "login-7" });
  await arm(device);
  // Another device registered a new key for the account while the panel stood.
  register(world, device.userId, c.deriveKeys(crypto.randomBytes(32)));
  await world.clock.advance(5 * 60 * 1000);
  assert.equal(await failureOf(actOn(device, "login-7", "save", { username: "me", password: "pw one-1" })), "key_required");
  assert.equal(await failureOf(login.ended), "key_required");
  assert.equal(device.panels.size, 0);
  assert.equal(account.logins.get("shop.example"), undefined);
});

test("an app build that draws no panels opens the screen of a place over the whole display", async () => {
  const world = new World();
  const { device } = await keyed(world);
  const login = await open(device, "open_login", { name: "shop.example", username: "me", anchor: "login-7" });
  assert.equal(device.panels.size, 0);
  assert.equal(device.screen.screen, "vault_login");
  await act(device, "close");
  assert.equal(await failureOf(login.ended), "cancelled");
});

// ---- secret_card_panel ----

test("a value panel binds the value to the places it showed, ends its procedure and stays until the app takes it away", async () => {
  const world = new World();
  const { device, keys, account } = await keyed(world);
  device.drawsPanels = true;
  account.secrets.set("SHOP_PIN", secret("SHOP_PIN", { label: "Pin" }));
  const given = {
    name: "SHOP_PIN", anchor: "secret-7", focus: "value", reveal: "false", sites: "shop.example,,,,,,,", once: "false",
    elevated: "true", character_name: "Pickle",
  };
  const item = await open(device, "open_secret", given);
  // The panel stands at its place, no screen took the display, and the item was not read.
  assert.equal(device.screen, null);
  const panel = device.panels.get("secret-7");
  assert.equal(panel.screen, "secret_card_panel");
  assert.deepEqual(panel.values, {
    one_time: false, focus: "value", reveal: false, elevated: true, saved: false,
    any_site: false, site_items: [{ site: "shop.example", kind: "host", text: "shop.example" }],
  });
  assert.deepEqual(Object.keys(panel.actions), ["save"]);
  assert.equal(world.sent("/api/secure/v4/vault/secret/SHOP_PIN", "GET").length, 0);
  // The press that opened the panel began on an ordinary screen: it confirms nothing.
  assert.equal(await failureOf(actOn(device, "secret-7", "save", { value: "sk-secret-value" })), "too_early");
  await arm(device);
  assert.equal(await failureOf(actOn(device, "secret-7", "save", { value: "" })), "invalid_input");
  assert.equal(world.sent("/api/secure/v4/vault/secret/SHOP_PIN", "PUT").length, 0);
  // The character agent defined the item anew for another host while the panel stood: the panel
  // shows that host, and the value is entered once more for it.
  account.secrets.get("SHOP_PIN").sites = ["other.example.com"];
  assert.equal(await failureOf(actOn(device, "secret-7", "save", { value: "sk-secret-value" })), "binding_changed");
  assert.deepEqual(panel.values.site_items, [{ site: "other.example.com", kind: "host", text: "other.example.com" }]);
  assert.equal(account.secrets.get("SHOP_PIN").record, null);
  // The panel shows another place than at the press: a confirmation waits anew.
  assert.equal(await failureOf(actOn(device, "secret-7", "save", { value: "sk-secret-value" })), "too_early");
  await arm(device);
  await actOn(device, "secret-7", "save", { value: "sk-secret-value" });
  assert.deepEqual(await item.ended, { name: "SHOP_PIN", state: "ready" });
  // The procedure ended, and the panel shows what was entered as saved.
  assert.equal(device.panels.get("secret-7"), panel);
  assert.equal(panel.values.saved, true);
  const put = world.sent("/api/secure/v4/vault/secret/SHOP_PIN", "PUT").pop().body;
  assert.deepEqual(Object.keys(put).sort(), ["record", "sites"]);
  assert.deepEqual(put.sites, ["other.example.com"]);
  const plain = c.openRecord(keys, put.record);
  assert.deepEqual([plain.value, plain.name, plain.sites, plain.source],
    ["sk-secret-value", "SHOP_PIN", ["other.example.com"], "device"]);
  assert.equal(outside(world, device).indexOf("sk-secret-value"), -1);
  assert.equal(await failureOf(actOn(device, "secret-7", "save", { value: "again" })), "screen_closed");
  device.closePanel("secret-7", "dismissed");
  // A card that names no places in the form of places opens no panel.
  assert.equal(await openFails(device, "open_secret", { name: "SHOP_PIN", anchor: "secret-7", sites: "Shop.example" }), "invalid_input");
  assert.equal(await openFails(device, "open_secret", { name: "SHOP_PIN", anchor: "secret-7" }), "invalid_input");
  assert.equal(device.panels.size, 0);
});

test("a value panel deposits a one-time value with the nodes, and a card of an item as it was ends with invalid_state", async () => {
  const world = new World();
  const { device, account } = await keyed(world);
  device.drawsPanels = true;
  account.secrets.set("ONE_TIME", secret("ONE_TIME", { sites: ["tel:+8215881234"], one_time: true }));
  // The card says that the value is stored, and the item is a one-time value: the panel shows the
  // item as it is before it takes the value.
  const item = await open(device, "open_secret", { name: "ONE_TIME", anchor: "secret-1", sites: "tel:+8215881234", once: "false" });
  const panel = device.panels.get("secret-1");
  assert.deepEqual([panel.values.one_time, panel.values.any_site, panel.values.focus], [false, false, "none"]);
  assert.deepEqual(panel.values.site_items, [{ site: "tel:+8215881234", kind: "phone", text: "+8215881234" }]);
  await arm(device);
  assert.equal(await failureOf(actOn(device, "secret-1", "save", { value: "123456" })), "binding_changed");
  assert.equal(panel.values.one_time, true);
  assert.equal(world.received("deposit").length, 0);
  assert.equal(await failureOf(actOn(device, "secret-1", "save", { value: "123456" })), "too_early");
  await arm(device);
  await actOn(device, "secret-1", "save", { value: "123456" });
  assert.deepEqual(await item.ended, { name: "ONE_TIME", state: "ready" });
  const deposits = world.received("deposit");
  assert.equal(deposits.length, 3);
  const id = deposits[0].command.one_time.id;
  assert.deepEqual(deposits[0].command.one_time, { id: id, name: "ONE_TIME", sites: ["tel:+8215881234"], value: "123456" });
  assert.deepEqual(world.sent("/api/secure/v4/vault/secret/ONE_TIME", "PUT")[0].body, { one_time_id: id, sites: ["tel:+8215881234"] });
  assert.equal(JSON.stringify([device.state, Array.from(device.store.values()), device.logs, world.requests]).indexOf("123456"), -1);
  device.closePanel("secret-1", "dismissed");
  // The item holds a value by now: a panel of the card as it was takes none, and its procedure ends.
  const stale = await open(device, "open_secret", { name: "ONE_TIME", anchor: "secret-1", sites: "tel:+8215881234", once: "true" });
  await arm(device);
  assert.equal(await failureOf(actOn(device, "secret-1", "save", { value: "654321" })), "invalid_state");
  assert.equal(await failureOf(stale.ended), "invalid_state");
  assert.equal(device.panels.size, 0);
  assert.equal(world.received("deposit").length, 3);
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
  account.secrets.set("SHOP_PIN", secret("SHOP_PIN", { label: "Pin" }));
  const item = await open(device, "open_secret", { name: "SHOP_PIN", character_name: "Pickle" });
  const screen = device.screen;
  assert.deepEqual(screen.values, {
    name: "SHOP_PIN", label: "Pin", state: "empty", one_time: false,
    sites: ["shop.example"], site_items: [{ site: "shop.example", kind: "host", text: "shop.example" }],
    any_site: false, source: "", openable: false, revealed: null, character_name: "Pickle", character_name_subject: "",
  });
  await arm(device);
  // An empty value and a value that is too long.
  assert.equal(await failureOf(act(device, "save", { value: "" })), "invalid_input");
  assert.equal(await failureOf(act(device, "save", { value: "x".repeat(12001) })), "too_large");
  assert.equal(await failureOf(act(device, "show")), "record_invalid");
  assert.equal(await failureOf(act(device, "add_site", { host: "b.example.com" })), "invalid_state");
  assert.equal(world.sent("/api/secure/v4/vault/secret/SHOP_PIN", "PUT").length, 0);
  // The character agent defined the item anew for another host while the screen was open.
  account.secrets.get("SHOP_PIN").sites = ["other.example.com"];
  assert.equal(await failureOf(act(device, "save", { value: "sk-secret-value" })), "binding_changed");
  assert.notEqual(device.screen, null);
  assert.deepEqual(screen.values.sites, ["other.example.com"]);
  assert.equal(account.secrets.get("SHOP_PIN").record, null);
  // The screen shows another place than at the press: a confirmation waits anew.
  assert.equal(await failureOf(act(device, "save", { value: "sk-secret-value" })), "too_early");
  await arm(device);
  await act(device, "save", { value: "sk-secret-value" });
  assert.deepEqual(await item.ended, { name: "SHOP_PIN", state: "ready", deleted: false });
  const put = world.sent("/api/secure/v4/vault/secret/SHOP_PIN", "PUT").pop().body;
  assert.deepEqual(Object.keys(put).sort(), ["record", "sites"]);
  assert.deepEqual(put.sites, ["other.example.com"]);
  const plain = c.openRecord(keys, put.record);
  assert.deepEqual(Object.keys(plain), ["value", "name", "sites", "source", "pad"]);
  assert.deepEqual([plain.value, plain.name, plain.sites, plain.source],
    ["sk-secret-value", "SHOP_PIN", ["other.example.com"], "device"]);
  assert.match(plain.pad, /^\.+$/);
  assert.ok(PAD_STEPS.indexOf(Buffer.byteLength(JSON.stringify(plain))) >= 0);
  assert.equal(put.record.kind, "vault_secret");
  assert.equal(outside(world, device).indexOf("sk-secret-value"), -1);
  // A value of one character is stored: no place asks for a shortest value.
  account.secrets.set("SHORT", secret("SHORT"));
  const short = await open(device, "open_secret", { name: "SHORT" });
  await arm(device);
  await act(device, "save", { value: "1" });
  assert.equal((await short.ended).state, "ready");
  assert.equal(Buffer.byteLength(JSON.stringify(c.openRecord(keys, account.secrets.get("SHORT").record))), 256);
});

test("an item whose places are no places of a value opens no screen", async () => {
  const world = new World();
  const { device, account } = await keyed(world);
  account.secrets.set("NO_PLACE", secret("NO_PLACE", { sites: [] }));
  account.secrets.set("NO_HOST", secret("NO_HOST", { sites: ["Shop.example"] }));
  assert.equal(await openFails(device, "open_secret", { name: "NO_PLACE" }), "invalid_state");
  assert.equal(await openFails(device, "open_secret", { name: "NO_HOST" }), "invalid_state");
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
  account.secrets.set("EVERYWHERE", secret("EVERYWHERE", { sites: "any" }));
  const item = await open(device, "open_secret", { name: "EVERYWHERE" });
  assert.deepEqual([device.screen.values.any_site, device.screen.values.sites, device.screen.values.site_items], [true, [], []]);
  await arm(device);
  await act(device, "save", { value: "482913" });
  assert.deepEqual(await item.ended, { name: "EVERYWHERE", state: "ready", deleted: false });
  const stored = c.openRecord(keys, account.secrets.get("EVERYWHERE").record);
  assert.deepEqual([stored.value, stored.sites, stored.source], ["482913", "any", "device"]);
  // The stored value on its screen: a place makes it a value of that place alone, and use_anywhere
  // makes it a value of every place again.
  await open(device, "open_secret", { name: "EVERYWHERE" });
  const screen = device.screen;
  assert.equal(screen.values.any_site, true);
  await arm(device);
  assert.equal(await failureOf(act(device, "remove_site", { host: "shop.example" })), "invalid_state");
  await act(device, "add_site", { host: "shop.example" });
  assert.deepEqual([screen.values.any_site, screen.values.sites], [false, ["shop.example"]]);
  let bound = world.sent("/api/secure/v4/vault/secret/EVERYWHERE/binding", "POST").pop().body;
  assert.deepEqual(Object.keys(bound).sort(), ["record", "sites"]);
  assert.deepEqual(bound.sites, ["shop.example"]);
  assert.deepEqual(c.openRecord(keys, bound.record).sites, ["shop.example"]);
  await act(device, "add_site", { host: "tel:+8215881234" });
  assert.deepEqual([screen.values.sites, screen.values.site_items.map((one) => one.kind)],
    [["shop.example", "tel:+8215881234"], ["host", "phone"]]);
  await act(device, "use_anywhere");
  assert.deepEqual([screen.values.any_site, screen.values.sites], [true, []]);
  bound = world.sent("/api/secure/v4/vault/secret/EVERYWHERE/binding", "POST").pop().body;
  assert.equal(bound.sites, "any");
  const again = c.openRecord(keys, bound.record);
  assert.deepEqual([again.value, again.sites, again.source], ["482913", "any", "device"]);
  assert.equal(outside(world, device).indexOf("482913"), -1);
  device.closeScreen("dismissed");
  // A record made before this grammar holds a member slots. The screen reads its places, and the
  // record it seals anew holds no such member.
  account.secrets.set("EARLIER", secret("EARLIER", {
    record: c.sealRecord(keys, "user-1", "vault_secret", {
      value: "key-12345678", name: "EARLIER", sites: ["api.example.com"], slots: ["header:authorization"], source: "device",
    }),
  }));
  await open(device, "open_secret", { name: "EARLIER" });
  assert.deepEqual([device.screen.values.openable, device.screen.values.sites], [true, ["api.example.com"]]);
  await arm(device);
  await act(device, "use_anywhere");
  const anew = c.openRecord(keys, world.sent("/api/secure/v4/vault/secret/EARLIER/binding", "POST").pop().body.record);
  assert.deepEqual(Object.keys(anew), ["value", "name", "sites", "source", "pad"]);
  assert.deepEqual([anew.value, anew.sites], ["key-12345678", "any"]);
});

test("a saved value is shown and its places are changed on its screen", async () => {
  const world = new World();
  const { device, keys, account } = await keyed(world);
  const record = c.sealRecord(keys, "user-1", "vault_secret", {
    value: "value-of-node", name: "FROM_NODE", sites: ["a.example.com"], source: "operator",
  });
  // The copy of the backend names another host: the screen shows the places bound to the value.
  account.secrets.set("FROM_NODE", secret("FROM_NODE", { sites: ["wrong.example.com"], record: record, source: "operator" }));
  const item = await open(device, "open_secret", { name: "FROM_NODE" });
  const screen = device.screen;
  assert.equal(screen.values.state, "ready");
  assert.equal(screen.values.openable, true);
  assert.equal(screen.values.source, "operator");
  assert.deepEqual(screen.values.sites, ["a.example.com"]);
  device.ownerAuth = false;
  assert.equal(await failureOf(act(device, "show")), "auth_failed");
  assert.equal(screen.updates.length, 0);
  device.ownerAuth = true;
  await act(device, "show");
  assert.equal(screen.values.revealed, "value-of-node");
  await world.clock.advance(60000);
  assert.equal(screen.values.revealed, null);
  // The places: a host is not mended, and the record that goes out keeps everything else.
  assert.equal(await failureOf(act(device, "add_site", { host: "B.example.com" })), "invalid_input");
  assert.equal(await failureOf(act(device, "add_site", { host: "a.example.com" })), "invalid_input");
  assert.equal(await failureOf(act(device, "remove_site", { host: "a.example.com" })), "invalid_input");
  await act(device, "add_site", { host: "b.example.com" });
  assert.deepEqual(screen.values.sites, ["a.example.com", "b.example.com"]);
  const bound = world.sent("/api/secure/v4/vault/secret/FROM_NODE/binding", "POST")[0].body;
  assert.deepEqual(bound.sites, ["a.example.com", "b.example.com"]);
  assert.notEqual(bound.record.id, record.id);
  assert.notEqual(bound.record.nonce, record.nonce);
  const plain = c.openRecord(keys, bound.record);
  assert.deepEqual([plain.value, plain.name, plain.source, plain.sites],
    ["value-of-node", "FROM_NODE", "operator", ["a.example.com", "b.example.com"]]);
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
      value: "v", name: "OTHER_KEY", sites: ["a.example.com"], source: "device",
    }),
  }));
  const other = await open(device, "open_secret", { name: "OTHER_KEY" });
  assert.deepEqual([device.screen.values.state, device.screen.values.openable, device.screen.values.source], ["ready", false, ""]);
  assert.deepEqual([device.screen.values.sites, device.screen.values.any_site], [[], false]);
  await arm(device);
  assert.equal(await failureOf(act(device, "show")), "record_invalid");
  assert.equal(await failureOf(act(device, "add_site", { host: "b.example.com" })), "invalid_state");
  device.closeScreen("dismissed");
  assert.deepEqual(await other.ended, { name: "OTHER_KEY", state: "ready", deleted: false });
  // A value bound to eight places takes no ninth.
  const hosts = [1, 2, 3, 4, 5, 6, 7, 8].map((n) => "h" + n + ".example.com");
  account.secrets.set("FULL", secret("FULL", {
    record: c.sealRecord(keys, "user-1", "vault_secret", { value: "v", name: "FULL", sites: hosts, source: "device" }),
  }));
  await open(device, "open_secret", { name: "FULL" });
  await arm(device);
  assert.equal(await failureOf(act(device, "add_site", { host: "h9.example.com" })), "invalid_input");
});

test("a value for the calls to a phone number is deposited with the number its screen showed", async () => {
  const world = new World();
  const { device, account } = await keyed(world);
  account.secrets.set("RESIDENT_NUMBER", secret("RESIDENT_NUMBER", { sites: ["tel:+8215881234"], one_time: true }));
  const item = await open(device, "open_secret", { name: "RESIDENT_NUMBER" });
  const screen = device.screen;
  assert.deepEqual(
    [screen.values.any_site, screen.values.sites, screen.values.site_items],
    [false, ["tel:+8215881234"], [{ site: "tel:+8215881234", kind: "phone", text: "+8215881234" }]]);
  await arm(device);
  await act(device, "save", { value: "9001011234567" });
  assert.deepEqual(await item.ended, { name: "RESIDENT_NUMBER", state: "ready", deleted: false });
  const deposits = world.received("deposit");
  assert.equal(deposits.length, 3);
  const id = deposits[0].command.one_time.id;
  assert.deepEqual(deposits[0].command.one_time,
    { id: id, name: "RESIDENT_NUMBER", sites: ["tel:+8215881234"], value: "9001011234567" });
  // A value of a site and of a number shows a place of each kind.
  account.secrets.set("BOTH", secret("BOTH", { sites: ["shop.example", "tel:+8215881234"], one_time: true }));
  await open(device, "open_secret", { name: "BOTH" });
  assert.deepEqual(device.screen.values.site_items, [
    { site: "shop.example", kind: "host", text: "shop.example" }, { site: "tel:+8215881234", kind: "phone", text: "+8215881234" },
  ]);
});

test("a one-time value is deposited with the nodes and kept nowhere on the device", async () => {
  const world = new World();
  const { device, keys, account } = await keyed(world);
  account.secrets.set("ONE_TIME", secret("ONE_TIME", { sites: "any", one_time: true }));
  const item = await open(device, "open_secret", { name: "ONE_TIME" });
  const screen = device.screen;
  assert.deepEqual([screen.values.state, screen.values.one_time, screen.values.any_site, screen.values.sites],
    ["empty", true, true, []]);
  await arm(device);
  assert.equal(await failureOf(act(device, "save", { value: "line\nbreak" })), "invalid_input");
  assert.equal(await failureOf(act(device, "save", { value: "x".repeat(1025) })), "too_large");
  assert.equal(world.received("deposit").length, 0);
  await act(device, "save", { value: "123456" });
  assert.deepEqual(await item.ended, { name: "ONE_TIME", state: "ready", deleted: false });
  const deposits = world.received("deposit");
  assert.equal(deposits.length, 3);
  const id = deposits[0].command.one_time.id;
  assert.deepEqual(deposits[0].command.one_time, { id: id, name: "ONE_TIME", sites: "any", value: "123456" });
  assert.ok(deposits.every((entry) => entry.command.user_key === undefined && entry.command.one_time.id === id));
  assert.deepEqual(world.sent("/api/secure/v4/vault/secret/ONE_TIME", "PUT")[0].body, { one_time_id: id, sites: "any" });
  assert.equal(world.nodes.filter((node) => node.delegations.get(keys.keyId).oneTimes.size === 1).length, 3);
  // Neither the value nor its id is kept or published, and the value is in no request as it is.
  const kept = JSON.stringify([device.state, Array.from(device.store.values()), device.logs]);
  assert.equal(kept.indexOf("123456"), -1);
  assert.equal(kept.indexOf(id), -1);
  assert.equal(JSON.stringify(world.requests).indexOf("123456"), -1);
  // A value that was deposited is shown nowhere and takes no other value.
  await open(device, "open_secret", { name: "ONE_TIME" });
  assert.deepEqual([device.screen.values.state, device.screen.values.openable, device.screen.values.sites, device.screen.values.any_site],
    ["ready", false, [], false]);
  await arm(device);
  assert.equal(await failureOf(act(device, "show")), "record_invalid");
  assert.equal(await failureOf(act(device, "save", { value: "654321" })), "invalid_state");
  await act(device, "close");
});

test("a deposit to nodes without a delegation sends the renew command once and deposits again", async () => {
  const world = new World();
  const { device, keys, account } = await keyed(world);
  account.secrets.set("ONE_TIME", secret("ONE_TIME", { one_time: true }));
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
  account.secrets.set("ONE_TIME", secret("ONE_TIME", { sites: "any", one_time: true }));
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
  const added = await open(device, "open_secret_add", { character_name: "Pickle\n" });
  // The screen names the character, as the ordinary screen that opened it declared it.
  assert.deepEqual(device.screen.values, { character_name: "Pickle" });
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
  // Without a place the value is used at every place.
  const made = world.sent("/api/secure/v4/vault/secret", "POST").pop().body;
  assert.deepEqual(made, { label: "Shop key", sites: "any" });
  const item = account.secrets.get("SHOP_KEY");
  assert.equal(item.source, "device");
  const plain = c.openRecord(keys, item.record);
  assert.deepEqual([plain.value, plain.name, plain.sites, plain.source], ["482913", "SHOP_KEY", "any", "device"]);
  assert.equal(outside(world, device).indexOf("482913"), -1);
  // With a place the value is used at that place alone: a host, or a phone number.
  for (const [label, host] of [["Item site", "shop.example"], ["Item phone", "tel:+8215881234"]]) {
    const next = await open(device, "open_secret_add", {});
    await arm(device);
    await act(device, "save", { label: label, host: host, value: "1" });
    const name = (await next.ended).name;
    assert.deepEqual(c.openRecord(keys, account.secrets.get(name).record).sites, [host]);
  }
  // Closing without saving makes nothing.
  const size = account.secrets.size;
  const left = await open(device, "open_secret_add", {});
  await act(device, "close");
  assert.equal(await failureOf(left.ended), "cancelled");
  assert.equal(account.secrets.size, size);
});
