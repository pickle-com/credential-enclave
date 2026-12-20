// The vault: the form of a named secret and of the places its value may be used, the records of
// the vault values, the deposit of a one-time value with the nodes, and the saving of a login and
// of a card. A vault value goes into the record this device seals and nowhere else: not into a
// published value, a result of a procedure, a log line, a kept value or the plaintext of a request.

const VAULT_PATH = "/api/secure/v4/vault";
const VAULT_KINDS = ["vault_password", "vault_totp", "vault_card", "vault_secret"];
const SECRET_NAME = /^[A-Z][A-Z0-9_]{0,63}$/;
// The names of the items of the logins and of the payment cards.
const VAULT_ITEM_NAME = /^[a-z0-9][a-z0-9.-]*$/;
// The lengths a plaintext of kind vault_secret is padded to: the length of a record tells one of
// seven steps and not the length of its value.
const VAULT_PADDED_BYTES = [256, 512, 1024, 2048, 4096, 8192, 12272];
const VAULT_VALUE_BYTES = 12000;
const ONE_TIME_VALUE_BYTES = 1024;
// How often the id of a one-time value the nodes took is registered at the backend before the
// deposit ends with the failure of the registration.
const ONE_TIME_REGISTER_TRIES = 3;
const VAULT_SITES_MAX = 8;

// ---- The form of a named secret ----

/** Whether host is a host: a DNS name in lower case of at most 253 bytes with two or more labels,
 *  each 1 to 63 characters of a to z, 0 to 9 and "-" that neither begins nor ends with "-", whose
 *  last label begins with a letter. A text with a scheme, a port, a path, a final dot, an upper
 *  case letter or a character outside ASCII is no host, and is not mended into one. */
function isSiteHost(host) {
  if (typeof host !== "string" || host.length > 253) return false;
  const labels = host.split(".");
  if (labels.length < 2) return false;
  for (const label of labels) {
    if (!/^[a-z0-9-]{1,63}$/.test(label) || label[0] === "-" || label[label.length - 1] === "-") return false;
  }
  return /^[a-z]/.test(labels[labels.length - 1]);
}

/** Whether text is a phone number as the places of a value and the origin of a call write it:
 *  "tel:+" and 7 to 15 digits, the first of them not 0 (the international form, without spaces and
 *  signs). No host has this form. */
function isSitePhone(text) {
  return typeof text === "string" && /^tel:\+[1-9][0-9]{6,14}$/.test(text);
}

/** Reads the places a value may be used at: the text "any" (every place: every web page, every
 *  phone call and every command of the user's shell), or 1 to VAULT_SITES_MAX places, none twice.
 *  A place is a host or a phone number. A value that names its places is typed into the pages of
 *  its hosts and of the hosts below them and pressed on the keypad of the calls to its numbers,
 *  and it is handed to no command. Returns "any", the places, or null for any other form. */
function readSites(sites) {
  if (sites === "any") return "any";
  if (!Array.isArray(sites) || sites.length < 1 || sites.length > VAULT_SITES_MAX) return null;
  const places = [];
  for (const place of sites) {
    if (!(isSiteHost(place) || isSitePhone(place)) || places.indexOf(place) >= 0) return null;
    places.push(place);
  }
  return places;
}

/** Whether two lists of places name the same members in whatever order; the text "any" equals
 *  itself alone. */
function sameMembers(one, other) {
  if (!Array.isArray(one) || !Array.isArray(other)) return one === "any" && other === "any";
  return one.every(function (item) { return other.indexOf(item) >= 0; }) &&
    other.every(function (item) { return one.indexOf(item) >= 0; });
}

/** The plaintext of a record of kind vault_secret: value, name, sites, source and pad, in this
 *  order. pad is a text of "." that brings the plaintext to the shortest step of
 *  VAULT_PADDED_BYTES it fits. sites is the places of the value: a list, or "any". A value that
 *  is empty or holds U+0000 is invalid_input; one beyond the limit of a value, and a plaintext
 *  beyond the longest step, is too_large. */
function secretPlaintext(value, name, sites, source) {
  if (typeof value !== "string" || value === "" || value.indexOf(String.fromCharCode(0)) >= 0) {
    throw fail("invalid_input", "value");
  }
  if (utf8(value).length > VAULT_VALUE_BYTES) throw fail("too_large", "value");
  const written = function (pad) {
    return jsonBytes({ value: value, name: name, sites: sites, source: source, pad: pad });
  };
  const bare = written("").length;
  let padded = -1;
  for (const step of VAULT_PADDED_BYTES) {
    if (padded < 0 && step >= bare) padded = step;
  }
  if (padded < 0) throw fail("too_large", "value");
  let pad = "";
  for (let i = bare; i < padded; i += 1) pad += ".";
  return written(pad);
}

// ---- The records ----

/** Makes the record of a vault value under the key the account uses. judged is the judgement of
 *  that key ({userId, key}); plaintext the bytes of the kind (secretPlaintext for vault_secret).
 *  id, when given, is the id of the record this one replaces. */
function sealVaultRecord(judged, kind, plaintext, id) {
  return sealRecord(judged.key, judged.userId, kind, "vault", plaintext, id);
}

/** Opens a record of the vault with a key and returns its plaintext object. The record is one of
 *  the key, of custody enclave, of provider vault and of a vault kind (of kind, when given). A
 *  plaintext of kind vault_secret has the form of a named secret: a value, a name, the places it
 *  may be used and where it came from (device or operator). Anything else is record_invalid. */
function openVaultRecord(key, record, kind) {
  const bytes = isObject(record) && record.provider === "vault" && VAULT_KINDS.indexOf(record.kind) >= 0 &&
    (kind === undefined || record.kind === kind) ? openRecord(key, record) : null;
  const decoded = bytes === null ? null : utf8Text(bytes);
  const plain = decoded === null ? undefined : parseJson(decoded);
  if (!isObject(plain)) throw fail("record_invalid", "vault");
  if (record.kind !== "vault_secret") return plain;
  const read = readSecretPlaintext(plain);
  if (read === null) throw fail("record_invalid", "vault_secret");
  return read;
}

/** Reads the plaintext object of a record of kind vault_secret: {value, name, sites, source}, or
 *  null when it has not the form of a named secret: a value that is a text, a name, the places
 *  the value may be used at (a list, or "any"), and where the value came from (device or
 *  operator). Members this program does not know are passed over: a record made before this
 *  grammar holds a member slots, which is not read. */
function readSecretPlaintext(plain) {
  if (!isObject(plain)) return null;
  const sites = readSites(plain.sites);
  if (typeof plain.value !== "string" || typeof plain.name !== "string" || !SECRET_NAME.test(plain.name) ||
      sites === null || (plain.source !== "device" && plain.source !== "operator")) {
    return null;
  }
  return { value: plain.value, name: plain.name, sites: sites, source: plain.source };
}

// ---- The one-time values ----

/** Reads a one-time value {id, name, sites, value} as a deposit command carries it: an id of 16
 *  bytes, a name, the places it may be used at (a list, or "any") and a value of 1 to
 *  ONE_TIME_VALUE_BYTES bytes without a control character. Returns the value with its places as
 *  they are written, or null. */
function readOneTime(oneTime) {
  if (!isObject(oneTime) || b64uOfLength(oneTime.id, 16) === null || typeof oneTime.name !== "string" ||
      !SECRET_NAME.test(oneTime.name)) {
    return null;
  }
  const sites = readSites(oneTime.sites);
  const value = oneTime.value;
  if (sites === null || typeof value !== "string" || value === "" || hasControl(value) ||
      utf8(value).length > ONE_TIME_VALUE_BYTES) {
    return null;
  }
  return { id: oneTime.id, name: oneTime.name, sites: sites, value: value };
}

/** Checks the value of a one-time value before anything is done with it: too_large beyond the
 *  limit of a one-time value, invalid_input for another text that is no such value. */
function checkOneTimeValue(value) {
  if (typeof value === "string" && utf8(value).length > ONE_TIME_VALUE_BYTES) throw fail("too_large", "one-time value");
  if (typeof value !== "string" || value === "" || hasControl(value)) throw fail("invalid_input", "one-time value");
}

/** The deposit command of a one-time value for one node. It carries no user key. */
function depositCommand(key, base, one) {
  const command = commandHead("deposit", base, key);
  command.one_time = { id: one.id, name: one.name, sites: one.sites, value: one.value };
  return command;
}

/** Deposits a one-time value with the nodes of the assignment of the account that verify, and
 *  registers its id on the item. oneTime is {name, sites, value}: the name and the places
 *  are what the screen showed the user. The value is sealed to the nodes as a command signed with
 *  the account signing key, and is taken by a node only while it holds a delegation of the key.
 *  When no node took it and one answered that it holds no delegation, the renew command goes out
 *  once and the deposit once more. operator is true on an app build whose screens are of the
 *  operator domain: the backend then notes that the value came through such a screen. A
 *  registration that got no answer, or an answer of a status of 500 or more, is sent again with
 *  the same id, ONE_TIME_REGISTER_TRIES times in all and within the time of the work. Neither the
 *  value nor its id is kept on the device. Returns the answer of the backend {name, state}. */
async function depositOneTime(judged, oneTime, turn, operator) {
  const key = judged.key;
  const id = native.randomBytes(16);
  const one = readOneTime({ id: id, name: oneTime.name, sites: oneTime.sites, value: oneTime.value });
  if (one === null) {
    const long = typeof oneTime.value === "string" && utf8(oneTime.value).length > ONE_TIME_VALUE_BYTES;
    throw fail(long ? "too_large" : "invalid_input", "one-time value");
  }
  await ensureOn(key, turn);
  const make = function (base) { return depositCommand(key, base, one); };
  const taken = function (sent) { return sent.replies.some(function (reply) { return reply.ok === true; }); };
  let sent = await sendCommands(key, make, turn);
  if (!taken(sent) && sent.replies.some(function (reply) { return reply.code === "delegation_absent"; })) {
    await sendRenew(key, turn);
    if (!knowsOn(keptDelegation(key.keyId))) throw fail("delegation_off");
    sent = await sendCommands(key, make, turn);
    if (!taken(sent)) throw fail("grant_required");
  }
  if (!taken(sent)) throw fail(sent.failure === null ? "unavailable" : sent.failure);
  const body = { one_time_id: id, sites: one.sites };
  if (operator === true) body.source = "operator";
  // The value is with the nodes now. A value whose id did not reach the backend could not be used,
  // and would hold one of the places of the account at the nodes until they erase it. The backend
  // takes the registration of one value twice, and has the nodes discard the value of a
  // registration it refuses: such a registration is not sent again.
  let failure = null;
  for (let attempt = 0; attempt < ONE_TIME_REGISTER_TRIES; attempt += 1) {
    if (attempt > 0) {
      // Not within the time that is left of the work.
      if (turn !== undefined && turn !== null && turn.remaining() <= 1000 * attempt) break;
      await sleepFor(1000 * attempt);
    }
    const registered = await settled(api("PUT", VAULT_PATH + "/secret/" + oneTime.name, body, null, null, turn));
    if (registered.ok) return registered.value;
    failure = registered.error;
    const code = failureCode(failure);
    const status = failure !== null && typeof failure === "object" ? failure.status : undefined;
    if (!(code === "transport" || code === "timeout" || (Number.isInteger(status) && status >= 500))) break;
  }
  throw failure;
}

// ---- The logins and the cards ----

/** A TOTP seed as the record holds it: base32 in upper case without white space. null for a text
 *  that is no such seed. */
function totpSeed(entered) {
  const seed = entered.replace(/\s/g, "").toUpperCase();
  return /^[A-Z2-7]+=*$/.test(seed) ? seed : null;
}

/** Saves a login: the password and the TOTP seed each become a record of the vault. An empty one
 *  is not sent, and the backend keeps the record it has. */
async function saveLogin(judged, fields, turn) {
  const username = fields.username.trim();
  const totp = fields.totp === "" ? "" : totpSeed(fields.totp);
  if (username === "" || typeof fields.name !== "string") throw fail("invalid_input", "login");
  if (totp === null) throw fail("invalid_input", "totp");
  const body = { name: fields.name, username: username };
  if (fields.password !== "") {
    body.password = sealVaultRecord(judged, "vault_password", jsonBytes({ value: fields.password }));
  }
  if (totp !== "") body.totp = sealVaultRecord(judged, "vault_totp", jsonBytes({ value: totp }));
  const saved = await api("PUT", VAULT_PATH + "/login", body, null, null, turn);
  return { name: typeof saved.name === "string" ? saved.name : fields.name };
}

/** The Luhn check of a card number. */
function luhnValid(digits) {
  let sum = 0;
  for (let i = 0; i < digits.length; i += 1) {
    let digit = digits.charCodeAt(digits.length - 1 - i) - 48;
    if (i % 2 === 1) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
  }
  return sum % 10 === 0;
}

function cardBrand(number) {
  const two = Number(number.slice(0, 2));
  const four = Number(number.slice(0, 4));
  if (number[0] === "4") return "visa";
  if ((two >= 51 && two <= 55) || (four >= 2221 && four <= 2720)) return "mastercard";
  if (two === 34 || two === 37) return "amex";
  return "card";
}

/** Saves a card: the number and the CVC become one record of the vault. When both are empty,
 *  neither the record nor the brand and the last four digits are sent, and the backend keeps what
 *  it has. fields: name, cardholder, number, expiry (MMYY or MMYYYY), cvc, postal, request_id. */
async function saveCard(judged, fields, turn) {
  const number = fields.number.replace(/[\s-]/g, "");
  const cvc = fields.cvc.trim();
  const expiry = fields.expiry.replace(/[^0-9]/g, "");
  if (number !== "" && (!/^[0-9]{12,19}$/.test(number) || !luhnValid(number))) throw fail("invalid_input", "number");
  if (cvc !== "" && !/^[0-9]{3,4}$/.test(cvc)) throw fail("invalid_input", "cvc");
  if ((number === "") !== (cvc === "")) throw fail("invalid_input", "number and cvc");
  if (expiry.length !== 4 && expiry.length !== 6) throw fail("invalid_input", "expiry");
  const month = Number(expiry.slice(0, 2));
  const year = expiry.length === 4 ? 2000 + Number(expiry.slice(2)) : Number(expiry.slice(2));
  if (month < 1 || month > 12 || year < 2000 || year > 2099) throw fail("invalid_input", "expiry");
  const body = { name: fields.name, cardholder: fields.cardholder };
  if (number !== "") {
    body.brand = cardBrand(number);
    body.last4 = number.slice(-4);
  }
  body.exp_month = month;
  body.exp_year = year;
  body.postal = fields.postal;
  if (number !== "") body.value = sealVaultRecord(judged, "vault_card", jsonBytes({ number: number, cvc: cvc }));
  body.request_id = fields.request_id;
  const saved = await api("PUT", VAULT_PATH + "/card", body, null, null, turn);
  return { name: typeof saved.name === "string" ? saved.name : fields.name };
}

// ---- The protected screens of the vault ----
//
// On an app build with protected screens a vault value the user enters comes to the program as an
// argument of an action of a protected screen only, and a saved value goes to such a screen as
// its value revealed only. No procedure of such a build takes a vault value or returns one.

/** Whether a text is the name of an item of a login or of a payment card. */
function isVaultItemName(name) {
  return typeof name === "string" && name.length <= 255 && VAULT_ITEM_NAME.test(name) && name.indexOf("..") < 0;
}

/** The place of an ordinary screen a procedure was asked to open its panel at: the argument anchor
 *  on an app build that draws panels, or null. Without one the procedure opens its screen over
 *  the whole display. */
function panelAnchor(args) {
  const anchor = textOf(args.anchor);
  return anchor !== "" && anchor.length <= 255 && hasPanels() ? anchor : null;
}

/** The way of signing in a login card names (kakao, naver, google, apple and the like), or "" for
 *  a card that names none. The panel picks the label of its user name field by it; a name the
 *  definition does not know shows the label of the other ways. */
function loginMethod(value) {
  const method = textOf(value);
  return /^[a-z0-9_]{1,32}$/.test(method) ? method : "";
}

/** open_login with a place: the panel of a login card, on which the user enters the user name and
 *  the password of a site where the card stands. It ends with {name} once it saved, and the panel
 *  stays at its place, shown as saved, until the app takes it away. asks_password false is a card
 *  of a site that takes no password: the panel shows the user name alone. The key of the account
 *  is judged when the panel saves. */
async function openLoginPanel(anchor, args, name, username) {
  const asksPassword = !(args.asks_password === false || args.asks_password === "false");
  let session = null;
  const actions = {
    save: { confirm: true, run: async function (given, actionTurn) {
      const entered = textOf(given.username).trim();
      const password = asksPassword ? textOf(given.password) : "";
      if (entered === "" || (asksPassword && password === "")) throw fail("invalid_input", "login");
      let judged = null;
      try {
        judged = await presentKey(actionTurn);
      } catch (error) {
        // The key of the account is not on this device any more: the procedure ends with that
        // failure, and the ordinary screen leads the user to the key.
        if (failureCode(error) === "key_required") cancelScreen(session, error);
        throw error;
      }
      const saved = await saveLogin(judged, { name: name, username: entered, password: password, totp: "" }, actionTurn);
      settleScreen(session, { name: saved.name }, { saved: true });
      return {};
    } },
  };
  session = await showPanel("login_card_panel", anchor, {
    username: username, focus: args.focus === "username" || args.focus === "password" ? args.focus : "none",
    reveal: givenFlag(args.reveal), asks_password: asksPassword, elevated: givenFlag(args.elevated),
    method: loginMethod(args.method), saved: false,
  }, actions);
  return session;
}

/** open_login: the screen on which the user enters the user name, the password and the TOTP seed
 *  of a site, and sees a password the vault made. It ends with {name} once it saved. */
async function openLoginProcedure(args, turn) {
  const anchor = panelAnchor(args);
  // A panel opens without a request to the backend when the device holds the key it judged last.
  const judged = anchor !== null && holdsJudgedKey() ? null : await presentKey(turn);
  const name = textOf(args.name);
  if (!isVaultItemName(name)) throw fail("invalid_input", "name");
  const username = declaredText(args.username, 320);
  if (anchor !== null) return openLoginPanel(anchor, args, name, username);
  let session = null;
  const actions = {
    save: { confirm: true, run: async function (given, actionTurn) {
      const entered = textOf(given.username).trim();
      const password = textOf(given.password);
      const totp = textOf(given.totp).replace(/\s/g, "");
      // Nothing changed: the screen closes, and nothing is saved.
      if (password === "" && totp === "" && entered === username.trim()) {
        cancelScreen(session);
        return {};
      }
      const saved = await saveLogin(judged, { name: name, username: entered, password: password, totp: totp }, actionTurn);
      endScreen(session, { name: saved.name });
      return {};
    } },
    show_password: { confirm: false, run: async function (given, actionTurn) {
      await ownerAuthentication(actionTurn);
      const listed = await api("GET", VAULT_PATH + "/login/" + name + "/passwords", null, null, null, actionTurn);
      const current = listed.current;
      if (!isObject(current) || !isObject(current.record)) throw fail("record_invalid", "vault_password");
      const plain = openVaultRecord(judged.key, current.record, "vault_password");
      if (typeof plain.value !== "string" || plain.value === "") throw fail("record_invalid", "vault_password");
      revealOn(session, plain.value);
      return {};
    } },
    hide: { confirm: false, run: async function () {
      hideOn(session);
      return {};
    } },
  };
  session = await showScreen("vault_login", {
    site: name, username: username, has_password: givenFlag(args.has_password), has_totp: givenFlag(args.has_totp),
    made_by_vault: givenFlag(args.made_by_vault), revealed: null,
    character_name: declaredName(args.character_name), character_name_subject: declaredName(args.character_name_subject),
  }, Object.assign(actions, closingActions(function () { cancelScreen(session); })));
  return session;
}

/** open_card: the screen on which the user enters a payment card or deletes a saved one. It ends
 *  with {name} once it saved, and with {name, deleted: true} once it deleted. */
async function openCardProcedure(args, turn) {
  const judged = await presentKey(turn);
  const name = textOf(args.name);
  const requestId = textOf(args.request_id);
  if ((name !== "" && !isVaultItemName(name)) || requestId.length > 255) throw fail("invalid_input", "card");
  const givenMonth = givenInteger(args.exp_month);
  const givenYear = givenInteger(args.exp_year);
  const month = givenMonth !== null && givenMonth >= 1 && givenMonth <= 12 ? givenMonth : 0;
  const year = givenYear !== null && givenYear >= 2000 && givenYear <= 2999 ? givenYear : 0;
  const two = function (value) { return (value < 10 ? "0" : "") + String(value); };
  let session = null;
  const actions = {
    save: { confirm: true, run: async function (given, actionTurn) {
      const number = textOf(given.number);
      // A new card has a number.
      if (name === "" && number.replace(/[\s-]/g, "") === "") throw fail("invalid_input", "number");
      const saved = await saveCard(judged, {
        name: name, cardholder: textOf(given.cardholder), number: number, expiry: textOf(given.expiry),
        cvc: textOf(given.cvc), postal: textOf(given.postal), request_id: requestId,
      }, actionTurn);
      endScreen(session, { name: saved.name });
      return {};
    } },
    delete: { confirm: true, run: async function (given, actionTurn) {
      if (name === "") throw fail("invalid_state", "no saved card");
      await api("DELETE", "/api/vault/payment_card/" + name, null, null, null, actionTurn);
      endScreen(session, { name: name, deleted: true });
      return {};
    } },
  };
  session = await showScreen("vault_card", {
    existing: name !== "",
    brand: ["visa", "mastercard", "amex", "card"].indexOf(args.brand) >= 0 ? args.brand : "",
    last4: typeof args.last4 === "string" && /^[0-9]{4}$/.test(args.last4) ? args.last4 : "",
    cardholder: declaredText(args.cardholder, 128), postal: declaredText(args.postal, 16),
    expiry: month === 0 || year === 0 ? "" : two(month) + two(year % 100), has_value: givenFlag(args.has_value),
    character_name: declaredName(args.character_name), character_name_subject: declaredName(args.character_name_subject),
  }, Object.assign(actions, closingActions(function () { cancelScreen(session); })));
  return session;
}

/** The places a value may be used at as a screen shows them: {sites, site_items, any_site}.
 *  any_site says that the value is used at every place. sites is the list of the places, empty
 *  for a value of every place and for a value whose places the device does not know. site_items
 *  [{site, kind, text}] names the same places with what a screen writes of each: kind is host or
 *  phone, and text the host, or the phone number without "tel:". */
function shownSites(sites) {
  const places = Array.isArray(sites) ? sites : [];
  return {
    sites: places, any_site: sites === "any",
    site_items: places.map(function (site) {
      return isSitePhone(site) ? { site: site, kind: "phone", text: site.slice(4) } : { site: site, kind: "host", text: site };
    }),
  };
}

/** Whether a failure is the answer of the backend that it has no such item. */
function isNotFound(error) {
  return error !== null && typeof error === "object" && error.status === 404;
}

/** Reads the item of a named secret for its screen: {state, one_time, label, sites, plain}. state
 *  is absent when the backend has no such item. sites is the places the screen shows, or null:
 *  those of the opened record for an item that holds a record (plain is its plaintext, and null
 *  when the record does not open with the key of this device), those the backend names for an
 *  item without a value (null when they have not the form of places), and none for a one-time
 *  value that is deposited: the nodes hold it, and the device keeps nothing of it. */
async function readSecretItem(judged, name, turn) {
  const answered = await settled(api("GET", VAULT_PATH + "/secret/" + name, null, null, null, turn));
  if (!answered.ok) {
    if (!isNotFound(answered.error)) throw answered.error;
    return { state: "absent", one_time: false, label: "", sites: null, plain: null };
  }
  const item = answered.value;
  const read = {
    state: item.state === "ready" ? "ready" : "empty", one_time: item.one_time === true,
    label: declaredText(item.label, 80), sites: null, plain: null,
  };
  if (read.state === "empty") {
    read.sites = readSites(item.sites);
  } else if (!read.one_time && isObject(item.record)) {
    try {
      const plain = openVaultRecord(judged.key, item.record, "vault_secret");
      if (plain.name === name) read.plain = plain;
    } catch (error) {
      read.plain = null;
    }
    if (read.plain !== null) read.sites = read.plain.sites;
  }
  return read;
}

/** The places a card of an ordinary screen showed, as that screen gives them in one text: "any",
 *  or the places separated by commas and white space. null for any other value. */
function cardSites(value) {
  if (typeof value !== "string") return null;
  const text = value.trim();
  return readSites(text === "any" ? "any" : text.split(/[\s,]+/).filter(function (part) { return part !== ""; }));
}

/** The places a value may be used at as the panel of a value card shows them: {site_items,
 *  any_site} of shownSites. */
function panelSites(sites) {
  const shown = shownSites(sites);
  return { site_items: shown.site_items, any_site: shown.any_site };
}

/** The places the user chose on a screen for a value that has none yet. restrict is the switch
 *  that keeps the value to the places the user names: off, the value is used at every place ("any").
 *  On, it is used at the places of the list (draft) and at the place typed into the field and not
 *  added yet (typed; "" for none; a place the list names already counts once). null when the
 *  switch is on and no place is named, and when the places have not the form of places. */
function chosenPlaces(restrict, draft, typed) {
  if (!restrict) return "any";
  return readSites(typed === "" || draft.indexOf(typed) >= 0 ? draft : draft.concat([typed]));
}

/** A list of places with one more (add_site of a screen whose places are not saved yet). The
 *  place is not mended: a text that is no place, a place the list names and a place beyond the
 *  limit of a value are invalid_input. */
function withPlace(draft, place) {
  if (!(isSiteHost(place) || isSitePhone(place)) || draft.indexOf(place) >= 0 || draft.length >= VAULT_SITES_MAX) {
    throw fail("invalid_input", "host");
  }
  return draft.concat([place]);
}

/** A list of places without one (remove_site of a screen whose places are not saved yet). */
function withoutPlace(draft, place) {
  const left = draft.filter(function (one) { return one !== place; });
  if (left.length === draft.length) throw fail("invalid_input", "host");
  return left;
}

/** Makes the places of an item that holds no value the ones the user chose (sites: a list, or
 *  "any"). The item keeps a copy of its places at the backend, and a value is taken there only
 *  with the places of that copy. */
function bindEmptyItem(name, sites, turn) {
  return api("POST", VAULT_PATH + "/secret/" + name + "/binding", { sites: sites }, null, null, turn);
}

/** open_secret with a place: the panel of a value card, on which the user enters the value of an
 *  item that holds none where the card stands, and chooses the places the value is used at. The
 *  panel opens with the places the card showed (the argument sites), with the switch that keeps
 *  the value to named places as the card showed it (the argument restrict: on or off; without it
 *  the switch is on when the item names places), and with whether the value is a one-time value
 *  (the argument once). The user turns the switch (set_restrict) and adds and removes places
 *  (add_site, remove_site); these change what the panel holds and nothing at the backend. The
 *  value is bound to what the panel showed when the user saved: the action that saves reads the
 *  item, and when the user left the places as the card showed them and the item names other
 *  places by then, or its kind is another, the panel shows the item as it is and the action fails
 *  with binding_changed, so that the user enters the value once more for what the panel shows
 *  then. Places the user chose on the panel are made the places of the item before the value is
 *  saved. An item that has a value by then, or is gone, ends the procedure with invalid_state. It
 *  ends with {name, state} once it saved, and the panel stays at its place, shown as saved, until
 *  the app takes it away. The key of the account is judged when the panel saves.
 *
 *  A card of a definition that does not draw the switch gives no argument switch: its panel keeps
 *  the look that card shows (legacy), takes neither the switch nor a place, and binds the value
 *  to the places the card showed. */
async function openSecretPanel(anchor, args, name) {
  // The places the card showed, which are the places of the item as the ordinary screen read it.
  let shown = cardSites(args.sites);
  if (shown === null) throw fail("invalid_input", "sites");
  let oneTime = givenFlag(args.once);
  const legacy = !givenFlag(args.switch);
  // What the panel holds: the list of places and the switch.
  let draft = Array.isArray(shown) ? shown : [];
  let restrict = legacy || (args.restrict !== "on" && args.restrict !== "off") ? Array.isArray(shown) : args.restrict === "on";
  let session = null;
  const places = function () {
    return Object.assign({ restrict: restrict, legacy: legacy }, panelSites(legacy ? shown : draft.length > 0 ? draft : "any"), {
      any_site: legacy ? shown === "any" : !restrict,
    });
  };
  const edited = function (change) {
    return { confirm: false, run: async function (given) {
      // The panel of a card that does not draw the switch takes no change of the places.
      if (legacy) throw fail("invalid_state", "places");
      change(given);
      // What a confirmation means is no more what it was: it waits anew.
      reshowScreen(session, places());
      return {};
    } };
  };
  const actions = {
    set_restrict: edited(function (given) { restrict = givenFlag(given.restrict); }),
    add_site: edited(function (given) {
      draft = withPlace(draft, textOf(given.host));
      restrict = true;
    }),
    remove_site: edited(function (given) { draft = withoutPlace(draft, textOf(given.host)); }),
    save: { confirm: true, run: async function (given, actionTurn) {
      const chosen = legacy ? shown : chosenPlaces(restrict, draft, textOf(given.host));
      if (chosen === null) throw fail("invalid_input", "places");
      let judged = null;
      try {
        judged = await presentKey(actionTurn);
      } catch (error) {
        // The key of the account is not on this device any more: the procedure ends with that
        // failure, and the ordinary screen leads the user to the key.
        if (failureCode(error) === "key_required") cancelScreen(session, error);
        throw error;
      }
      const read = await readSecretItem(judged, name, actionTurn);
      if (read.state !== "empty" || read.sites === null) {
        // The card is of an item as it was: the ordinary screen reads the item anew.
        const stale = fail("invalid_state", read.state);
        cancelScreen(session, stale);
        throw stale;
      }
      const kept = sameMembers(chosen, shown);
      if (read.one_time !== oneTime || (kept && !sameMembers(read.sites, shown))) {
        // The item is no more what the card showed and the user chose nothing else: the panel
        // shows the item as it is.
        shown = read.sites;
        draft = Array.isArray(shown) ? shown : [];
        restrict = Array.isArray(shown);
        oneTime = read.one_time;
        reshowScreen(session, Object.assign({ one_time: oneTime }, places()));
        throw fail("binding_changed", "secret");
      }
      // The value is checked before the places of the item change.
      if (oneTime) checkOneTimeValue(given.value);
      else secretPlaintext(given.value, name, chosen, "device");
      if (!sameMembers(read.sites, chosen)) await bindEmptyItem(name, chosen, actionTurn);
      // The name and the places bound to the value are the ones this panel showed.
      if (oneTime) {
        await depositOneTime(judged, { name: name, sites: chosen, value: given.value }, actionTurn, false);
      } else {
        await api("PUT", VAULT_PATH + "/secret/" + name, {
          record: sealVaultRecord(judged, "vault_secret", secretPlaintext(given.value, name, chosen, "device")), sites: chosen,
        }, null, null, actionTurn);
      }
      settleScreen(session, { name: name, state: "ready" }, { saved: true });
      return {};
    } },
  };
  const focus = args.focus === "value" || (!legacy && args.focus === "site") ? args.focus : "none";
  session = await showPanel("secret_card_panel", anchor, Object.assign({
    one_time: oneTime, focus: focus, reveal: givenFlag(args.reveal),
    elevated: givenFlag(args.elevated), saved: false,
  }, places()), actions);
  return session;
}

/** open_secret: the screen of one named secret. An item without a value takes one there, with the
 *  places the user chooses on the screen: add_site and remove_site change the list the screen
 *  holds and nothing at the backend, and the action that saves makes the chosen places the places
 *  of the item before it saves the value. An item with a value shows it and the places it may be
 *  used at, and has those places changed: a place is added (add_site), a place is removed
 *  (remove_site), and the value is set to be used at every place (use_anywhere). The procedure
 *  ends when the screen closed, with {name, state, deleted}: state is the state of the item
 *  then. */
async function openSecretProcedure(args, turn) {
  const anchor = panelAnchor(args);
  // A panel opens without a request to the backend when the device holds the key it judged last.
  const judged = anchor !== null && holdsJudgedKey() ? null : await presentKey(turn);
  const name = textOf(args.name);
  if (!SECRET_NAME.test(name)) throw fail("invalid_input", "name");
  if (anchor !== null) return openSecretPanel(anchor, args, name);
  let read = await readSecretItem(judged, name, turn);
  if (read.state === "empty" && read.sites === null) throw fail("invalid_state", "places");
  // A one-time value is deposited with nodes that hold a delegation. The user learns that the
  // delegation is off before entering a value, not after.
  if (read.one_time && read.state === "empty") await ensureOn(judged.key, turn);
  let session = null;
  // The places the screen of an item without a value holds: the ones of the item until the user
  // adds or removes one.
  let draft = Array.isArray(read.sites) ? read.sites : [];
  const shownItem = function () {
    return Object.assign({
      label: read.label === "" ? name : read.label, state: read.state, one_time: read.one_time,
      source: read.plain === null ? "" : read.plain.source, openable: read.plain !== null,
    }, shownSites(read.state === "empty" ? (draft.length > 0 ? draft : "any") : read.sites));
  };
  const closed = function (deleted) {
    return { name: name, state: deleted ? "absent" : read.state, deleted: deleted };
  };
  // Seals the value of the item anew with other places. The value, the name and where the value
  // came from stay; the record gets a new id and a new nonce.
  const rebind = async function (places, actionTurn) {
    const plain = read.plain;
    const sites = readSites(places);
    if (sites === null) throw fail("invalid_input", "place");
    const record = sealVaultRecord(judged, "vault_secret", secretPlaintext(plain.value, name, sites, plain.source));
    await api("POST", VAULT_PATH + "/secret/" + name + "/binding", { record: record, sites: sites }, null, null, actionTurn);
    read.plain = { value: plain.value, name: name, sites: sites, source: plain.source };
    read.sites = sites;
    updateScreen(session, shownSites(sites));
    return {};
  };
  const actions = {
    save: { confirm: true, run: async function (given, actionTurn) {
      if (read.state !== "empty" || read.sites === null) throw fail("invalid_state", read.state);
      // The screen says how its switch stands (restrict) and what is typed into the field of a
      // place (host). An action that does not say how the switch stands is one of a screen whose
      // switch stands as the places it shows: on while it shows a place.
      const typed = textOf(given.host);
      const sites = chosenPlaces(given.restrict === undefined ? draft.length > 0 || typed !== "" : givenFlag(given.restrict), draft, typed);
      if (sites === null) throw fail("invalid_input", "places");
      // The name and the places bound to the value are the ones this screen showed.
      try {
        if (!sameMembers(read.sites, sites)) {
          // The value is checked before the places of the item change.
          if (read.one_time) checkOneTimeValue(given.value);
          else secretPlaintext(given.value, name, sites, "device");
          await bindEmptyItem(name, sites, actionTurn);
          read.sites = sites;
        }
        if (read.one_time) {
          await depositOneTime(judged, { name: name, sites: sites, value: given.value }, actionTurn, false);
        } else {
          await api("PUT", VAULT_PATH + "/secret/" + name, {
            record: sealVaultRecord(judged, "vault_secret", secretPlaintext(given.value, name, sites, "device")), sites: sites,
          }, null, null, actionTurn);
        }
      } catch (error) {
        // The places of the item are no more the ones the screen showed: the screen shows the item
        // as it is now, and the user enters the value once more.
        if (failureCode(error) === "binding_changed") {
          const anew = await settled(readSecretItem(judged, name, actionTurn));
          if (anew.ok) {
            read = anew.value;
            draft = Array.isArray(read.sites) ? read.sites : [];
            reshowScreen(session, shownItem());
          }
        }
        throw error;
      }
      read.state = "ready";
      endScreen(session, closed(false));
      return {};
    } },
    show: { confirm: false, run: async function (given, actionTurn) {
      if (read.plain === null) throw fail("record_invalid", "vault_secret");
      await ownerAuthentication(actionTurn);
      revealOn(session, read.plain.value, true);
      return {};
    } },
    hide: { confirm: false, run: async function () {
      hideOn(session);
      return {};
    } },
    add_site: { confirm: false, run: async function (given, actionTurn) {
      const host = textOf(given.host);
      if (read.state === "empty") {
        draft = withPlace(draft, host);
        reshowScreen(session, shownItem());
        return {};
      }
      // The places of a stored value change at once: there the action is a confirmation.
      if (!armed(session)) throw fail("too_early", "add_site");
      if (read.plain === null) throw fail("invalid_state", "no record of this device");
      // A place is not mended: an upper case letter of a host is not made a lower case one. A
      // value that was used at every place is used at this place alone from here on.
      const held = Array.isArray(read.plain.sites) ? read.plain.sites : [];
      if (!(isSiteHost(host) || isSitePhone(host)) || held.indexOf(host) >= 0 || held.length >= VAULT_SITES_MAX) {
        throw fail("invalid_input", "host");
      }
      return rebind(held.concat([host]), actionTurn);
    } },
    remove_site: { confirm: false, run: async function (given, actionTurn) {
      if (read.state === "empty") {
        draft = withoutPlace(draft, textOf(given.host));
        reshowScreen(session, shownItem());
        return {};
      }
      if (!armed(session)) throw fail("too_early", "remove_site");
      if (read.plain === null || !Array.isArray(read.plain.sites)) throw fail("invalid_state", "no place to remove");
      // The last place stays: a value is used at the places it names, or at every place.
      const left = read.plain.sites.filter(function (host) { return host !== given.host; });
      if (left.length === read.plain.sites.length || left.length === 0) throw fail("invalid_input", "host");
      return rebind(left, actionTurn);
    } },
    use_anywhere: { confirm: true, run: async function (given, actionTurn) {
      if (read.plain === null) throw fail("invalid_state", "no record of this device");
      return rebind("any", actionTurn);
    } },
    delete: { confirm: true, run: async function (given, actionTurn) {
      // An item the backend has no more is deleted already, which is what the user asked for.
      const answered = await settled(api("DELETE", VAULT_PATH + "/secret/" + name, null, null, null, actionTurn));
      if (!answered.ok && !isNotFound(answered.error)) throw answered.error;
      endScreen(session, closed(true));
      return {};
    } },
  };
  session = await showScreen("vault_secret", Object.assign({
    name: name, revealed: null, reveal_seconds: REVEAL_MS / 1000,
    character_name: declaredName(args.character_name), character_name_subject: declaredName(args.character_name_subject),
  }, shownItem()), Object.assign(actions, closingActions(function () { endScreen(session, closed(false)); })));
  // The screen shows and changes a value: however it closed, the procedure ends with its result.
  return { finished: session.finished.then(function (result) { return result; }, function () { return closed(false); }) };
}

/** open_secret_add: the screen on which the user makes a named secret: its label and its value,
 *  and the places the value is used at when the user turns the switch that keeps it to named
 *  places on. add_site and remove_site change the list of places the screen holds. The action
 *  that saves takes the label, the value, how the switch stands (restrict) and what is typed into
 *  the field of a place and not added (host): with the switch off the value is used at every
 *  place, and with it on at the places of the list and at the typed place. It ends with {name,
 *  state} once it saved. A screen of an earlier definition gives no restrict: its value is used
 *  at the typed place, or at every place when none is typed. The screen names the character with
 *  the text the ordinary screen declared (character_name). */
async function openSecretAddProcedure(args, turn) {
  const judged = await presentKey(turn);
  let session = null;
  let draft = [];
  const edited = function (change) {
    return { confirm: false, run: async function (given) {
      draft = change(textOf(given.host));
      reshowScreen(session, { site_items: shownSites(draft).site_items });
      return {};
    } };
  };
  const actions = {
    add_site: edited(function (host) { return withPlace(draft, host); }),
    remove_site: edited(function (host) { return withoutPlace(draft, host); }),
    save: { confirm: true, run: async function (given, actionTurn) {
      const label = textOf(given.label).trim();
      const host = textOf(given.host);
      // An action that does not say how the switch stands (restrict) is one of a screen whose
      // switch stands as the places it shows: on while it shows a place or one is typed.
      const sites = chosenPlaces(given.restrict === undefined ? draft.length > 0 || host !== "" : givenFlag(given.restrict), draft, host);
      if (label === "" || Array.from(label).length > 80 || hasControl(label) || sites === null) {
        throw fail("invalid_input", "secret");
      }
      // The value is checked before the item is made, whatever name the item gets.
      secretPlaintext(given.value, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", sites, "device");
      const made = await api("POST", VAULT_PATH + "/secret", { label: label, sites: sites }, null, null, actionTurn);
      const name = textOf(made.name);
      const named = SECRET_NAME.test(name);
      try {
        if (!named) throw fail("unavailable", "name");
        await api("PUT", VAULT_PATH + "/secret/" + name, {
          record: sealVaultRecord(judged, "vault_secret", secretPlaintext(given.value, name, sites, "device")), sites: sites,
        }, null, null, actionTurn);
      } catch (failure) {
        // The item this action made holds no value: it is removed again.
        if (named) await settled(api("DELETE", VAULT_PATH + "/secret/" + name));
        throw failure;
      }
      endScreen(session, { name: name, state: "ready" });
      return {};
    } },
  };
  session = await showScreen("vault_secret_add", { character_name: declaredName(args.character_name), site_items: [] },
    Object.assign(actions, closingActions(function () { cancelScreen(session); })));
  return session;
}
