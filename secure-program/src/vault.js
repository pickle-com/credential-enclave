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
const REQUEST_VALUE_BYTES_MIN = 8;
// How often the id of a one-time value the nodes took is registered at the backend before the
// deposit ends with the failure of the registration.
const ONE_TIME_REGISTER_TRIES = 3;
const VAULT_SITES_MAX = 8;
const VAULT_SLOTS_MAX = 4;
const VAULT_SLOT_NAME_BYTES = 64;
// The request headers no slot names: the headers a node of the send role leaves out, and the
// headers it refuses a call for.
const VAULT_RESERVED_HEADERS = [
  "host", "content-length", "transfer-encoding", "connection", "keep-alive", "proxy-connection",
  "upgrade", "te", "trailer", "expect", "accept-encoding", "proxy-authorization", "range",
  "if-range", "accept-charset",
  "x-http-method-override", "x-http-method", "x-method-override", "forwarded", "x-forwarded-host",
  "x-forwarded-server", "x-forwarded-uri", "x-forwarded-prefix", "x-original-url",
  "x-original-uri", "x-original-host", "x-rewrite-url", "x-host", "x-http-host-override",
];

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

/** Whether a slot is one of a value a node hands out to the process that asked for it: field (an
 *  input of a web page) and keypad (the keypad of a phone call). Every other slot is a slot of a
 *  request. */
function isHandedOutSlot(slot) {
  return slot === "field" || slot === "keypad";
}

/** Whether a code point is a control character or a white space character. */
function isBlank(code) {
  return code <= 0x20 || (code >= 0x7f && code <= 0xa0) || code === 0x1680 || (code >= 0x2000 && code <= 0x200a) ||
    code === 0x2028 || code === 0x2029 || code === 0x202f || code === 0x205f || code === 0x3000;
}

/** Whether a name holds neither a control character nor a white space character. */
function plainName(name) {
  for (const symbol of name) {
    if (isBlank(symbol.codePointAt(0))) return false;
  }
  return true;
}

/** Whether a text is a slot: field (an input of a web page), keypad (the keypad of a phone call),
 *  path, basic:user, basic:password, header:<name> (1 to 64 characters of a to z, 0 to 9 and "-",
 *  and no reserved header), query:<name> and form:<name> (1 to 64 unreserved characters), or
 *  json:<name> (1 to 64 bytes without a control or white space character: object keys joined by
 *  "."). */
function isSlot(slot) {
  if (typeof slot !== "string") return false;
  if (isHandedOutSlot(slot) || slot === "path" || slot === "basic:user" || slot === "basic:password") return true;
  const colon = slot.indexOf(":");
  if (colon < 0) return false;
  const kind = slot.slice(0, colon);
  const name = slot.slice(colon + 1);
  const size = utf8(name).length;
  if (size < 1 || size > VAULT_SLOT_NAME_BYTES) return false;
  if (kind === "header") return /^[a-z0-9-]+$/.test(name) && VAULT_RESERVED_HEADERS.indexOf(name) < 0;
  if (kind === "query" || kind === "form") return /^[A-Za-z0-9._~-]+$/.test(name);
  if (kind === "json") return plainName(name) && name.split(".").every(function (key) { return key !== ""; });
  return false;
}

/** Reads the places a value may go to: the text "any" (every place), or 1 to VAULT_SITES_MAX
 *  places, none twice. A place is a host or a phone number. Returns "any", the places, or null for
 *  any other form. */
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

/** Reads where a value may be used: sites (readSites) and slots, 1 to VAULT_SLOTS_MAX slots, none
 *  twice, that are slots of a value that is handed out (field, keypad) or slots of a request, and
 *  never some of both. The places and the slots belong together: a value with slots of a request
 *  names hosts only and not "any"; a value that is handed out and names its places names a host
 *  exactly when it has the slot field and a phone number exactly when it has the slot keypad; a
 *  value of every place is handed out. Returns {sites, slots}, or null for any other form. */
function readReach(sites, slots) {
  const places = readSites(sites);
  if (places === null) return null;
  if (!Array.isArray(slots) || slots.length < 1 || slots.length > VAULT_SLOTS_MAX) return null;
  const read = [];
  for (const slot of slots) {
    if (!isSlot(slot) || read.indexOf(slot) >= 0) return null;
    read.push(slot);
  }
  const handedOut = read.every(isHandedOutSlot);
  if (!handedOut && read.some(isHandedOutSlot)) return null;
  if (places === "any") return handedOut ? { sites: places, slots: read } : null;
  const phones = places.some(isSitePhone);
  const hosts = places.some(function (place) { return !isSitePhone(place); });
  if (handedOut) {
    if (hosts !== (read.indexOf("field") >= 0) || phones !== (read.indexOf("keypad") >= 0)) return null;
  } else if (phones) {
    return null;
  }
  return { sites: places, slots: read };
}

/** Where a value may be used once its places are places: the text "any", or a list of places. A
 *  value that is handed out (slots holds field, keypad or both) has the slots its places use:
 *  field and keypad at every place, and of listed places field when a host is among them and
 *  keypad when a phone number is. A value that is put into requests names hosts and keeps its
 *  slots. Returns {sites, slots}, or null when the value cannot have these places. */
function reachOfPlaces(slots, places) {
  if (!slots.every(isHandedOutSlot)) return Array.isArray(places) ? readReach(places, slots) : null;
  if (places === "any") return readReach("any", ["field", "keypad"]);
  if (!Array.isArray(places)) return null;
  const used = [];
  if (places.some(function (place) { return !isSitePhone(place); })) used.push("field");
  if (places.some(isSitePhone)) used.push("keypad");
  return readReach(places, used);
}

/** Whether two lists of hosts or of slots name the same members in whatever order; the text "any"
 *  equals itself alone. */
function sameMembers(one, other) {
  if (!Array.isArray(one) || !Array.isArray(other)) return one === "any" && other === "any";
  return one.every(function (item) { return other.indexOf(item) >= 0; }) &&
    other.every(function (item) { return one.indexOf(item) >= 0; });
}

/** The plaintext of a record of kind vault_secret: value, name, sites, slots, source and pad, in
 *  this order. pad is a text of "." that brings the plaintext to the shortest step of
 *  VAULT_PADDED_BYTES it fits. reach is the places of the value: a list, or "any". A value that
 *  is empty or holds U+0000 is invalid_input; one beyond the limit of a value, and a plaintext
 *  beyond the longest step, is too_large. */
function secretPlaintext(value, name, reach, source) {
  if (typeof value !== "string" || value === "" || value.indexOf(String.fromCharCode(0)) >= 0) {
    throw fail("invalid_input", "value");
  }
  if (utf8(value).length > VAULT_VALUE_BYTES) throw fail("too_large", "value");
  const written = function (pad) {
    return jsonBytes({ value: value, name: name, sites: reach.sites, slots: reach.slots, source: source, pad: pad });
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

/** Refuses a value the user entered for places of requests when no node would send it: fewer than
 *  REQUEST_VALUE_BYTES_MIN bytes are left of it without the white space characters, the control
 *  characters and U+FEFF at its ends. A node searches the response of a request for the value it
 *  put in, and it looks for no shorter form. A value that is handed out (for an input of a web
 *  page, for the keypad of a call) has no such limit. */
function checkRequestValue(value, reach) {
  if (typeof value !== "string" || reach.slots.every(isHandedOutSlot)) return;
  const symbols = Array.from(value);
  const stripped = function (symbol) {
    const code = symbol.codePointAt(0);
    return isBlank(code) || code === 0xfeff;
  };
  let from = 0;
  let to = symbols.length;
  while (from < to && stripped(symbols[from])) from += 1;
  while (to > from && stripped(symbols[to - 1])) to -= 1;
  if (utf8(symbols.slice(from, to).join("")).length < REQUEST_VALUE_BYTES_MIN) throw fail("invalid_input", "value");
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

/** Reads the plaintext object of a record of kind vault_secret: {value, name, sites, slots,
 *  source}, or null when it has not the form of a named secret: a value that is a text, a name,
 *  places and slots a value may be used at (sites is a list, or "any"), and where the value came
 *  from (device or operator). Members this program does not know are passed over. */
function readSecretPlaintext(plain) {
  if (!isObject(plain)) return null;
  const reach = readReach(plain.sites, plain.slots);
  if (typeof plain.value !== "string" || typeof plain.name !== "string" || !SECRET_NAME.test(plain.name) ||
      reach === null || (plain.source !== "device" && plain.source !== "operator")) {
    return null;
  }
  return { value: plain.value, name: plain.name, sites: reach.sites, slots: reach.slots, source: plain.source };
}

// ---- The one-time values ----

/** Reads a one-time value {id, name, sites, slots, value} as a deposit command carries it: an id
 *  of 16 bytes, a name, the places it may be used (every host with the one slot field, or hosts
 *  with their slots) and a value of 1 to ONE_TIME_VALUE_BYTES bytes without a control character.
 *  Returns the value with its places as they are written, or null. */
function readOneTime(oneTime) {
  if (!isObject(oneTime) || b64uOfLength(oneTime.id, 16) === null || typeof oneTime.name !== "string" ||
      !SECRET_NAME.test(oneTime.name)) {
    return null;
  }
  const reach = readReach(oneTime.sites, oneTime.slots);
  const value = oneTime.value;
  if (reach === null || typeof value !== "string" || value === "" || hasControl(value) ||
      utf8(value).length > ONE_TIME_VALUE_BYTES) {
    return null;
  }
  return { id: oneTime.id, name: oneTime.name, sites: reach.sites, slots: reach.slots, value: value };
}

/** The deposit command of a one-time value for one node. It carries no user key. */
function depositCommand(key, base, one) {
  const command = commandHead("deposit", base, key);
  command.one_time = { id: one.id, name: one.name, sites: one.sites, slots: one.slots, value: one.value };
  return command;
}

/** Deposits a one-time value with the nodes of the assignment of the account that verify, and
 *  registers its id on the item. oneTime is {name, sites, slots, value}: the name and the places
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
  const one = readOneTime({ id: id, name: oneTime.name, sites: oneTime.sites, slots: oneTime.slots, value: oneTime.value });
  if (one === null) {
    const long = typeof oneTime.value === "string" && utf8(oneTime.value).length > ONE_TIME_VALUE_BYTES;
    throw fail(long ? "too_large" : "invalid_input", "one-time value");
  }
  const reach = { sites: one.sites, slots: one.slots };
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
  const body = { one_time_id: id, sites: reach.sites, slots: reach.slots };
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

/** open_login: the screen on which the user enters the user name, the password and the TOTP seed
 *  of a site, and sees a password the vault made. It ends with {name} once it saved. */
async function openLoginProcedure(args, turn) {
  const judged = await presentKey(turn);
  const name = textOf(args.name);
  if (!isVaultItemName(name)) throw fail("invalid_input", "name");
  const username = declaredText(args.username, 320);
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

/** The places of a value as a screen shows them: [{slot, kind, name}]. kind is field, path,
 *  basic_user, basic_password, or header, query, form, json with the name of the place. */
function shownPlaces(slots) {
  return slots.map(function (slot) {
    if (slot === "basic:user") return { slot: slot, kind: "basic_user", name: "" };
    if (slot === "basic:password") return { slot: slot, kind: "basic_password", name: "" };
    const colon = slot.indexOf(":");
    if (colon < 0) return { slot: slot, kind: slot, name: "" };
    return { slot: slot, kind: slot.slice(0, colon), name: slot.slice(colon + 1) };
  });
}

/** The places a value may go to as a screen shows them: [{site, kind, text}]. kind is host or
 *  phone, and text what a screen writes of the place: the host, or the phone number without
 *  "tel:". */
function shownSites(sites) {
  return sites.map(function (site) {
    return isSitePhone(site) ? { site: site, kind: "phone", text: site.slice(4) } : { site: site, kind: "host", text: site };
  });
}

/** What the screen of a named secret shows of where its value may be used. use is request for a
 *  value that is put into requests, call for one that is pressed on the keypad of a call and
 *  typed into no page, and page for every other; page and call say each for itself whether the
 *  value is typed into pages and whether it is pressed on a keypad. reach is null for a value
 *  whose places the device does not know. */
function shownReach(reach) {
  if (reach === null) {
    return { use: "page", page: true, call: false, sites: [], site_items: [], any_site: false, places: [] };
  }
  const handedOut = reach.slots.every(isHandedOutSlot);
  const page = reach.slots.indexOf("field") >= 0;
  const call = reach.slots.indexOf("keypad") >= 0;
  const sites = Array.isArray(reach.sites) ? reach.sites : [];
  return {
    use: !handedOut ? "request" : call && !page ? "call" : "page", page: page, call: call,
    sites: sites, site_items: shownSites(sites), any_site: reach.sites === "any", places: shownPlaces(reach.slots),
  };
}

/** Whether a failure is the answer of the backend that it has no such item. */
function isNotFound(error) {
  return error !== null && typeof error === "object" && error.status === 404;
}

/** Reads the item of a named secret for its screen: {state, one_time, label, reach, plain}. state
 *  is absent when the backend has no such item. reach is the places the screen shows, or null:
 *  those of the opened record for an item that holds a record (plain is its plaintext, and null
 *  when the record does not open with the key of this device), those the backend names for an
 *  item without a value (null when they have not the form of places), and none for a one-time
 *  value that is deposited: the nodes hold it, and the device keeps nothing of it. */
async function readSecretItem(judged, name, turn) {
  const answered = await settled(api("GET", VAULT_PATH + "/secret/" + name, null, null, null, turn));
  if (!answered.ok) {
    if (!isNotFound(answered.error)) throw answered.error;
    return { state: "absent", one_time: false, label: "", reach: null, plain: null };
  }
  const item = answered.value;
  const read = {
    state: item.state === "ready" ? "ready" : "empty", one_time: item.one_time === true,
    label: declaredText(item.label, 80), reach: null, plain: null,
  };
  if (read.state === "empty") {
    const reach = readReach(item.sites, item.slots);
    if (reach !== null) read.reach = reach;
  } else if (!read.one_time && isObject(item.record)) {
    try {
      const plain = openVaultRecord(judged.key, item.record, "vault_secret");
      if (plain.name === name) read.plain = plain;
    } catch (error) {
      read.plain = null;
    }
    if (read.plain !== null) read.reach = { sites: read.plain.sites, slots: read.plain.slots };
  }
  return read;
}

/** open_secret: the screen of one named secret. An item without a value takes one there; an item
 *  with a value shows it and the places it may be used, and has those places changed: a place is
 *  added (add_site), a place is removed (remove_site), and a value that is handed out is set to be
 *  used at every place (use_anywhere). The procedure ends when the screen closed, with
 *  {name, state, deleted}: state is the state of the item then. */
async function openSecretProcedure(args, turn) {
  const judged = await presentKey(turn);
  const name = textOf(args.name);
  if (!SECRET_NAME.test(name)) throw fail("invalid_input", "name");
  let read = await readSecretItem(judged, name, turn);
  if (read.state === "empty" && read.reach === null) throw fail("invalid_state", "places");
  // A one-time value is deposited with nodes that hold a delegation. The user learns that the
  // delegation is off before entering a value, not after.
  if (read.one_time && read.state === "empty") await ensureOn(judged.key, turn);
  let session = null;
  const shownItem = function () {
    return Object.assign({
      label: read.label === "" ? name : read.label, state: read.state, one_time: read.one_time,
      source: read.plain === null ? "" : read.plain.source, openable: read.plain !== null,
    }, shownReach(read.reach));
  };
  const closed = function (deleted) {
    return { name: name, state: deleted ? "absent" : read.state, deleted: deleted };
  };
  // Seals the value of the item anew with other places (reachOfPlaces). The value, the name and
  // where the value came from stay; the record gets a new id and a new nonce.
  const rebind = async function (places, actionTurn) {
    const plain = read.plain;
    const reach = reachOfPlaces(plain.slots, places);
    if (reach === null) throw fail("invalid_input", "place");
    const record = sealVaultRecord(judged, "vault_secret", secretPlaintext(plain.value, name, reach, plain.source));
    await api("POST", VAULT_PATH + "/secret/" + name + "/binding", { record: record, sites: reach.sites, slots: reach.slots },
      null, null, actionTurn);
    read.plain = { value: plain.value, name: name, sites: reach.sites, slots: reach.slots, source: plain.source };
    read.reach = reach;
    updateScreen(session, shownReach(reach));
    return {};
  };
  const actions = {
    save: { confirm: true, run: async function (given, actionTurn) {
      const reach = read.reach;
      if (read.state !== "empty" || reach === null) throw fail("invalid_state", read.state);
      // The name and the places bound to the value are the ones this screen showed.
      try {
        if (read.one_time) {
          checkRequestValue(given.value, reach);
          await depositOneTime(judged, { name: name, sites: reach.sites, slots: reach.slots, value: given.value }, actionTurn, false);
        } else {
          const plaintext = secretPlaintext(given.value, name, reach, "device");
          checkRequestValue(given.value, reach);
          await api("PUT", VAULT_PATH + "/secret/" + name, {
            record: sealVaultRecord(judged, "vault_secret", plaintext), sites: reach.sites, slots: reach.slots,
          }, null, null, actionTurn);
        }
      } catch (error) {
        // The places of the item are no more the ones the screen showed: the screen shows the item
        // as it is now, and the user enters the value once more.
        if (failureCode(error) === "binding_changed") {
          const anew = await settled(readSecretItem(judged, name, actionTurn));
          if (anew.ok) {
            read = anew.value;
            updateScreen(session, shownItem());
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
      revealOn(session, read.plain.value);
      return {};
    } },
    hide: { confirm: false, run: async function () {
      hideOn(session);
      return {};
    } },
    add_site: { confirm: true, run: async function (given, actionTurn) {
      if (read.plain === null) throw fail("invalid_state", "no record of this device");
      const host = textOf(given.host);
      // A place is not mended: an upper case letter of a host is not made a lower case one. A
      // value that was used at every place is used at this place alone from here on.
      const held = Array.isArray(read.plain.sites) ? read.plain.sites : [];
      if (!(isSiteHost(host) || isSitePhone(host)) || held.indexOf(host) >= 0 || held.length >= VAULT_SITES_MAX) {
        throw fail("invalid_input", "host");
      }
      return rebind(held.concat([host]), actionTurn);
    } },
    remove_site: { confirm: true, run: async function (given, actionTurn) {
      if (read.plain === null || !Array.isArray(read.plain.sites)) throw fail("invalid_state", "no place to remove");
      // The last place stays: a value is used at the places it names, or at every place.
      const left = read.plain.sites.filter(function (host) { return host !== given.host; });
      if (left.length === read.plain.sites.length || left.length === 0) throw fail("invalid_input", "host");
      return rebind(left, actionTurn);
    } },
    use_anywhere: { confirm: true, run: async function (given, actionTurn) {
      if (read.plain === null) throw fail("invalid_state", "no record of this device");
      // Only a value that is handed out is used at every place. A value that is put into requests
      // goes to the hosts it names.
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
    name: name, revealed: null,
    character_name: declaredName(args.character_name), character_name_subject: declaredName(args.character_name_subject),
  }, shownItem()), Object.assign(actions, closingActions(function () { endScreen(session, closed(false)); })));
  // The screen shows and changes a value: however it closed, the procedure ends with its result.
  return { finished: session.finished.then(function (result) { return result; }, function () { return closed(false); }) };
}

/** open_secret_add: the screen on which the user makes a named secret: its label and its value,
 *  and a place when the user wants the value used at that place alone. It ends with {name, state}
 *  once it saved. A value made here is handed out: without a place it is used at every place, and
 *  with one at that place. */
async function openSecretAddProcedure(args, turn) {
  const judged = await presentKey(turn);
  let session = null;
  const actions = {
    save: { confirm: true, run: async function (given, actionTurn) {
      const label = textOf(given.label).trim();
      const host = textOf(given.host);
      const reach = reachOfPlaces(["field"], host === "" ? "any" : [host]);
      if (label === "" || Array.from(label).length > 80 || hasControl(label) || reach === null) {
        throw fail("invalid_input", "secret");
      }
      // The value is checked before the item is made, whatever name the item gets.
      secretPlaintext(given.value, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", reach, "device");
      const made = await api("POST", VAULT_PATH + "/secret", { label: label, sites: reach.sites, slots: reach.slots },
        null, null, actionTurn);
      const name = textOf(made.name);
      const named = SECRET_NAME.test(name);
      try {
        if (!named) throw fail("unavailable", "name");
        await api("PUT", VAULT_PATH + "/secret/" + name, {
          record: sealVaultRecord(judged, "vault_secret", secretPlaintext(given.value, name, reach, "device")),
          sites: reach.sites, slots: reach.slots,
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
  session = await showScreen("vault_secret_add", {
    character_name: declaredName(args.character_name), character_name_subject: declaredName(args.character_name_subject),
  }, Object.assign(actions, closingActions(function () { cancelScreen(session); })));
  return session;
}
