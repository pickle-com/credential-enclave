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

/** Whether a name holds neither a control character nor a white space character. */
function plainName(name) {
  for (const symbol of name) {
    const code = symbol.codePointAt(0);
    if (code <= 0x20 || (code >= 0x7f && code <= 0xa0) || code === 0x1680 || (code >= 0x2000 && code <= 0x200a) ||
        code === 0x2028 || code === 0x2029 || code === 0x202f || code === 0x205f || code === 0x3000) {
      return false;
    }
  }
  return true;
}

/** Whether a text is a slot: field (an input of a web page), path, basic:user, basic:password,
 *  header:<name> (1 to 64 characters of a to z, 0 to 9 and "-", and no reserved header),
 *  query:<name> and form:<name> (1 to 64 unreserved characters), or json:<name> (1 to 64 bytes
 *  without a control or white space character: object keys joined by "."). */
function isSlot(slot) {
  if (typeof slot !== "string") return false;
  if (slot === "field" || slot === "path" || slot === "basic:user" || slot === "basic:password") return true;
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

/** Reads the hosts a value may go to: the text "any" (every host), or 1 to VAULT_SITES_MAX hosts,
 *  none twice. Returns "any", the hosts, or null for any other form. */
function readHosts(sites) {
  if (sites === "any") return "any";
  if (!Array.isArray(sites) || sites.length < 1 || sites.length > VAULT_SITES_MAX) return null;
  const hosts = [];
  for (const host of sites) {
    if (!isSiteHost(host) || hosts.indexOf(host) >= 0) return null;
    hosts.push(host);
  }
  return hosts;
}

/** Reads the places a value may be used: sites (readHosts) and slots, 1 to VAULT_SLOTS_MAX slots,
 *  none twice, that are either the one slot field or slots of a request. A value that may go to
 *  every host has the one slot field. Returns {sites, slots}, or null for any other form. */
function readReach(sites, slots) {
  const hosts = readHosts(sites);
  if (hosts === null) return null;
  if (!Array.isArray(slots) || slots.length < 1 || slots.length > VAULT_SLOTS_MAX) return null;
  const places = [];
  for (const slot of slots) {
    if (!isSlot(slot) || places.indexOf(slot) >= 0) return null;
    places.push(slot);
  }
  const typed = places.length === 1 && places[0] === "field";
  if (places.indexOf("field") >= 0 && !typed) return null;
  if (hosts === "any" && !typed) return null;
  return { sites: hosts, slots: places };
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
 *  VAULT_PADDED_BYTES it fits. reach names hosts (a value for every host is no record). A value
 *  that is empty or holds U+0000 is invalid_input; one beyond the limit of a value, and a
 *  plaintext beyond the longest step, is too_large. */
function secretPlaintext(value, name, reach, source) {
  if (typeof value !== "string" || value === "" || value.indexOf(String.fromCharCode(0)) >= 0 ||
      !Array.isArray(reach.sites)) {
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
 *  hosts and slots that are places a stored value may be used, and where the value came from
 *  (device or operator). Members this program does not know are passed over. */
function readSecretPlaintext(plain) {
  if (!isObject(plain)) return null;
  const reach = readReach(plain.sites, plain.slots);
  if (typeof plain.value !== "string" || typeof plain.name !== "string" || !SECRET_NAME.test(plain.name) ||
      reach === null || !Array.isArray(reach.sites) || (plain.source !== "device" && plain.source !== "operator")) {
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
 *  operator domain: the backend then notes that the value came through such a screen. Neither the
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
  return api("PUT", VAULT_PATH + "/secret/" + oneTime.name, body, null, null, turn);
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
