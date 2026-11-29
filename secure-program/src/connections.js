// The connections: an OAuth connection a node starts, the repositories of github, the write
// switches of a connection, and the mail app password.

/** Reads the query of an address as a table from name to value. */
function parseQuery(url) {
  const out = Object.create(null);
  const start = url.indexOf("?");
  if (start < 0) return out;
  const end = url.indexOf("#", start);
  const query = url.slice(start + 1, end < 0 ? url.length : end);
  const component = function (value) {
    try {
      return decodeURIComponent(value.replace(/\+/g, " "));
    } catch (error) {
      return value;
    }
  };
  for (const pair of query.split("&")) {
    if (pair === "") continue;
    const at = pair.indexOf("=");
    out[component(at < 0 ? pair : pair.slice(0, at))] = at < 0 ? "" : component(pair.slice(at + 1));
  }
  return out;
}

/** The address the authorization of a begun connection opens: the one a verified node signed, when
 *  the statement is of type oauth_begin, names that node, names the whole account signing public
 *  key of the key the account uses, and ends later than it was made. null otherwise. Without the
 *  check of the key the operator domain could have the authorization begun for a key it knows and
 *  open the record of the token issued. */
function signedAuthorization(begin, key) {
  try {
    const node = verifyNode(begin.node);
    const statement = openSigned(begin.statement, node.sign_pk, "pickle.secure.v4.statement\n");
    const signPk = statement === null ? null : b64uOfLength(statement.sign_pk, 32);
    if (statement === null || statement.type !== "oauth_begin" || statement.node !== node.node ||
        signPk === null || !equal(signPk, bytesOf(key.signPk)) ||
        !Number.isSafeInteger(statement.expires_ms) || !Number.isSafeInteger(statement.time_ms) ||
        !(statement.expires_ms > statement.time_ms) || typeof statement.authorization_url !== "string" ||
        statement.authorization_url.indexOf("https://") !== 0) {
      return null;
    }
    return statement.authorization_url;
  } catch (error) {
    return null;
  }
}

/** Where the backend sends the authentication window back. An app build without
 *  webAuthCapability takes an address of the host oauth only; an app build with it takes the
 *  address the program reads the outcome from. The backend is told which, in every request that
 *  ends in the authentication window. */
function returnPlace(body) {
  body["return"] = has("webAuthCapability") ? "secure" : "oauth";
  return body;
}

/** Makes an OAuth connection. The provider issues the token to the node; what the program does is
 *  to check that the authorization the node began is bound to the key the account uses, and then
 *  to open the signed address in the authentication window. */
async function connect(args, turn) {
  const target = textOf(args.target).trim();
  if (target === "") throw fail("invalid_input", "target");
  const judged = await presentKey(turn);
  const key = judged.key;
  await ensureOn(key, turn);
  const request = { target: target };
  if (typeof args.login_hint === "string") request.login_hint = args.login_hint;
  if (typeof args.new_account === "boolean") request.new_account = args.new_account;
  if (typeof args.request_id === "string") request.request_id = args.request_id;
  returnPlace(request);
  const begin = await withGrant(key, function () {
    return api("POST", "/api/secure/v4/connections/begin", request, null, null, turn);
  }, turn);
  const address = signedAuthorization(begin, key);
  const state = begin.state;
  if (address === null || typeof state !== "string" || state === "") throw fail("unverified_authorization", "begin");
  const returned = await turn.user(native.webAuth({
    url: address, callbackScheme: "pickle", ephemeral: begin.ephemeral_session === true,
  }));
  // An address with another state is not the result of this authorization.
  let query = typeof returned === "string" ? parseQuery(returned) : null;
  if (query !== null && query.state !== state) query = null;
  if (query === null) {
    // The window was closed without an address: the authorization may have ended all the same.
    const read = await settled(api("GET", "/api/secure/v4/connections/completion", null, { state: state }, null, turn));
    const completion = read.ok ? read.value.completion : null;
    if (!isObject(completion) || completion.status !== "connected") throw fail("cancelled", "web session closed");
    return { connection_id: textOf(completion.connection_id), provider: textOf(completion.provider) };
  }
  if (query.status !== "connected") {
    throw fail(query.error === "access_denied" ? "cancelled" : "connect_failed", "authorization");
  }
  return { connection_id: textOf(query.connection_id), provider: textOf(query.provider) };
}

/** Whether an address is one of github.com over https. */
function githubAddress(url) {
  return /^https:\/\/github\.com(\/|\?|#|$)/.test(url);
}

/** Opens the page of github on which the user chooses the repositories of a connection. The
 *  address comes from the backend and is opened only when it is one of github.com over https. A
 *  window the user closed changes nothing: the result is an empty object. */
async function manageRepositories(args, turn) {
  const provider = textOf(args.provider).trim();
  if (provider === "") throw fail("invalid_input", "provider");
  const minted = await api("POST", "/api/integrations/" + encodeURIComponent(provider) + "/installation-url",
    returnPlace({}), null, null, turn);
  if (typeof minted.url !== "string" || !githubAddress(minted.url)) throw fail("connect_failed", "installation address");
  const returned = await turn.user(native.webAuth({ url: minted.url, callbackScheme: "pickle", ephemeral: false }));
  if (typeof returned !== "string") return {};
  if (parseQuery(returned).status !== "connected") throw fail("connect_failed", "installation return");
  return { provider: provider };
}

/** Turns a kind of write of a connection on or off. Nothing of a credential or a key is handled
 *  on the device: the program sends the request because no action of the ordinary screens does. */
async function setConnectionWrites(args, turn) {
  const provider = textOf(args.provider).trim();
  const connectionId = textOf(args.connection_id).trim();
  const kind = textOf(args.kind).trim();
  if (provider === "" || connectionId === "" || kind === "") throw fail("invalid_input", "writes");
  const enabled = args.enabled === true;
  await api("PUT", "/api/integrations/" + encodeURIComponent(provider) + "/" + encodeURIComponent(connectionId) +
    "/writes", { kind: kind, enabled: enabled }, null, null, turn);
  return { provider: provider, connection_id: connectionId, kind: kind, enabled: enabled };
}

/** The account name of a mail connection as the user entered it: the NAVER ID, with or without
 *  @naver.com behind it, in any case and with spaces around it. Returns the name without the
 *  domain in lower case, or null for any other text: an address of another mail service is no
 *  account of this one. A node reads the name of a record by the same rule. */
function mailAccountName(entered) {
  const lower = textOf(entered).trim().toLowerCase();
  const name = lower.endsWith("@naver.com") ? lower.slice(0, lower.length - "@naver.com".length) : lower;
  return /^[a-z0-9_.-]{1,64}$/.test(name) ? name : null;
}

/** Whether a text can be a mail app password of a record: 8 to 256 bytes of UTF-8 without a
 *  control character. A node reads the password of a record by the same rule. */
function isMailAppPassword(password) {
  const bytes = utf8(password).length;
  return bytes >= 8 && bytes <= 256 && !/[\u0000-\u001f\u007f-\u009f]/.test(password);
}

/** Encrypts a mail app password the user entered on the device and has the backend connect the
 *  mail service with it. The record is of kind app_password and provider naver_mail; the backend
 *  has a node try the login and answers authentication_failed when the mail service refused it.
 *  The plaintext goes into the record only: the account as the user entered it, without spaces
 *  around it and in lower case, and the password. An account that is no NAVER ID and a password
 *  of another form than a node takes are invalid_input here: no record is made of them, and the
 *  screen tells the user to check what was entered. */
async function saveAppPassword(judged, entered, turn) {
  const username = textOf(entered.username).trim().toLowerCase();
  const password = textOf(entered.password);
  if (mailAccountName(username) === null || !isMailAppPassword(password)) throw fail("invalid_input", "mail connection");
  const record = sealRecord(judged.key, judged.userId, "app_password", "naver_mail",
    jsonBytes({ username: username, password: password }));
  const body = { record: record, request_id: textOf(entered.request_id) };
  const saved = await withGrant(judged.key, function () {
    return api("PUT", "/api/secure/v4/connections/naver_mail/app-password", body, null, null, turn);
  }, turn);
  return { provider: "naver_mail", connection_id: textOf(saved.connection_id), identity: textOf(saved.identity) };
}

/** Registers the request that leaves the setting up of the mail to the character agent. The value
 *  the agent obtains does not pass the device: the operator domain hands it to a node, which
 *  encrypts it only with a delegation; so a user whose delegation is off learns it here. */
async function beginAppPasswordSetup(args, turn) {
  let identity = textOf(args.identity).trim().toLowerCase();
  if (identity !== "" && identity.indexOf("@") < 0) identity += "@naver.com";
  if (identity !== "" && !/^[a-z0-9_.-]{1,64}@naver\.com$/.test(identity)) throw fail("invalid_input", "identity");
  const judged = await presentKey(turn);
  await ensureOn(judged.key, turn);
  const body = { identity: identity, request_id: textOf(args.request_id) };
  const saved = await withGrant(judged.key, function () {
    return api("POST", "/api/secure/v4/connections/naver_mail/setup", body, null, null, turn);
  }, turn);
  return { setup_id: textOf(saved.setup_id) };
}

/** Cancels the request that leaves the setting up of the mail to the character agent. */
async function cancelAppPasswordSetup(turn) {
  await api("DELETE", "/api/secure/v4/connections/naver_mail/setup", null, null, null, turn);
  return {};
}
