// The keys an app keeps on the devices of an account alone: the root value the native code of the
// app derives those keys from, the making of the master key that turns no delegation on, and the
// protected screen of the account identity public keys of a channel. The program reads and writes
// nothing those keys protect: the keys of the channels are in the native code of the app.

// The key_id whose app key root this runtime handed to the app. null: this runtime told the app
// to forget the root. undefined: this runtime has told the app nothing yet.
let handedRootKeyId;

/** The app key root of a master key (32 bytes, base64url). */
function appKeyRootOf(key) {
  return native.hkdf("sha256", key.masterKey, null, b64u(utf8("pickle.secure.v1.app-key-root")), 32);
}

/** The account identity public key under a root (32 bytes, base64url): the Ed25519 public key of
 *  the seed the native code of the app derives from the root. */
function accountIdentityKey(root) {
  const seed = native.hkdf("sha256", root, null, b64u(utf8("pickle.app-key.v1.account-identity")), 32);
  return native.ed25519PublicKey(seed);
}

/** The statement that the account userId uses the account identity key accountKey, signed with the
 *  account signing key of the master key. The backend lists that key in its public key directory
 *  only when this signature verifies under the account signing public key registered on the
 *  account. */
function accountIdentityKeyProof(key, userId, accountKey) {
  return native.ed25519Sign(key.signSeed, b64u(utf8("pickle.app-key.v1.account-identity-key\n" + userId + "\n" + accountKey)));
}

/** Hands the app key root of the key the account uses to the native code of the app, once per
 *  runtime and key, with no operation of the user: {user_id, key_id, root, account_key, proof}.
 *  The root passes to no ordinary screen, to no request and to no stored value of the program.
 *  A device that held the key and holds it no more tells the app to forget the root. An app build
 *  without the operation gets nothing, and a failure of the operation is dropped: the root is
 *  handed at the next judgement. */
function handAppKeyRoot(judged) {
  if (!has("appKeyRoot")) return;
  try {
    if (judged.keyState !== "present" || judged.key === null) {
      forgetAppKeyRoot();
      return;
    }
    if (handedRootKeyId === judged.keyId) return;
    const root = appKeyRootOf(judged.key);
    const accountKey = accountIdentityKey(root);
    native.appKeyRoot({
      user_id: judged.userId, key_id: judged.keyId, root: root, account_key: accountKey,
      proof: accountIdentityKeyProof(judged.key, judged.userId, accountKey),
    });
    handedRootKeyId = judged.keyId;
  } catch (error) {
    return;
  }
}

/** Hands the app key root of the key the device kept as the key of the account, at the start of
 *  the runtime and with no request to the backend: an app that starts without a connection reads
 *  what its store holds under the keys of the root, and one that starts with a connection does not
 *  wait for the judgement. The kept record names the account it was judged for (user_id), and the
 *  native code takes a root only for the account that is signed in. The judgement that follows
 *  decides: a key that is no longer the key of the account makes the app forget the root. A record
 *  without the account (kept by an earlier program), a device that is signed out and a key the
 *  device holds no more hand nothing. */
function handKeptAppKeyRoot() {
  if (!has("appKeyRoot") || handedRootKeyId !== undefined || appState().signed_in !== true) return;
  const kept = readStored("account");
  if (kept === null || typeof kept.user_id !== "string") return;
  const key = deviceKey(kept.key_id);
  if (key === null) return;
  handAppKeyRoot({ userId: kept.user_id, keyId: kept.key_id, keyState: "present", key: key });
}

/** Tells the app to forget the app key root it was handed: the operation with a root of null.
 *  A runtime that has handed nothing yet tells it once too: an earlier runtime of the same process
 *  (the program this one replaced) may have handed a root, and the app holds it until it is told. */
function forgetAppKeyRoot() {
  if (handedRootKeyId === null || !has("appKeyRoot")) return;
  handedRootKeyId = null;
  try {
    native.appKeyRoot({ root: null });
  } catch (error) {
    return;
  }
}

// ---- key_create_without_delegation ----

/** The screen on which the user confirms the making of a master key that turns no delegation on.
 *  mode is first (the account has no key) or replace (the account has a key no device of the user
 *  holds any more: the screen states what the new key loses). */
async function showKeyCreateWithoutDelegationScreen(judged, replace) {
  let session = null;
  session = await showScreen("key_create_without_delegation", { mode: replace ? "replace" : "first" }, Object.assign({
    confirm: { confirm: true, run: async function (given, actionTurn) {
      endScreen(session, await makeKeyOnly(judged, replace, actionTurn));
      return {};
    } },
  }, closingActions(function () { cancelScreen(session); })));
  return session;
}

/** create_key_without_delegation: the account that needs its key on this device for the keys the
 *  app keeps on the devices alone, and has none here. An account without a key makes one on the
 *  screen key_create_without_delegation; the delegation of that key stays off, so the user
 *  approves no handing of the user key to a node here. A device of an account whose key is on
 *  another device asks that device for it (the screen of the transfer). A device that holds the
 *  key has nothing to make. */
async function createKeyWithoutDelegationProcedure(args, turn) {
  const judged = await judgeKey(turn);
  if (judged.keyState === "present") throw fail("invalid_state", judged.keyState);
  if (judged.keyState === "waiting") return beginTransferProcedure(args, turn);
  return showKeyCreateWithoutDelegationScreen(judged, false);
}

/** replace_key_without_delegation: the user who holds the key of the account on no device makes a
 *  new one. The screen states what goes with the old key (the stored connections and vault values,
 *  and what the app kept under the keys of the old app key root), and its confirmation registers
 *  the new key. The delegation of the new key stays off. */
async function replaceKeyWithoutDelegationProcedure(args, turn) {
  const judged = await judgeKey(turn);
  if (judged.keyState !== "waiting") throw fail("invalid_state", judged.keyState);
  return showKeyCreateWithoutDelegationScreen(judged, true);
}

// ---- identity_keys ----

// The most accounts of a channel the screen of the identity keys shows.
const IDENTITY_KEY_ACCOUNTS = 256;

/** What the native code of the app read from the key group of a channel, as the screen may show
 *  it, or null when the value has another form: {user_id, image, accounts}. image is the 64 dot
 *  sizes (0 to 3) of the public key image of the channel, accounts the accounts of the channel
 *  with the fingerprint of their account identity public key. */
function readIdentityKeys(told) {
  if (!isObject(told) || typeof told.user_id !== "string" || !Array.isArray(told.image) || !Array.isArray(told.accounts)) {
    return null;
  }
  if (told.image.length !== 64 || told.accounts.length === 0 || told.accounts.length > IDENTITY_KEY_ACCOUNTS) return null;
  for (const cell of told.image) {
    if (!(Number.isInteger(cell) && cell >= 0 && cell <= 3)) return null;
  }
  for (const account of told.accounts) {
    if (!isObject(account) || typeof account.user_id !== "string" || !/^[A-Za-z0-9._-]{1,128}$/.test(account.user_id) ||
        typeof account.fingerprint !== "string" || !/^([0-9A-F]{2}:){15}[0-9A-F]{2}$/.test(account.fingerprint)) {
      return null;
    }
  }
  return told;
}

/** open_identity_keys: shows the public key image of a channel and, in the views the screen asks
 *  for (the action view), the fingerprint of the account identity public key of every account in
 *  it and what a public key is. The values come from the native code of the app, which reads them
 *  from the key group of the channel (identityKeys); nothing the backend or an ordinary screen
 *  says takes part in them. args.names ({user_id: name}) are the display names an ordinary screen
 *  gave: texts of the operator domain, shown beside the fingerprints as declared names. */
async function openIdentityKeysProcedure(args) {
  if (!has("identityKeys") || typeof args.channel !== "string") throw fail("unavailable", "identity_keys");
  const read = readIdentityKeys(await native.identityKeys({ channel: args.channel }));
  if (read === null) throw fail("unavailable", "identity_keys");
  const names = isObject(args.names) ? args.names : {};
  const rows = [];
  for (let row = 0; row < 8; row += 1) {
    const cells = [];
    for (let column = 0; column < 8; column += 1) {
      cells.push({ id: String(column), level: read.image[row * 8 + column] });
    }
    rows.push({ id: String(row), cells: cells });
  }
  const accounts = read.accounts.map(function (account) {
    return {
      user_id: account.user_id, own: account.user_id === read.user_id, fingerprint: account.fingerprint,
      name: declaredName(Object.prototype.hasOwnProperty.call(names, account.user_id) ? names[account.user_id] : ""),
    };
  });
  let session = null;
  // The view the screen shows: the public key image ("image"), the keys of the accounts
  // ("accounts") or what a public key is ("help"). The program holds it, so that the back gesture
  // of Android leaves a view the way the back button of the screen does: back in a view other
  // than the image shows the image again, and back at the image closes the screen.
  let view = "image";
  session = await showScreen("identity_keys", { rows: rows, accounts: accounts, view: view }, {
    close: { confirm: false, run: async function () { endScreen(session, {}); return {}; } },
    back: { confirm: false, run: async function () {
      if (view === "image") {
        endScreen(session, {});
      } else {
        view = "image";
        updateScreen(session, { view: view });
      }
      return {};
    } },
    view: { confirm: false, run: async function (given) {
      const name = textOf(given.name);
      if (name !== "accounts" && name !== "help") throw fail("invalid_input", "view");
      view = name;
      updateScreen(session, { view: view });
      return {};
    } },
  });
  // The procedure ends with {} however the screen closed.
  return { finished: session.finished.then(function () { return {}; }, function () { return {}; }) };
}
