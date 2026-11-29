// The app builds whose secure executor has no operation appState: what such a build lacks is made
// from the operations and the events it has. Every function here runs in such a runtime only.

const COMPAT_KEY_SERVICE = "com.pickle.client.secure.master-key";
const COMPAT_KEY_NAMES = "compat.key_names";
const COMPAT_KEY_NAMES_MAX = 32;

// Whether the app is on the screen and whether an account is logged in, as the events told. Such
// a build does not say whether the app is on the screen when the executor starts: the work of
// start is done as if it were.
let compatForeground = true;
let compatSignedIn = true;

/** The env of the device: local for a debug build, otherwise the server target of the build. */
function compatDeviceEnv() {
  const info = native.deviceInfo();
  return info.debug_build === true ? "local" : String(info.server_target);
}

function compatAppState() {
  return { foreground: compatForeground, signed_in: compatSignedIn };
}

/** The running program: the version the assembly wrote, and no SHA-256 of the source (such a
 *  build receives, verifies and replaces the program by itself). */
function compatProgramInfo() {
  return { version: VERSION, sha256: "" };
}

/** The account the app is bound to. */
function compatUserId() {
  const user = native.deviceInfo().user_id;
  return typeof user === "string" ? user : "";
}

/** Whether a kept value of this module has its form. */
function compatStoredForm(key, value) {
  if (key === COMPAT_KEY_NAMES) {
    return Array.isArray(value.names) && value.names.length <= COMPAT_KEY_NAMES_MAX &&
      value.names.every(function (name) { return typeof name === "string" && KEY_ITEM_NAME.test(name); });
  }
  return false;
}

function compatKeyItem(name) {
  return { service: COMPAT_KEY_SERVICE, account: name, synchronizable: true };
}

/** The names of the items this module knows: the ones it noted, in the order it noted them. */
function compatNotedNames() {
  const kept = readStored(COMPAT_KEY_NAMES);
  return kept === null ? [] : kept.names;
}

function compatNoteName(name) {
  const names = compatNotedNames().filter(function (noted) { return noted !== name; });
  names.push(name);
  writeStored(COMPAT_KEY_NAMES, { names: names.slice(-COMPAT_KEY_NAMES_MAX) });
}

/** The names of the master key items: such a build cannot list the items of the platform secret
 *  store, so the names are the ones this module noted and the name of the item of the programs
 *  before the rebuild (the account id). */
function compatKeyStoreNames() {
  const names = compatNotedNames().slice();
  const earlier = compatUserId();
  if (earlier !== "" && names.indexOf(earlier) < 0) names.push(earlier);
  return names;
}

function compatKeyStoreRead(name) {
  return native.keychainGet(compatKeyItem(name));
}

/** Makes the item of a master key. An item of that name that exists stays as it is: key_exists.
 *  No item is ever removed. */
function compatKeyStoreAdd(name, value) {
  const item = compatKeyItem(name);
  if (native.keychainGet(item) !== null) throw fail("key_exists", name);
  native.keychainSet({
    service: item.service, account: item.account, value: value, synchronizable: true,
    accessible: "after_first_unlock",
  });
  compatNoteName(name);
  return null;
}

/** Looks for the item of the key the backend says the account uses. A device that received the
 *  item through the platform account store (a second device, a device on which the app was
 *  installed anew) does not know its name; such a build reads an item whose name is given. The
 *  item counts only when its value is a master key of that key_id. */
function compatLearnKey(keyId) {
  const name = "k." + keyId;
  if (compatNotedNames().indexOf(name) >= 0) return;
  try {
    const value = native.keychainGet(compatKeyItem(name));
    const bytes = typeof value === "string" ? b64uBytes(value) : null;
    if (bytes !== null && bytes.length === 32 && deriveKeys(b64u(bytes)).keyId === keyId) compatNoteName(name);
  } catch (error) {
    if (failureCode(error) === "cancelled") throw error;
  }
}

/** An event of such a build as the events of the structure: session_ready is start, foreground is
 *  foreground, push is push, account_end is the end of the session. At a push no command that
 *  carries the user key is made. */
function compatEvent(name, payload) {
  if (name === "session_ready") {
    compatForeground = true;
    compatSignedIn = true;
    compatStart();
    handleEvent("start", null);
  } else if (name === "foreground") {
    compatForeground = true;
    handleEvent("foreground", null);
  } else if (name === "background") {
    compatForeground = false;
  } else if (name === "push") {
    handleEvent("push", payload);
  } else if (name === "account_end") {
    compatSignedIn = false;
    handleEvent("session", { signed_in: false });
  }
}
