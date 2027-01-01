// The master keys of the device, what is derived from a master key, and the key the account uses.

// The name of the item of a master key in the platform secret store: "k." and the key_id.
const KEY_ITEM_NAME = /^k\.[0-9a-f]{16}$/;

/** Every key derived from a master key (32 bytes, base64url): the account signing seed and public
 *  key, the log decryption private and public key, the user key, the log name key and the key_id.
 *  Nothing of it is kept on the device: the same master key gives the same values. */
function deriveKeys(masterKey) {
  const info = function (name) { return b64u(utf8(name)); };
  const signSeed = native.hkdf("sha256", masterKey, null, info("pickle.secure.v1.sign"), 32);
  const logSk = native.hkdf("sha256", masterKey, null, info("pickle.secure.v1.log"), 32);
  const userKey = native.hkdf("sha256", masterKey, null, info("pickle.secure.v1.user-key"), 32);
  const signPk = native.ed25519PublicKey(signSeed);
  return {
    masterKey: masterKey,
    signSeed: signSeed,
    signPk: signPk,
    logSk: logSk,
    logPk: native.x25519PublicKey(logSk),
    userKey: userKey,
    nameKey: native.hkdf("sha256", userKey, null, info("pickle.secure.v4.log-name"), 32),
    keyId: hex(sha256(bytesOf(signPk)).subarray(0, 8)),
  };
}

/** The key of the record id (16 bytes, base64url) under a user key. */
function recordKey(userKey, id) {
  return native.hkdf("sha256", userKey, id, b64u(utf8("pickle.secure.v1.record")), 32);
}

/** The bytes a credential record binds besides its plaintext (base64url). */
function recordAad(record) {
  return b64u(utf8([
    "pickle.secure.v1.record", "1", record.id, record.user_id, record.key_id, record.custody, record.kind,
    record.provider,
  ].join("\n")));
}

/** Makes one credential record of a key for the account userId: the plaintext bytes encrypted with
 *  ChaCha20-Poly1305 under the key of a new random id (or of id, for a record that replaces one)
 *  and a new random nonce. */
function sealRecord(key, userId, kind, provider, plaintext, id) {
  const record = {
    v: 1, id: id === undefined ? native.randomBytes(16) : id, user_id: userId, key_id: key.keyId,
    custody: "enclave", kind: kind, provider: provider, nonce: native.randomBytes(12), ct: "",
  };
  record.ct = native.aeadSeal({
    alg: "chacha20poly1305", key: recordKey(key.userKey, record.id), nonce: record.nonce, aad: recordAad(record),
    plaintext: b64u(plaintext),
  });
  return record;
}

/** The plaintext bytes of a credential record of a key, or null when the record has another form,
 *  another key_id or another custody, or does not open. */
function openRecord(key, record) {
  const sealed = isObject(record) ? b64uBytes(record.ct) : null;
  if (sealed === null || sealed.length < 16 || record.v !== 1 || record.key_id !== key.keyId ||
      record.custody !== "enclave" || typeof record.user_id !== "string" || typeof record.kind !== "string" ||
      typeof record.provider !== "string" || b64uOfLength(record.id, 16) === null ||
      b64uOfLength(record.nonce, 12) === null) {
    return null;
  }
  try {
    return bytesOf(native.aeadOpen({
      alg: "chacha20poly1305", key: recordKey(key.userKey, record.id), nonce: record.nonce, aad: recordAad(record),
      ciphertext: record.ct,
    }));
  } catch (error) {
    return null;
  }
}

/** The master keys this device holds, as derived keys, in the order of their key_id. An item
 *  whose name is "k." and a key_id is a master key when its value is 32 bytes whose key_id is the
 *  one of the name; an item of another name is one an earlier program made (compatDeviceKey).
 *  Nothing the backend says takes part. */
function deviceKeys() {
  const found = new Map();
  let names = [];
  try {
    names = keyStoreNames();
  } catch (error) {
    if (failureCode(error) === "cancelled") throw error;
    names = [];
  }
  for (const name of Array.isArray(names) ? names : []) {
    if (typeof name !== "string") continue;
    let key = null;
    try {
      const value = keyStoreRead(name);
      const bytes = typeof value === "string" ? b64uBytes(value) : null;
      if (bytes === null || bytes.length !== 32) continue;
      if (KEY_ITEM_NAME.test(name)) {
        const derived = deriveKeys(b64u(bytes));
        if (derived.keyId === name.slice(2)) key = derived;
      } else {
        key = compatDeviceKey(name, b64u(bytes));
      }
    } catch (error) {
      if (failureCode(error) === "cancelled") throw error;
      key = null;
    }
    if (key !== null && !found.has(key.keyId)) found.set(key.keyId, key);
  }
  return Array.from(found.keys()).sort().map(function (keyId) { return found.get(keyId); });
}

/** The key of key_id among the master keys of this device, or null. */
function deviceKey(keyId) {
  const keys = deviceKeys();
  for (const key of keys) {
    if (key.keyId === keyId) return key;
  }
  return null;
}

// The last judgement of this runtime {atMs, userId, keyId, keyState, namedSecrets, identityKey}
// (null: none yet, or dropped).
let judgement = null;

/** The judgement of the key of the account this runtime made last, or null. */
function judgedKey() {
  return judgement;
}

function forgetJudgedKey() {
  judgement = null;
}

/** The judgement of the key of the account: {userId, keyId, keyState, key, identityKey}. keyId
 *  is the key_id the backend says is registered (null: none), keyState is present (that master key
 *  is on this device: key is its derived keys), waiting (it is not) or absent (no key is
 *  registered). identityKey is true when the backend says the account has an account identity key
 *  in the public key directory of the backend: a value of the operator domain that only adds what
 *  the screen of a new key says is lost (createKeyProcedure). The judgement is kept in the memory
 *  of the runtime for KEY_JUDGE_TTL_MS. A failed request leaves what was judged and published
 *  before. */
async function judgeKey(turn) {
  const judged = await judgeKeyNow(turn);
  handAppKeyRoot(judged);
  return judged;
}

async function judgeKeyNow(turn) {
  if (judgement !== null && native.nowMs() - judgement.atMs < KEY_JUDGE_TTL_MS && native.nowMs() >= judgement.atMs) {
    return {
      userId: judgement.userId, keyId: judgement.keyId, keyState: judgement.keyState,
      key: judgement.keyState === "present" ? deviceKey(judgement.keyId) : null,
      identityKey: judgement.identityKey,
    };
  }
  const account = await api("GET", "/api/secure/v4/account", null, null, null, turn);
  const userId = account.user_id;
  const keyId = account.key_id === undefined ? null : account.key_id;
  if (typeof userId !== "string" || userId === "" || !(keyId === null || (typeof keyId === "string" && /^[0-9a-f]{16}$/.test(keyId)))) {
    throw fail("unavailable", "account");
  }
  if (!has("keyStoreNames") && keyId !== null) compatLearnKey(keyId);
  const key = keyId === null ? null : deviceKey(keyId);
  const keyState = keyId === null ? "absent" : key !== null ? "present" : "waiting";
  judgement = {
    atMs: native.nowMs(), userId: userId, keyId: keyId, keyState: keyState,
    namedSecrets: account.named_secrets === true,
    identityKey: account.identity_key === true,
  };
  writeStored("account", keyId === null ? null : { key_id: keyId, user_id: userId });
  publishState();
  return { userId: userId, keyId: keyId, keyState: keyState, key: key, identityKey: judgement.identityKey };
}

/** The judgement when the key of the account is on this device; key_required otherwise. */
async function presentKey(turn) {
  const judged = await judgeKey(turn);
  if (judged.keyState !== "present" || judged.key === null) throw fail("key_required", judged.keyState);
  return judged;
}

/** Whether the device holds the key of the account, as far as it knows without asking the backend:
 *  the key of the key_id it judged last, in the memory of the runtime or kept from an earlier run.
 *  A panel opens under the finger of the user and does not wait for a request: it opens when this
 *  holds, and the action that saves on it judges the key anew. When it does not hold (no judgement
 *  was ever kept, or that key is not on the device) the judgement of judgeKey decides. */
function holdsJudgedKey() {
  const kept = judgement !== null ? { key_id: judgement.keyId } : readStored("account");
  const keyId = kept === null ? null : kept.key_id;
  return typeof keyId === "string" && deviceKey(keyId) !== null;
}

/** The proof that the device holds the account signing key it registers on the account userId:
 *  the signature of that key over the account id. */
function registrationProof(key, userId) {
  return native.ed25519Sign(key.signSeed, b64u(utf8("pickle.secure.v4.register\n" + userId)));
}

/** Makes a master key, registers it on the account and puts it into the platform secret store.
 *  replace is true when the account has a registered key that this device does not hold. The
 *  registration comes before the item: the store has no operation that removes an item, and a key
 *  whose registration failed would stay on the device and in the platform account store with no
 *  account that uses it. The device keeps that the key has no setting of its delegation. Returns
 *  the derived keys. */
async function registerNewKey(judged, replace, turn) {
  const masterKey = native.randomBytes(32);
  const key = deriveKeys(masterKey);
  await api("PUT", "/api/secure/v4/account/key", {
    sign_pk: key.signPk, log_pk: key.logPk, proof: registrationProof(key, judged.userId), replace: replace,
  }, null, null, turn);
  keyStoreAdd("k." + key.keyId, masterKey);
  writeStored("delegation." + key.keyId, { setting: null, off_pending: false, period_days: FIRST_PERIOD_DAYS });
  forgetJudgedKey();
  writeStored("account", { key_id: key.keyId, user_id: judged.userId });
  publishState();
  handAppKeyRoot({ userId: judged.userId, keyId: key.keyId, keyState: "present", key: key });
  return key;
}

/** Makes a master key (registerNewKey) and sends the setting command that turns its delegation on
 *  for FIRST_PERIOD_DAYS days. Returns {key_state, key_id, delegation}: delegation is on when a
 *  node that marks a change of a setting answered that the setting is recorded, and unconfirmed
 *  when no such answer came. */
async function makeKey(judged, replace, turn) {
  const key = await registerNewKey(judged, replace, turn);
  // The key is made whatever the setting command comes to: a command no answer confirmed leaves
  // the delegation unconfirmed, and the program does not send it again by itself.
  let delegation = "on";
  try {
    await changeSetting(key, FIRST_PERIOD_DAYS, null, turn);
  } catch (error) {
    if (failureCode(error) === "cancelled") throw error;
    delegation = "unconfirmed";
  }
  return { key_state: "present", key_id: key.keyId, delegation: delegation };
}

/** Makes a master key (registerNewKey) and sends no setting command: the delegation of the key is
 *  off until the user turns it on. Returns {key_state, key_id, delegation: "off"}. */
async function makeKeyOnly(judged, replace, turn) {
  const key = await registerNewKey(judged, replace, turn);
  return { key_state: "present", key_id: key.keyId, delegation: "off" };
}
