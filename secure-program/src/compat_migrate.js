// What the user set before the rebuild: the setting of the delegation becomes the first setting of
// the key, and the delegations the nodes of the structure before the rebuild hold are revoked.

// The time of a node after which nothing is moved: 2027-11-01T00:00:00Z. A setting record of the
// rebuilt structure is removed a year after it was written, and a move after that could turn on a
// delegation the user turned off since.
const MIGRATE_UNTIL_MS = 1825027200000;
const COMPAT_LEDGER_SERVICE = "com.pickle.client.secure.ledger";
const COMPAT_LEDGER_STORE_KEY = "ledger";

function compatWhole(value) {
  return Number.isSafeInteger(value) && value >= 0 ? value : 0;
}

/** Reads the ledger a program before the rebuild kept (a JSON text) for what the user set: when
 *  the delegation was last turned off and on, the period in days with the time it was set, and
 *  whether a grant command ever succeeded. null for a text that is no such ledger. */
function compatReadLedger(json) {
  const raw = parseJson(json);
  if (!isObject(raw) || raw.v !== 1) return null;
  const nodes = isObject(raw.nodes) ? raw.nodes : {};
  let granted = false;
  for (const id of Object.keys(nodes)) {
    if (isObject(nodes[id]) && compatWhole(nodes[id].granted_ms) > 0) granted = true;
  }
  return {
    revoked_ms: compatWhole(raw.revoked_ms), resumed_ms: compatWhole(raw.resumed_ms),
    ttl_days: isPeriod(raw.ttl_days) ? raw.ttl_days : FIRST_PERIOD_DAYS, ttl_set_ms: compatWhole(raw.ttl_set_ms),
    granted: granted,
  };
}

/** The merge of two such ledgers: the later turning off, the later turning on, the period that was
 *  set later. */
function compatMergeLedger(a, b) {
  const later = b.ttl_set_ms > a.ttl_set_ms ? b : a;
  return {
    revoked_ms: Math.max(a.revoked_ms, b.revoked_ms), resumed_ms: Math.max(a.resumed_ms, b.resumed_ms),
    ttl_days: later.ttl_days, ttl_set_ms: later.ttl_set_ms, granted: a.granted || b.granted,
  };
}

/** The ledgers on the device: the value kept in the device store and the item of the platform
 *  secret store. An app build without those operations has neither. */
function compatLocalLedgers() {
  const found = [];
  try {
    const kept = compatReadLedger(native.storeGet(COMPAT_LEDGER_STORE_KEY));
    if (kept !== null) found.push(kept);
  } catch (error) {
    if (failureCode(error) === "cancelled") throw error;
  }
  if (!has("keychainGet")) return found;
  try {
    const item = native.keychainGet({ service: COMPAT_LEDGER_SERVICE, account: compatUserId(), synchronizable: true });
    const bytes = typeof item === "string" ? b64uBytes(item) : null;
    const decoded = bytes === null ? null : utf8Text(bytes);
    const kept = decoded === null ? null : compatReadLedger(decoded);
    if (kept !== null) found.push(kept);
  } catch (error) {
    if (failureCode(error) === "cancelled") throw error;
  }
  return found;
}

// What the ledgers on the device say (compatLocalSetting), read once in a runtime.
let compatLocalRead = false;
let compatLocalFound = null;

/** What the ledgers on the device say the user set, {off, days}, or null when there is none. It is
 *  what an ordinary screen shows of a key whose setting the device does not know yet. */
function compatLocalSetting() {
  if (!compatLocalRead) {
    compatLocalRead = true;
    let merged = null;
    for (const ledger of compatLocalLedgers()) merged = merged === null ? ledger : compatMergeLedger(merged, ledger);
    compatLocalFound = merged === null ? null : { off: merged.revoked_ms > merged.resumed_ms, days: merged.ttl_days };
  }
  return compatLocalFound;
}

/** Opens the ledger the devices of the account shared through the backend, sealed under a key
 *  derived from the master key and bound to the account and the key_id. null when there is none,
 *  when it is of another key or when it does not open. */
function compatOpenLedger(key, userId, shared) {
  if (!isObject(shared) || shared.key_id !== key.keyId || typeof shared.nonce !== "string" ||
      typeof shared.ct !== "string") {
    return null;
  }
  try {
    const ledgerKey = native.hkdf("sha256", key.masterKey, null, b64u(utf8("pickle.secure.v1.ledger")), 32);
    const plain = bytesOf(native.aeadOpen({
      alg: "chacha20poly1305", key: ledgerKey, nonce: shared.nonce,
      aad: b64u(utf8("pickle.secure.v1.ledger\n" + userId + "\n" + key.keyId)), ciphertext: shared.ct,
    }));
    const decoded = utf8Text(plain);
    return decoded === null ? null : compatReadLedger(decoded);
  } catch (error) {
    return null;
  }
}

/** Moves what the user set before the rebuild to the key the account uses, for a device that
 *  never kept a setting of the key, after a verified node listed no setting record of it (timeMs:
 *  the time of that node). Returns what keepNoRecord keeps: {period_days} when "no record" may be
 *  kept (nothing to move, a setting of off, a time after MIGRATE_UNTIL_MS), and null when nothing
 *  may be kept: the app is not on the screen, the backend did not answer the request of the shared
 *  ledger with 200 or 404 (a move from the device alone would miss a turning off of another
 *  device), the command that sets on was not confirmed, or its answer was followed already. A
 *  setting of on goes out as a set command that shows "no setting": a node records it only while
 *  the key has no setting record, so in whatever order the devices of an account do this, the
 *  setting is recorded once. */
async function compatMigrate(key, timeMs) {
  if (timeMs > MIGRATE_UNTIL_MS) return { period_days: FIRST_PERIOD_DAYS };
  if (appState().foreground !== true) return null;
  const judged = judgedKey();
  if (judged === null) return null;
  const answered = await settled(api("GET", "/api/secure/ledger"));
  let merged = null;
  if (answered.ok) merged = compatOpenLedger(key, judged.userId, answered.value.ledger);
  else if (answered.error === null || typeof answered.error !== "object" || answered.error.status !== 404) return null;
  for (const ledger of compatLocalLedgers()) merged = merged === null ? ledger : compatMergeLedger(merged, ledger);
  if (merged === null || !(merged.granted || merged.revoked_ms > 0 || merged.resumed_ms > 0 || merged.ttl_set_ms > 0)) {
    return { period_days: FIRST_PERIOD_DAYS };
  }
  if (merged.revoked_ms > merged.resumed_ms) {
    compatRevokeEarlier(key).then(noop, noop);
    return { period_days: merged.ttl_days };
  }
  const firstGen = randomGen();
  const sent = await sendCommands(key, function (base) {
    return setCommand(key, base, null, merged.ttl_days, firstGen);
  }, null, function () {
    return keptDelegation(key.keyId) === null && appState().foreground === true ? null : "invalid_state";
  });
  // The delegations of the nodes before the rebuild are revoked only after a node of the rebuilt
  // structure answered that it holds the delegation: until then the calls of the account go on.
  if (sent.replies.some(function (reply) { return reply.ok === true && reply.deadline_ms > 0; })) {
    compatRevokeEarlier(key).then(noop, noop);
  }
  return null;
}

/** The node and the sealing public key of a node of the structure before the rebuild, read from
 *  its attestation response without verifying it. null when they cannot be read. */
function compatEarlierBinding(response) {
  const document = b64uBytes(member(response, "document"));
  if (document === null) return null;
  let bytes = null;
  if (response.platform === "nitro") {
    const cose = cborDecode(document);
    const fields = Array.isArray(cose) && cose.length === 4 && cose[2] instanceof Uint8Array ? cborDecode(cose[2]) : null;
    const userData = fields instanceof Map ? fields.get("user_data") : null;
    bytes = userData instanceof Uint8Array ? userData : null;
  } else {
    bytes = b64uBytes(member(jsonOfBytes(document), "binding"));
  }
  const binding = bytes === null || bytes.length > 512 ? undefined : jsonOfBytes(bytes);
  const sign = b64uOfLength(member(binding, "sign"), 32);
  const seal = b64uOfLength(member(binding, "seal"), 32);
  return sign === null || seal === null ? null : { node: b64u(sign), seal: b64u(seal) };
}

/** Sends the revoke command of the structure before the rebuild to every node of its pool, for the
 *  key the account uses. The command carries no secret, so those nodes are not verified. Once
 *  that pool is gone the backend answers 404 and nothing is sent. The outcome decides nothing. */
async function compatRevokeEarlier(key) {
  const judged = judgedKey();
  if (judged === null || judged.keyId !== key.keyId) return;
  let listed = null;
  try {
    listed = await api("GET", "/api/secure/nodes", null, { nonce: native.randomBytes(32) });
  } catch (error) {
    return;
  }
  for (const response of Array.isArray(listed.nodes) ? listed.nodes : []) {
    try {
      const target = compatEarlierBinding(response);
      if (target === null || typeof response.challenge !== "string") continue;
      const payload = jsonBytes({
        v: 1, type: "revoke", user_id: judged.userId, node: target.node, challenge: response.challenge,
        sign_pk: key.signPk,
      });
      const sig = native.ed25519Sign(key.signSeed, b64u(concat(utf8("pickle.secure.v1.command\n"), payload)));
      const sealed = native.hpkeSeal({
        kem: "x25519", kdf: "sha256", aead: "chacha20poly1305", recipientPublicKey: target.seal,
        info: b64u(utf8("pickle.secure.v1.message")), aad: b64u(utf8(target.node)),
        plaintext: b64u(jsonBytes({ payload: b64u(payload), sig: sig })),
      });
      await settled(api("POST", "/api/secure/nodes/" + target.node + "/messages", {
        envelope: { v: 1, node: target.node, enc: sealed.enc, ct: sealed.ciphertext },
      }));
    } catch (error) {
      continue;
    }
  }
}
