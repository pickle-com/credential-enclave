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
 *  never kept a setting of the key, right after a verified node listed no setting record of it
 *  (timeMs: the time of that node). Returns what keepNoRecord keeps: {period_days} when "no
 *  record" may be kept (nothing to move, or a time after MIGRATE_UNTIL_MS), and null when
 *  keepNoRecord keeps nothing: the app is not on the screen, the backend did not answer the
 *  request of the shared ledger with 200 or 404 (a move from the device alone would miss a
 *  turning off of another device), the command of the move was not confirmed, or its answer was
 *  followed already.
 *
 *  A setting of on goes out as a set command that shows "no setting": a node records it only
 *  while the key has no setting record, so in whatever order the devices of an account do this,
 *  the setting is recorded once. A setting of off goes out as an off command, which carries no
 *  user key: off becomes the first setting record of the key, and the move of another device
 *  that could not read the off from the shared ledger finds a setting and is refused. A node
 *  records off whatever it reads, so that command leaves only here, right after a node listed no
 *  record; an off no node confirmed keeps nothing, and the next read that finds no record sends
 *  it again.
 *
 *  Where no delegation is moved to the rebuilt structure, the delegations the nodes before the
 *  rebuild may hold for the account are revoked. The backend learns from it that the delegation
 *  of the account is off. */
async function compatMigrate(key, timeMs) {
  const unmoved = function (days) {
    compatRevokeEarlier(key).then(noop, noop);
    return { period_days: days };
  };
  if (timeMs > MIGRATE_UNTIL_MS) return unmoved(FIRST_PERIOD_DAYS);
  if (appState().foreground !== true) return null;
  const judged = judgedKey();
  if (judged === null) return null;
  const answered = await settled(api("GET", "/api/secure/ledger"));
  let merged = null;
  if (answered.ok) merged = compatOpenLedger(key, judged.userId, answered.value.ledger);
  else if (answered.error === null || typeof answered.error !== "object" || answered.error.status !== 404) return null;
  for (const ledger of compatLocalLedgers()) merged = merged === null ? ledger : compatMergeLedger(merged, ledger);
  if (merged === null || !(merged.granted || merged.revoked_ms > 0 || merged.resumed_ms > 0 || merged.ttl_set_ms > 0)) {
    return unmoved(FIRST_PERIOD_DAYS);
  }
  // The command of the move can make the first setting record of the key, as a first on and a
  // turning off the user presses can: each carries the first_gen the device keeps for the key.
  // The off command leaves a device whose store does not take that value as well (offFirstGen);
  // the set command, which shows no setting, does not (keptFirstGen).
  const off = merged.revoked_ms > merged.resumed_ms;
  const firstGen = off ? offFirstGen(key.keyId) : keptFirstGen(key.keyId);
  const guard = function () {
    return keptDelegation(key.keyId) === null && appState().foreground === true ? null : "invalid_state";
  };
  if (off) {
    compatRevokeEarlier(key).then(noop, noop);
    await sendCommands(key, function (base) { return offCommand(key, base, firstGen); }, null, guard);
    // An answer that stated a setting was followed: the device keeps it now, with the period the
    // user had set before the rebuild, which the next turning on offers.
    const kept = keptDelegation(key.keyId);
    if (kept !== null && !knowsOn(kept) && kept.period_days !== merged.ttl_days) {
      writeStored("delegation." + key.keyId, { setting: kept.setting, off_pending: kept.off_pending, period_days: merged.ttl_days });
      publishState();
    }
    return null;
  }
  const sent = await sendCommands(key, function (base) {
    return setCommand(key, base, null, merged.ttl_days, firstGen);
  }, null, guard);
  // The delegations of the nodes before the rebuild are revoked only after a node of the rebuilt
  // structure answered that it holds the delegation: until then the calls of the account go on.
  if (delegationPlaced(sent)) compatRevokeEarlier(key).then(noop, noop);
  return null;
}

/** A device that never kept a setting of the key the account uses read setting records of it.
 *  Where every one of them is the on of one gen, the program takes that on for the move of what
 *  the user set before the rebuild, made by another device of the account: the move turns a
 *  delegation on with one set command that shows no setting, which leaves the on of one gen, and
 *  a first turning on the user presses with this program leaves the on of two (firstOn in
 *  delegation.js). A turning off, or a shorter period, that this device knows from its own ledger
 *  may not have reached the shared ledger when that device moved, and the move then left the user
 *  key at the nodes for longer than the user set. This device moves the setting that way, once:
 *  an off command when the ledgers say off, and a set command that shows the setting read and
 *  sets the shorter period when the user had set one. It never turns a delegation on and never
 *  sets a longer period.
 *
 *  It does so only while every setting record of the key is the on of one gen and the time of
 *  the node (timeMs) is not after MIGRATE_UNTIL_MS. The ledger a device keeps is compared with
 *  no key, and the on of one gen is not only what the move leaves. A key the user turned on with
 *  a program before version 111 holds it until its setting changes again, and so does a key
 *  whose first turning on got no second record: no answer confirmed the first command, or no
 *  node recorded the second. On such a key this device moves the off or the shorter period of
 *  its ledger as well, and so does a device that reads the records between the two records of a
 *  first turning on.
 *
 *  Returns "none" when there is nothing to move (the caller follows the setting read), "followed"
 *  when a command was answered and the answer was followed, and "pending" when the shared ledger
 *  was not answered with 200 or 404, the app is not on the screen or no node confirmed the
 *  command: the device keeps nothing then, sends no user key, and does this again at its next
 *  read. */
async function compatReconcile(key, records, setting, timeMs) {
  if (setting === null || setting.state !== "on" || timeMs > MIGRATE_UNTIL_MS) return "none";
  for (const record of records) {
    if (record.gen !== setting.gen || record.state !== "on") return "none";
  }
  const judged = judgedKey();
  if (judged === null || judged.keyId !== key.keyId) return "none";
  if (appState().foreground !== true) return "pending";
  const answered = await settled(api("GET", "/api/secure/ledger"));
  let merged = null;
  if (answered.ok) merged = compatOpenLedger(key, judged.userId, answered.value.ledger);
  else if (answered.error === null || typeof answered.error !== "object" || answered.error.status !== 404) return "pending";
  for (const ledger of compatLocalLedgers()) merged = merged === null ? ledger : compatMergeLedger(merged, ledger);
  if (merged === null) return "none";
  const off = merged.revoked_ms > merged.resumed_ms;
  const shorter = merged.ttl_set_ms > 0 && merged.ttl_days < setting.days;
  if (!off && !shorter) return "none";
  // The off command carries the first_gen the device keeps for the key (offFirstGen). The set
  // command shows a setting, and a node reads no first_gen of such a command.
  const firstGen = off ? offFirstGen(key.keyId) : randomGen();
  const guard = function () {
    return keptDelegation(key.keyId) === null && appState().foreground === true ? null : "invalid_state";
  };
  if (off) {
    compatRevokeEarlier(key).then(noop, noop);
    await sendCommands(key, function (base) { return offCommand(key, base, firstGen); }, null, guard);
    const kept = keptDelegation(key.keyId);
    if (kept !== null && !knowsOn(kept) && kept.period_days !== merged.ttl_days) {
      writeStored("delegation." + key.keyId, { setting: kept.setting, off_pending: kept.off_pending, period_days: merged.ttl_days });
      publishState();
    }
  } else {
    await sendCommands(key, function (base) {
      return setCommand(key, base, setting, merged.ttl_days, firstGen);
    }, null, guard);
  }
  return keptDelegation(key.keyId) === null ? "pending" : "followed";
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

// When this runtime last began to revoke the delegations of the nodes before the rebuild.
let compatRevokeAt = null;
// Within this time of such a revoking, a setting of off the device learns starts no other one.
const COMPAT_REVOKE_AGAIN_MS = 30000;

/** A device learned from a node that the delegation of a key is off, and its user did not turn
 *  it off on this device: the delegations the nodes before the rebuild hold for the account are
 *  revoked once. Another device that still ran a program before the rebuild may have handed
 *  them a delegation after the turning off. */
function compatLearnedOff(keyId) {
  const now = native.nowMs();
  if (compatRevokeAt !== null && now >= compatRevokeAt && now - compatRevokeAt < COMPAT_REVOKE_AGAIN_MS) return;
  const key = deviceKey(keyId);
  if (key !== null) compatRevokeEarlier(key).then(noop, noop);
}

/** At an app that came to the screen, on a device that knows that the delegation of the key the
 *  account uses is not on (off, an off that waits for its confirmation, or no record of a
 *  setting): the delegations the nodes before the rebuild hold for the account are revoked once
 *  more. The revoke command of an earlier turning off may not have reached one of those nodes,
 *  and another device that still runs a program before the rebuild hands them a delegation again
 *  at each of its events. */
function compatKeepRevoked(key) {
  const now = native.nowMs();
  if (compatRevokeAt !== null && now >= compatRevokeAt && now - compatRevokeAt < COMPAT_REVOKE_AGAIN_MS) return;
  compatRevokeEarlier(key).then(noop, noop);
}

/** Sends the revoke command of the structure before the rebuild to every node of its pool, for the
 *  key the account uses. The command carries no secret, so those nodes are not verified. Once
 *  that pool is gone the backend answers 404 and nothing is sent. The outcome decides nothing. */
async function compatRevokeEarlier(key) {
  const judged = judgedKey();
  if (judged === null || judged.keyId !== key.keyId) return;
  compatRevokeAt = native.nowMs();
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
