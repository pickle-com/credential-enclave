// The delegation of a key: the setting the device keeps, the commands to the nodes, the renewal,
// the change of the setting, the turning off, and the requests that need a delegation at a node.

// ---- The kept setting ----

/** The kept setting of a key {setting, off_pending, period_days}, or null on a device that does
 *  not know the setting of the delegation of that key. */
function keptDelegation(keyId) {
  return readStored("delegation." + keyId);
}

/** Whether the device knows that the delegation of the key is on: the kept setting is on and no
 *  turning off of this device waits for its confirmation. A command that carries the user key is
 *  made by such a device, by a device whose user just pressed turning on or a period, and by a
 *  device that moves an on or a shorter period its user set in the structure before the rebuild
 *  (compatMigrate, compatReconcile). No other device makes one. */
function knowsOn(kept) {
  return kept !== null && kept.off_pending === false && kept.setting !== null && kept.setting.state === "on";
}

/** Whether two settings (a setting or null: no record of a setting) are the same. */
function sameSetting(a, b) {
  if (a === null || b === null) return a === b;
  return a.gen === b.gen && a.state === b.state && a.days === b.days;
}

/** Whether setting a leads setting b: the higher gen leads; with the same gen off leads on; with
 *  both on the fewer days lead. A setting leads "no record of a setting". */
function leads(a, b) {
  if (a === null) return false;
  if (b === null) return true;
  if (a.gen !== b.gen) return a.gen > b.gen;
  if (a.state !== b.state) return a.state === "off";
  return a.state === "on" && a.days < b.days;
}

/** Changes the kept setting of a key to a setting the device learned from a value a verified node
 *  signed (known: a setting, or null for no record of a setting) and publishes the values anew.
 *  The program does not ask whether known is later than what it kept: a record of on turns into
 *  off of the same gen when its time passes, and the setting is gone when the records are removed.
 *  A device that never kept a setting of the key does not keep "no record" here: keepNoRecord is
 *  the one place that does. A turning off that waits for its confirmation is confirmed by a
 *  setting of off, and only when marked is true: a node whose binding states a marking rule
 *  answered an off command with ok and that setting (carryCommands). A setting of off the device
 *  learned in another way (a list of the setting records, the answer to a renew command, the
 *  answer of a node of a release without the marking rule) changes the kept setting and confirms
 *  nothing: a node that reads the change marker of the key in the place of the setting records
 *  may not have read that off yet. "No record" does not confirm it either: the delegation is off
 *  then, but the off the user pressed is not recorded, and a set command that shows "no setting"
 *  (one made before the press and carried after it, or the move of what a user set before the
 *  rebuild on another device) would turn the delegation on. Such a device goes on sending the off
 *  command. */
function follow(keyId, known, marked) {
  const kept = keptDelegation(keyId);
  if (kept === null && known === null) return;
  const next = {
    setting: known === null ? null : { gen: known.gen, state: known.state, days: known.days },
    off_pending: kept === null ? false : kept.off_pending,
    period_days: kept === null ? FIRST_PERIOD_DAYS : kept.period_days,
  };
  if (known !== null && known.state === "on") next.period_days = known.days;
  if (known !== null && known.state === "off" && marked === true) next.off_pending = false;
  writeStored("delegation." + keyId, next);
  publishState();
  // The device learns that the delegation is off, and its user did not turn it off here.
  const knewOff = kept !== null && (kept.off_pending || (kept.setting !== null && kept.setting.state === "off"));
  if (known !== null && known.state === "off" && !knewOff) compatLearnedOff(keyId);
}

// What the runtime remembers of each key, in memory only: running (the commands in progress),
// started (a count that rises with every command that starts), gate (the commandGate: the commands
// of one key run one after another), renewedAt (when the last renewal came to a result), settling
// (the work of keepNoRecord in progress) and deadlineMs (the latest end of the delegation the
// nodes stated in their answers to the last command; 0 when none stated one).
const commandStates = new Map();

function commandState(keyId) {
  let state = commandStates.get(keyId);
  if (state === undefined) {
    state = { running: 0, started: 0, gate: Promise.resolve(), renewedAt: null, settling: null, deadlineMs: 0 };
    commandStates.set(keyId, state);
  }
  return state;
}

/** Keeps "no record of a setting" for a key on a device that never kept a setting of it, after a
 *  read by a verified node found no record (timeMs: the time that node wrote into the list). It is
 *  the one place that does, and only for the key the account uses. What the user set before the
 *  rebuilt structure is moved first (compatMigrate): nothing is kept while the earlier setting
 *  could not be read or its command was not confirmed, so the next read does this again. */
function keepNoRecord(key, timeMs) {
  const state = commandState(key.keyId);
  if (state.settling !== null) return state.settling;
  const judged = judgedKey();
  if (judged === null || judged.keyId !== key.keyId || keptDelegation(key.keyId) !== null) return Promise.resolve();
  const work = (async function () {
    const moved = await compatMigrate(key, timeMs);
    if (moved === null || keptDelegation(key.keyId) !== null) return;
    writeStored("delegation." + key.keyId, { setting: null, off_pending: false, period_days: moved.period_days });
    publishState();
  })();
  state.settling = work.then(noop, noop).then(function () { state.settling = null; });
  return state.settling;
}

/** For a device that never kept a setting of a key and read setting records of it: what this
 *  device knows of the setting before the rebuild may still have to be moved (compatReconcile).
 *  One such work, or one work of keepNoRecord, runs at a time for a key. Resolves to "none",
 *  "followed" or "pending". */
function settleEarlier(key, records, setting, timeMs) {
  const state = commandState(key.keyId);
  const outcomeOf = function () { return keptDelegation(key.keyId) === null ? "pending" : "followed"; };
  if (state.settling !== null) return state.settling.then(outcomeOf);
  let outcome = "pending";
  const work = (async function () { outcome = await compatReconcile(key, records, setting, timeMs); })();
  state.settling = work.then(noop, noop).then(function () { state.settling = null; });
  return state.settling.then(function () { return outcome; });
}

// ---- The commands ----

/** A random first_gen: an integer of at least 1 and below 2^52. */
function randomGen() {
  const bytes = bytesOf(native.randomBytes(7));
  let value = bytes[0] & 0x0f;
  for (let i = 1; i < 7; i += 1) value = value * 256 + bytes[i];
  return value === 0 ? 1 : value;
}

/** The first_gen a device carries in the commands of a key that can make the first setting record
 *  of that key: a set command that shows no setting, and an off command. A node gives the first
 *  on of a key the first_gen of the set command that turned it on. A node of a release without
 *  the marking rule gives the first off of a key the first_gen of its off command; a node of the
 *  marking rule gives that off the generation 2^52 plus half that number, which is above every
 *  first on. The device keeps the value it made for the key, {gen, made_ms}, and carries it
 *  while its clock is within FIRST_GEN_LIFE_MS of the time it made the value. Otherwise it makes
 *  a random one and keeps that before a command carries it.
 *
 *  A device makes several such commands for one key: the user presses on once more after a
 *  change no node confirmed, the move of what the user set before the rebuild goes out at every
 *  read that finds no record, and an off command goes out again until a node confirmed it. The
 *  connection of a node to the log store passes through the operator domain, which can hold the
 *  write of a record back and let it reach the store later. The commands a device makes for a
 *  key with one kept value carry one first_gen G. Where every first on of the key, and every
 *  first off a node without the marking rule recorded for it, is of such a command, every setting
 *  record of the key is (G, on, days), (G, off), or of a generation above G: every other record
 *  repeats a setting its node read, is of the generation after one, or is an off of 2^52 or
 *  above. A first on that arrives late is (G, on, days). It comes before no setting of a
 *  generation above G and not before the off of its own generation, and of two records of on of
 *  one generation the shorter period comes first. So it lengthens no period and turns on no
 *  delegation that is off, however long its write was held. Were the first_gen of each command
 *  its own, a first on that arrives late with the higher number would come before a shorter
 *  period the user set on the screen of another first on, and before the settings recorded on
 *  top of a first off of a node without the marking rule.
 *
 *  A value is not carried for longer: by the clock of the device, the time it is carried ends
 *  long before the records of the key are gone at the end of their retention, so a first record
 *  made after that gets another generation than the key had. */
function keptFirstGen(keyId) {
  const now = native.nowMs();
  const kept = readStored("first_gen." + keyId);
  if (kept !== null && Math.abs(now - kept.made_ms) < FIRST_GEN_LIFE_MS) return kept.gen;
  const gen = randomGen();
  writeStored("first_gen." + keyId, { gen: gen, made_ms: now });
  return gen;
}

/** The first_gen of an off command of a key: the one the device keeps for the key (keptFirstGen).
 *  A turning off waits for no write of that value: on a device whose store does not give or take
 *  it, the off command leaves all the same, with a random first_gen. That number is none a first
 *  on of the device carries, so for that command what keptFirstGen says of a first on that
 *  arrives late does not hold where a node without the marking rule records the first off. */
function offFirstGen(keyId) {
  try {
    return keptFirstGen(keyId);
  } catch (error) {
    if (failureCode(error) === "cancelled") throw error;
    return randomGen();
  }
}

/** The members every command begins with. base is {user_id, node, challenge, nonce} and, for a
 *  renew and a set command, peers_mark. */
function commandHead(type, base, key) {
  return {
    v: 4, type: type, user_id: base.user_id, node: base.node, challenge: base.challenge, nonce: base.nonce,
    sign_pk: key.signPk,
  };
}

/** The last member of a renew and of a set command whose device states that every node the
 *  backend named for it marks a change of a setting, and no member otherwise. A node reads the
 *  change marker of the key in the place of its setting records only for a delegation whose last
 *  such command states this. */
function peersMark(base) {
  return base.peers_mark === true ? { peers_mark: true } : {};
}

function renewCommand(key, base) {
  return Object.assign(commandHead("renew", base, key), { log_pk: key.logPk, user_key: key.userKey }, peersMark(base));
}

function setCommand(key, base, seen, days, firstGen) {
  return Object.assign(commandHead("set", base, key), {
    log_pk: key.logPk, user_key: key.userKey,
    seen: seen === null ? null : { gen: seen.gen, state: seen.state, days: seen.days },
    days: days, first_gen: firstGen,
  }, peersMark(base));
}

function offCommand(key, base, firstGen) {
  return Object.assign(commandHead("off", base, key), { log_pk: key.logPk, name_key: key.nameKey, first_gen: firstGen });
}

/** The envelope of a command for one node: the command signed with the account signing key and
 *  sealed so that only that node opens it. */
function sealCommand(key, node, command) {
  const payload = jsonBytes(command);
  const sig = native.ed25519Sign(key.signSeed, b64u(concat(utf8("pickle.secure.v4.command\n"), payload)));
  const signed = jsonBytes({ payload: b64u(payload), sig: sig });
  const sealed = native.hpkeSeal({
    kem: "x25519", kdf: "sha256", aead: "chacha20poly1305", recipientPublicKey: node.seal_pk,
    info: b64u(utf8("pickle.secure.v4.command")), aad: b64u(utf8(node.node)), plaintext: b64u(signed),
  });
  return { v: 4, node: node.node, enc: sealed.enc, ct: sealed.ciphertext };
}

/** The answer of a node to one command sent, or null: the signature verifies with the signing
 *  public key of the node verified, the nonce is the one of the command, the node and the key_id
 *  are those of the command, and the members have their forms. */
function readReply(carried, one, keyId) {
  const reply = openSigned(member(carried, "reply"), one.node.sign_pk, "pickle.secure.v4.reply\n");
  if (reply === null || reply.type !== "reply" || reply.command !== one.type || reply.nonce !== one.nonce ||
      reply.node !== one.node.node || reply.key_id !== keyId) {
    return null;
  }
  if (typeof reply.ok !== "boolean" || typeof reply.code !== "string" || typeof reply.setting_read !== "boolean" ||
      !(reply.setting === null || isSetting(reply.setting)) ||
      !Number.isSafeInteger(reply.deadline_ms) || reply.deadline_ms < 0) {
    return null;
  }
  return reply;
}

/** Whether one of the answers is the answer of a node that marks a change of a setting to a
 *  command of the type that says ok and states the setting wanted, or, for wanted null, a setting
 *  of off. Such a node wrote a new version of the change marker of the key before it answered,
 *  so every node that reads the change marker reads the setting anew before its next use. */
function markedBy(replies, type, wanted) {
  return replies.some(function (reply) {
    return reply.node_marks === true && reply.command === type && reply.ok === true && reply.setting_read === true &&
      reply.setting !== null && (wanted === null ? reply.setting.state === "off" : sameSetting(reply.setting, wanted));
  });
}

/** The request for the nodes of the assignment of the account, with the verification material of
 *  each and a challenge each of them issued for one command. */
function listNodes(turn) {
  return api("POST", "/api/secure/v4/nodes", {}, null, NODES_TIMEOUT_MS, turn);
}

/** The work of sendCommands inside the gate of the key. */
async function carryCommands(key, make, turn, guard, ahead) {
  const ended = function (failure) { return { replies: [], stated: "unknown", failure: failure }; };
  if (guard !== undefined && guard !== null) {
    const refused = guard();
    if (refused !== null) return ended(refused);
  }
  let listed = null;
  try {
    // A list asked for ahead serves this command when it came; otherwise the list is asked for now.
    const early = ahead === undefined || ahead === null ? null : await ahead;
    listed = early !== null && early.ok ? early.value : await listNodes(turn);
  } catch (error) {
    return ended(failureCode(error));
  }
  const userId = listed.user_id;
  if (typeof userId !== "string" || userId === "") return ended("unavailable");
  const named = Array.isArray(listed.nodes) ? listed.nodes : [];
  const verified = [];
  const taken = new Set();
  for (const item of named) {
    if (!isObject(item) || typeof item.route !== "string" || typeof item.challenge !== "string") continue;
    let node = null;
    try {
      node = verifyNode(item.material);
    } catch (error) {
      node = null;
    }
    if (node === null || taken.has(node.node)) continue;
    taken.add(node.node);
    verified.push({ route: item.route, challenge: item.challenge, node: node });
  }
  if (verified.length === 0) return ended("node_unverified");
  // Every node the backend named verified, each once, and the binding of each states a marking
  // rule: no node of the assignment records a setting without a new version of the change marker.
  const peers = verified.length === named.length && verified.every(function (one) { return one.node.marks === true; });
  const sent = verified.map(function (one) {
    const nonce = native.randomBytes(16);
    const command = make({
      user_id: userId, node: one.node.node, challenge: one.challenge, nonce: nonce, peers_mark: peers,
    });
    return { route: one.route, node: one.node, nonce: nonce, type: command.type, envelope: sealCommand(key, one.node, command) };
  });
  // The backend carries at most eight commands in one request.
  const groups = [];
  for (let at = 0; at < sent.length; at += 8) groups.push(sent.slice(at, at + 8));
  const outcomes = await Promise.all(groups.map(function (group) {
    return settled(api("POST", "/api/secure/v4/commands", {
      commands: group.map(function (one) { return { route: one.route, envelope: one.envelope }; }),
    }, null, COMMAND_TIMEOUT_MS, turn));
  }));
  const replies = [];
  groups.forEach(function (group, index) {
    const outcome = outcomes[index];
    const carried = outcome.ok && Array.isArray(outcome.value.replies) ? outcome.value.replies : [];
    group.forEach(function (one, at) {
      const reply = readReply(carried[at], one, key.keyId);
      if (reply === null) return;
      // Whether the node that answered marks a change: read from its binding, not from its answer.
      reply.node_marks = one.node.marks === true;
      replies.push(reply);
    });
  });
  let stated = "unknown";
  let deadline = 0;
  for (const reply of replies) {
    if (reply.ok === true && reply.deadline_ms > deadline) deadline = reply.deadline_ms;
    if (reply.setting_read !== true) continue;
    if (stated === "unknown" || leads(reply.setting, stated)) stated = reply.setting;
  }
  if (replies.length > 0) commandState(key.keyId).deadlineMs = deadline;
  if (stated !== "unknown") follow(key.keyId, stated, markedBy(replies, "off", null));
  return { replies: replies, stated: stated, failure: null };
}

/** Sends one command to every node of the assignment of the account that verifies. make(base)
 *  returns the command for one node from {user_id, node, challenge, nonce}. The work holds the
 *  gate of the key; guard, when given, is asked once the gate is held and names the failure that
 *  ends the work before a request is sent. Returns {replies, stated, failure}: replies are the
 *  answers that passed the checks, stated the setting that leads among the answers that read the
 *  setting (a setting, null for no record of a setting, or "unknown"), failure the name of what
 *  ended the work before a command was sent, or null. The kept setting follows stated. This
 *  function throws no failure. Of the node that answered, an answer keeps whether its binding
 *  states a marking rule (node_marks) and nothing else. ahead, when given, is the settled outcome
 *  of a request for the nodes that was sent before this work began (listNodes): its list serves
 *  this command when it came, so the command leaves without waiting for that request. */
async function sendCommands(key, make, turn, guard, ahead) {
  const state = commandState(key.keyId);
  state.started += 1;
  state.running += 1;
  const run = state.gate.then(function () { return carryCommands(key, make, turn, guard, ahead); });
  const over = function () { state.running -= 1; };
  state.gate = run.then(over, over);
  try {
    if (turn === undefined || turn === null) return await run;
    return await within(Math.max(0, turn.remaining()), run);
  } catch (error) {
    return { replies: [], stated: "unknown", failure: failureCode(error) };
  }
}

/** The guard of a command that carries the user key by itself (a renewal): the device knows that
 *  the delegation of the key is on at the time the command is made. */
function renewGuard(key) {
  return function () { return knowsOn(keptDelegation(key.keyId)) ? null : "delegation_off"; };
}

function sendRenew(key, turn) {
  return sendCommands(key, function (base) { return renewCommand(key, base); }, turn, renewGuard(key));
}

/** Sends the off command of a key to every verified node of the assignment. The commands of one
 *  sending carry one first_gen, the one the device keeps for the key (offFirstGen). */
function sendOff(key, turn) {
  const firstGen = offFirstGen(key.keyId);
  return sendCommands(key, function (base) { return offCommand(key, base, firstGen); }, turn);
}

/** A turn of limitMs that ends no later than the turn it is part of. */
function innerTurn(limitMs, turn) {
  return newTurn(turn === undefined || turn === null ? limitMs : Math.min(limitMs, Math.max(0, turn.remaining())));
}

// ---- The renewal ----

/** Whether one of the answers to a command says that its node holds the delegation of the key. */
function delegationPlaced(sent) {
  return sent.replies.some(function (reply) { return reply.ok === true && reply.deadline_ms > 0; });
}

/** The renewal of the delegation of the key the account uses, at an app that came to the screen.
 *  A device on which a turning off waits for its confirmation sends the off command once, every
 *  time. A device that knows that the delegation is not on revokes the delegations of the nodes
 *  before the rebuild once more (compatKeepRevoked). A device that does not know that the
 *  delegation is on reads the setting from the list of
 *  the setting records first, with a request that carries no user key, and ends unless that
 *  setting is on. Then the renew command goes to every verified node of the assignment. A renewal
 *  after which a node holds the delegation is not repeated within RENEW_INTERVAL_MS, and neither
 *  is a read that found the setting not on. A renewal no node took (the backend or the nodes did
 *  not answer, or every answer is a failure) is tried again at the next event, so a user who
 *  opens the app once more a moment later does not wait for the interval. */
async function renew(key) {
  if (appState().foreground !== true) return;
  const state = commandState(key.keyId);
  const kept = keptDelegation(key.keyId);
  if (kept !== null && !knowsOn(kept)) compatKeepRevoked(key);
  if (kept !== null && kept.off_pending) {
    await sendOff(key);
    return;
  }
  const now = native.nowMs();
  if (state.renewedAt !== null && now >= state.renewedAt && now - state.renewedAt < RENEW_INTERVAL_MS) return;
  if (!knowsOn(kept)) {
    const read = await readSetting(key);
    if (!read.read) return;
    const after = keptDelegation(key.keyId);
    // A setting that was just moved went out as a set command, which placed the delegation. A
    // device that still keeps nothing reads again at the next event.
    if (read.moved || read.setting === null || read.setting.state !== "on" || !knowsOn(after)) {
      if (after !== null) state.renewedAt = native.nowMs();
      return;
    }
  }
  const sent = await sendRenew(key);
  // The interval begins once a node holds the delegation, or once the answers stated a setting
  // that is not on (the device then reads the list at the next event, with the same interval).
  if (delegationPlaced(sent) || (sent.stated !== "unknown" && !knowsOn(keptDelegation(key.keyId)))) {
    state.renewedAt = native.nowMs();
  }
}

/** Sends the off command for every other master key of the device whose turning off waits for its
 *  confirmation. The key the account uses is the work of renew. */
async function resendOffs(judged) {
  for (const key of deviceKeys()) {
    if (judged.key !== null && key.keyId === judged.key.keyId) continue;
    const kept = keptDelegation(key.keyId);
    if (kept !== null && kept.off_pending) await sendOff(key);
  }
}

// ---- The change of the setting and the turning off ----

/** Sends one set command of a key to every verified node of the assignment: shown is the setting
 *  the command shows (null: no record of a setting), days the period it sets. A node reads the
 *  first_gen of a command that shows no setting, and of no other. */
function sendSet(key, shown, days, firstGen, turn, ahead) {
  return sendCommands(key, function (base) { return setCommand(key, base, shown, days, firstGen); }, turn, null, ahead);
}

/** What the answers to one set command come to. shown is the setting the command showed and target
 *  the setting it sets. Returns {setting: target, changed: true} when the setting that leads among
 *  the answers is target and a node that marks a change of a setting answered the command with ok
 *  and that setting. Fails with change_unconfirmed when no answer stated a setting (the program
 *  does not send the command again by itself), when target leads and no node that marks a change
 *  answered so, and when the answers state shown; with setting_changed when another setting
 *  leads. The kept setting followed the setting the answers stated in each case (sendCommands). */
function changeOutcome(sent, shown, target) {
  if (sent.stated === "unknown") throw fail("change_unconfirmed", sent.failure === null ? "" : sent.failure);
  if (sameSetting(sent.stated, target)) {
    // A change is confirmed like a turning off: by a node that marks a change. Such a node wrote
    // a new version of the change marker before it answered, so every node reads the setting
    // anew before its next use. That counts for a shorter period, which takes the user key from
    // the nodes earlier, and a device cannot tell which change shortens what the nodes go by:
    // the setting its screen showed may be one a node without the marking rule recorded and a
    // node that reads the change marker never read. So every change is confirmed this way.
    if (!markedBy(sent.replies, "set", target)) throw fail("change_unconfirmed", "not marked");
    return { setting: target, changed: true };
  }
  // The answers state the setting the screen showed: no one changed it, and no node recorded the
  // change (a node that read that setting records the change unless it cannot).
  if (sameSetting(sent.stated, shown)) throw fail("change_unconfirmed", "not recorded");
  throw fail("setting_changed");
}

/** Whether a setting the answers stated is the on a screen showed, one generation on: an on of
 *  the generation after shown with the period of shown. A node records such a setting for the
 *  second command of a first turning on (firstOn) and for a change that sets the period the key
 *  has. The delegation is on for the period the screen showed in either case. */
function sameOnAfter(stated, shown) {
  return stated !== "unknown" && stated !== null && shown.state === "on" && stated.state === "on" &&
    stated.gen === shown.gen + 1 && stated.days === shown.days;
}

/** The first turning on of a key by an operation of the user: the screen showed no setting. Two
 *  set commands leave, one after the other. The first shows no setting and carries the first_gen
 *  G the device keeps for the key (keptFirstGen): a node records (G, on, days) for it. Once that
 *  is confirmed (changeOutcome) the second shows that setting and sets the same period: a node
 *  records (G + 1, on, days) for it only when the setting it read is (G, on, days). So the second
 *  command turns no delegation on and sets no period the user did not just set.
 *
 *  The second generation tells this turning on from the move of what a user set before the
 *  rebuild. That move turns a delegation on with one set command that shows no setting, which
 *  leaves the on of one generation, and a device that never kept a setting of the key moves the
 *  off or the shorter period of its old ledger onto a key whose setting records are all the on of
 *  one generation (compatReconcile; the programs from version 103 on hold that condition). A
 *  turning on the user pressed in the rebuilt structure leaves two generations, so no such device
 *  takes it for the move.
 *
 *  The turning on is the first command, and what the second comes to changes nothing of the
 *  outcome. When no answer to the second states a setting, the key may hold the on of one
 *  generation until the user changes the setting again: the program does not send the command
 *  again by itself. When another setting leads by then (a command of another device changed the
 *  setting between the two commands, or a record whose write was held back reached the log
 *  store), the kept setting follows it and the screen shows it. The list of
 *  the nodes for the second command is asked for before the first leaves, so the second leaves as
 *  soon as the first is confirmed: a device that reads the setting records between the two
 *  records reads the on of one generation. Returns {setting, changed: true}: setting is the one
 *  the answers to the second command stated, or the first on when they stated none. */
async function firstOn(key, days, turn) {
  const first = { gen: keptFirstGen(key.keyId), state: "on", days: days };
  const ahead = settled(listNodes(turn));
  changeOutcome(await sendSet(key, null, days, first.gen, turn), null, first);
  const again = await sendSet(key, first, days, randomGen(), turn, ahead);
  return { setting: again.stated === "unknown" ? first : again.stated, changed: true };
}

/** Turns the delegation of a key on for days (1 to 30), by an operation of the user. seen is the
 *  setting the screen the user operated was showing (null: no record of a setting). Returns
 *  {setting, changed: true} when a node that marks a change of a setting confirmed the change, and
 *  fails with change_unconfirmed or setting_changed otherwise (changeOutcome); the kept setting
 *  follows the setting the answers stated in each case.
 *
 *  A screen that showed no setting: the first turning on of the key (firstOn). The command
 *  carries the first_gen the device keeps for the key (keptFirstGen); where the device has to
 *  make that value and its store does not take it, the change ends with store_failed before a
 *  command leaves.
 *
 *  A screen that showed a setting: one command that shows it. When the setting that leads among
 *  the answers is the on the screen showed, one generation on (sameOnAfter), and not the setting
 *  this change sets, the command is made once more with that setting as the one shown: the
 *  screen showed the delegation on for the period it has, and the generation alone differs. Any
 *  other setting ends the change with setting_changed. */
async function changeSetting(key, days, seen, turn) {
  const own = innerTurn(CHANGE_DEADLINE_MS, turn);
  const kept = keptDelegation(key.keyId);
  if (kept !== null && kept.off_pending) {
    writeStored("delegation." + key.keyId, { setting: kept.setting, off_pending: false, period_days: kept.period_days });
  }
  if (seen === null) return firstOn(key, days, own);
  let shown = seen;
  let sent = await sendSet(key, shown, days, randomGen(), own);
  if (sameOnAfter(sent.stated, shown) && sent.stated.days !== days) {
    shown = sent.stated;
    sent = await sendSet(key, shown, days, randomGen(), own);
  }
  return changeOutcome(sent, shown, { gen: shown.gen + 1, state: "on", days: days });
}

/** Turns the delegation of a key off. The device keeps that the user pressed it before a command
 *  leaves, and from then on makes no command that carries the user key of that key. Returns
 *  {confirmed}: whether the setting the answers state is a setting of off and a node that marks a
 *  change of a setting answered the off command with ok and a setting of off. The answer of a
 *  node of a release without the marking rule confirms nothing, whatever it states: the off it
 *  recorded adds no version to the change marker, and a node that reads the change marker in the
 *  place of the setting records would go on using the key. An answer that states "no record"
 *  does not confirm it either: its node could not record the off. The delegations the nodes of
 *  the structure before the rebuild hold are revoked as well (compatRevokeEarlier). */
async function turnOff(key, turn) {
  const own = innerTurn(CHANGE_DEADLINE_MS, turn);
  const kept = keptDelegation(key.keyId);
  writeStored("delegation." + key.keyId, {
    setting: kept === null ? null : kept.setting, off_pending: true,
    period_days: kept === null ? FIRST_PERIOD_DAYS : kept.period_days,
  });
  publishState();
  compatRevokeEarlier(key).then(noop, noop);
  const sent = await sendOff(key, own);
  return {
    confirmed: sent.stated !== "unknown" && sent.stated !== null && sent.stated.state === "off" &&
      markedBy(sent.replies, "off", null),
  };
}

// ---- The requests that need a delegation at a node ----

/** Passes when the device knows that the delegation of the key is on, after reading the setting
 *  when it does not. Otherwise delegation_off when the device knows a setting that is not on (or
 *  that no setting is recorded), unavailable when it could not learn the setting, and the failure
 *  of the read when the list could not be read. So a user who turned the delegation off learns it
 *  before entering a value. */
async function ensureOn(key, turn) {
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const kept = keptDelegation(key.keyId);
    if (knowsOn(kept)) return;
    if (kept !== null && kept.off_pending) throw fail("delegation_off");
    const read = await readSetting(key, turn);
    if (!read.read) throw fail(read.failure);
    // A read a command overlapped is not followed; the setting is read once more.
    if (read.followed) break;
  }
  const kept = keptDelegation(key.keyId);
  if (knowsOn(kept)) return;
  // A device that still keeps nothing did not learn the setting (what the user set before the
  // rebuild could not be moved yet): that is no delegation the user turned off.
  throw fail(kept === null ? "unavailable" : "delegation_off");
}

/** Sends a request that a node handles only with a delegation of the key. When the backend
 *  answers 409 grant_required, the renew command goes out once (the interval of renew does not
 *  apply) and the request is sent once more. */
async function withGrant(key, request, turn) {
  try {
    return await request();
  } catch (error) {
    if (!(failureCode(error) === "grant_required" && error.status === 409)) throw error;
  }
  const sent = await sendRenew(key, turn);
  if (!knowsOn(keptDelegation(key.keyId))) throw fail("delegation_off");
  if (sent.failure !== null) throw fail(sent.failure);
  if (delegationPlaced(sent)) commandState(key.keyId).renewedAt = native.nowMs();
  return await request();
}
