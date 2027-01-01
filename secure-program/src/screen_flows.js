// What each protected screen does: the values the program hands it, its actions, and the procedure
// that opens it. The screens of the vault are in vault.js.

// ---- access_log ----

/** The setting a screen shows for a key: {state, days}. No record of a setting, a setting the
 *  device does not know and a turning off that waits for its confirmation show as off, with the
 *  period the next turning on offers. */
function shownSetting(setting, kept) {
  if (setting !== null && setting.state === "on" && !(kept !== null && kept.off_pending)) {
    return { state: "on", days: setting.days };
  }
  return { state: "off", days: kept === null ? FIRST_PERIOD_DAYS : kept.period_days };
}

/** The delegation period an action of a screen gave, or null: an integer from 1 to 30, or the
 *  decimal digits of one. The arguments a screen definition sends are templates and booleans, so a
 *  period chosen on a screen arrives as a string. */
function givenPeriod(value) {
  const days = typeof value === "string" && /^[1-9][0-9]?$/.test(value) ? Number(value) : value;
  return isPeriod(days) ? days : null;
}

/** A flag an action of a screen gave: true, or the string "true". Any other value is false. */
function givenFlag(value) {
  return value === true || value === "true";
}

/** A whole number an action of a screen gave: an integer from 0 to 9999, or the decimal digits of
 *  one without a leading zero. Any other value is null. */
function givenInteger(value) {
  const number = typeof value === "string" && /^(0|[1-9][0-9]{0,3})$/.test(value) ? Number(value) : value;
  return Number.isInteger(number) && number >= 0 && number <= 9999 ? number : null;
}

/** The values of the access log screen for one key, from what the device keeps: nothing is read
 *  yet. */
function keptLogValues(view) {
  const keyId = view.selected;
  const kept = keyId === null ? null : keptDelegation(keyId);
  const read = keyId === null ? null : readStored("log." + keyId);
  view.seen = kept === null ? null : kept.setting;
  view.confirmed = false;
  view.rows = [];
  return {
    selected: keyId, selected_current: keyId !== null && keyId === view.accountKeyId,
    read_state: keyId === null ? "read" : "reading",
    read_text: read === null || read.read_ms === 0 ? null : formatTime(read.read_ms, "stamp"),
    setting: shownSetting(view.seen, kept), setting_read: false, off_pending: kept !== null && kept.off_pending,
    days: [], has_more: false, older_state: "idle", summary: null,
  };
}

/** Hands the setting of the selected key to the screen as the device knows it now. read is
 *  whether a node stated it in this screen. anew is whether the screen shows another setting by
 *  this than it showed: a confirmation is then taken only after SCREEN_ARM_MS (reshowScreen). */
function showLogSetting(view, setting, read, anew) {
  const kept = keptDelegation(view.selected);
  view.seen = setting;
  if (read) view.confirmed = true;
  const values = {
    setting: shownSetting(setting, kept), setting_read: view.confirmed, off_pending: kept !== null && kept.off_pending,
  };
  if (anew === true) reshowScreen(view.session, values);
  else updateScreen(view.session, values);
}

/** Whether the screen of a view would show another setting {state, days} by shown than it shows. */
function showsAnother(view, shown) {
  const was = view.session.values.setting;
  return was.state !== shown.state || was.days !== shown.days;
}

/** Reads the first content of the selected key on the read line and hands it to the screen, then
 *  counts the uses of the last seven days page by page. A read the user left behind (another key,
 *  a closed screen) hands nothing. A read a newer read of the same key waits behind hands nothing
 *  it read; when it could not read, it says so, so the screen does not go on saying that it reads
 *  for the time of two reads. While the second command of a first turning on of the key is on its
 *  way, the action that turned the delegation on is over and the user looks at what it showed: a
 *  read that shows another setting then is taken as in followSecond, and a confirmation waits
 *  SCREEN_ARM_MS from it. */
function startLogRead(view) {
  const keyId = view.selected;
  const key = view.keys.get(keyId);
  if (key === undefined) return;
  view.reads += 1;
  const mine = view.reads;
  const wanted = function () { return !view.session.ended && view.selected === keyId; };
  const current = function () { return wanted() && view.reads === mine; };
  onLine("read", async function () {
    if (!current()) return;
    const first = await readFirst(key);
    if (!current()) {
      if (wanted() && !first.events_read) updateScreen(view.session, { read_state: "unread" });
      return;
    }
    view.rows = first.rows;
    const kept = keptDelegation(keyId);
    view.seen = first.setting_read ? first.setting : kept === null ? null : kept.setting;
    if (first.setting_read) view.confirmed = true;
    const shown = shownSetting(view.seen, kept);
    const values = {
      read_state: first.events_read ? "read" : "unread",
      read_text: first.read_ms === 0 ? null : formatTime(first.read_ms, "stamp"),
      setting: shown, setting_read: view.confirmed, off_pending: kept !== null && kept.off_pending,
      days: rowDays(view.rows), has_more: first.has_more, older_state: "idle",
    };
    if (secondOnItsWay(keyId) !== null && showsAnother(view, shown)) reshowScreen(view.session, values);
    else updateScreen(view.session, values);
    if (first.first !== null) {
      fillSummary(key, first.first, function (counted) {
        if (current()) updateScreen(view.session, { summary: counted });
      }).then(noop, noop);
    }
  }).then(noop, noop);
}

/** The key of the selected key when it is the key the account uses; invalid_state otherwise: the
 *  delegation of a key the account does not use is not turned on. */
function currentLogKey(view) {
  const key = view.keys.get(view.selected);
  if (key === undefined || view.selected !== view.accountKeyId) throw fail("invalid_state", "not the key of the account");
  return key;
}

/** The screen and the second command of a first turning on (sendSecond). The action or the
 *  procedure that turned the delegation on ended when the first command was confirmed, and the
 *  second command is on its way. Once it is over, and the screen still shows that key, the screen
 *  follows what the device keeps when the answers stated a setting, and the first content is read
 *  anew. When the screen shows another setting by that (another setting came to lead between the
 *  two commands), a confirmation is taken only after SCREEN_ARM_MS from then: the user confirms
 *  what the screen shows now. A command that gave way to a turning off is not followed: that
 *  turning off shows what it came to. Returns the promise of that following, or null when no
 *  second command of the key is on its way. One command is followed once by one screen. */
function followSecond(view, keyId) {
  const over = secondOnItsWay(keyId);
  if (over === null) return null;
  if (view.following !== null && view.following.over === over) return view.following.done;
  const done = over.then(function (stated) {
    if (view.following !== null && view.following.over === over) view.following = null;
    if (stated === GAVE_WAY || view.session.ended || view.selected !== keyId) return;
    if (stated !== "unknown") {
      const kept = keptDelegation(keyId);
      const setting = kept === null ? null : kept.setting;
      showLogSetting(view, setting, true, showsAnother(view, shownSetting(setting, kept)));
    }
    startLogRead(view);
  }).then(noop, noop);
  view.following = { over: over, done: done };
  return done;
}

/** The setting a set command of the screen names. A confirmation the user gave while the second
 *  command of a first turning on of the key is on its way waits for that command to be over and
 *  for the screen to have followed it (followSecond), before the time of the change begins: two
 *  set commands of one device are never with the nodes at one time, and the command of the user
 *  names the setting the second command left. When the screen shows another setting {state, days}
 *  after that than it showed at the press (the answers of the second command stated a setting
 *  another command had recorded in between), the confirmation is not taken, with too_early, the
 *  failure of a confirmation that came before the screen showed what it shows: a period is set
 *  and a delegation turned on only from a screen that showed the setting. No command leaves for
 *  it. A screen that closed while it waited takes no confirmation either. */
async function afterSecond(view, key) {
  const pressed = view.session.values.setting;
  const followed = followSecond(view, key.keyId);
  if (followed === null) return view.seen;
  await followed;
  if (view.session.ended) throw fail("screen_closed", "access_log");
  const shown = view.session.values.setting;
  if (shown.state !== pressed.state || shown.days !== pressed.days) throw fail("too_early", "the setting the screen showed");
  return view.seen;
}

/** One operation on the setting of the selected key. operation returns whether a node confirmed
 *  that the setting is recorded. The screen follows what the device keeps afterwards, whatever the
 *  operation came to, and the first content is read anew: the rows of the setting records changed.
 *  An operation that left the second command of a first turning on on its way is followed once
 *  more when that command is over (followSecond). */
async function logOperation(view, operation) {
  const keyId = view.selected;
  try {
    const confirmed = await operation();
    if (view.selected === keyId) {
      const kept = keptDelegation(keyId);
      showLogSetting(view, kept === null ? null : kept.setting, confirmed);
    }
  } catch (error) {
    if (view.selected === keyId) {
      const kept = keptDelegation(keyId);
      showLogSetting(view, kept === null ? null : kept.setting, failureCode(error) === "setting_changed");
    }
    throw error;
  } finally {
    if (view.selected === keyId) startLogRead(view);
    followSecond(view, keyId);
  }
  return {};
}

/** open_access_log: shows the records and the setting of the delegation of every master key of
 *  the device. Which keys it reads does not follow what the backend says: the backend names the
 *  key the account uses, and no more. The screen is drawn at once from what the device keeps and
 *  filled as the reads come. */
async function openAccessLogProcedure(args, turn) {
  const keys = new Map();
  for (const key of deviceKeys()) keys.set(key.keyId, key);
  const judged = await settled(judgeKey(turn));
  const account = readStored("account");
  const accountKeyId = judged.ok ? judged.value.keyId : account === null ? null : account.key_id;
  const order = Array.from(keys.keys()).sort(function (a, b) {
    return a === accountKeyId ? -1 : b === accountKeyId ? 1 : a < b ? -1 : 1;
  });
  const view = {
    session: null, keys: keys, accountKeyId: accountKeyId, selected: order.length === 0 ? null : order[0],
    seen: null, confirmed: false, rows: [], reads: 0, following: null,
  };
  const values = Object.assign({
    keys: order.map(function (keyId) { return { key_id: keyId, short: keyId.slice(0, 4), current: keyId === accountKeyId }; }),
    character_name: declaredName(args.character_name), character_name_subject: declaredName(args.character_name_subject),
  }, keptLogValues(view));
  const actions = {
    refresh: { confirm: false, run: async function () {
      if (view.selected === null) return {};
      updateScreen(view.session, { read_state: "reading" });
      startLogRead(view);
      return {};
    } },
    load_older: { confirm: false, run: async function () {
      const keyId = view.selected;
      const key = view.keys.get(keyId);
      if (key === undefined) return {};
      updateScreen(view.session, { older_state: "reading" });
      const mine = view.reads;
      onLine("read", async function () {
        const page = await settled(readOlder(key));
        if (view.session.ended || view.selected !== keyId || view.reads !== mine) return;
        if (!page.ok) {
          updateScreen(view.session, { older_state: "unread" });
          return;
        }
        view.rows = view.rows.concat(page.value.rows);
        updateScreen(view.session, { days: rowDays(view.rows), has_more: page.value.has_more, older_state: "idle" });
      }).then(noop, noop);
      return {};
    } },
    select_key: { confirm: false, run: async function (given) {
      if (!view.keys.has(given.key_id)) throw fail("invalid_input", "key_id");
      view.selected = given.key_id;
      updateScreen(view.session, keptLogValues(view));
      startLogRead(view);
      followSecond(view, view.selected);
      return {};
    } },
    set_delegation: { confirm: true, run: async function (given, actionTurn) {
      if (typeof given.enabled !== "boolean") throw fail("invalid_input", "enabled");
      if (given.enabled) {
        const key = currentLogKey(view);
        const days = view.session.values.setting.days;
        return logOperation(view, async function () {
          const seen = await afterSecond(view, key);
          return (await changeSetting(key, days, seen, actionTurn)).changed;
        });
      }
      const key = view.keys.get(view.selected);
      if (key === undefined) throw fail("invalid_state", "no key");
      return logOperation(view, async function () { return (await turnOff(key, actionTurn)).confirmed; });
    } },
    set_days: { confirm: true, run: async function (given, actionTurn) {
      const days = givenPeriod(given.days);
      if (days === null) throw fail("invalid_input", "days");
      const key = currentLogKey(view);
      if (view.session.values.setting.state !== "on") throw fail("invalid_state", "the delegation is off");
      return logOperation(view, async function () {
        const seen = await afterSecond(view, key);
        return (await changeSetting(key, days, seen, actionTurn)).changed;
      });
    } },
  };
  let session = null;
  session = await showScreen("access_log", values, Object.assign(actions, closingActions(function () { endScreen(session, {}); })));
  view.session = session;
  if (view.selected !== null) {
    startLogRead(view);
    // The second command of a first turning on can be on its way when the screen opens: the screen
    // of the key creation closed when the first command was confirmed.
    followSecond(view, view.selected);
  }
  // The procedure ends with {} however the screen closed.
  return { finished: session.finished.then(function () { return {}; }, function () { return {}; }) };
}

// ---- key_create ----

/** create_key: the screen on which the user confirms the making of the master key. The
 *  confirmation of that screen is the operation of the user that turns the delegation of the key
 *  on for the first time. A key that replaces the key of the account also loses what the app kept
 *  under the keys of the old app key root; the screen says so (identity_key) when the backend said
 *  the account has an account identity key. An account without one sees the screen without those
 *  words. */
async function createKeyProcedure(args, turn) {
  const judged = await judgeKey(turn);
  if (judged.keyState === "present") throw fail("invalid_state", judged.keyState);
  const replace = judged.keyState === "waiting";
  let session = null;
  session = await showScreen("key_create", {
    mode: replace ? "replace" : "first", period_days: FIRST_PERIOD_DAYS,
    identity_key: replace && judged.identityKey === true,
    character_name: declaredName(args.character_name), character_name_subject: declaredName(args.character_name_subject),
  }, Object.assign({
    confirm: { confirm: true, run: async function (given, actionTurn) {
      endScreen(session, await makeKey(judged, replace, actionTurn));
      return {};
    } },
  }, closingActions(function () { cancelScreen(session); })));
  return session;
}

// ---- mail_app_password ----

/** The mail account name an ordinary screen gave, as the screen may show it: a value that is no
 *  text, is longer than DECLARED_IDENTITY_CHARS or holds a line break or a control character is
 *  the empty text. The value is not cut: a cut value would be another account name. */
function declaredIdentity(value) {
  return typeof value === "string" && Array.from(value).length <= DECLARED_IDENTITY_CHARS && !hasControl(value) ? value : "";
}

/** enter_app_password: the screen on which the user enters the mail app password. The value comes
 *  to the program as the argument of the action of that screen only, and goes into the record. */
async function enterAppPasswordProcedure(args, turn) {
  const judged = await presentKey(turn);
  await ensureOn(judged.key, turn);
  let session = null;
  session = await showScreen("mail_app_password", { identity: declaredIdentity(args.identity) }, Object.assign({
    submit: { confirm: true, run: async function (given, actionTurn) {
      endScreen(session, await saveAppPassword(judged, { username: given.username, password: given.password, request_id: "" }, actionTurn));
      return {};
    } },
  }, closingActions(function () { cancelScreen(session); })));
  return session;
}

// ---- key_transfer ----

// The screen of the transfer of this runtime, or null.
let transferScreen = null;
// Whether the screen of the transfer is being opened.
let transferOpening = false;

const TRANSFER_SHOWN_FAILURES = ["code_mismatch", "expired", "taken", "declined", "cancelled"];

/** The values of the transfer screen for the transfer as it stands. A device that asks for the key
 *  shows the stage requested from the moment its screen opens, while its request goes out. */
function transferValues() {
  const run = transferRun;
  const approving = run !== null && run.role === "approving";
  let failure = null;
  if (run !== null && transferTerminal(run.phase)) {
    failure = TRANSFER_SHOWN_FAILURES.indexOf(run.failure) >= 0 ? run.failure
      : TRANSFER_SHOWN_FAILURES.indexOf(run.phase) >= 0 ? run.phase : null;
  }
  return {
    role: approving ? "approving" : "requesting", stage: run === null ? "requested" : run.phase,
    code: transferShownCode(), failure: failure,
    device: approving ? declaredName(run.device.model) : null,
  };
}

/** Opens the screen of the transfer of this runtime. A transfer in progress that the user leaves
 *  is cancelled (declined on the device that was asked to approve it); a transfer that ended is
 *  closed. The screen closes also when the backend could not be told: the transfer then ends at
 *  the backend when its time is over. */
async function openTransferScreen() {
  let session = null;
  const leave = async function (actionTurn) {
    const told = await settled(cancelTransfer(actionTurn));
    if (!told.ok) resetTransfer();
    if (!session.ended) endScreen(session, {});
    return {};
  };
  transferOpening = true;
  try {
    session = await showScreen("key_transfer", transferValues(), {
      approve: { confirm: true, run: async function (given, actionTurn) {
        await approveTransfer(actionTurn);
        return {};
      } },
      decline: { confirm: false, run: function (given, actionTurn) { return leave(actionTurn); } },
      submit_code: { confirm: true, run: async function (given, actionTurn) {
        await enterTransferCode(given.code, actionTurn);
        return {};
      } },
      cancel: { confirm: false, run: function (given, actionTurn) { return leave(actionTurn); } },
      close: { confirm: false, run: function (given, actionTurn) { return leave(actionTurn); } },
      back: { confirm: false, run: function (given, actionTurn) { return leave(actionTurn); } },
    });
  } finally {
    transferOpening = false;
  }
  transferScreen = session;
  session.finished.then(function () { return true; }, function () { return false; }).then(function (left) {
    if (transferScreen === session) transferScreen = null;
    // The screen went away without the user leaving it there. A transfer in progress has no screen
    // any more: a request that waits for the approval is taken up again at the next wake, and any
    // other transfer is cancelled.
    const run = transferRun;
    if (left || run === null || !transferActive()) return;
    if (run.role === "approving" && run.phase === "pending_approval") {
      forgetTransfer();
      return;
    }
    onLine("user", async function () {
      if (transferRun !== run) return;
      const told = await settled(cancelTransfer(newTurn(REQUEST_TIMEOUT_MS)));
      if (!told.ok && transferRun === run) resetTransfer();
    }).then(noop, noop);
  });
  updateScreen(session, transferValues());
  return session;
}

/** Shows the transfer of a master key on its protected screen: the open screen follows the
 *  transfer, and a request another device of the account made opens the screen on which the user
 *  approves it. When another protected screen is open the request is left for the next wake. */
function transferScreenShow() {
  if (transferScreen !== null) {
    if (transferRun !== null) updateScreen(transferScreen, transferValues());
    return;
  }
  const run = transferRun;
  if (transferOpening || run === null || run.role !== "approving" || run.phase !== "pending_approval") return;
  onLine("user", openTransferScreen).then(noop, function () {
    if (transferRun === run && run.phase === "pending_approval") forgetTransfer();
  });
}

/** begin_transfer: the device without the key the account uses opens the screen of the transfer
 *  and asks for the key; the user enters the code the other device shows on that screen. No
 *  request goes out on an app build that cannot show the screen. The procedure ends when the
 *  screen closed: with the key state, or with cancelled when the key did not arrive. */
async function beginTransferProcedure(args, turn) {
  const judged = await judgeKey(turn);
  if (judged.keyState !== "waiting") throw fail("invalid_state", judged.keyState);
  if (transferRun !== null && !transferActive()) forgetTransfer();
  const session = await openTransferScreen();
  try {
    await beginTransfer(turn);
  } catch (error) {
    cancelScreen(session, error);
    await session.finished.then(noop, noop);
    throw error;
  }
  return {
    finished: session.finished.then(noop, noop).then(function () {
      const now = judgedKey();
      const kept = readStored("account");
      const held = kept !== null && deviceKey(kept.key_id) !== null;
      if (!held) throw fail("cancelled", "key_transfer");
      return { key_state: now !== null ? now.keyState : "present" };
    }),
  };
}
