// The protected screens: the SHA-256 of the definition the app binary draws them from, the one
// screen this runtime has open, and the panels it has open.

// The SHA-256 (64 hexadecimal digits) of the definition of the protected screens this program was
// released with, or null for a program released without one. The definition is no part of this
// source: an app binary draws the definition whose bytes have this SHA-256, and no other. The
// assembly puts the value into the line below from secure-program/SCREENS_SHA256.
/* @screens_digest */

// The protected screen this runtime opened and did not close (a session of showScreen), or null.
let openScreen = null;

// The panels this runtime opened and the app did not take away (sessions of showPanel), by their
// place. A panel is a protected screen that stands at a place of an ordinary screen instead of
// taking the whole display: the ordinary screen names the place (anchor), and the app binary
// draws the panel there. One place holds one panel, and panels of several places stand together.
const openPanels = new Map();

/** Whether the app build draws panels. A build with protected screens and without panels opens
 *  every protected screen over the whole display. */
function hasPanels() {
  return has("screenOpen") && native.deviceInfo().panels === true;
}

/** A procedure that opens a protected screen. The opening runs on the user line within
 *  PROCEDURE_DEADLINE_MS; the procedure ends when its screen closed, and the time the screen is
 *  open holds the user line for no one: every action of the screen is a piece of work of that
 *  line by itself. open(args, turn) returns the session of the screen it opened. */
function screenProcedure(open) {
  return function (args) {
    const given = isObject(args) ? args : {};
    return onLine("user", function () { return open(given, newTurn(PROCEDURE_DEADLINE_MS)); })
      .then(function (session) { return session.finished; });
  };
}

/** A text of the operator domain as a protected screen shows it in the place its definition sets:
 *  at most DECLARED_TEXT_CHARS characters, no line break, no control character. */
function declaredName(value) {
  return declaredText(value, DECLARED_TEXT_CHARS);
}

/** Opens the protected screen name with values and returns its session once the screen is on the
 *  display. Every key a later update changes is among values. actions: {name: {confirm, run}}.
 *  run(args, turn) is one piece of work of the user line; an action marked confirm that arrives
 *  within SCREEN_ARM_MS of the moment the screen came to the display (or the app came back to it)
 *  does nothing and fails with too_early: a press the user began on an ordinary screen confirms
 *  nothing. The session: {values, finished, ended}. finished is the outcome of the procedure that
 *  opened the screen: the result endScreen gave, or the failure cancelled when the screen was
 *  closed without one or went away without the program closing it.
 *
 *  The failure screen_busy says the screen cannot come to the display now: another protected
 *  screen is open, or the app is not on the display (the user left it, or a window of the system
 *  covers it, while the procedure waited for the backend and the nodes). An ordinary screen shows
 *  nothing for it and the user presses again. Without the second case the app binary would refuse
 *  the opening with screen_unavailable, the failure of an app build that cannot draw the screen,
 *  and the ordinary screen would tell the user of an up-to-date app to update it. */
function showScreen(name, values, actions) {
  return openSession(name, null, values, actions);
}

/** Opens the protected screen name as a panel at the place anchor of an ordinary screen and
 *  returns its session once the panel is on the display. The session is the one of showScreen.
 *  A panel takes no closing action: the user leaves it by pressing outside of it, and the app
 *  takes it away when its place is gone. An action marked confirm waits SCREEN_ARM_MS from the
 *  moment the panel came to the display like the one of a screen: the press that opened the panel
 *  began on an ordinary screen.
 *
 *  A panel whose procedure ended with a result (settleScreen) stays at its place until the app
 *  takes it away. An opening at that place takes it away first. */
async function showPanel(name, anchor, values, actions) {
  const standing = openPanels.get(anchor);
  if (standing !== undefined) {
    if (!standing.settled) throw fail("screen_busy", name);
    await Promise.resolve(standing.id === null ? null : native.screenClose({ id: standing.id })).then(noop, noop);
    screenEnded(standing, true);
  }
  return openSession(name, anchor, values, actions);
}

/** close_panel: takes the panel of a place away. An ordinary screen calls it when it leaves the
 *  form of that place for good (a card that turns to another way of signing in): what the user
 *  entered on that panel is gone, and the procedure that opened the panel ends with cancelled when
 *  it had not ended. A place without a panel is passed over. */
async function closePanelProcedure(args) {
  const session = openPanels.get(textOf(args.anchor));
  if (session === undefined) return {};
  if (!session.settled) {
    cancelScreen(session);
    return {};
  }
  await Promise.resolve(session.id === null ? null : native.screenClose({ id: session.id })).then(noop, noop);
  screenEnded(session, true);
  return {};
}

async function openSession(name, anchor, values, actions) {
  if (openScreen !== null || appState().foreground !== true) throw fail("screen_busy", name);
  if (anchor !== null && openPanels.has(anchor)) throw fail("screen_busy", name);
  const session = {
    name: name, anchor: anchor, id: null, armedAt: null, values: values, ended: false, outcome: null, settled: false,
  };
  session.finished = new Promise(function (resolve, reject) {
    session.resolve = resolve;
    session.reject = reject;
  });
  session.finished.then(noop, noop);
  const handlers = {};
  Object.keys(actions).forEach(function (action) {
    const entry = actions[action];
    handlers[action] = function (args) {
      const given = isObject(args) ? args : {};
      if (entry.confirm === true && !armed(session)) {
        return Promise.reject(fail("too_early", action));
      }
      return onLine("user", function () {
        // An action that waited behind the one that closed the screen does nothing.
        if (session.ended || session.outcome !== null) throw fail("screen_closed", action);
        return entry.run(given, newTurn(PROCEDURE_DEADLINE_MS));
      });
    };
  });
  const request = {
    screen: name, values: values, actions: handlers,
    onClose: function (told) { screenEnded(session, member(told, "reason") === "closed"); },
  };
  if (anchor === null) {
    openScreen = session;
  } else {
    openPanels.set(anchor, session);
    request.anchor = anchor;
  }
  let opened = null;
  try {
    opened = await native.screenOpen(request);
  } catch (error) {
    forgetSession(session);
    session.ended = true;
    throw error;
  }
  session.id = opened.id;
  if (session.ended) {
    // The session of the account ended while the screen came to the display.
    Promise.resolve(native.screenClose({ id: opened.id })).then(noop, noop);
    throw fail("cancelled", name);
  }
  session.armedAt = native.nowMs();
  return session;
}

function forgetSession(session) {
  if (openScreen === session) openScreen = null;
  if (session.anchor !== null && openPanels.get(session.anchor) === session) openPanels.delete(session.anchor);
}

/** The screen of a session is gone. byProgram is whether the program closed it. */
function screenEnded(session, byProgram) {
  forgetSession(session);
  if (session.ended) return;
  session.ended = true;
  if (byProgram && session.outcome !== null && session.outcome.failure === null) session.resolve(session.outcome.result);
  else session.reject(byProgram && session.outcome !== null ? session.outcome.failure : fail("cancelled", session.name));
}

/** Hands new values to the screen of a session. Only keys the screen was opened with change. */
function updateScreen(session, values) {
  if (session.ended || session.id === null) return;
  Object.keys(values).forEach(function (key) { session.values[key] = values[key]; });
  Promise.resolve(native.screenUpdate({ id: session.id, values: values })).then(noop, noop);
}

/** Changes the values of a screen so that what a confirmation on it means is no more what it was
 *  (the places a value is bound to, the setting of a delegation). An action marked confirm waits
 *  SCREEN_ARM_MS from this moment: the user confirms what the screen shows now, not what it showed
 *  at the press. */
function reshowScreen(session, values) {
  updateScreen(session, values);
  if (session.armedAt !== null) session.armedAt = native.nowMs();
}

/** Whether a confirmation on the screen of a session is taken now: SCREEN_ARM_MS passed since the
 *  screen came to the display, the app came back to it, or what a confirmation means changed. An
 *  action that confirms only in some of its cases asks this itself. */
function armed(session) {
  return session.armedAt !== null && native.nowMs() - session.armedAt >= SCREEN_ARM_MS;
}

/** Closes the screen of a session and ends the procedure that opened it with result. */
function endScreen(session, result) {
  closeSession(session, { result: result, failure: null });
}

/** Closes the screen of a session and ends the procedure that opened it with a failure (cancelled
 *  without one). */
function cancelScreen(session, failure) {
  closeSession(session, { result: null, failure: failure === undefined ? fail("cancelled", session.name) : failure });
}

/** Ends the procedure that opened the screen of a session with result and leaves the screen on the
 *  display with the values given: what the user entered stays where it was while the ordinary
 *  screen acts on the result. No action of the screen is taken after it. */
function settleScreen(session, result, values) {
  if (session.ended || session.outcome !== null) return;
  updateScreen(session, values);
  session.outcome = { result: result, failure: null };
  session.settled = true;
  session.resolve(result);
}

/** Closes the screen of a session with an outcome. The first outcome stands: a screen that is
 *  being closed is not closed with another one. */
function closeSession(session, outcome) {
  if (session.ended || session.outcome !== null) return;
  session.outcome = outcome;
  const done = function () { screenEnded(session, true); };
  Promise.resolve(session.id === null ? null : native.screenClose({ id: session.id })).then(done, done);
}

/** The two actions every screen takes: close, and back (what the back gesture of Android sends).
 *  Both are the same function. */
function closingActions(close) {
  const entry = { confirm: false, run: async function () { close(); return {}; } };
  return { close: entry, back: entry };
}

/** The app came to the screen while a protected screen is open: the short time in which a
 *  confirming action is not taken is counted anew. */
function screenForegrounded() {
  if (openScreen !== null && openScreen.armedAt !== null) openScreen.armedAt = native.nowMs();
  openPanels.forEach(function (session) {
    if (session.armedAt !== null) session.armedAt = native.nowMs();
  });
}

/** Closes the protected screen and the panels this runtime has open, when the session of the
 *  account ended. */
function closeOpenScreen() {
  if (openScreen !== null) cancelScreen(openScreen);
  Array.from(openPanels.values()).forEach(function (session) {
    if (!session.settled) {
      cancelScreen(session);
      return;
    }
    Promise.resolve(session.id === null ? null : native.screenClose({ id: session.id })).then(noop, noop);
    screenEnded(session, true);
  });
}

/** The device owner authentication before a saved value is shown: auth_failed when it does not
 *  pass. The time of it is time of the user. */
async function ownerAuthentication(turn) {
  const passed = await turn.user(native.deviceOwnerAuth(""));
  if (passed !== true) throw fail("auth_failed", "device owner authentication");
}

/** Shows a saved value on the screen of a session as its value revealed, and takes it back after
 *  REVEAL_MS. counted is whether the screen shows the time that is left: the value reveal_seconds
 *  is then the whole seconds left, handed anew as each second ends. */
function revealOn(session, value, counted) {
  const shown = {};
  session.revealed = shown;
  const until = native.nowMs() + REVEAL_MS;
  updateScreen(session, counted === true ? { revealed: value, reveal_seconds: REVEAL_MS / 1000 } : { revealed: value });
  const count = async function () {
    for (;;) {
      const left = until - native.nowMs();
      if (session.revealed !== shown) return;
      if (!(left > 0)) break;
      if (counted !== true) {
        await sleepFor(left);
      } else {
        // To the end of the second that is running: the screen then shows one second less.
        const seconds = Math.ceil(left / 1000);
        await sleepFor(left - (seconds - 1) * 1000);
        if (session.revealed === shown && seconds > 1) updateScreen(session, { reveal_seconds: seconds - 1 });
      }
    }
    if (session.revealed === shown) hideOn(session);
  };
  count().then(noop, noop);
}

function hideOn(session) {
  session.revealed = null;
  updateScreen(session, { revealed: null });
}
