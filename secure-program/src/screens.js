// The protected screens: the definition the app binary draws them from, and the one screen this
// runtime has open.

// The definition of the protected screens. The assembly puts it into the line below from
// secure-program/screens/: tokens, styles and motion of shared.json, one component per file of
// components/ with its texts in every language, the names of the protected screens, the images.
/* @screens */

// The protected screen this runtime opened and did not close: {id, name, armedAt, values, done}.
// null when none is open.
let openScreen = null;

/** A procedure that opens a protected screen: it runs on the user line within
 *  PROCEDURE_DEADLINE_MS, without the time its screen is open. */
function screenProcedure(work) {
  return function (args) {
    const given = isObject(args) ? args : {};
    return onLine("user", function () { return work(given, newTurn(PROCEDURE_DEADLINE_MS)); });
  };
}

/** The app came to the screen while a protected screen is open: the short time in which a
 *  confirming action is not taken is counted anew. */
function screenForegrounded() {
  if (openScreen !== null) openScreen.armedAt = native.nowMs();
}

/** Closes the protected screen this runtime has open, when the session of the account ended. */
function closeOpenScreen() {
  const screen = openScreen;
  if (screen === null) return;
  openScreen = null;
  try {
    native.screenClose({ id: screen.id });
  } catch (error) {
    return;
  }
}
