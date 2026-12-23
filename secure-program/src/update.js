// The served program: the running program receives the source of a higher version from the
// backend, verifies it, and hands it to the app binary.

// When this runtime checked the served program last (null: not yet).
let programCheckedAt = null;

// The sources this runtime handed to the app binary: made counts the ones the app binary took
// (programAccept ended without a failure), making the ones it is taking right now.
const handOvers = { made: 0, making: 0 };

/** Whether the app binary holds a program of a higher version this runtime handed to it, or is
 *  taking one right now. Such an app binary puts this runtime away for that program as soon as no
 *  procedure is in progress and no protected screen is open, and a request this runtime gave it
 *  shortly before may end there without reaching the backend. Work that goes on after the
 *  procedure or the action that started it asks this (firstOn). A source the app binary did not
 *  take leaves nothing with it, and an app build without the hand-over never holds one. */
function handedOver() {
  return handOvers.made > 0 || handOvers.making > 0;
}

/** One element of the list of the served releases, {version, sha256}, or null. */
function servedRelease(value) {
  return isObject(value) && Number.isSafeInteger(value.version) && value.version >= 1 && isHex(value.sha256, 64)
    ? { version: value.version, sha256: value.sha256, screens: isHex(value.screens_sha256, 64) ? value.screens_sha256 : null }
    : null;
}

/** Whether what the backend served for the release listed is the source of a program release that
 *  verifies: the proof is the record of a program release in the public ledger, its statement
 *  names the SHA-256 of the UTF-8 bytes of the source and the version listed, that version is
 *  higher than the running one, and the operator signature approves it for the env of the device. */
function servedSourceVerifies(served, listed, runningVersion, env) {
  try {
    const statement = verifyProof(member(served, "proof"), "program");
    if (statement.sha256 !== hex(sha256(utf8(served.source)))) return false;
    if (statement.version !== listed.version || !(statement.version > runningVersion)) return false;
    verifyOperatorSignature(member(served, "operator_signature"), statement, env);
    return true;
  } catch (error) {
    if (failureCode(error) === "cancelled") throw error;
    return false;
  }
}

/** The SHA-256 a source names for the definition of its protected screens: 64 hexadecimal
 *  digits, null when the source names no definition, and undefined when the source does not state
 *  it on the line the assembly writes. */
function namedScreens(source) {
  const found = /\n {2}const SCREENS_DIGEST = (?:null|"([0-9a-f]{64})");\n/.exec(source);
  if (found === null) return undefined;
  return found[1] === undefined ? null : found[1];
}

/** Looks whether the backend serves a program of a higher version and hands the first source that
 *  verifies to the app binary. The releases are looked at from the highest version down, and at
 *  most PROGRAM_CANDIDATES sources are received. A list, a source or a verification that fails
 *  ends the check without a hand-over, and the running program runs on: no answer of the backend
 *  stops it. A device whose env is local hands over the last release listed without verification
 *  whenever its SHA-256, or the SHA-256 of the definition of the protected screens the backend
 *  serves with it, differs from what the app runs and holds, at every check. A developer edits a
 *  source without raising its version, so such a device takes a release of the running version,
 *  and it takes none of a lower version. An app build that receives and replaces the program by
 *  itself has no hand-over, and the check does nothing.
 *
 *  The backend serves the definition of the protected screens of a release beside its source. A
 *  source that names a definition is handed over only together with the definition whose bytes
 *  have the SHA-256 it names. A version is handed over once, so a device that took the source
 *  without its definition would run that version without the screens of that version until the
 *  next release. Such a release is passed over as one that does not verify, and the next check
 *  receives it again. The app binary draws a definition only when its bytes have the SHA-256 the
 *  running source names. */
async function checkProgram() {
  if (!has("programAccept")) return;
  const env = deviceEnv();
  const now = native.nowMs();
  if (env !== "local" && programCheckedAt !== null && now >= programCheckedAt &&
      now - programCheckedAt < PROGRAM_CHECK_INTERVAL_MS) {
    return;
  }
  programCheckedAt = now;
  const running = programInfo();
  const listed = await api("GET", "/api/secure/v4/program", null, { running: String(running.version) });
  const releases = [];
  for (const item of Array.isArray(listed.releases) ? listed.releases : []) {
    const release = servedRelease(item);
    if (release !== null) releases.push(release);
  }
  let candidates = [];
  if (env === "local") {
    const last = releases.length > 0 ? releases[releases.length - 1] : null;
    const held = isHex(running.screens_sha256, 64) ? running.screens_sha256 : null;
    if (last !== null && last.version >= running.version &&
        (last.sha256 !== running.sha256 || (last.screens !== null && last.screens !== held))) {
      candidates = [last];
    }
  } else {
    candidates = releases
      .filter(function (release) { return release.version > running.version; })
      .sort(function (a, b) { return b.version - a.version; })
      .slice(0, PROGRAM_CANDIDATES);
  }
  for (const candidate of candidates) {
    const served = await settled(api("GET", "/api/secure/v4/program/" + String(candidate.version)));
    if (!served.ok) {
      if (failureCode(served.error) === "cancelled") throw served.error;
      continue;
    }
    const source = served.value.source;
    if (typeof source !== "string" || source === "") continue;
    if (env !== "local" && !servedSourceVerifies(served.value, candidate, running.version, env)) continue;
    const screens = typeof served.value.screens === "string" && served.value.screens !== "" ? served.value.screens : null;
    if (env !== "local") {
      const named = namedScreens(source);
      if (typeof named === "string" && (screens === null || hex(sha256(utf8(screens))) !== named)) continue;
    }
    // The app binary may put this runtime away from the moment it takes the source: the hand-over
    // counts from before the call, and not at all when the call fails.
    handOvers.making += 1;
    try {
      await native.programAccept(screens !== null
        ? { version: candidate.version, source: source, screens: screens }
        : { version: candidate.version, source: source });
      handOvers.made += 1;
    } finally {
      handOvers.making -= 1;
    }
    return;
  }
}
