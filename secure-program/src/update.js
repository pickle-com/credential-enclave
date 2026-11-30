// The served program: the running program receives the source of a higher version from the
// backend, verifies it, and hands it to the app binary.

// When this runtime checked the served program last (null: not yet).
let programCheckedAt = null;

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

/** Looks whether the backend serves a program of a higher version and hands the first source that
 *  verifies to the app binary. The releases are looked at from the highest version down, and at
 *  most PROGRAM_CANDIDATES sources are received. A list, a source or a verification that fails
 *  ends the check without a hand-over, and the running program runs on: no answer of the backend
 *  stops it. A device whose env is local hands over the last release listed without verification
 *  whenever its SHA-256, or the SHA-256 of the definition of the protected screens the backend
 *  serves with it, differs from what the app runs and holds, at every check. An app build that
 *  receives and replaces the program by itself has no hand-over, and the check does nothing.
 *
 *  The backend serves the definition of the protected screens of a release beside its source. The
 *  program hands it over as it came: the app binary draws it only when its bytes have the SHA-256
 *  the source names. */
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
    if (last !== null && (last.sha256 !== running.sha256 || (last.screens !== null && last.screens !== held))) candidates = [last];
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
    const screens = served.value.screens;
    await native.programAccept(typeof screens === "string" && screens !== ""
      ? { version: candidate.version, source: source, screens: screens }
      : { version: candidate.version, source: source });
    return;
  }
}
