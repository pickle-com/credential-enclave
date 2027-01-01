// The procedures the ordinary screens call, the events of the app, and what the program registers.

/** A procedure of the user line: the work runs after the work before it on that line, within
 *  PROCEDURE_DEADLINE_MS without the time the user spends. Arguments the work does not know are
 *  passed over. */
function userProcedure(work) {
  return function (args) {
    const given = isObject(args) ? args : {};
    return onLine("user", function () { return work(given, newTurn(PROCEDURE_DEADLINE_MS)); });
  };
}

/** A procedure that reads the records: it runs on the read line and waits for no procedure of the
 *  user line. */
function readProcedure(work) {
  return function (args) {
    const given = isObject(args) ? args : {};
    return onLine("read", function () { return work(given); });
  };
}

/** A procedure that differs by what the app build can do: screens is the procedure of a build with
 *  protected screens, earlier the one of a build without. A build that has none of the two for a
 *  name does not know that procedure. The build is asked when the procedure is called. */
function byBuild(screens, earlier) {
  return function (args) {
    const procedure = has("screenOpen") ? screens : earlier;
    if (procedure === null) return Promise.reject(fail("unknown_procedure", ""));
    return procedure(args);
  };
}

async function syncProcedure(args, turn) {
  const judged = await judgeKey(turn);
  wake();
  return { key_state: judged.keyState };
}

const PROCEDURES = {
  sync: byBuild(userProcedure(syncProcedure), userProcedure(compatSync)),
  create_key: byBuild(screenProcedure(createKeyProcedure),
    userProcedure(function (args, turn) { return compatMakeKey(false, turn); })),
  reset_key: byBuild(null, userProcedure(function (args, turn) { return compatMakeKey(true, turn); })),
  begin_transfer: byBuild(screenProcedure(beginTransferProcedure), userProcedure(compatBeginTransfer)),
  enter_transfer_code: byBuild(null, userProcedure(compatEnterTransferCode)),
  approve_transfer: byBuild(null, userProcedure(compatApproveTransfer)),
  cancel_transfer: byBuild(null, userProcedure(compatCancelTransfer)),
  poll_transfer: byBuild(null, userProcedure(compatPollTransfer)),
  open_access_log: byBuild(screenProcedure(openAccessLogProcedure), null),
  create_key_without_delegation: byBuild(screenProcedure(createKeyWithoutDelegationProcedure), null),
  replace_key_without_delegation: byBuild(screenProcedure(replaceKeyWithoutDelegationProcedure), null),
  open_identity_keys: byBuild(screenProcedure(openIdentityKeysProcedure), null),
  connect: userProcedure(connect),
  manage_repositories: userProcedure(manageRepositories),
  set_connection_writes: userProcedure(setConnectionWrites),
  enter_app_password: byBuild(screenProcedure(enterAppPasswordProcedure), null),
  connect_app_password: byBuild(null, userProcedure(compatConnectAppPassword)),
  begin_app_password_setup: byBuild(userProcedure(beginAppPasswordSetup), userProcedure(compatBeginMailSetup)),
  cancel_app_password_setup: byBuild(
    userProcedure(function (args, turn) { return cancelAppPasswordSetup(turn); }), userProcedure(compatCancelMailSetup)),
  open_login: byBuild(screenProcedure(openLoginProcedure), null),
  open_card: byBuild(screenProcedure(openCardProcedure), null),
  open_secret: byBuild(screenProcedure(openSecretProcedure), null),
  open_secret_add: byBuild(screenProcedure(openSecretAddProcedure), null),
  close_panel: byBuild(userProcedure(closePanelProcedure), null),
  store_login: byBuild(null, userProcedure(compatStoreLogin)),
  store_card: byBuild(null, userProcedure(compatStoreCard)),
  store_secret: byBuild(null, userProcedure(compatStoreSecret)),
  update_secret: byBuild(null, userProcedure(compatUpdateSecret)),
  reveal_secret: byBuild(null, userProcedure(compatRevealSecret)),
  delete_secret: byBuild(null, userProcedure(compatDeleteSecret)),
  reveal_login_password: byBuild(null, userProcedure(compatRevealLoginPassword)),
  set_delegation: byBuild(null, userProcedure(compatSetDelegation)),
  set_grant_days: byBuild(null, userProcedure(compatSetGrantDays)),
  read_log: byBuild(null, readProcedure(compatReadLog)),
  read_log_page: byBuild(null, function (args) {
    const before = compatPageCursor(member(args, "before_ms"));
    if (before !== null) compatOpenPage(before);
    return readProcedure(compatReadLogPage)(args);
  }),
};

/** One event of the app. An app build without the operation appState tells its events under
 *  other names (compatEvent). A failure of the handling is dropped. */
function onEvent(name, payload) {
  try {
    if (has("appState")) handleEvent(name, payload);
    else compatEvent(name, payload);
  } catch (error) {
    return undefined;
  }
  return undefined;
}

globalThis.secureProgram = {
  version: VERSION,
  procedures: PROCEDURES,
  onEvent: onEvent,
  protectedScreensDigest: SCREENS_DIGEST,
};
