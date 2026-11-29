// What each protected screen does: the values the program hands it, its actions, and the procedure
// that opens it.

/** Shows the transfer of a master key on its protected screen. */
function transferScreenShow() {
  return undefined;
}

async function createKeyProcedure() {
  throw fail("screen_unavailable", "key_create");
}

async function beginTransferProcedure() {
  throw fail("screen_unavailable", "key_transfer");
}

async function openAccessLogProcedure() {
  throw fail("screen_unavailable", "access_log");
}

async function enterAppPasswordProcedure() {
  throw fail("screen_unavailable", "mail_app_password");
}

async function openLoginProcedure() {
  throw fail("screen_unavailable", "vault_login");
}

async function openCardProcedure() {
  throw fail("screen_unavailable", "vault_card");
}

async function openSecretProcedure() {
  throw fail("screen_unavailable", "vault_secret");
}

async function openSecretAddProcedure() {
  throw fail("screen_unavailable", "vault_secret_add");
}
