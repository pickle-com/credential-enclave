//! The mail calls: the node signs in to a mail service with the mail application password of
//! a record and reads a mailbox or sends a message.
//!
//! The addresses of a mail service are constants of this source and no part of a definition
//! release: a mail application password goes to them and to no other address. Adding a mail
//! service is a node release.
//!
//! | Mail service | Reading (IMAP) | Sending (SMTP) |
//! | --- | --- | --- |
//! | `naver_mail` | `imap.naver.com`, port 993, TLS from the start | `smtp.naver.com`, port 465, TLS from the start |
//!
//! The responses of the IMAP server are read by the reader of this program (`crate::imap`),
//! which reads what the commands of a mail call need and passes over the rest. This module
//! sends those commands and decides what a response is to the command it answers.
//!
//! What a mail service answered to a command is a result of the call, not a failure of it: a
//! caller tells a mailbox that does not exist, a password the service refuses and a message
//! the service rejects from a service that could not be reached ([`Refused`]).
//!
//! The memory of a call follows what the call reads: a call takes the body memory of the node
//! as the input of its connection arrives, and a server cannot make a call hold more than the
//! input bound of its connection, whatever it declares ([`Allowance`]).

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use credential_enclave_protocol::encoding::{b64u, to_json};
use credential_enclave_protocol::limits::BODY_BYTES;
use credential_enclave_protocol::record::MAIL_PROVIDER;
use credential_enclave_protocol::secret::Secret;
use credential_enclave_protocol::ProtocolError;
use serde::Serialize;
use serde_json::Value;
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, BufWriter,
    ReadBuf,
};
use zeroize::Zeroizing;

use crate::imap::{self, Code, Condition, Fetched, Response, Status, Step};
use crate::limits::{Refusal, Reservation};
use crate::platform::Stream;
use crate::response_check::{self, Withheld};
use crate::state::Node;

/// The host and the port a mail application password of `naver_mail` signs in to for
/// reading.
pub const IMAP_ADDRESS: (&str, u16) = ("imap.naver.com", 993);
/// The host and the port it signs in to for sending.
pub const SMTP_ADDRESS: (&str, u16) = ("smtp.naver.com", 465);
/// The mail service of these addresses, as the `provider` of a record names it.
pub const PROVIDER: &str = MAIL_PROVIDER;

/// The time limit of the act of a mail call. It is also the budget of the opening of a mail
/// connection: a failed attempt is repeated within half of it.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the node waits for a server to close a connection it said goodbye on.
const GOODBYE_LIMIT: Duration = Duration::from_secs(2);

/// Protocol input the IMAP connection of a folder listing or of a search accepts: 4 MiB. A
/// UID set or headers above it end the connection: the search has to be narrowed.
const LISTING_INPUT_BYTES: usize = 4 * 1024 * 1024;
/// Protocol input the IMAP connection of the read of one message accepts: the longest
/// message and 1 MiB of protocol around it.
const MESSAGE_INPUT_BYTES: usize = BODY_BYTES + 1024 * 1024;
/// Protocol input the IMAP connection of a verification accepts: the greeting of the server
/// and its answer to the login.
const LOGIN_INPUT_BYTES: usize = 64 * 1024;
/// Protocol input an SMTP connection accepts.
const SMTP_INPUT_BYTES: usize = 64 * 1024;
/// The step in which the share of a mail call follows its protocol input.
const SHARE_STEP_BYTES: usize = 64 * 1024;

/// What a folder listing or a search holds at once per byte of its protocol input. The
/// responses are read one at a time, and a response is held as its text while it is read:
/// the buffer of a text grows by doubling, so a text holds up to three times its bytes at the
/// moment it grows. A listing keeps the JSON document it answers with, a search the numbers
/// of its `SEARCH` responses, then the header blocks of at most 50 messages, the JSON
/// document it makes of them and the copy the check of the response makes of that document.
/// Six covers the sum of each kind at its peak.
const LISTING_HELD_PER_BYTE: usize = 6;
/// What the read of one message holds at once per byte of its protocol input: the message,
/// and the copy the check of the response makes of it.
const MESSAGE_HELD_PER_BYTE: usize = 2;
/// The most bytes a connection to the IMAP server takes from its stream in one read.
const IMAP_READ_BYTES: usize = 16 * 1024;
/// The longest text of one response of the IMAP server a connection reads: its lines without
/// the octets of its literals.
const RESPONSE_TEXT_BYTES: usize = LISTING_INPUT_BYTES;
/// What the declaration of a literal counts as, in bytes of protocol input, beside the octets
/// of the literal. The reader of the responses keeps 32 bytes for every literal of the
/// response it stands in, in two lists that grow by doubling: while one of them grows, the
/// reader holds three times those bytes. A server can declare a literal without an octet in
/// 4 bytes of a line, so without this count a response of such declarations would hold many
/// times the bytes it was counted as.
const LITERAL_INPUT_BYTES: usize = 96;

/// What a mail service answered to a command of a call, when it did not do what the call
/// asked for. The call answers with the status 200 and this word as its `result`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The service refused the sign-in with the mail application password of the record.
    Login,
    /// The service did not take the sign-in and did not say that the password is wrong: it
    /// does not let this account sign in now (too many connections, a limit, a service that
    /// is not available). The same password signs in later.
    SignIn,
    /// The service did not open the mailbox of that name.
    MailboxNotFound,
    /// The `UIDVALIDITY` of the mailbox is another one than the request names: this one.
    MailboxChanged(u32),
    /// The mailbox holds no message of that UID.
    MessageNotFound,
    /// The service refused another command.
    Command,
    /// `submit`: the service rejected the sender, a recipient or the message, with this
    /// reply code.
    Rejected(u16),
}

impl Refused {
    /// The word of the result.
    pub fn word(self) -> &'static str {
        match self {
            Refused::Login => "login_refused",
            Refused::SignIn => "sign_in_unavailable",
            Refused::MailboxNotFound => "mailbox_not_found",
            Refused::MailboxChanged(_) => "mailbox_changed",
            Refused::MessageNotFound => "message_not_found",
            Refused::Command => "command_refused",
            Refused::Rejected(_) => "rejected",
        }
    }
}

/// How a mail call ended without what it asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailError {
    /// The service answered and refused.
    Refused(Refused),
    /// The service could not be reached, its connection ended before the answer to a command,
    /// or it sent bytes that are no answer. `used` says whether the node began to write the
    /// sign-in.
    Unreachable { used: bool },
    /// A message above 64 MiB, or above the size the service states for a submission.
    TooLarge,
    /// The body memory of the node has no room for what the call reads.
    Memory(Refusal),
    /// `submit`: the node began to write the message and received no final reply, or one
    /// that says neither that the service took the message nor that it rejected it. The node
    /// does not know whether the message was sent.
    OutcomeUnknown,
}

/// A failure of one connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Broken {
    /// The connection ended or failed, its input bound was reached, or the server sent bytes
    /// that are no response.
    Lost,
    /// The body memory of the node has no room for the input of the connection.
    Memory(Refusal),
}

impl Broken {
    /// The failure of a call whose connection broke after the node began to write the
    /// sign-in.
    fn after_sign_in(self) -> MailError {
        match self {
            Broken::Lost => MailError::Unreachable { used: true },
            Broken::Memory(refusal) => MailError::Memory(refusal),
        }
    }
}

/// The part of the share of a read that follows its protocol input ([`Allowance`]): for every
/// byte the read takes from its IMAP connection, for every octet of a literal the server
/// declares and for every declaration, this part grows by what the read holds per byte of
/// input, in whole steps of [`SHARE_STEP_BYTES`], before the reader of the responses takes
/// the byte. When the body memory has no room for a step, the input of the read ends there.
pub struct InputShare {
    held: Reservation,
    /// What the read holds at once per byte of its input.
    held_per_byte: usize,
}

impl InputShare {
    /// The part of a read that holds `held_per_byte` bytes at once per byte of its input,
    /// counted under `held`.
    fn new(held: Reservation, held_per_byte: usize) -> InputShare {
        InputShare {
            held,
            held_per_byte,
        }
    }

    /// Raises the part to what the read holds of `accounted` bytes of input, in whole steps.
    /// A part that is that large already stays as it is.
    fn cover(&mut self, accounted: usize) -> Result<(), Refusal> {
        let needed = accounted
            .saturating_mul(self.held_per_byte)
            .div_ceil(SHARE_STEP_BYTES)
            .saturating_mul(SHARE_STEP_BYTES);
        match needed > self.held.bytes() {
            true => self.held.resize(needed),
            false => Ok(()),
        }
    }

    /// What the read holds of the body memory: the call keeps it for its response.
    pub fn into_held(self) -> Reservation {
        self.held
    }
}

/// Whether a `NO` reply to `LOGIN` says that the server refused the credentials. Two forms
/// count: the response code `AUTHENTICATIONFAILED`, and the text `Authentication failed`
/// that imap.naver.com sends with a response code of its own. A caller treats a connection
/// with this answer as one that needs a new mail application password, so every other `NO`
/// is told apart from it: it is [`Refused::SignIn`].
fn credentials_refused(status: &Status) -> bool {
    status.mentions(b"authenticationfailed") || status.mentions(b"authentication failed")
}

/// True for the account name and the mail application password a mail call signs in with:
/// the name is 1 to 64 ASCII letters, digits, `_`, `.` and `-`, with or without `@naver.com`
/// behind it, and the password is 8 to 256 bytes without a control character.
pub fn is_credential(username: &str, password: &str) -> bool {
    account_name(username).is_some()
        && (8..=256).contains(&password.len())
        && !password.chars().any(char::is_control)
}

/// The account name of a `username`: without white space around it, in lower case, without
/// `@naver.com`.
fn account_name(username: &str) -> Option<String> {
    let lower = username.trim().to_ascii_lowercase();
    let name = lower.strip_suffix("@naver.com").unwrap_or(&lower);
    let valid = (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte));
    valid.then(|| name.to_string())
}

/// The account name and the mail application password of a record. Only a mail call reads
/// them, and the password reaches the two addresses of this module and nothing else.
pub struct AppPassword {
    /// The account name, without `@naver.com`.
    name: String,
    /// The address of the account.
    identity: String,
    password: Secret<String>,
}

impl AppPassword {
    /// Reads the plaintext of a record of kind `app_password`. A mail call does this after
    /// the log store confirmed its record. A plaintext that is no JSON object, a `username`
    /// that is no account name and a `password` of another form are `record_invalid`: nothing
    /// goes to the mail service.
    pub fn of_plaintext(plaintext: &Secret<Vec<u8>>) -> Result<AppPassword, ProtocolError> {
        const INVALID: ProtocolError = ProtocolError::RecordInvalid;
        let value = Secret::new(
            serde_json::from_slice::<Value>(plaintext.expose_secret()).map_err(|_| INVALID)?,
        );
        let value = value.expose_secret();
        let username = value
            .get("username")
            .and_then(Value::as_str)
            .ok_or(INVALID)?;
        let password = value
            .get("password")
            .and_then(Value::as_str)
            .ok_or(INVALID)?;
        if !is_credential(username, password) {
            return Err(INVALID);
        }
        let name = account_name(username).ok_or(INVALID)?;
        Ok(AppPassword {
            identity: format!("{name}@naver.com"),
            name,
            password: Secret::new(password.to_string()),
        })
    }

    /// The address of the account: its name and `@naver.com`.
    pub fn identity(&self) -> &str {
        &self.identity
    }

    /// Searches what a call is about to hand to its caller (the names of mailboxes, headers,
    /// the bytes of a message) for the mail application password, by the readings and the
    /// forms of the check of a provider response. A payload that holds it does not leave.
    pub fn check(&self, payload: Vec<u8>) -> Result<Vec<u8>, Withheld> {
        let checked = response_check::check(&self.password, 200, Vec::new(), payload)?;
        Ok(checked.into_parts().2)
    }

    /// Reads the greeting of an IMAP connection and signs in. The connection delivers its
    /// protocol input within `allowance`. `wrote` is set once the node began to write the
    /// sign-in.
    async fn imap(
        &self,
        node: &Node,
        stream: Stream,
        allowance: Allowance,
        wrote: &mut bool,
    ) -> Result<ImapSession, MailError> {
        let mut connection = ImapConnection::new(stream, allowance);
        // The greeting of the server: a connection it refuses, or ends, carries no sign-in.
        let greeted = match connection.response().await {
            Ok(Response::Untagged(status)) => {
                matches!(status.condition, Condition::Ok | Condition::Preauth)
            }
            Ok(_) => false,
            Err(Broken::Memory(refusal)) => return Err(MailError::Memory(refusal)),
            Err(Broken::Lost) => false,
        };
        if !greeted {
            return Err(MailError::Unreachable { used: false });
        }
        *wrote = true;
        connection
            .login(&self.name, self.password.expose_secret())
            .await?;
        Ok(ImapSession {
            connection,
            in_step: true,
            answered: false,
            login_ms: node.now_ms(),
        })
    }

    /// Opens a connection to the IMAP address and signs in, and does so once more over a new
    /// connection when the first one ended before the server completed the sign-in: a server
    /// that ends a connection around the sign-in does not fail the call. `again` says
    /// whether the call started once more already: a call does that once.
    async fn signed_in(
        &self,
        node: &Node,
        user_id: &str,
        bound: usize,
        held_per_byte: usize,
        again: &mut bool,
    ) -> Result<ImapSession, MailError> {
        let (host, port) = IMAP_ADDRESS;
        let mut wrote = false;
        loop {
            let unreachable = MailError::Unreachable { used: wrote };
            let stream = node
                .egress
                .open_mail(node.platform.as_ref(), host, port, CALL_TIMEOUT)
                .await
                .map_err(|_| unreachable)?;
            let held = node
                .limits
                .reserve_for(user_id, 0)
                .map_err(MailError::Memory)?;
            let allowance = Allowance::new(bound, InputShare::new(held, held_per_byte));
            match self.imap(node, stream, allowance, &mut wrote).await {
                Err(MailError::Unreachable { .. }) if !*again => *again = true,
                Err(MailError::Unreachable { .. }) => {
                    return Err(MailError::Unreachable { used: wrote })
                }
                outcome => return outcome,
            }
        }
    }

    /// Reads the greeting of an SMTP connection and signs in. `wrote` is set once the node
    /// began to write the sign-in.
    async fn smtp(&self, stream: Stream, wrote: &mut bool) -> Result<Smtp, MailError> {
        let mut smtp = Smtp {
            io: BufReader::new(BufWriter::new(MailStream::bounded(
                stream,
                SMTP_INPUT_BYTES,
            ))),
            size: None,
        };
        let lost = |_| MailError::Unreachable { used: false };
        // 1. The greeting, and what the server states of itself.
        if smtp.reply().await.map_err(lost)?.0 != 220 {
            return Err(MailError::Refused(Refused::SignIn));
        }
        let (code, lines) = smtp.command(b"EHLO pickle.com\r\n").await.map_err(lost)?;
        if code != 250 {
            return Err(MailError::Refused(Refused::SignIn));
        }
        for line in lines {
            if let Some(value) = line.get(4..).and_then(|text| text.strip_prefix("SIZE ")) {
                smtp.size = value.trim().parse::<usize>().ok();
            }
        }
        // 2. The sign-in.
        if smtp.command(b"AUTH LOGIN\r\n").await.map_err(lost)?.0 != 334 {
            return Err(MailError::Refused(Refused::SignIn));
        }
        *wrote = true;
        let name = format!("{}\r\n", STANDARD.encode(&self.name));
        match smtp.command(name.as_bytes()).await.map_err(lost)?.0 {
            334 => {}
            535 => return Err(MailError::Refused(Refused::Login)),
            _ => return Err(MailError::Refused(Refused::SignIn)),
        }
        let mut password = Zeroizing::new(STANDARD.encode(self.password.expose_secret()));
        password.push_str("\r\n");
        match smtp.command(password.as_bytes()).await.map_err(lost)?.0 {
            235 => Ok(smtp),
            535 => Err(MailError::Refused(Refused::Login)),
            _ => Err(MailError::Refused(Refused::SignIn)),
        }
    }

    /// Opens a connection to the SMTP address and signs in, once more over a new connection
    /// when the first one ended before the sign-in was answered and the call did not start
    /// once more yet. The node has sent no `MAIL FROM` then, so nothing is done twice.
    async fn smtp_signed_in(&self, node: &Node, again: &mut bool) -> Result<Smtp, MailError> {
        let (host, port) = SMTP_ADDRESS;
        let mut wrote = false;
        loop {
            let unreachable = MailError::Unreachable { used: wrote };
            let stream = node
                .egress
                .open_mail(node.platform.as_ref(), host, port, CALL_TIMEOUT)
                .await
                .map_err(|_| unreachable)?;
            match self.smtp(stream, &mut wrote).await {
                Err(MailError::Unreachable { .. }) if !*again => *again = true,
                Err(MailError::Unreachable { .. }) => {
                    return Err(MailError::Unreachable { used: wrote })
                }
                outcome => return outcome,
            }
        }
    }

    /// `mail/verify`: signs in to the IMAP address and then to the SMTP address with the
    /// mail application password, and does nothing else there.
    pub async fn verify(&self, node: &Node, user_id: &str) -> Result<(), MailError> {
        let mut again = false;
        let session = self
            .signed_in(node, user_id, LOGIN_INPUT_BYTES, 1, &mut again)
            .await?;
        session.end();
        let smtp = self.smtp_signed_in(node, &mut again).await?;
        smtp.end();
        Ok(())
    }

    /// `mail/read`: reads a mailbox, and returns the session of the call when it can carry
    /// the next read of the record.
    ///
    /// `kept` is the session the node kept for this record from an earlier read. The call
    /// goes over it and neither opens a connection nor signs in: the server accepted the mail
    /// application password of this record for that connection. A session that ends before
    /// the server completed a command of this call had ended while it carried no call: the
    /// call starts once more over a new connection, with a sign-in. Every command of a read
    /// examines, lists, searches or fetches and changes nothing in the mailbox, so the second
    /// start repeats no act.
    ///
    /// The session comes back when the call left it in step with the server: every command
    /// the call sent got its completion, and the reader of the connection stands between two
    /// responses. The third value is what the call holds of the body memory for what it
    /// read.
    pub async fn read(
        &self,
        node: &Node,
        user_id: &str,
        request: &ReadMail,
        kept: Option<ImapSession>,
    ) -> (
        Result<MailData, MailError>,
        Option<ImapSession>,
        Option<Reservation>,
    ) {
        // The numbers of a search can be many before the page is cut. The listing and the
        // headers have another bound than a message, whose content has the body limit.
        let (bound, held_per_byte) = match request.action {
            Action::Read => (MESSAGE_INPUT_BYTES, MESSAGE_HELD_PER_BYTE),
            Action::Folders | Action::Search => (LISTING_INPUT_BYTES, LISTING_HELD_PER_BYTE),
        };
        let mut again = false;
        let (mut session, reused) = match kept {
            Some(mut session) => {
                let held = match node.limits.reserve_for(user_id, 0) {
                    Ok(held) => held,
                    Err(refusal) => return (Err(MailError::Memory(refusal)), None, None),
                };
                session.serve(Allowance::new(bound, InputShare::new(held, held_per_byte)));
                (session, true)
            }
            None => match self
                .signed_in(node, user_id, bound, held_per_byte, &mut again)
                .await
            {
                Ok(session) => (session, false),
                Err(failure) => return (Err(failure), None, None),
            },
        };
        let mut data = session.read(request).await;
        if reused && session.ended_unanswered() && !again {
            again = true;
            drop(session.release());
            session = match self
                .signed_in(node, user_id, bound, held_per_byte, &mut again)
                .await
            {
                Ok(session) => session,
                Err(failure) => return (Err(failure), None, None),
            };
            data = session.read(request).await;
        }
        let held = session.release().map(InputShare::into_held);
        match session.rest() {
            true => (data, Some(session), held),
            false => {
                session.end();
                (data, None, held)
            }
        }
    }

    /// `mail/submit`: one message through one SMTP transaction. Returns the code of the last
    /// reply of a message the service took. `sending` is set from the moment the node begins
    /// to write the message: a call that ends after that without a final reply does not know
    /// whether the message was sent, and is not made again.
    pub async fn submit(
        &self,
        node: &Node,
        recipients: &[String],
        message: &[u8],
        sending: &AtomicBool,
    ) -> Result<u16, MailError> {
        let mut again = false;
        let mut smtp = self.smtp_signed_in(node, &mut again).await?;
        let lost = |_| MailError::Unreachable { used: true };
        if smtp
            .size
            .is_some_and(|limit| limit > 0 && message.len() > limit)
        {
            smtp.end();
            return Err(MailError::TooLarge);
        }
        // 3
        let from = format!("MAIL FROM:<{}> SIZE={}\r\n", self.identity, message.len());
        let code = smtp.command(from.as_bytes()).await.map_err(lost)?.0;
        if code != 250 {
            smtp.end();
            return Err(MailError::Refused(Refused::Rejected(code)));
        }
        // 4. Every recipient is accepted before the node goes on.
        for recipient in recipients {
            let to = format!("RCPT TO:<{recipient}>\r\n");
            let code = smtp.command(to.as_bytes()).await.map_err(lost)?.0;
            if code != 250 && code != 251 {
                smtp.end();
                return Err(MailError::Refused(Refused::Rejected(code)));
            }
        }
        // 5
        let code = smtp.command(b"DATA\r\n").await.map_err(lost)?.0;
        if code != 354 {
            smtp.end();
            return Err(MailError::Refused(Refused::Rejected(code)));
        }
        // 6. A line that begins with `.` gets one more in front of it.
        sending.store(true, Ordering::SeqCst);
        for line in message.split_inclusive(|byte| *byte == b'\n') {
            let stuffed: &[u8] = match line.starts_with(b".") {
                true => b".",
                false => b"",
            };
            let written = async {
                smtp.io.get_mut().write_all(stuffed).await?;
                smtp.io.get_mut().write_all(line).await
            };
            written.await.map_err(|_| MailError::OutcomeUnknown)?;
        }
        // 7
        let code = smtp
            .command(b".\r\n")
            .await
            .map_err(|_| MailError::OutcomeUnknown)?
            .0;
        smtp.end();
        match code {
            250 => Ok(code),
            400..=599 => Err(MailError::Refused(Refused::Rejected(code))),
            _ => Err(MailError::OutcomeUnknown),
        }
    }
}

/// True for the address of a recipient: at most 254 bytes of ASCII with one `@`, without a
/// control character, a space, `<` or `>`.
fn is_recipient(address: &str) -> bool {
    address.len() <= 254
        && address
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'<' && byte != b'>')
        && address.split('@').count() == 2
}

/// True for the recipients and the message of a submission: 1 to 50 recipients that are
/// addresses, and a message of ASCII bytes (0x01 to 0x7f) whose lines all end in CRLF, with
/// a CR in front of a LF only and a LF behind a CR only. In this form no byte of the message
/// is read as a command of SMTP, so the message the call sends is the one its record names.
pub fn is_submission(recipients: &[String], message: &[u8]) -> bool {
    let addressed = (1..=50).contains(&recipients.len())
        && recipients.iter().all(|address| is_recipient(address));
    let lined = message.ends_with(b"\r\n")
        && message.iter().all(|byte| (0x01..=0x7f).contains(byte))
        && !message.windows(2).any(|pair| match pair {
            [first, second] => {
                (*first == b'\r' && *second != b'\n') || (*second == b'\n' && *first != b'\r')
            }
            _ => false,
        })
        && message.first() != Some(&b'\n');
    addressed && lined
}

/// What a read answers with.
pub enum MailData {
    /// A JSON document, serialized.
    Json(Vec<u8>),
    /// A message as the server holds it.
    Raw(Vec<u8>),
}

/// What a `mail/read` call does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Folders,
    Search,
    Read,
}

impl Action {
    /// The name of the action, as the request and the event of the call write it.
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Folders => "folders",
            Action::Search => "search",
            Action::Read => "read",
        }
    }
}

/// The request of a `mail/read` call.
pub struct ReadMail {
    pub action: Action,
    mailbox: String,
    uid_validity: Option<u32>,
    uid: Option<u32>,
    before_uid: Option<u32>,
    from: Option<String>,
    subject: Option<String>,
    /// The date of `since`, in the form of an IMAP date.
    since: Option<String>,
    limit: usize,
}

impl ReadMail {
    /// Reads the object `request` of a `mail/read` call. `None` for a request of another
    /// form.
    pub fn from_value(request: &Value) -> Option<ReadMail> {
        let object = request.as_object()?;
        const KEYS: [&str; 9] = [
            "action",
            "mailbox",
            "uid_validity",
            "uid",
            "before_uid",
            "from",
            "subject",
            "since",
            "limit",
        ];
        if object.keys().any(|key| !KEYS.contains(&key.as_str())) {
            return None;
        }
        let present = |key: &str| object.get(key).filter(|value| !value.is_null());
        let number = |key: &str| match present(key) {
            None => Some(None),
            Some(value) => value
                .as_u64()
                .and_then(|number| u32::try_from(number).ok())
                .map(Some),
        };
        let text = |key: &str| match present(key) {
            None => Some(None),
            Some(value) => value
                .as_str()
                .filter(|text| text.len() <= 1024 && !text.chars().any(char::is_control))
                .map(|text| Some(text.to_string())),
        };
        let action = match present("action")?.as_str()? {
            "folders" => Action::Folders,
            "search" => Action::Search,
            "read" => Action::Read,
            _ => return None,
        };
        let mailbox = match text("mailbox")? {
            None => "INBOX".to_string(),
            Some(mailbox) if !mailbox.is_empty() => mailbox,
            Some(_) => return None,
        };
        let limit = match present("limit") {
            None => 20,
            Some(value) => value
                .as_u64()
                .filter(|limit| (1..=50).contains(limit))
                .and_then(|limit| usize::try_from(limit).ok())?,
        };
        let since = match text("since")? {
            None => None,
            Some(date) => Some(imap_date(&date)?),
        };
        let read = ReadMail {
            action,
            mailbox,
            uid_validity: number("uid_validity")?,
            uid: number("uid")?,
            before_uid: number("before_uid")?,
            from: text("from")?,
            subject: text("subject")?,
            since,
            limit,
        };
        // The read of one message names the message and the generation of its mailbox.
        let named = read.uid.is_some_and(|uid| uid != 0) && read.uid_validity.is_some();
        (read.action != Action::Read || named).then_some(read)
    }

    /// The pieces of the search command for the UIDs up to `upper`. Every piece after the
    /// first is the octets of a literal: the values of `FROM` and `SUBJECT` are sent with
    /// their byte count, each after the server asked the node to go on, because some servers
    /// take no character outside ASCII in a quoted string.
    fn query(&self, upper: u32) -> Vec<String> {
        let mut command = format!("UID SEARCH CHARSET UTF-8 UID 1:{upper}");
        if let Some(since) = &self.since {
            command.push_str(&format!(" SINCE {since}"));
        }
        let mut pieces = Vec::new();
        for (name, value) in [("FROM", &self.from), ("SUBJECT", &self.subject)] {
            if let Some(value) = value {
                command.push_str(&format!(" {name} {{{}}}", value.len()));
                pieces.push(command);
                command = value.clone();
            }
        }
        pieces.push(command);
        pieces
    }
}

/// One folder of an account, as a folder listing answers: the listing is the JSON document
/// `{"folders":[...]}` of these.
#[derive(Serialize)]
struct Folder<'a> {
    name: &'a str,
}

/// One page of a search, as a search answers.
#[derive(Serialize)]
struct Page {
    uid_validity: u32,
    messages: Vec<Listed>,
    next_uid: Option<u32>,
}

/// One message of a page: its UID, its size, and the bytes of its header in base64url.
#[derive(Serialize)]
struct Listed {
    uid: u32,
    size: Option<u64>,
    headers: String,
}

/// A signed-in connection to the IMAP address: the session of one sign-in with the mail
/// application password of one record.
///
/// A node keeps the session of a read for the next read of the same record
/// (`crate::mail_sessions`). The session holds no byte of the mail application password: what
/// it holds is the TLS connection the server accepted the password for.
pub struct ImapSession {
    connection: ImapConnection,
    /// True while every command the node sent got its tagged completion: the next command
    /// starts an exchange of its own. False from the moment a command is sent to the moment
    /// its completion was read, and for good once the connection failed in between.
    in_step: bool,
    /// True once the server completed a command of the call the session carries.
    answered: bool,
    /// The node time of the sign-in.
    login_ms: u64,
}

/// What a response is to the command with a tag.
enum Turn {
    /// The tagged completion of the command, with its condition.
    Completed(Condition),
    /// The server ends the connection (`BYE`), or completes a command the node did not send.
    Ended,
    /// Data, of the command or unsolicited. An untagged `NO` or `BAD` is a warning: the
    /// completion of the command says how the command ended.
    Data,
}

fn turn(response: &Response, tag: &str) -> Turn {
    match response {
        Response::Tagged(completed, status) if completed == tag.as_bytes() => {
            Turn::Completed(status.condition)
        }
        Response::Tagged(..) => Turn::Ended,
        Response::Untagged(status) if status.condition == Condition::Bye => Turn::Ended,
        _ => Turn::Data,
    }
}

impl ImapSession {
    /// The node time of the sign-in of the session.
    pub fn login_ms(&self) -> u64 {
        self.login_ms
    }

    /// Gives the session to a call: the call takes the input of the connection from here on,
    /// within its allowance.
    fn serve(&mut self, allowance: Allowance) {
        self.answered = false;
        self.connection.serve(allowance);
    }

    /// Takes the allowance of the call from the session, and returns the part of the share
    /// of the call that followed its input. The session takes no further input for the call.
    fn release(&mut self) -> Option<InputShare> {
        self.connection.release()
    }

    /// Takes the session from its call. True when the session can carry a further call: it
    /// is in step with the server, its connection has not ended, and its reader stands
    /// between two responses.
    fn rest(&mut self) -> bool {
        let at_rest = self.connection.rest();
        self.in_step && at_rest
    }

    /// True when the connection ended and the server completed no command of the call the
    /// session carries: a session that was kept had ended while it carried no call.
    fn ended_unanswered(&self) -> bool {
        self.connection.lost && !self.answered
    }

    /// Ends the session: `LOGOUT`, a wait of at most two seconds for the server to close the
    /// connection, and the end of the TLS connection. The call does not wait for it.
    pub fn end(self) {
        let mut connection = self.connection;
        tokio::spawn(async move {
            if connection.lost || connection.command("LOGOUT").await.is_err() {
                return;
            }
            let closed = async {
                let mut rest = [0u8; 1024];
                while matches!(connection.stream.read(&mut rest).await, Ok(read) if read > 0) {}
            };
            let _ = tokio::time::timeout(GOODBYE_LIMIT, closed).await;
            let _ = connection.stream.shutdown().await;
        });
    }

    /// Sends a command and returns its tag. The session is out of step until the completion
    /// of the command was read.
    async fn send(&mut self, command: String) -> Result<String, MailError> {
        self.in_step = false;
        self.connection
            .command(&command)
            .await
            .map_err(Broken::after_sign_in)
    }

    /// The next response of the server.
    async fn response(&mut self) -> Result<Response, MailError> {
        self.connection
            .response()
            .await
            .map_err(Broken::after_sign_in)
    }

    /// Ends a command at its completion: the session is in step again. A command the server
    /// did not complete with `OK` is `refused`.
    fn completed<T>(
        &mut self,
        condition: Condition,
        value: T,
        refused: Refused,
    ) -> Result<T, MailError> {
        self.in_step = true;
        self.answered = true;
        match condition {
            Condition::Ok => Ok(value),
            _ => Err(MailError::Refused(refused)),
        }
    }

    /// The commands of one read, and what the read answers with. None of them changes the
    /// mailbox: `EXAMINE` opens it for reading only, and `BODY.PEEK` does not mark a message
    /// as read.
    async fn read(&mut self, request: &ReadMail) -> Result<MailData, MailError> {
        if request.action == Action::Folders {
            return Ok(MailData::Json(self.list_folders().await?));
        }
        let (validity, uid_next) = self.examine(&request.mailbox).await?;
        if request
            .uid_validity
            .is_some_and(|expected| expected != validity)
        {
            return Err(MailError::Refused(Refused::MailboxChanged(validity)));
        }
        if request.action == Action::Search {
            let upper = request
                .before_uid
                .unwrap_or(uid_next.unwrap_or(u32::MAX))
                .saturating_sub(1);
            let mut page = Page {
                uid_validity: validity,
                messages: Vec::new(),
                next_uid: None,
            };
            if upper == 0 {
                return Ok(MailData::Json(to_json(&page)));
            }
            // The UIDs from the largest down: the first `limit` of them are the page, and
            // the smallest of the page is where the next page begins when more were found.
            let mut uids = self.search_uids(request.query(upper)).await?;
            uids.sort_unstable_by(|a, b| b.cmp(a));
            uids.dedup();
            let more = uids.len() > request.limit;
            uids.truncate(request.limit);
            uids.shrink_to_fit();
            page.next_uid = if more { uids.last().copied() } else { None };
            if !uids.is_empty() {
                let set = uids
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                let mut rows = self
                    .uid_fetch(&set, "(UID RFC822.SIZE BODY.PEEK[HEADER])", &uids)
                    .await?;
                for uid in &uids {
                    // The header of a message leaves the rows when its text is made: a page
                    // holds each header once, in one of the two forms.
                    if let Some(row) = rows.remove(uid) {
                        page.messages.push(Listed {
                            uid: *uid,
                            size: row.size,
                            headers: b64u(&row.header.unwrap_or_default()),
                        });
                    }
                }
            }
            return Ok(MailData::Json(to_json(&page)));
        }
        let missing = MailError::Refused(Refused::MessageNotFound);
        let uid = request.uid.ok_or(missing)?;
        let uid_set = uid.to_string();
        let size = self
            .uid_fetch(&uid_set, "(UID RFC822.SIZE)", &[uid])
            .await?
            .remove(&uid)
            .and_then(|row| row.size)
            .ok_or(missing)?;
        // The body of a message above the limit is not asked for.
        if size > BODY_BYTES as u64 {
            return Err(MailError::TooLarge);
        }
        let body = self
            .uid_fetch(&uid_set, "(UID BODY.PEEK[])", &[uid])
            .await?
            .remove(&uid)
            .and_then(|row| row.body)
            .ok_or(missing)?;
        if body.len() > BODY_BYTES {
            return Err(MailError::TooLarge);
        }
        Ok(MailData::Raw(body))
    }

    /// `LIST "" "*"`: the folders of the account, as the JSON document a folder listing
    /// answers with. The document is written as the names arrive: a listing holds the text
    /// it answers with, and no list of the names beside it.
    async fn list_folders(&mut self) -> Result<Vec<u8>, MailError> {
        let tag = self.send("LIST \"\" \"*\"".to_string()).await?;
        let mut document = b"{\"folders\":[".to_vec();
        let mut first = true;
        loop {
            let response = self.response().await?;
            match turn(&response, &tag) {
                Turn::Completed(condition) => {
                    document.extend_from_slice(b"]}");
                    return self.completed(condition, document, Refused::Command);
                }
                Turn::Ended => return Err(MailError::Unreachable { used: true }),
                Turn::Data => {
                    if let Response::List(name) = response {
                        if !std::mem::take(&mut first) {
                            document.push(b',');
                        }
                        document.extend_from_slice(&to_json(&Folder { name: &name }));
                    }
                }
            }
        }
    }

    /// `EXAMINE`: opens a mailbox for reading and returns its generation (`UIDVALIDITY`, 0
    /// included) and the UID its next message gets (`UIDNEXT`), when the server names one.
    /// A mailbox the server answers `NO` for is not found.
    async fn examine(&mut self, mailbox: &str) -> Result<(u32, Option<u32>), MailError> {
        let tag = self
            .send(format!("EXAMINE {}", imap::quoted(mailbox)))
            .await?;
        let (mut validity, mut uid_next) = (None, None);
        loop {
            let response = self.response().await?;
            match turn(&response, &tag) {
                Turn::Completed(condition) => {
                    let refused = match condition {
                        Condition::No => Refused::MailboxNotFound,
                        _ => Refused::Command,
                    };
                    let validity = self.completed(condition, validity, refused)?;
                    // A mailbox the server opened without naming its generation is no
                    // answer a read goes on from.
                    let validity = validity.ok_or(MailError::Unreachable { used: true })?;
                    return Ok((validity, uid_next));
                }
                Turn::Ended => return Err(MailError::Unreachable { used: true }),
                Turn::Data => {
                    if let Response::Untagged(status) = response {
                        match (status.condition, status.code) {
                            (Condition::Ok, Code::UidValidity(value)) => validity = Some(value),
                            (Condition::Ok, Code::UidNext(value)) => uid_next = Some(value),
                            _ => {}
                        }
                    }
                }
            }
        }
    }

    /// `UID FETCH set items`: the messages of `wanted` the server answers with, by UID. The
    /// items of one message can arrive in more than one response: they are put together. A
    /// response about another message (an unsolicited one, or one without a UID) is dropped
    /// when it was read, so the rows hold the messages the read asked for and no more.
    async fn uid_fetch(
        &mut self,
        set: &str,
        items: &str,
        wanted: &[u32],
    ) -> Result<BTreeMap<u32, Fetched>, MailError> {
        let tag = self.send(format!("UID FETCH {set} {items}")).await?;
        let mut rows: BTreeMap<u32, Fetched> = BTreeMap::new();
        loop {
            let response = self.response().await?;
            match turn(&response, &tag) {
                Turn::Completed(condition) => {
                    return self.completed(condition, rows, Refused::Command)
                }
                Turn::Ended => return Err(MailError::Unreachable { used: true }),
                Turn::Data => {
                    let Response::Fetch(fetched) = response else {
                        continue;
                    };
                    let Some(uid) = fetched.uid.filter(|uid| wanted.contains(uid)) else {
                        continue;
                    };
                    let row = rows.entry(uid).or_default();
                    row.uid = Some(uid);
                    row.size = fetched.size.or(row.size);
                    if fetched.header.is_some() {
                        row.header = fetched.header;
                    }
                    if fetched.body.is_some() {
                        row.body = fetched.body;
                    }
                }
            }
        }
    }

    /// `UID SEARCH`: the UIDs the server answers with. Every piece after the first is the
    /// octets of a literal, sent after the continuation request of the server.
    async fn search_uids(&mut self, pieces: Vec<String>) -> Result<Vec<u32>, MailError> {
        let mut pieces = pieces.into_iter();
        let first = pieces.next().ok_or(MailError::Refused(Refused::Command))?;
        let tag = self.send(first).await?;
        for piece in pieces {
            loop {
                let response = self.response().await?;
                match turn(&response, &tag) {
                    // The server completed the command where the node expected to go on.
                    Turn::Completed(_) => {
                        return self.completed(Condition::No, Vec::new(), Refused::Command)
                    }
                    Turn::Ended => return Err(MailError::Unreachable { used: true }),
                    Turn::Data => {
                        if response == Response::Continue {
                            break;
                        }
                    }
                }
            }
            self.connection
                .line(&piece)
                .await
                .map_err(Broken::after_sign_in)?;
        }
        let mut uids = Vec::new();
        loop {
            let response = self.response().await?;
            match turn(&response, &tag) {
                Turn::Completed(condition) => {
                    return self.completed(condition, uids, Refused::Command)
                }
                Turn::Ended => return Err(MailError::Unreachable { used: true }),
                Turn::Data => {
                    if let Response::Search(values) = response {
                        // The numbers of the first response are the list: no copy of them
                        // is made.
                        match uids.is_empty() {
                            true => uids = values,
                            false => uids.extend(values),
                        }
                    }
                }
            }
        }
    }
}

/// The IMAP date (`d-Mon-yyyy`) of a date `YYYY-MM-DD`. `None` for a text that is no date.
fn imap_date(date: &str) -> Option<String> {
    let parts: Vec<_> = date.split('-').collect();
    let [year, month, day] = parts.as_slice() else {
        return None;
    };
    if year.len() != 4
        || month.len() != 2
        || day.len() != 2
        || parts
            .iter()
            .any(|part| !part.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return None;
    }
    let year: u32 = year.parse().ok()?;
    let month: usize = month.parse().ok()?;
    let day: u32 = day.parse().ok()?;
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    // The month is 1 to 12, or it names no place of the two tables.
    let place = month.checked_sub(1)?;
    let days_of_month = *days.get(place)?;
    if year == 0 || day == 0 || day > days_of_month {
        return None;
    }
    let names = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let name = names.get(place)?;
    Some(format!("{day}-{name}-{year}"))
}

/// A signed-in connection to the SMTP address.
struct Smtp {
    io: BufReader<BufWriter<MailStream>>,
    /// The size limit of a message the server states, when it states one.
    size: Option<usize>,
}

impl Smtp {
    /// Writes the bytes of a command and reads the reply.
    async fn command(&mut self, bytes: &[u8]) -> Result<(u16, Vec<String>), Broken> {
        self.io
            .get_mut()
            .write_all(bytes)
            .await
            .map_err(|_| Broken::Lost)?;
        self.io.get_mut().flush().await.map_err(|_| Broken::Lost)?;
        self.reply().await
    }

    /// One reply: its code and its lines. The end of the connection, a line that is no line
    /// of a reply and a reply of more than 100 lines break the connection.
    async fn reply(&mut self) -> Result<(u16, Vec<String>), Broken> {
        let mut lines = Vec::new();
        let mut expected = None;
        loop {
            let mut line = String::new();
            let read = (&mut self.io)
                .take(4097)
                .read_line(&mut line)
                .await
                .map_err(|_| Broken::Lost)?;
            if read == 0 || line.len() > 4096 || lines.len() >= 100 {
                return Err(Broken::Lost);
            }
            let code = line
                .get(..3)
                .and_then(|digits| digits.parse::<u16>().ok())
                .ok_or(Broken::Lost)?;
            if expected.is_some_and(|other| other != code) {
                return Err(Broken::Lost);
            }
            expected = Some(code);
            let separator = line.as_bytes().get(3).copied().ok_or(Broken::Lost)?;
            lines.push(line);
            match separator {
                b' ' => return Ok((code, lines)),
                b'-' => {}
                _ => return Err(Broken::Lost),
            }
        }
    }

    /// Ends the connection: `QUIT`, a wait of at most two seconds for the server to close
    /// it, and the end of the TLS connection. The call does not wait for it.
    fn end(mut self) {
        tokio::spawn(async move {
            let said = async {
                self.io.get_mut().write_all(b"QUIT\r\n").await?;
                self.io.get_mut().flush().await
            };
            if said.await.is_err() {
                return;
            }
            let closed = async {
                let mut rest = [0u8; 1024];
                while matches!(self.io.read(&mut rest).await, Ok(read) if read > 0) {}
            };
            let _ = tokio::time::timeout(GOODBYE_LIMIT, closed).await;
            let _ = self.io.get_mut().shutdown().await;
        });
    }
}

/// What one call may take from an IMAP connection, and what that costs the call.
///
/// `left` bounds the protocol input: the connection delivers no byte above it. `accounted` is
/// what the call holds of its input: the bytes it took, the octets still to come of a
/// literal the server declared, and [`LITERAL_INPUT_BYTES`] for every declaration. The buffer
/// of a literal has the length of the literal from the moment the literal is admitted, so a
/// declaration alone commits that memory, and the reader keeps a place for every literal it
/// admitted, whatever its length. Three rules keep both inside the share of the call. A
/// declaration above what is left of the input bound ends the input: its octets could not
/// arrive under the bound. Every declaration takes [`LITERAL_INPUT_BYTES`] of the input bound,
/// so the literals of a connection are bounded like its bytes. And the share of the call is
/// raised to `accounted` times what the call holds per byte ([`InputShare`]) before the buffer
/// of a literal is made and before a byte that was taken is read. So what a connection holds
/// of its input never exceeds its input bound, whatever a server declares, and the call holds
/// a share of the body memory for all of it.
pub struct Allowance {
    /// Bytes the call may still take from the connection, and bytes its declarations may
    /// still count as.
    left: usize,
    /// Bytes the call took, the octets still to come of a declared literal, and what its
    /// declarations counted as.
    accounted: usize,
    /// The octets of declared literals that are accounted and were not taken yet.
    outstanding: usize,
    /// The part of the share of the call that covers what the call holds of `accounted`.
    charge: InputShare,
}

impl Allowance {
    /// `bound` bytes of input, which the call takes into `share` as the input arrives.
    fn new(bound: usize, share: InputShare) -> Allowance {
        Allowance {
            left: bound,
            accounted: 0,
            outstanding: 0,
            charge: share,
        }
    }

    /// Raises the share of the call to what it holds of its input now.
    fn cover(&mut self) -> Result<(), Broken> {
        self.charge.cover(self.accounted).map_err(Broken::Memory)
    }

    /// Counts `bytes` bytes the connection just delivered. The octets of a declared literal
    /// among them were accounted when they were declared.
    fn take(&mut self, bytes: usize) -> Result<(), Broken> {
        self.left = self.left.saturating_sub(bytes);
        let declared = bytes.min(self.outstanding);
        self.outstanding = self.outstanding.saturating_sub(declared);
        self.accounted = self
            .accounted
            .saturating_add(bytes.saturating_sub(declared));
        self.cover()
    }

    /// Accounts the declaration of a literal: [`LITERAL_INPUT_BYTES`] of the input bound for
    /// the declaration itself, and the `missing` octets of the literal that the connection
    /// has not delivered yet. The octets arrive within what is left of the bound, or not at
    /// all: a declaration the bound has no room for breaks the connection.
    fn declare(&mut self, missing: u64) -> Result<(), Broken> {
        let left = self
            .left
            .checked_sub(LITERAL_INPUT_BYTES)
            .ok_or(Broken::Lost)?;
        let missing = usize::try_from(missing)
            .ok()
            .filter(|missing| *missing <= left)
            .ok_or(Broken::Lost)?;
        self.left = left;
        self.outstanding = self.outstanding.saturating_add(missing);
        self.accounted = self
            .accounted
            .saturating_add(LITERAL_INPUT_BYTES)
            .saturating_add(missing);
        self.cover()
    }
}

/// A connection to the IMAP server: the byte pipe with TLS that ends inside the node, the
/// reader of its responses ([`crate::imap`]) and the input its call may take from it. Every
/// byte the server sends passes the [`Allowance`] of the call before the reader takes it: the
/// input bound, and the share of the body memory. The reader is the one place that says where
/// the octets of a literal are, so the octets the allowance counts are the octets a response
/// holds.
struct ImapConnection {
    stream: Stream,
    reader: imap::Reader,
    /// Bytes the stream delivered. The reader took the first `taken` of them.
    buffer: Vec<u8>,
    taken: usize,
    /// What the call of the connection may take from it. `None` for a connection that
    /// carries no call (a kept session): it takes no input.
    allowance: Option<Allowance>,
    /// The number of the last tag.
    tags: u64,
    /// True once the stream ended or failed, or the server said that it ends the connection
    /// (`BYE`).
    lost: bool,
}

impl ImapConnection {
    fn new(stream: Stream, allowance: Allowance) -> ImapConnection {
        ImapConnection {
            stream,
            reader: imap::Reader::default(),
            buffer: Vec::new(),
            taken: 0,
            allowance: Some(allowance),
            tags: 0,
            lost: false,
        }
    }

    /// Gives the connection to a call: the call takes its input, within this allowance.
    fn serve(&mut self, allowance: Allowance) {
        self.allowance = Some(allowance);
    }

    /// Takes the allowance of the call from the connection, and returns the part of the
    /// share of the call that followed its input. Without an allowance the connection takes
    /// no input.
    fn release(&mut self) -> Option<InputShare> {
        self.allowance.take().map(|allowance| allowance.charge)
    }

    /// Takes the connection from its call, with the allowance of the call when it still has
    /// it, and gives back the room of its buffer. True when the connection can carry a
    /// further call: its stream has not ended, and the reader stands between two responses.
    /// Bytes the stream delivered behind the last response the call read (a server may send a
    /// response nobody asked for at any time) stay for the next call, which reads them first:
    /// they are less than one read of the connection.
    fn rest(&mut self) -> bool {
        self.allowance = None;
        let taken = self.taken.min(self.buffer.len());
        self.buffer.drain(..taken);
        self.buffer.shrink_to_fit();
        self.taken = 0;
        !self.lost && self.reader.at_rest()
    }

    /// Writes bytes of a command.
    async fn write(&mut self, bytes: &[u8]) -> Result<(), Broken> {
        let written = async {
            self.stream.write_all(bytes).await?;
            self.stream.flush().await
        };
        written.await.map_err(|_| {
            self.lost = true;
            Broken::Lost
        })
    }

    /// Writes one line of a command.
    async fn line(&mut self, text: &str) -> Result<(), Broken> {
        let mut line = Vec::with_capacity(text.len().saturating_add(2));
        line.extend_from_slice(text.as_bytes());
        line.extend_from_slice(b"\r\n");
        self.write(&line).await
    }

    /// The tag of the next command.
    fn next_tag(&mut self) -> String {
        self.tags = self.tags.saturating_add(1);
        format!("a{}", self.tags)
    }

    /// Sends a command under a new tag and returns the tag.
    async fn command(&mut self, command: &str) -> Result<String, Broken> {
        let tag = self.next_tag();
        self.line(&format!("{tag} {command}")).await?;
        Ok(tag)
    }

    /// `LOGIN` with the account name and the mail application password, each as a quoted
    /// string with a `\` in front of every `"` and `\`. The line that holds the password is
    /// overwritten when it was written.
    async fn login(&mut self, name: &str, password: &str) -> Result<(), MailError> {
        let tag = self.next_tag();
        // Room for the whole line, every character escaped: no shorter buffer with a part
        // of the password is left behind by a growth.
        let mut line = Zeroizing::new(String::with_capacity(
            tag.len()
                .saturating_add(16)
                .saturating_add(name.len().saturating_add(password.len()).saturating_mul(2)),
        ));
        line.push_str(&tag);
        line.push_str(" LOGIN ");
        for (text, behind) in [(name, " "), (password, "\r\n")] {
            line.push('"');
            for character in text.chars() {
                if matches!(character, '"' | '\\') {
                    line.push('\\');
                }
                line.push(character);
            }
            line.push('"');
            line.push_str(behind);
        }
        self.write(line.as_bytes())
            .await
            .map_err(Broken::after_sign_in)?;
        loop {
            let response = self.response().await.map_err(Broken::after_sign_in)?;
            match turn(&response, &tag) {
                Turn::Completed(Condition::Ok) => return Ok(()),
                Turn::Completed(_) => {
                    return match response {
                        Response::Tagged(_, status)
                            if status.condition == Condition::No
                                && credentials_refused(&status) =>
                        {
                            Err(MailError::Refused(Refused::Login))
                        }
                        _ => Err(MailError::Refused(Refused::SignIn)),
                    };
                }
                Turn::Ended => return Err(MailError::Unreachable { used: true }),
                Turn::Data => {}
            }
        }
    }

    /// The next response of the server. The end of the connection, the end of the input the
    /// call may take, a text above [`RESPONSE_TEXT_BYTES`] and bytes that are no response
    /// break the connection.
    async fn response(&mut self) -> Result<Response, Broken> {
        loop {
            let ahead = self.buffer.get(self.taken..).unwrap_or_default();
            let (taken, step) = self.reader.feed(ahead);
            self.taken = self.taken.saturating_add(taken);
            if self.taken >= self.buffer.len() {
                self.buffer.clear();
                self.taken = 0;
            }
            match step {
                Step::Response(raw) => {
                    let Some(response) = imap::parse(raw) else {
                        self.lost = true;
                        return Err(Broken::Lost);
                    };
                    if matches!(&response, Response::Untagged(status) if status.condition == Condition::Bye)
                    {
                        self.lost = true;
                    }
                    return Ok(response);
                }
                Step::Malformed => {
                    self.lost = true;
                    return Err(Broken::Lost);
                }
                Step::Literal(octets) => {
                    // The octets the stream has not delivered yet are accounted, and held
                    // against the input bound, before the buffer of the literal is made.
                    let ahead = self.buffer.len().saturating_sub(self.taken) as u64;
                    let Some(allowance) = self.allowance.as_mut() else {
                        self.lost = true;
                        return Err(Broken::Lost);
                    };
                    if let Err(broken) = allowance.declare(octets.saturating_sub(ahead)) {
                        self.lost = true;
                        return Err(broken);
                    }
                    self.reader.admit();
                }
                Step::More => {
                    // The reader took every byte of the buffer and stands inside a response.
                    if self.reader.text_bytes() > RESPONSE_TEXT_BYTES {
                        self.lost = true;
                        return Err(Broken::Lost);
                    }
                    self.fill().await?;
                }
            }
        }
    }

    /// Takes the next bytes from the stream, within the allowance of the call. The reader
    /// took every byte the buffer held: the buffer is empty. Without a call, and at the input
    /// bound of its call, the connection takes no further byte.
    async fn fill(&mut self) -> Result<(), Broken> {
        let window = match self.allowance.as_ref() {
            Some(allowance) => IMAP_READ_BYTES.min(allowance.left),
            None => 0,
        };
        if window == 0 {
            self.lost = true;
            return Err(Broken::Lost);
        }
        self.buffer.reserve(window);
        let read = (&mut self.stream)
            .take(window as u64)
            .read_buf(&mut self.buffer)
            .await;
        let taken = match (read, self.allowance.as_mut()) {
            (Ok(read), Some(allowance)) if read > 0 => allowance.take(read),
            _ => Err(Broken::Lost),
        };
        if taken.is_err() {
            self.lost = true;
        }
        taken
    }
}

/// The connection to the SMTP server: the byte pipe with TLS that ends inside the node, and
/// the bound of its input. At its bound the connection delivers no further byte.
struct MailStream {
    inner: Stream,
    /// Bytes the connection may still deliver.
    left: usize,
}

impl MailStream {
    fn bounded(inner: Stream, input_bytes: usize) -> MailStream {
        MailStream {
            inner,
            left: input_bytes,
        }
    }
}

/// Debug never includes transport buffers or bytes of a sign-in.
impl fmt::Debug for MailStream {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MailStream(..)")
    }
}

impl AsyncRead for MailStream {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let window = buffer.remaining().min(this.left);
        if window == 0 {
            // The end of the input.
            return Poll::Ready(Ok(()));
        }
        let read = {
            let mut within = ReadBuf::new(buffer.initialize_unfilled_to(window));
            std::task::ready!(Pin::new(&mut this.inner).poll_read(context, &mut within))?;
            within.filled().len()
        };
        buffer.advance(read);
        this.left = this.left.saturating_sub(read);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for MailStream {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(context, bytes)
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_submission_is_ascii_lines_that_end_in_crlf() {
        let to = vec!["a@b.example".to_string()];
        assert!(is_submission(&to, b"Subject: x\r\n\r\nbody\r\n"));
        for message in [
            &b""[..],
            b"no line end",
            b"bare\nline feed\r\n",
            b"bare\rcarriage return\r\n",
            b"\nstarts with a line feed\r\n",
            b"a zero byte\x00\r\n",
            "outside ascii \u{e9}\r\n".as_bytes(),
        ] {
            assert!(!is_submission(&to, message), "{message:?}");
        }
        assert!(!is_submission(&[], b"x\r\n"));
        for address in ["a b@c.example", "a@b@c", "b.example", "<a@b.example>"] {
            assert!(
                !is_submission(&[address.to_string()], b"x\r\n"),
                "{address}"
            );
        }
        let many: Vec<String> = (0..51).map(|index| format!("u{index}@b.example")).collect();
        assert!(!is_submission(&many, b"x\r\n"));
    }

    #[test]
    fn a_read_request_has_the_keys_of_its_action() {
        use serde_json::json;
        assert!(ReadMail::from_value(&json!({"action": "folders"})).is_some());
        let search = ReadMail::from_value(&json!({
            "action": "search", "mailbox": "INBOX", "from": "\u{ae40}", "since": "2026-02-28",
        }))
        .unwrap();
        assert_eq!(
            search.query(9),
            vec![
                "UID SEARCH CHARSET UTF-8 UID 1:9 SINCE 28-Feb-2026 FROM {3}".to_string(),
                "\u{ae40}".to_string(),
            ]
        );
        assert!(
            ReadMail::from_value(&json!({"action": "read", "uid_validity": 0, "uid": 7})).is_some()
        );
        for request in [
            json!({}),
            json!({"action": "delete"}),
            json!({"action": "read", "uid": 7}),
            json!({"action": "read", "uid_validity": 1, "uid": 0}),
            json!({"action": "search", "limit": 51}),
            json!({"action": "search", "since": "2026-02-30"}),
            json!({"action": "search", "mailbox": ""}),
            json!({"action": "search", "subject": "a\nb"}),
            json!({"action": "search", "other": 1}),
        ] {
            assert!(ReadMail::from_value(&request).is_none(), "{request}");
        }
    }

    #[test]
    fn an_account_name_is_read_with_or_without_the_domain() {
        assert!(is_credential("user.name-1", "abcdefgh"));
        assert!(is_credential("User@Naver.com", "abcdefgh"));
        assert!(!is_credential("user@gmail.com", "abcdefgh"));
        assert!(!is_credential("", "abcdefgh"));
        assert!(!is_credential("user", "short"));
        assert!(!is_credential("user", "with\ncontrol"));
        assert!(!is_credential(&"u".repeat(65), "abcdefgh"));
    }
}
