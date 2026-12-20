//! The formats and the verifications of the credential enclave that more than one component
//! computes: the node program, the secure program of the app, the backend and the public
//! verification tool.
//!
//! This crate is the reference of those computations. The node program and the public
//! verification tool call its functions, and the secure program (JavaScript) and the backend
//! (Python) implement the same computations and compare their output with
//! `protocol/vectors.json`, which the binary `vectors` of this crate writes.
//!
//! No function of this crate performs input or output or reads a clock: random bytes and times
//! are arguments.

#![forbid(unsafe_code)]
// The node program calls this crate with what its callers and another node sent, and a node
// that ends loses the delegations it holds. So no input ends the program: the code of this
// crate (not the code of its tests) holds no `unwrap`, no `expect`, no `panic!` and no index
// or slice expression that can fail. A place that keeps one of them says, where it stands,
// why no input reaches its failure (`#[expect(clippy::.., reason = "..")]`).
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::string_slice,
        clippy::get_unwrap
    )
)]
// The node writes nothing of a call to its standard output and standard error.
#![deny(clippy::print_stdout, clippy::print_stderr, clippy::dbg_macro)]

pub mod assignment;
pub mod attestation;
pub mod binding;
pub mod certificate;
pub mod command;
pub mod definitions;
pub mod encoding;
pub mod keys;
pub mod log;
pub mod record;
pub mod release;
pub mod seal;
pub mod secret;
pub mod statement;
pub mod totp;
pub mod transfer;
pub mod vault;
pub mod verification;

#[cfg(test)]
pub(crate) mod testing;

use std::fmt;

/// The value of the key `v` of every object of this protocol but the credential record.
pub const VERSION: u64 = 4;

/// The format number of the credential log: the number of the rule that names a record and of
/// the rule that encrypts its content. A node states it in its binding (`format`).
pub const FORMAT: u64 = 4;

/// The number of the rule by which a node of this source marks a change of the setting of a
/// key in the log store. A node states it in its binding (`mark`), and a binding without that
/// key is the binding of a node that keeps no such rule.
///
/// Rule 1: a node writes a setting record to the hashed bucket of its key only after it wrote
/// the notice of that record and then a new version of the change marker of the key to that
/// bucket ([`log::notice_name`], [`log::marker_name`]), and it answers a set command and an off
/// command with `ok` only after it wrote a new version of the change marker behind its reading
/// of the setting. So a reader that kept the version of the change marker it read before the
/// names of the setting records learns from a later reading of that version alone whether a
/// node of this rule recorded a setting since.
pub const MARK: u64 = 1;

/// The purpose strings: the HKDF infos, the HPKE infos, the heads of the signed bytes and the
/// heads of the hashed bytes. No other string is used for those four.
///
/// The strings that begin with `pickle.secure.v1.` are those of the computations from the
/// master key and of the credential record. Every other string begins with
/// `pickle.secure.v4.`: 4 is the format number of the credential log.
pub mod purpose {
    /// HKDF info: master key to the seed of the account signing key.
    pub const SIGN: &str = "pickle.secure.v1.sign";
    /// HKDF info: master key to the log decryption private key.
    pub const LOG: &str = "pickle.secure.v1.log";
    /// HKDF info: master key to the user key.
    pub const USER_KEY: &str = "pickle.secure.v1.user-key";
    /// HKDF info of the record key and the first line of the AAD of a record.
    pub const RECORD: &str = "pickle.secure.v1.record";
    /// HKDF info: user key to the log name key.
    pub const LOG_NAME: &str = "pickle.secure.v4.log-name";
    /// The head of the bytes the tag of a record name is computed over.
    pub const LOG_NAME_TAG: &str = "pickle.secure.v4.log-name\n";
    /// The head of the hash that gives the front of the names of the records of a key.
    pub const LOG_PREFIX: &str = "pickle.secure.v4.log-prefix\n";
    /// The head of the hash that gives the number of the bucket of a key.
    pub const LOG_BUCKET: &str = "pickle.secure.v4.log-bucket\n";
    /// The head of the hash that gives the first eight characters of the name of a hashed
    /// bucket.
    pub const LOG_BUCKET_NAME: &str = "pickle.secure.v4.log-bucket-name\n";
    /// HPKE info of the content of a record.
    pub const LOG_BODY: &str = "pickle.secure.v4.log-body";
    /// HPKE info of the envelope of a command.
    pub const COMMAND_SEAL: &str = "pickle.secure.v4.command";
    /// The head of the bytes the account signing key signs for a command.
    pub const COMMAND: &str = "pickle.secure.v4.command\n";
    /// The head of the bytes a node signs for its reply to a command.
    pub const REPLY: &str = "pickle.secure.v4.reply\n";
    /// The head of the bytes a node signs for every other statement.
    pub const STATEMENT: &str = "pickle.secure.v4.statement\n";
    /// The head of the bytes the account signing key signs for a request to list records.
    pub const LIST_REQUEST: &str = "pickle.secure.v4.list-request\n";
    /// HPKE info of the envelope of a delegation transfer.
    pub const TRANSFER_SEAL: &str = "pickle.secure.v4.transfer";
    /// The head of the bytes the giving node signs for a delegation transfer.
    pub const TRANSFER: &str = "pickle.secure.v4.transfer\n";
    /// The head of the hash of the assignment.
    pub const ASSIGN: &str = "pickle.secure.v4.assign\n";
    /// The first line of the bytes an operator signature signs.
    pub const OPERATOR_APPROVAL: &str = "pickle.secure.v4.operator-approval\n";
    /// HPKE info of a vault value that `vault/release` hands out.
    pub const VAULT_RELEASE: &str = "pickle.secure.v4.vault-release";
}

/// The constants of the formats.
pub mod limits {
    /// The largest integer of a JSON value of this protocol: 2^53 - 1. A secure program
    /// written in JavaScript holds every integer up to it exactly.
    pub const INTEGER_MAX: u64 = 9_007_199_254_740_991;
    /// Longest `user_id`, `provider` and `kind` of a record, in characters.
    pub const NAME_CHARS: usize = 128;
    /// Longest `context` of a call, in characters.
    pub const CONTEXT_CHARS: usize = 256;
    /// Longest binding, in bytes.
    pub const BINDING_BYTES: usize = 512;
    /// Longest plaintext of a record a node opens or creates, in bytes.
    pub const RECORD_PLAINTEXT_BYTES: usize = 65_536;
    /// Longest token inside the plaintext of a record, in bytes.
    pub const TOKEN_BYTES: usize = 16_384;
    /// Longest `ct` of a record, in characters: the base64url text of the longest plaintext
    /// and its 16-byte tag.
    pub const RECORD_CT_CHARS: usize = (4 * (RECORD_PLAINTEXT_BYTES + 16)).div_ceil(3);
    /// The longest delegation period, in days.
    pub const PERIOD_DAYS_MAX: u64 = 30;
    /// One day, in milliseconds.
    pub const DAY_MS: u64 = 24 * 60 * 60 * 1000;
    /// How long the log store keeps a record from the moment a node writes it, in days. Until
    /// then nobody can delete the object version or shorten its retention.
    pub const LOG_RETENTION_DAYS: u64 = 365;
    /// The age from which a record of the setting `on` no longer counts as `on`, in days: one
    /// day before its retention ends.
    pub const SETTING_ON_DAYS: u64 = 364;
    /// The age of the latest record of the setting `on` above which a node of the reserve role
    /// that handles a renew command writes that setting again, in days. A node of the call
    /// role writes it a day later.
    pub const SETTING_RENEW_DAYS: u64 = 7;
    /// The largest `rtime` of a record name: the time is written as this number minus
    /// `time_ms`, in 13 decimal digits.
    pub const RTIME_MAX: u64 = 9_999_999_999_999;
    /// Most events of one record.
    pub const RECORD_EVENTS: usize = 128;
    /// Longest name of the kind of an event, in characters.
    pub const EVENT_KIND_CHARS: usize = 32;
    /// Longest content of a record, in bytes.
    pub const RECORD_BODY_BYTES: usize = 1_048_576;
    /// The smallest `first_gen` of a command.
    pub const FIRST_GEN_MIN: u64 = 1;
    /// The bound of `first_gen` of a command: it is below 2^52.
    pub const FIRST_GEN_BOUND: u64 = 1 << 52;
    /// Shortest and longest `nonce` of a command and of a list request, in bytes.
    pub const NONCE_BYTES_MIN: usize = 16;
    pub const NONCE_BYTES_MAX: usize = 64;
    /// Most delegations of one transfer.
    pub const TRANSFER_DELEGATIONS: usize = 1_000;
    /// Most names a list request asks for.
    pub const LIST_NAMES_MAX: u64 = 5_000;
    /// Longest proof (the Sigstore bundle of a release), in bytes of its JSON without white
    /// space.
    pub const PROOF_BYTES: usize = 65_536;
    /// Most arrays and objects inside one another of a JSON text this crate reads strictly.
    pub const JSON_DEPTH: usize = 32;
    /// Most hashes of the audit path of an inclusion proof.
    pub const PROOF_HASHES: usize = 64;
    /// Most operator keys of the trust.
    pub const OPERATOR_KEYS_MAX: usize = 16;
    /// Longest definition file, in bytes. Also the most bytes of the openings one request
    /// gives a node.
    pub const DEFINITIONS_BYTES: usize = 262_144;
    /// Longest opening of a hidden definition, in bytes.
    pub const OPENING_BYTES: usize = 4_096;
    /// Longest host of a hidden definition, in bytes: a host a display shows without cutting.
    pub const HIDDEN_HOST_BYTES: usize = 80;
    /// Longest label of a hidden definition, in bytes.
    pub const HIDDEN_LABEL_BYTES: usize = 64;
    /// Longest address `forward` takes, in bytes.
    pub const ADDRESS_BYTES: usize = 8_192;
    /// Longest body of a request to a provider: 64 MiB.
    pub const BODY_BYTES: usize = 67_108_864;
    /// Longest name of a named secret, in characters.
    pub const VAULT_SECRET_NAME_CHARS: usize = 64;
    /// Most places (hosts and phone numbers) of a named secret.
    pub const VAULT_SECRET_SITES: usize = 8;
    /// Fewest and most digits of a phone number in its international form.
    pub const PHONE_DIGITS_MIN: usize = 7;
    pub const PHONE_DIGITS_MAX: usize = 15;
    /// Longest host, in bytes.
    pub const HOST_BYTES: usize = 253;
    /// Longest origin a call of `vault/release` states, in bytes.
    pub const ORIGIN_BYTES: usize = 512;
    /// Longest label of a host, in bytes.
    pub const HOST_LABEL_BYTES: usize = 63;
    /// Longest stored vault value, in bytes.
    pub const VAULT_VALUE_BYTES: usize = 12_000;
    /// Longest plaintext of a record of kind `vault_secret`, in bytes.
    pub const VAULT_SECRET_PLAINTEXT_BYTES: usize = 12_272;
    /// The lengths the secure program pads the plaintext of a record of kind `vault_secret`
    /// to, in bytes: the shortest of them the plaintext fits.
    pub const VAULT_SECRET_PADDED_BYTES: [usize; 7] =
        [256, 512, 1_024, 2_048, 4_096, 8_192, 12_272];
    /// Longest one-time value, in bytes.
    pub const ONE_TIME_VALUE_BYTES: usize = 1_024;
    /// Most one-time values one `user_id` leaves with one node.
    pub const ONE_TIME_PER_ACCOUNT: usize = 8;
    /// How long a one-time value stays from its first use on a node, in milliseconds
    /// (`ONE_TIME_USE_MS`).
    pub const ONE_TIME_USE_MS: u64 = 3_600_000;
    /// How long a one-time value stays from its deposit, in milliseconds
    /// (`ONE_TIME_HELD_MS`).
    pub const ONE_TIME_HELD_MS: u64 = 86_400_000;
}

/// The failure codes of the calls of a node. The variants and the codes correspond one to one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProtocolError {
    InvalidRequest,
    UnsupportedVersion,
    BadChallenge,
    BadSignature,
    UserMismatch,
    WrongNode,
    OpenFailed,
    BadPeriod,
    NotAllowed,
    PeerUnverified,
    ProviderUnknown,
    StateUnknown,
    DefinitionsUnknown,
    DelegationAbsent,
    KeyMismatch,
    SettingChanged,
    OneTimeAbsent,
    TooLarge,
    RecordInvalid,
    AccountLimit,
    Internal,
    ExchangeFailed,
    RefreshFailed,
    ProviderUnreachable,
    ResponseWithheld,
    OutcomeUnknown,
    NotBooted,
    Closing,
    LogStoreUnavailable,
    CapacityUnavailable,
    Timeout,
}

impl ProtocolError {
    /// Every variant, in the order of the table of the failure codes.
    pub const ALL: [ProtocolError; 31] = [
        ProtocolError::InvalidRequest,
        ProtocolError::UnsupportedVersion,
        ProtocolError::BadChallenge,
        ProtocolError::BadSignature,
        ProtocolError::UserMismatch,
        ProtocolError::WrongNode,
        ProtocolError::OpenFailed,
        ProtocolError::BadPeriod,
        ProtocolError::NotAllowed,
        ProtocolError::PeerUnverified,
        ProtocolError::ProviderUnknown,
        ProtocolError::StateUnknown,
        ProtocolError::DefinitionsUnknown,
        ProtocolError::DelegationAbsent,
        ProtocolError::KeyMismatch,
        ProtocolError::SettingChanged,
        ProtocolError::OneTimeAbsent,
        ProtocolError::TooLarge,
        ProtocolError::RecordInvalid,
        ProtocolError::AccountLimit,
        ProtocolError::Internal,
        ProtocolError::ExchangeFailed,
        ProtocolError::RefreshFailed,
        ProtocolError::ProviderUnreachable,
        ProtocolError::ResponseWithheld,
        ProtocolError::OutcomeUnknown,
        ProtocolError::NotBooted,
        ProtocolError::Closing,
        ProtocolError::LogStoreUnavailable,
        ProtocolError::CapacityUnavailable,
        ProtocolError::Timeout,
    ];

    /// The code string.
    pub const fn code(&self) -> &'static str {
        match self {
            ProtocolError::InvalidRequest => "invalid_request",
            ProtocolError::UnsupportedVersion => "unsupported_version",
            ProtocolError::BadChallenge => "bad_challenge",
            ProtocolError::BadSignature => "bad_signature",
            ProtocolError::UserMismatch => "user_mismatch",
            ProtocolError::WrongNode => "wrong_node",
            ProtocolError::OpenFailed => "open_failed",
            ProtocolError::BadPeriod => "bad_period",
            ProtocolError::NotAllowed => "not_allowed",
            ProtocolError::PeerUnverified => "peer_unverified",
            ProtocolError::ProviderUnknown => "provider_unknown",
            ProtocolError::StateUnknown => "state_unknown",
            ProtocolError::DefinitionsUnknown => "definitions_unknown",
            ProtocolError::DelegationAbsent => "delegation_absent",
            ProtocolError::KeyMismatch => "key_mismatch",
            ProtocolError::SettingChanged => "setting_changed",
            ProtocolError::OneTimeAbsent => "one_time_absent",
            ProtocolError::TooLarge => "too_large",
            ProtocolError::RecordInvalid => "record_invalid",
            ProtocolError::AccountLimit => "account_limit",
            ProtocolError::Internal => "internal",
            ProtocolError::ExchangeFailed => "exchange_failed",
            ProtocolError::RefreshFailed => "refresh_failed",
            ProtocolError::ProviderUnreachable => "provider_unreachable",
            ProtocolError::ResponseWithheld => "response_withheld",
            ProtocolError::OutcomeUnknown => "outcome_unknown",
            ProtocolError::NotBooted => "not_booted",
            ProtocolError::Closing => "closing",
            ProtocolError::LogStoreUnavailable => "log_store_unavailable",
            ProtocolError::CapacityUnavailable => "capacity_unavailable",
            ProtocolError::Timeout => "timeout",
        }
    }

    /// The HTTP status of the failure response that carries the code.
    pub const fn status(&self) -> u16 {
        match self {
            ProtocolError::InvalidRequest
            | ProtocolError::UnsupportedVersion
            | ProtocolError::BadChallenge
            | ProtocolError::BadSignature
            | ProtocolError::UserMismatch
            | ProtocolError::WrongNode
            | ProtocolError::OpenFailed
            | ProtocolError::BadPeriod => 400,
            ProtocolError::NotAllowed | ProtocolError::PeerUnverified => 403,
            ProtocolError::ProviderUnknown
            | ProtocolError::StateUnknown
            | ProtocolError::DefinitionsUnknown => 404,
            ProtocolError::DelegationAbsent
            | ProtocolError::KeyMismatch
            | ProtocolError::SettingChanged
            | ProtocolError::OneTimeAbsent => 409,
            ProtocolError::TooLarge => 413,
            ProtocolError::RecordInvalid => 422,
            ProtocolError::AccountLimit => 429,
            ProtocolError::Internal => 500,
            ProtocolError::ExchangeFailed
            | ProtocolError::RefreshFailed
            | ProtocolError::ProviderUnreachable
            | ProtocolError::ResponseWithheld
            | ProtocolError::OutcomeUnknown => 502,
            ProtocolError::NotBooted
            | ProtocolError::Closing
            | ProtocolError::LogStoreUnavailable
            | ProtocolError::CapacityUnavailable => 503,
            ProtocolError::Timeout => 504,
        }
    }

    /// Reads a code string. Any other string is `None`.
    pub fn parse(code: &str) -> Option<ProtocolError> {
        ProtocolError::ALL
            .into_iter()
            .find(|error| error.code() == code)
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl std::error::Error for ProtocolError {}

/// True when `text` satisfies the rule of the names `user_id`, `provider` and `kind`: 1 to 128
/// characters, none of them a control character (U+0000 to U+001F).
pub fn is_valid_name(text: &str) -> bool {
    let mut count = 0usize;
    for character in text.chars() {
        if character <= '\u{1f}' {
            return false;
        }
        count += 1;
        if count > limits::NAME_CHARS {
            return false;
        }
    }
    count >= 1
}

/// True when `text` satisfies the rule of the `context` of a call: at most 256 characters,
/// none of them a control character (U+0000 to U+001F).
pub fn is_valid_context(text: &str) -> bool {
    text.chars().count() <= limits::CONTEXT_CHARS
        && !text.chars().any(|character| character <= '\u{1f}')
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn the_codes_are_distinct_and_read_back() {
        let codes: HashSet<&str> = ProtocolError::ALL
            .iter()
            .map(|error| error.code())
            .collect();
        assert_eq!(codes.len(), ProtocolError::ALL.len());
        for error in ProtocolError::ALL {
            assert_eq!(ProtocolError::parse(error.code()), Some(error));
        }
        assert_eq!(ProtocolError::parse("grant_required"), None);
        assert_eq!(ProtocolError::DelegationAbsent.status(), 409);
        assert_eq!(ProtocolError::CapacityUnavailable.status(), 503);
    }

    #[test]
    fn name_rule() {
        assert!(is_valid_name("u"));
        assert!(is_valid_name(&"a".repeat(128)));
        assert!(is_valid_name("사용자 1"));
        assert!(!is_valid_name(""));
        assert!(!is_valid_name(&"a".repeat(129)));
        assert!(!is_valid_name("a\nb"));
        assert!(!is_valid_name("a\u{0}b"));
        assert!(is_valid_context(""));
        assert!(is_valid_context(&"가".repeat(256)));
        assert!(!is_valid_context(&"a".repeat(257)));
        assert!(!is_valid_context("a\tb"));
    }
}
