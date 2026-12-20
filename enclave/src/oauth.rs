//! OAuth inside the node: the authorization address, the requests to the token address and to
//! the revocation address, the token object, its merge rules and the public fields.
//!
//! Tokens are issued to the node and stay in it. This module owns the types that hold them:
//! the response of a token address ([`TokenResponse`]), the plaintext of a record that holds
//! a token ([`OauthRecord`], [`OauthPlaintext`]), the credential of a request ([`Credential`])
//! and the PKCE verifier ([`PkceVerifier`]). Their fields are private to this module and are
//! secrets of the protocol crate, so no other module of the node can read a token.
//!
//! The kind of a record says where its token came from. A record of kind `oauth` holds a token
//! a node received from the token address of a definition whose text is public. A record of
//! kind `oauth_hidden` holds a token a node received from the token address of a hidden
//! definition. A record of kind `oauth_imported` holds a token the operator domain had before
//! the device of the account encrypted it. The node keeps the three apart: a plaintext
//! carries its kind from the record it was opened from to the record it is sealed into, a
//! token response becomes the kind of its definition only ([`issued_kind`]), `oauth/merge`
//! takes that kind only, and a call uses a record with a definition only when the kind of
//! the record is one of that definition ([`record_kinds`]).
//!
//! What leaves this module, and in which form:
//!
//! - a record, encrypted under the user key ([`OauthPlaintext::seal`]);
//! - a request to the token address or the revocation address of the provider, and the
//!   credential of a `forward` request, as secrets that only the TLS client reads;
//! - the public fields: the leaves the definition lists, each checked for its type and its
//!   length, and refused as a whole when one of them contains a token
//!   ([`OauthPlaintext::public_fields`]);
//! - one bit: whether the token object holds a refresh token;
//! - the S256 challenge of a PKCE verifier;
//! - of a refused token request: the HTTP status and a word of a closed vocabulary
//!   ([`ProviderError`]).

use std::collections::BTreeMap;
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use credential_enclave_protocol::definitions::{
    BodyFormat, ClientAuth, Definition, Destination, FieldType, Inject, PublicField, Revoke,
    PUBLIC_STRING_BYTES, TOKEN_KEYS,
};
use credential_enclave_protocol::encoding::{b64u, to_json};
use credential_enclave_protocol::record::{Kind, Record};
use credential_enclave_protocol::secret::Secret;
use credential_enclave_protocol::{limits, ProtocolError};
use serde::Serialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::egress::{EgressError, OutboundBody, OutboundHeader, OutboundRequest};
use crate::limits::parsed_bound;
use crate::response_check::{Forms, Withheld};
use crate::state::{Node, View};

/// Time limit of a request to the token address.
pub const TOKEN_TIMEOUT: Duration = Duration::from_secs(15);
/// Time limit of a request to the revocation address.
pub const REVOKE_TIMEOUT: Duration = Duration::from_secs(5);
/// Most arrays and objects inside one another of a token response a node reads.
const TOKEN_RESPONSE_DEPTH: usize = 32;
/// Longest token response a node reads: 1 MiB. A response is longer than the token object a
/// node makes of it: what a node keeps of a response is its tokens and its short values
/// ([`kept_of`]), so a response with a long value that is no token is read and taken.
const TOKEN_RESPONSE_LIMIT_BYTES: usize = 1024 * 1024;
/// The most room the JSON text of a token response may take once it is parsed
/// ([`parsed_bound`]): the bytes of the longest response, a quarter more than those bytes for
/// the structure of what a node does not keep of it, and the room a token object may take
/// ([`TOKEN_OBJECT_ROOM_BYTES`]) for the values it keeps. A response above it is not parsed.
/// So a response of as many values as a token object may have is parsed whatever the length
/// of its strings, within the longest response.
const TOKEN_RESPONSE_ROOM_BYTES: usize =
    TOKEN_RESPONSE_LIMIT_BYTES + TOKEN_RESPONSE_LIMIT_BYTES / 4 + TOKEN_OBJECT_ROOM_BYTES;
/// Longest string a node keeps of a token response beside its tokens, and longest name of a
/// member it keeps: 8,192 bytes, the longest value a public field of a definition holds
/// (`PUBLIC_STRING_BYTES`). A node reads these values of a token object and no other: its
/// tokens, and what its definition lists as public fields.
const TOKEN_RESPONSE_STRING_BYTES: usize = PUBLIC_STRING_BYTES;
/// Longest value of an authorization parameter, in characters.
const PARAM_VALUE_CHARS: usize = 1024;

/// The most room the JSON text of a token object may take once it is parsed
/// ([`parsed_bound`]): 262,144 bytes. A token object is the plaintext of a record that holds
/// a token, and what a node keeps of the response of a token address ([`kept_of`]). A node
/// parses no plaintext that would take more, and takes no response whose kept part does.
///
/// The token objects of the defined providers have up to some thirty values. The bound
/// leaves a text of the longest plaintext, 65,536 bytes, 384 arrays and objects or 438
/// further elements, and a text of 3,000 bytes 506 or 578.
pub const TOKEN_OBJECT_ROOM_BYTES: usize = 262_144;

/// What a call takes of the body memory of the node for the response of a token address
/// while that response arrives: the bytes of the longest response, 1 MiB. `oauth/complete`
/// holds the same for what it answers with, the record of the response and its public
/// fields: they are no more.
pub const TOKEN_RESPONSE_SHARE_BYTES: usize = TOKEN_RESPONSE_LIMIT_BYTES;

/// What a call that opens a token record takes of the body memory of the node for the parsed
/// plaintext of that record: the room of a token object at the most. `refresh` takes the
/// share of the token response beside it, and `oauth/merge` takes this twice, for its two
/// records.
///
/// What a call makes of a token response once it has arrived (the parsed response, what the
/// node keeps of it, the merged plaintext, the search of the public fields, the new record)
/// it makes in one piece, without a wait: a node does that work for as many calls at once as
/// it has threads for its calls, and each of those values is bounded by a constant (the room
/// of a parsed response, the room of a token object, the longest token).
pub const TOKEN_RECORD_SHARE_BYTES: usize = TOKEN_OBJECT_ROOM_BYTES;

/// Why a node does not use the plaintext of a token record for a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unusable {
    /// The plaintext is no JSON object with a `token` object, or it lacks what the call
    /// uses. The call ends with `record_invalid`.
    Invalid,
    /// The plaintext, or a token of it the call would handle, is above what a node reads:
    /// the text takes more room than [`TOKEN_OBJECT_ROOM_BYTES`], or a token is longer than
    /// `limits::TOKEN_BYTES`. The node made no copy of that token and did not parse that
    /// text. The call ends with `record_invalid` once the log store confirmed its record, and
    /// has sent nothing: the judgement depends on the content of the plaintext, so it is made
    /// after the record of the call is stored.
    AboveBounds,
}

impl From<Unusable> for ProtocolError {
    fn from(_: Unusable) -> Self {
        ProtocolError::RecordInvalid
    }
}

/// The successful response of a token address, as a node keeps it ([`kept_of`]): a JSON
/// object with an access token in the token place, a bound of the room of that object
/// ([`parsed_bound`] of its text), and the kind of the record a node makes of it: the one of
/// the definition the response was judged under. The whole of the object is a secret. Only
/// [`call_token_address`] creates one.
pub struct TokenResponse(Secret<Value>, usize, TokenKind);

/// The opened plaintext of a record that holds a token (kind `oauth`, `oauth_imported` or
/// `oauth_hidden`), before it is parsed. Only [`OauthRecord::of`] creates one, from the bytes
/// of a record that opened under the user key of a delegation and names that kind in its AAD.
pub struct OauthRecord {
    kind: TokenKind,
    plaintext: Secret<Vec<u8>>,
}

/// The three kinds of a record that holds a token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TokenKind {
    /// The node received the token from the token address of a definition whose text is
    /// public.
    Issued,
    /// The device of the account encrypted a token the operator domain held.
    Imported,
    /// The node received the token from the token address of a hidden definition.
    Hidden,
}

impl TokenKind {
    fn of(kind: Kind) -> Option<TokenKind> {
        match kind {
            Kind::Oauth => Some(TokenKind::Issued),
            Kind::OauthImported => Some(TokenKind::Imported),
            Kind::OauthHidden => Some(TokenKind::Hidden),
            Kind::VaultPassword
            | Kind::VaultTotp
            | Kind::VaultCard
            | Kind::VaultSecret
            | Kind::AppPassword => None,
        }
    }

    fn kind(self) -> Kind {
        match self {
            TokenKind::Issued => Kind::Oauth,
            TokenKind::Imported => Kind::OauthImported,
            TokenKind::Hidden => Kind::OauthHidden,
        }
    }

    /// The kind of the record a node makes of a token response of `definition`.
    fn issued_by(definition: &Definition) -> TokenKind {
        match definition.hidden() {
            Some(_) => TokenKind::Hidden,
            None => TokenKind::Issued,
        }
    }
}

/// The kind of the record a node makes of a token response of `definition`: `oauth_hidden`
/// for a hidden definition, `oauth` for a definition whose text is public.
pub fn issued_kind(definition: &Definition) -> Kind {
    TokenKind::issued_by(definition).kind()
}

/// The kinds of the records a call uses with `definition`.
///
/// The token of a hidden definition is in a record of kind `oauth_hidden`, and a record of
/// that kind is used with a hidden definition and with no other. A node release that does
/// not know hidden definitions reads a name of the hidden form as the name of an ordinary
/// definition. With one kind for both, a record of a hidden definition could be opened on
/// such a node with a definition published under the same name, and its token sent to the
/// addresses of that definition, and a record such a node made under that name could be used
/// here with the hidden definition. With a kind of its own neither can be done: a node that
/// does not know hidden definitions opens no record of this kind, and this node uses no
/// record of another kind with a hidden definition.
pub fn record_kinds(definition: &Definition) -> &'static [Kind] {
    match definition.hidden() {
        Some(_) => &[Kind::OauthHidden],
        None => &[Kind::Oauth, Kind::OauthImported],
    }
}

/// The plaintext of a record that holds a token (kind `oauth`, `oauth_imported` or
/// `oauth_hidden`):
/// `{"token": {...}, "obtained_ms": n}`, with `"client_id"` for a dynamically registered
/// client.
///
/// A value of this type comes from one of three places and from nowhere else: the response of
/// a token address ([`TokenResponse::into_plaintext`]), an opened record
/// ([`OauthRecord::parse`]), or the merge rules applied to those ([`OauthPlaintext::refreshed`],
/// [`OauthPlaintext::with_refresh_token_of`]). No call of the node turns a value of its caller
/// into one. The value keeps the kind of where it came from, and [`OauthPlaintext::seal`]
/// writes a record of that kind.
pub struct OauthPlaintext {
    kind: TokenKind,
    plaintext: Secret<Value>,
    /// A bound of the room of the parsed plaintext ([`parsed_bound`] of the text it was
    /// parsed from, or the sum of the rooms of the values it was made of).
    room: usize,
}

/// The credential `forward` injects: the token of an `oauth` record, and the header value made
/// of the prefix of the definition and that token.
pub struct Credential {
    token: Secret<String>,
    header: Secret<String>,
}

impl Credential {
    /// The header value for the TLS client, and the token for the check of the response.
    pub fn into_parts(self) -> (Secret<String>, Secret<String>) {
        (self.header, self.token)
    }

    /// The length of the token in bytes: what a call holds for the credential of a request
    /// depends on it, the search of the response and the copies of the token the request
    /// carries.
    pub fn token_bytes(&self) -> usize {
        self.token.expose_secret().len()
    }
}

/// The PKCE verifier of an authorization in progress. It reaches the token address of the
/// provider and nothing else. Its S256 challenge is public.
pub struct PkceVerifier(Secret<String>);

impl PkceVerifier {
    /// The verifier of 32 random bytes: their base64url text, 43 characters.
    pub fn new(random: &Secret<[u8; 32]>) -> PkceVerifier {
        PkceVerifier(Secret::new(b64u(random.expose_secret())))
    }

    /// The S256 challenge: `b64u(SHA-256(verifier))`. It is part of the authorization address.
    pub fn challenge(&self) -> String {
        b64u(&Sha256::digest(self.0.expose_secret().as_bytes()))
    }
}

impl OauthRecord {
    /// Takes the opened plaintext of a record of the kind `kind` as that of a token record.
    /// `None` for a record of a kind that holds no token.
    pub fn of(kind: Kind, plaintext: Secret<Vec<u8>>) -> Option<OauthRecord> {
        Some(OauthRecord {
            kind: TokenKind::of(kind)?,
            plaintext,
        })
    }

    /// Parses the plaintext. A plaintext that is not a JSON object with a `token` object is
    /// [`Unusable::Invalid`]. A plaintext whose parsed form would take more room than
    /// [`TOKEN_OBJECT_ROOM_BYTES`] is [`Unusable::AboveBounds`]: the room is computed from
    /// the bytes ([`parsed_bound`]), and such a text is not parsed.
    pub fn parse(&self) -> Result<OauthPlaintext, Unusable> {
        let room = parsed_bound(self.plaintext.expose_secret());
        if room > TOKEN_OBJECT_ROOM_BYTES {
            return Err(Unusable::AboveBounds);
        }
        let parsed = Secret::new(
            serde_json::from_slice::<Value>(self.plaintext.expose_secret())
                .map_err(|_| Unusable::Invalid)?,
        );
        if !parsed
            .expose_secret()
            .get("token")
            .is_some_and(Value::is_object)
        {
            return Err(Unusable::Invalid);
        }
        Ok(OauthPlaintext {
            kind: self.kind,
            plaintext: parsed,
            room,
        })
    }
}

impl TokenResponse {
    /// The plaintext of the record of a first exchange: the response as the token object, the
    /// node time, and the client identifier of a dynamically registered client. The node
    /// received this token itself, so the record is of kind `oauth`, or of kind
    /// `oauth_hidden` when the token address was the one of a hidden definition.
    pub fn into_plaintext(self, obtained_ms: u64, client_id: Option<&str>) -> OauthPlaintext {
        let token = object_of(self.0.expose_secret()).clone();
        OauthPlaintext::from_parts(self.2, token, obtained_ms, client_id, self.1)
    }
}

/// The room of what a plaintext holds around its token object: the object of the plaintext,
/// `obtained_ms`, and the client identifier of a dynamically registered client (at most 256
/// characters).
const PLAINTEXT_FRAME_ROOM_BYTES: usize = 4096;

impl OauthPlaintext {
    /// `{"token": .., "obtained_ms": .., "client_id": ..}`, in this key order. `token_room`
    /// is a bound of the room of `token`.
    fn from_parts(
        kind: TokenKind,
        token: Map<String, Value>,
        obtained_ms: u64,
        client_id: Option<&str>,
        token_room: usize,
    ) -> OauthPlaintext {
        let mut plaintext = Map::new();
        plaintext.insert("token".to_string(), Value::Object(token));
        plaintext.insert("obtained_ms".to_string(), Value::from(obtained_ms));
        if let Some(client_id) = client_id {
            plaintext.insert(
                "client_id".to_string(),
                Value::String(client_id.to_string()),
            );
        }
        OauthPlaintext {
            kind,
            plaintext: Secret::new(Value::Object(plaintext)),
            room: token_room.saturating_add(PLAINTEXT_FRAME_ROOM_BYTES),
        }
    }

    /// A bound of the room of this parsed plaintext.
    #[cfg(test)]
    pub fn room(&self) -> usize {
        self.room
    }

    /// `Ok` when no token of this plaintext is longer than `limits::TOKEN_BYTES`: the
    /// strings at `access_token`, `refresh_token` and `id_token` of the token object, at
    /// its top level and in the token place of `definition`, and the strings its injection
    /// rules name. Those are the strings a call reads as tokens: `refresh` and `revoke` send
    /// one to the provider, and the search of the public fields makes the forms of each. A plaintext with a longer one is [`Unusable::AboveBounds`], and
    /// the node makes no copy of that string.
    pub fn within_bounds(&self, definition: &Definition) -> Result<(), Unusable> {
        let token = token_of(self.plaintext.expose_secret());
        match longest_token(token, definition) > limits::TOKEN_BYTES {
            true => Err(Unusable::AboveBounds),
            false => Ok(()),
        }
    }

    /// The plaintext after a refresh: the token of this plaintext with the
    /// response written over it, obtained at `obtained_ms`. It keeps the kind of this
    /// plaintext: the refreshed token of an imported record is still an imported one.
    pub fn refreshed(
        &self,
        response: &TokenResponse,
        container: &str,
        obtained_ms: u64,
    ) -> OauthPlaintext {
        let old = self.plaintext.expose_secret();
        let merged = merge_refresh(
            token_of(old),
            object_of(response.0.expose_secret()),
            container,
        );
        // The merged token holds values of the old token and of the response and no other.
        let room = self.room.saturating_add(response.1);
        OauthPlaintext::from_parts(self.kind, merged, obtained_ms, client_id_of(old), room)
    }

    /// The plaintext `oauth/merge` makes: this plaintext, with the refresh token
    /// of `previous` when this one holds none.
    pub fn with_refresh_token_of(
        &self,
        previous: &OauthPlaintext,
        container: &str,
    ) -> OauthPlaintext {
        let new = self.plaintext.expose_secret();
        let mut token = token_of(new).clone();
        merge_reconnect(
            &mut token,
            token_of(previous.plaintext.expose_secret()),
            container,
        );
        // The token of this plaintext, and at most one string of the previous one.
        let room = self.room.saturating_add(previous.room);
        OauthPlaintext::from_parts(
            self.kind,
            token,
            obtained_ms_of(new),
            client_id_of(new),
            room,
        )
    }

    /// The refresh token: in the token place first, then at the top level.
    pub fn refresh_token(&self, container: &str) -> Option<Secret<String>> {
        refresh_token_of(token_of(self.plaintext.expose_secret()), container)
            .map(|token| Secret::new(token.to_string()))
    }

    /// The token a revocation request names and its `token_type_hint`: the refresh token when
    /// the record has one, else the access token.
    pub fn revocation_token(&self, container: &str) -> Option<(Secret<String>, &'static str)> {
        let token = token_of(self.plaintext.expose_secret());
        match refresh_token_of(token, container) {
            Some(refresh) => Some((Secret::new(refresh.to_string()), "refresh_token")),
            None => access_token_of(token, container)
                .map(|access| (Secret::new(access.to_string()), "access_token")),
        }
    }

    /// The credential `forward` injects under one rule of the definition: the token at the first
    /// path of the rule that holds a non-empty string, and the header value made of the prefix
    /// and that token, or of HTTP Basic with the rule's user name and that token.
    ///
    /// A plaintext without such a string is [`Unusable::Invalid`]. A token of more than
    /// `limits::TOKEN_BYTES` bytes is [`Unusable::AboveBounds`]: the node makes no copy of
    /// it, and no header.
    pub fn credential(&self, rule: &Inject) -> Result<Credential, Unusable> {
        let token = inject_token(rule, token_of(self.plaintext.expose_secret()))
            .ok_or(Unusable::Invalid)?;
        if token.len() > limits::TOKEN_BYTES {
            return Err(Unusable::AboveBounds);
        }
        let header = if rule.basic_user.is_empty() {
            format!("{}{}", rule.prefix, token)
        } else {
            let pair = Secret::new(format!("{}:{token}", rule.basic_user));
            format!("Basic {}", STANDARD.encode(pair.expose_secret().as_bytes()))
        };
        Ok(Credential {
            header: Secret::new(header),
            token: Secret::new(token.to_string()),
        })
    }

    /// The client identifier of a dynamically registered client. It goes into the requests to
    /// the token address and the revocation address.
    pub fn client_id(&self) -> Option<Secret<String>> {
        client_id_of(self.plaintext.expose_secret())
            .map(|client_id| Secret::new(client_id.to_string()))
    }

    /// The public fields of the token.
    ///
    /// `response` is the token response this plaintext was made from, when the call received
    /// one. When a value the node would return holds the string at `access_token`,
    /// `refresh_token` or `id_token` of the token object or of that response (at the top level
    /// and in the token place), nothing is returned: the call fails with `response_withheld`.
    /// A value holds a token when it contains the token as it is, or one of its encoded forms
    /// the search of a provider response knows ([`Forms`]).
    pub fn public_fields(
        &self,
        definition: &Definition,
        response: Option<&TokenResponse>,
    ) -> Result<PublicFields, Withheld> {
        let plaintext = self.plaintext.expose_secret();
        let token = token_of(plaintext);
        let container = definition.token_container.as_str();
        let fields = PublicFields {
            token: public_token(&definition.public, token),
            id_token_claims: public_claims(&definition.id_token_claims, token),
            obtained_ms: obtained_ms_of(plaintext),
            has_refresh_token: refresh_token_of(token, container).is_some(),
        };
        let mut tokens = Vec::new();
        token_strings(token, container, &mut tokens);
        if let Some(response) = response {
            token_strings(
                object_of(response.0.expose_secret()),
                container,
                &mut tokens,
            );
        }
        let secrets: Vec<Secret<String>> = tokens
            .iter()
            .map(|token| Secret::new((*token).to_string()))
            .collect();
        let forms = Forms::of(&secrets);
        if carries_any(&fields.token, &tokens, &forms)
            || carries_any(&fields.id_token_claims, &tokens, &forms)
        {
            return Err(Withheld);
        }
        Ok(fields)
    }

    /// Creates the record of this plaintext under the user key of the delegation `view`, for
    /// the account and the key of that delegation, with the kind this plaintext came from.
    /// This is the one place where a token leaves this module as a record.
    ///
    /// `None` for a plaintext a node would not read again: its text is longer than
    /// `limits::RECORD_PLAINTEXT_BYTES`, or takes more room than [`TOKEN_OBJECT_ROOM_BYTES`]
    /// once it is parsed ([`OauthRecord::parse`] judges the same bytes by the same rule). A
    /// node creates no record that it, or another node of its release, refuses to open.
    pub fn seal(
        &self,
        view: &View,
        id: &[u8; 16],
        nonce: &[u8; 12],
        provider: &str,
    ) -> Option<Record> {
        let plaintext = Secret::new(to_json(self.plaintext.expose_secret()));
        let text = plaintext.expose_secret();
        if text.len() > limits::RECORD_PLAINTEXT_BYTES
            || parsed_bound(text) > TOKEN_OBJECT_ROOM_BYTES
        {
            return None;
        }
        Record::seal(
            &view.user_key,
            id,
            nonce,
            &view.user_id,
            &view.key_id,
            self.kind.kind(),
            provider,
            &plaintext,
        )
        .ok()
    }

    /// True when this plaintext holds a refresh token: in the token place or at the top level.
    pub fn has_refresh_token(&self, container: &str) -> bool {
        refresh_token_of(token_of(self.plaintext.expose_secret()), container).is_some()
    }
}

/// The public fields:
/// `{"token": {the listed leaves}, "id_token_claims": {the listed claims}, "obtained_ms": n,
/// "has_refresh_token": bool}`. Only [`OauthPlaintext::public_fields`] creates one, so no
/// value in it holds a token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PublicFields {
    token: Map<String, Value>,
    id_token_claims: Map<String, Value>,
    obtained_ms: u64,
    has_refresh_token: bool,
}

#[expect(
    clippy::expect_used,
    reason = "a `TokenResponse` is made in one place, `judge_token_response`, from a value it \
              read as a JSON object"
)]
fn object_of(value: &Value) -> &Map<String, Value> {
    value
        .as_object()
        .expect("a token response is created from a JSON object")
}

#[expect(
    clippy::expect_used,
    reason = "an `OauthPlaintext` is made in two places: `OauthRecord::parse`, which refuses a \
              plaintext without a `token` object, and `from_parts`, which writes one"
)]
fn token_of(plaintext: &Value) -> &Map<String, Value> {
    plaintext
        .get("token")
        .and_then(Value::as_object)
        .expect("an oauth plaintext is created with a token object")
}

fn obtained_ms_of(plaintext: &Value) -> u64 {
    plaintext
        .get("obtained_ms")
        .and_then(Value::as_u64)
        .unwrap_or(0)
}

fn client_id_of(plaintext: &Value) -> Option<&str> {
    plaintext.get("client_id").and_then(Value::as_str)
}

/// Percent-encodes by RFC 3986: every byte outside the unreserved characters becomes `%XX`. A
/// space is `%20`.
pub fn percent_encode(text: &str) -> String {
    let mut encoded = String::with_capacity(text.len());
    push_percent_encoded(&mut encoded, text);
    encoded
}

/// Appends the percent-encoding of `text` to `output`.
fn push_percent_encoded(output: &mut String, text: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            output.push(char::from(byte));
        } else {
            output.push('%');
            // A half of a byte is below 16, the length of the table.
            for half in [byte >> 4, byte & 0x0f] {
                output.extend(HEX.get(usize::from(half)).map(|digit| char::from(*digit)));
            }
        }
    }
}

/// A value of a token request or a revocation request.
enum Field<'a> {
    Plain(&'a str),
    Secret(&'a Secret<String>),
}

impl Field<'_> {
    /// The length of the value in bytes.
    fn len(&self) -> usize {
        match self {
            Field::Plain(text) => text.len(),
            Field::Secret(text) => text.expose_secret().len(),
        }
    }
}

/// The form body of a token or revocation request. The body is a secret as a whole. It is
/// written into one buffer of its final size, so no copy of a part of it stays behind.
fn form_body(pairs: &[(&str, Field<'_>)]) -> Secret<Vec<u8>> {
    let capacity = pairs
        .iter()
        .map(|(key, value)| 3 * (key.len() + value.len()) + 2)
        .sum();
    let mut body = String::with_capacity(capacity);
    for (index, (key, value)) in pairs.iter().enumerate() {
        if index > 0 {
            body.push('&');
        }
        push_percent_encoded(&mut body, key);
        body.push('=');
        match value {
            Field::Plain(text) => push_percent_encoded(&mut body, text),
            Field::Secret(text) => push_percent_encoded(&mut body, text.expose_secret()),
        }
    }
    Secret::new(body.into_bytes())
}

/// The JSON body of a token request. The body is a secret as a whole.
fn json_body(pairs: &[(&str, Field<'_>)]) -> Secret<Vec<u8>> {
    let mut object = Map::new();
    for (key, value) in pairs {
        let text = match value {
            Field::Plain(text) => (*text).to_string(),
            Field::Secret(text) => text.expose_secret().clone(),
        };
        object.insert((*key).to_string(), Value::String(text));
    }
    let object = Secret::new(Value::Object(object));
    Secret::new(to_json(object.expose_secret()))
}

/// Checks the authorization parameters a caller chose: every key is in
/// `authorize.allowed`, every value is a string of at most 1,024 characters without control
/// characters, and when the definition lists `scopes`, every requested scope is in that list.
/// A violation is `not_allowed`.
pub fn check_params(
    definition: &Definition,
    params: &Map<String, Value>,
) -> Result<BTreeMap<String, String>, ProtocolError> {
    let mut checked = BTreeMap::new();
    for (key, value) in params {
        if !definition.authorize.allowed.contains(key) {
            return Err(ProtocolError::NotAllowed);
        }
        let text = value.as_str().ok_or(ProtocolError::NotAllowed)?;
        if text.chars().count() > PARAM_VALUE_CHARS || text.chars().any(char::is_control) {
            return Err(ProtocolError::NotAllowed);
        }
        checked.insert(key.clone(), text.to_string());
    }
    if let Some(allowed_scopes) = &definition.scopes {
        if let Some(requested) = checked.get(&definition.scope_param) {
            let all_listed = requested
                .split(definition.scope_delimiter.as_str())
                .filter(|scope| !scope.is_empty())
                .all(|scope| allowed_scopes.iter().any(|allowed| allowed == scope));
            if !all_listed {
                return Err(ProtocolError::NotAllowed);
            }
        }
    }
    Ok(checked)
}

/// Assembles the authorization address. The query parameters are in
/// this fixed order: `response_type=code`, `client_id`, `redirect_uri`, `state`, the PKCE
/// challenge with `code_challenge_method=S256`, the fixed pairs of the definition, the
/// `publishable_key` under `key_param`, and the caller's parameters sorted by key.
pub fn authorization_url(
    definition: &Definition,
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    code_challenge: Option<&str>,
    publishable_key: &str,
    params: &BTreeMap<String, String>,
) -> String {
    let mut pairs: Vec<(&str, &str)> = vec![
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("state", state),
    ];
    if let Some(challenge) = code_challenge {
        pairs.push(("code_challenge", challenge));
        pairs.push(("code_challenge_method", "S256"));
    }
    for (key, value) in &definition.authorize.fixed {
        pairs.push((key, value));
    }
    if !definition.authorize.key_param.is_empty() {
        pairs.push((&definition.authorize.key_param, publishable_key));
    }
    for (key, value) in params {
        pairs.push((key, value));
    }
    let query: Vec<String> = pairs
        .iter()
        .map(|(key, value)| format!("{}={}", percent_encode(key), percent_encode(value)))
        .collect();
    format!("{}?{}", definition.authorize.url, query.join("&"))
}

/// The client identifier of a token or revocation request.
pub enum ClientId<'a> {
    /// The identifier the call carries.
    Configured(&'a str),
    /// The identifier a record holds for a dynamically registered client.
    Recorded(&'a Secret<String>),
}

impl ClientId<'_> {
    fn field(&self) -> Field<'_> {
        match self {
            ClientId::Configured(client_id) => Field::Plain(client_id),
            ClientId::Recorded(client_id) => Field::Secret(client_id),
        }
    }
}

/// The client values a token or revocation request authenticates with.
pub struct ClientValues<'a> {
    pub client_id: ClientId<'a>,
    pub client_secret: &'a Secret<String>,
    pub publishable_key: &'a str,
}

/// What a token request asks for.
pub enum TokenGrant<'a> {
    Exchange {
        code: &'a str,
        redirect_uri: &'a str,
        code_verifier: Option<&'a PkceVerifier>,
    },
    Refresh {
        refresh_token: &'a Secret<String>,
    },
}

/// The value of the HTTP Basic header of a token or revocation request: a secret.
fn basic_credentials(client: &ClientValues<'_>) -> Secret<String> {
    let client_id = match &client.client_id {
        ClientId::Configured(client_id) => client_id,
        ClientId::Recorded(client_id) => client_id.expose_secret().as_str(),
    };
    let pair = Secret::new(format!(
        "{client_id}:{}",
        client.client_secret.expose_secret()
    ));
    let encoded = Secret::new(STANDARD.encode(pair.expose_secret().as_bytes()));
    Secret::new(format!("Basic {}", encoded.expose_secret()))
}

fn outbound(
    destination: Destination,
    headers: Vec<OutboundHeader>,
    body: Secret<Vec<u8>>,
) -> OutboundRequest {
    OutboundRequest::new(destination, "POST", headers, OutboundBody::Secret(body))
}

/// Builds the request to the token address. The request goes to the token address of the
/// definition and to no other address.
///
/// Exchange body: `grant_type=authorization_code`, `code`, `redirect_uri`, the `code_verifier`
/// when PKCE is used, the client authentication values, the fixed pairs. Refresh body:
/// `grant_type=refresh_token`, `refresh_token`, the client authentication values, the fixed
/// pairs.
pub fn token_request(
    definition: &Definition,
    client: &ClientValues<'_>,
    grant: &TokenGrant<'_>,
) -> Result<OutboundRequest, ProtocolError> {
    let mut pairs: Vec<(&str, Field<'_>)> = Vec::new();
    match grant {
        TokenGrant::Exchange {
            code,
            redirect_uri,
            code_verifier,
        } => {
            pairs.push(("grant_type", Field::Plain("authorization_code")));
            pairs.push(("code", Field::Plain(code)));
            pairs.push(("redirect_uri", Field::Plain(redirect_uri)));
            if let Some(verifier) = code_verifier {
                pairs.push(("code_verifier", Field::Secret(&verifier.0)));
            }
        }
        TokenGrant::Refresh { refresh_token } => {
            pairs.push(("grant_type", Field::Plain("refresh_token")));
            pairs.push(("refresh_token", Field::Secret(refresh_token)));
        }
    }
    let mut headers = vec![
        OutboundHeader::plain("accept", "application/json"),
        OutboundHeader::plain("user-agent", "credential-enclave"),
    ];
    match definition.token.client_auth {
        ClientAuth::Body => {
            pairs.push(("client_id", client.client_id.field()));
            pairs.push(("client_secret", Field::Secret(client.client_secret)));
        }
        ClientAuth::None => pairs.push(("client_id", client.client_id.field())),
        ClientAuth::Basic => {}
    }
    for (key, value) in &definition.token.fixed {
        pairs.push((key, Field::Plain(value)));
    }
    for (name, value) in &definition.token.headers {
        headers.push(OutboundHeader::plain(name, value));
    }
    // The publishable key as a bearer takes precedence over HTTP Basic.
    if definition.token.bearer == "publishable_key" {
        headers.push(OutboundHeader::secret(
            "authorization",
            Secret::new(format!("Bearer {}", client.publishable_key)),
        ));
    } else if definition.token.client_auth == ClientAuth::Basic {
        headers.push(OutboundHeader::secret(
            "authorization",
            basic_credentials(client),
        ));
    }
    let body = match definition.token.body {
        BodyFormat::Form => {
            headers.push(OutboundHeader::plain(
                "content-type",
                "application/x-www-form-urlencoded",
            ));
            form_body(&pairs)
        }
        BodyFormat::Json => {
            headers.push(OutboundHeader::plain("content-type", "application/json"));
            json_body(&pairs)
        }
    };
    Ok(outbound(definition.token_destination()?, headers, body))
}

/// Builds the request to the revocation address: a form body with `token` and
/// `token_type_hint`, and the client authentication of the definition. `destination` is the
/// revocation address of the definition ([`Definition::revoke_destination`]): the request goes
/// there and to no other address.
pub fn revoke_request(
    revoke: &Revoke,
    destination: Destination,
    client: &ClientValues<'_>,
    token: &Secret<String>,
    token_type_hint: &str,
) -> OutboundRequest {
    let mut pairs: Vec<(&str, Field<'_>)> = vec![
        ("token", Field::Secret(token)),
        ("token_type_hint", Field::Plain(token_type_hint)),
    ];
    let mut headers = vec![
        OutboundHeader::plain("accept", "application/json"),
        OutboundHeader::plain("user-agent", "credential-enclave"),
        OutboundHeader::plain("content-type", "application/x-www-form-urlencoded"),
    ];
    if revoke.client_auth == ClientAuth::Body {
        pairs.push(("client_id", client.client_id.field()));
        pairs.push(("client_secret", Field::Secret(client.client_secret)));
    }
    if revoke.bearer == "publishable_key" {
        headers.push(OutboundHeader::secret(
            "authorization",
            Secret::new(format!("Bearer {}", client.publishable_key)),
        ));
    } else if revoke.client_auth == ClientAuth::Basic {
        headers.push(OutboundHeader::secret(
            "authorization",
            basic_credentials(client),
        ));
    }
    outbound(destination, headers, form_body(&pairs))
}

/// The error word of a refused token request.
///
/// The node reads the error string of the provider response and compares it with the list
/// below. The value that leaves the node is an element of the list, `other` for a string that
/// is not in it, or the empty string when the response has none. Each of them is a constant of
/// this source: no byte of a refused response leaves the node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProviderError(&'static str);

impl ProviderError {
    /// The response carried no error string, or there was no response.
    pub const NONE: ProviderError = ProviderError("");
    /// The response carried an error string that the list does not hold.
    pub const OTHER: ProviderError = ProviderError("other");

    /// The words a node hands on: the words of OAuth 2.0, and the words providers answer
    /// with in their place when a refresh token no longer works or when they cannot serve a
    /// request for a while. A caller tells a connection that needs a new authorization from
    /// a passing failure by these words. The last one is a sentence with a space: the error
    /// text of the token address of Link.
    pub const VOCABULARY: [&'static str; 42] = [
        "invalid_request",
        "invalid_client",
        "invalid_grant",
        "unauthorized_client",
        "unsupported_grant_type",
        "invalid_scope",
        "access_denied",
        "expired_token",
        "server_error",
        "temporarily_unavailable",
        "invalid_target",
        "interaction_required",
        "login_required",
        "consent_required",
        "invalid_resource",
        "invalid_refresh_token",
        "token_revoked",
        "token_expired",
        "invalid_auth",
        "account_inactive",
        "invalid_code",
        "code_already_used",
        "bad_client_secret",
        "invalid_client_id",
        "bad_redirect_uri",
        "invalid_grant_type",
        "ratelimited",
        "request_timeout",
        "fatal_error",
        "internal_error",
        "service_unavailable",
        "rate_limit_exceeded",
        "unauthorized",
        "internal_server_error",
        "rate_limited",
        "validation_error",
        "restricted_resource",
        "object_not_found",
        "bad_refresh_token",
        "bad_verification_code",
        "incorrect_client_credentials",
        "refresh_token not found",
    ];

    /// The word for an error string of a provider.
    fn of(text: &str) -> ProviderError {
        if text.is_empty() {
            return ProviderError::NONE;
        }
        ProviderError::VOCABULARY
            .iter()
            .copied()
            .find(|word| *word == text)
            .map_or(ProviderError::OTHER, ProviderError)
    }

    /// The word as it is written into a failure response.
    pub const fn as_str(self) -> &'static str {
        self.0
    }
}

/// A refused or failed request to a token address: the HTTP status of the provider (0 when no
/// response arrived), the error word of its response, and whether the node began to send the
/// request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TokenFailure {
    pub status: u16,
    pub error: ProviderError,
    /// False when no byte of the request left the node.
    pub sent: bool,
}

/// The error word of a provider response. The candidates are the error
/// strings of the response, in this order: when the response is a JSON object, a string
/// `error`; for an object `error` its string `code` and then its string `message`; and, when
/// none of those is a non-empty string, the top-level string `code`. Each candidate is
/// compared with the closed vocabulary of [`ProviderError`]: the word is the first candidate
/// that is in it, `other` when there were candidates but none is in it, and the empty word
/// when there was none.
fn provider_error(response: &Value) -> ProviderError {
    let Some(object) = response.as_object() else {
        return ProviderError::NONE;
    };
    let mut candidates: Vec<&str> = Vec::with_capacity(3);
    match object.get("error") {
        Some(Value::String(text)) => candidates.push(text),
        Some(Value::Object(nested)) => candidates.extend(
            ["code", "message"]
                .iter()
                .filter_map(|key| nested.get(*key).and_then(Value::as_str)),
        ),
        _ => {}
    }
    candidates.retain(|text| !text.is_empty());
    if candidates.is_empty() {
        candidates.extend(
            object
                .get("code")
                .and_then(Value::as_str)
                .filter(|text| !text.is_empty()),
        );
    }
    if candidates.is_empty() {
        return ProviderError::NONE;
    }
    candidates
        .iter()
        .map(|text| ProviderError::of(text))
        .find(|word| *word != ProviderError::OTHER)
        .unwrap_or(ProviderError::OTHER)
}

/// The object that holds the tokens: the `token_container` object when the definition names
/// one and the value has it, else the value itself.
fn token_place<'a>(token: &'a Map<String, Value>, container: &str) -> &'a Map<String, Value> {
    if container.is_empty() {
        return token;
    }
    token
        .get(container)
        .and_then(Value::as_object)
        .unwrap_or(token)
}

fn text_at<'a>(token: &'a Map<String, Value>, container: &str, key: &str) -> Option<&'a str> {
    let nested = token_place(token, container)
        .get(key)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty());
    nested.or_else(|| {
        token
            .get(key)
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty())
    })
}

/// The refresh token of a token object: in the token place first, then at the top level.
fn refresh_token_of<'a>(token: &'a Map<String, Value>, container: &str) -> Option<&'a str> {
    text_at(token, container, "refresh_token")
}

/// The access token of a token object: in the token place first, then at the top level.
fn access_token_of<'a>(token: &'a Map<String, Value>, container: &str) -> Option<&'a str> {
    text_at(token, container, "access_token")
}

fn lookup<'a>(token: &'a Map<String, Value>, path: &str) -> Option<&'a Value> {
    let mut keys = path.split('.');
    let first = token.get(keys.next()?)?;
    keys.try_fold(first, |current, key| current.as_object()?.get(key))
}

/// The token `forward` injects for an `oauth` record: the non-empty string at the first of the
/// paths of the definition.
fn inject_token<'a>(rule: &Inject, token: &'a Map<String, Value>) -> Option<&'a str> {
    rule.paths.iter().find_map(|path| {
        lookup(token, path)
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty())
    })
}

/// Sends a request to the token address and judges the response: success is status 200, a
/// JSON object, a passed `ok_field` check and an `access_token` string in the token place.
/// The node follows no redirection.
///
/// The response body is a secret from the moment it was read. Of a refused request, only the
/// status and the error word leave this function. The time limit of the request is the
/// caller's: `oauth/complete` bounds this function with [`TOKEN_TIMEOUT`], and `refresh` runs
/// it on a task of its own that it waits for that long and lets go on until its late limit.
/// The opening of the connection takes [`TOKEN_TIMEOUT`] as the budget of its attempts.
pub async fn call_token_address(
    node: &Node,
    definition: &Definition,
    request: OutboundRequest,
) -> Result<TokenResponse, TokenFailure> {
    let failure = |sent| TokenFailure {
        status: 0,
        error: ProviderError::NONE,
        sent,
    };
    let exchange = node
        .egress
        .send_to_provider(
            node.platform.as_ref(),
            None,
            request,
            node.now_ms(),
            TOKEN_TIMEOUT,
        )
        .await
        .map_err(|error| {
            failure(!matches!(
                error,
                EgressError::Invalid | EgressError::Unconnected
            ))
        })?;
    let status = exchange.status;
    let body = exchange
        .read_body(TOKEN_RESPONSE_LIMIT_BYTES)
        .await
        .map(Secret::new)
        .map_err(|_| failure(true))?;
    judge_token_response(definition, status, &body)
}

/// True when at most `most` arrays and objects of the JSON text `text` stand inside one
/// another. The text is read without parsing it: the brackets outside its strings are
/// counted.
fn nested_within(text: &[u8], most: usize) -> bool {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for byte in text {
        if in_string {
            match (escaped, byte) {
                (true, _) => escaped = false,
                (false, b'\\') => escaped = true,
                (false, b'"') => in_string = false,
                _ => {}
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'[' | b'{' => {
                depth += 1;
                if depth > most {
                    return false;
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    true
}

/// Judges the response of a token address, and makes of a response it takes what a node
/// keeps of it ([`kept_of`]).
///
/// A node takes a response within its bounds only. A response whose parsed form would take
/// more room than [`TOKEN_RESPONSE_ROOM_BYTES`], or with more than [`TOKEN_RESPONSE_DEPTH`]
/// arrays and objects inside one another, is not parsed. A response with a token of
/// more than `limits::TOKEN_BYTES` bytes is not taken, and neither is one whose kept part
/// would take more room than a token object may take ([`TOKEN_OBJECT_ROOM_BYTES`]). Each is
/// a failure with the status of the provider and no error word, like a response that is no
/// JSON text. A string of the response that is no token is no reason of a failure, however
/// long it is: a node does not keep it.
fn judge_token_response(
    definition: &Definition,
    status: u16,
    body: &Secret<Vec<u8>>,
) -> Result<TokenResponse, TokenFailure> {
    let unread = TokenFailure {
        status,
        error: ProviderError::NONE,
        sent: true,
    };
    if parsed_bound(body.expose_secret()) > TOKEN_RESPONSE_ROOM_BYTES
        || !nested_within(body.expose_secret(), TOKEN_RESPONSE_DEPTH)
    {
        return Err(unread);
    }
    let Ok(parsed) = serde_json::from_slice::<Value>(body.expose_secret()) else {
        return Err(unread);
    };
    let response = Secret::new(parsed);
    let failure = TokenFailure {
        status,
        error: provider_error(response.expose_secret()),
        sent: true,
    };
    let Some(object) = response.expose_secret().as_object() else {
        return Err(failure);
    };
    let ok_field = &definition.token.ok_field;
    let refused = !ok_field.is_empty() && object.get(ok_field) == Some(&Value::Bool(false));
    if status != 200 || refused || access_token_of(object, &definition.token_container).is_none() {
        return Err(failure);
    }
    if longest_token(object, definition) > limits::TOKEN_BYTES {
        return Err(unread);
    }
    let paths = token_paths(definition);
    let places: Vec<&[&str]> = paths.iter().map(Vec::as_slice).collect();
    let kept = Secret::new(Value::Object(kept_of(object, &places)));
    let text = Secret::new(to_json(kept.expose_secret()));
    let room = parsed_bound(text.expose_secret());
    if room > TOKEN_OBJECT_ROOM_BYTES {
        return Err(unread);
    }
    Ok(TokenResponse(kept, room, TokenKind::issued_by(definition)))
}

/// The paths of a token object at which `definition` has a token: `access_token`,
/// `refresh_token` and `id_token` at its top level and in its token place, and the paths of
/// its injection rules. Each path is the keys from the top level down.
fn token_paths(definition: &Definition) -> Vec<Vec<&str>> {
    let container = definition.token_container.as_str();
    let mut paths: Vec<Vec<&str>> = TOKEN_KEYS.iter().map(|key| vec![*key]).collect();
    if !container.is_empty() {
        paths.extend(TOKEN_KEYS.iter().map(|key| vec![container, *key]));
    }
    paths.extend(
        definition
            .inject
            .iter()
            .flat_map(|rule| &rule.paths)
            .map(|path| path.split('.').collect()),
    );
    paths
}

/// What a node keeps of an object of a token response: a copy without the strings a node
/// reads from no token object.
///
/// A member is left out when its name is longer than [`TOKEN_RESPONSE_STRING_BYTES`], and
/// when its value is a string that is longer and stands at none of the paths `tokens` (the
/// paths of the tokens below this object: a path of one key names a member of it). An
/// element of an array that is such a string is left out as well, and the objects and arrays
/// inside are kept by the same rule, at every depth. Every other value is kept as it is. So
/// the tokens of a response stay, and what a node keeps of a response beside them has no
/// string above the longest value of a public field.
fn kept_of(object: &Map<String, Value>, tokens: &[&[&str]]) -> Map<String, Value> {
    let mut kept = Map::new();
    for (name, value) in object {
        if name.len() > TOKEN_RESPONSE_STRING_BYTES {
            continue;
        }
        // The token paths that go on below this member.
        let below: Vec<&[&str]> = tokens
            .iter()
            .filter_map(|path| match path {
                [first, rest @ ..] if *first == name.as_str() => Some(rest),
                _ => None,
            })
            .collect();
        let value = match value {
            Value::String(text) => {
                let token = below.iter().any(|rest| rest.is_empty());
                if text.len() > TOKEN_RESPONSE_STRING_BYTES && !token {
                    continue;
                }
                value.clone()
            }
            Value::Object(nested) => Value::Object(kept_of(nested, &below)),
            Value::Array(elements) => Value::Array(kept_elements(elements)),
            _ => value.clone(),
        };
        kept.insert(name.clone(), value);
    }
    kept
}

/// What a node keeps of an array of a token response: [`kept_of`] for its elements. No token
/// path leads into an array.
fn kept_elements(elements: &[Value]) -> Vec<Value> {
    elements
        .iter()
        .filter_map(|element| match element {
            Value::String(text) if text.len() > TOKEN_RESPONSE_STRING_BYTES => None,
            Value::Object(nested) => Some(Value::Object(kept_of(nested, &[]))),
            Value::Array(nested) => Some(Value::Array(kept_elements(nested))),
            _ => Some(element.clone()),
        })
        .collect()
}

/// The refresh rule: the old token with the keys of the response written
/// over it. A response without `scope` keeps the old value, and a response without
/// `expires_in` removes that key. For a provider with a `token_container`, the `access_token`,
/// `refresh_token` and `expires_in` of the response are written into that place.
fn merge_refresh(
    old: &Map<String, Value>,
    response: &Map<String, Value>,
    container: &str,
) -> Map<String, Value> {
    let mut merged = old.clone();
    for (key, value) in response {
        if key == container && !container.is_empty() {
            continue;
        }
        merged.insert(key.clone(), value.clone());
    }
    let has_scope = response
        .get("scope")
        .and_then(Value::as_str)
        .is_some_and(|scope| !scope.is_empty());
    if !has_scope {
        match old.get("scope") {
            Some(scope) => merged.insert("scope".to_string(), scope.clone()),
            None => merged.shift_remove("scope"),
        };
    }
    if !response.contains_key("expires_in") {
        merged.shift_remove("expires_in");
    }
    if !container.is_empty() {
        let mut place = old
            .get(container)
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let nested = response.get(container).and_then(Value::as_object);
        if let Some(nested) = nested {
            for (key, value) in nested {
                place.insert(key.clone(), value.clone());
            }
        }
        let mut has_expiry = false;
        for key in ["access_token", "refresh_token", "expires_in"] {
            let value = nested
                .and_then(|nested| nested.get(key))
                .or_else(|| response.get(key));
            if let Some(value) = value {
                place.insert(key.to_string(), value.clone());
                has_expiry |= key == "expires_in";
            }
        }
        if !has_expiry {
            place.shift_remove("expires_in");
        }
        merged.insert(container.to_string(), Value::Object(place));
    }
    merged
}

/// The rule of `oauth/merge`: a new token without a `refresh_token` takes the
/// `refresh_token` of the previous record, in the token place.
fn merge_reconnect(new: &mut Map<String, Value>, previous: &Map<String, Value>, container: &str) {
    if refresh_token_of(new, container).is_some() {
        return;
    }
    let Some(refresh_token) = refresh_token_of(previous, container) else {
        return;
    };
    let value = Value::String(refresh_token.to_string());
    let nested = if container.is_empty() {
        None
    } else {
        new.get_mut(container).and_then(Value::as_object_mut)
    };
    match nested {
        Some(place) => place.insert("refresh_token".to_string(), value),
        None => new.insert("refresh_token".to_string(), value),
    };
}

/// The value of a public field, when the response holds a value of its type within its
/// limit. A value of another type, an object, an array and a longer string are left out.
fn public_leaf(field: &PublicField, value: &Value) -> Option<Value> {
    let fits = match (field.kind, value) {
        (FieldType::String, Value::String(text)) => field.max.is_some_and(|max| text.len() <= max),
        (FieldType::Integer, Value::Number(number)) => number.is_u64() || number.is_i64(),
        (FieldType::Integer, Value::String(text)) => {
            (1..=20).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_digit())
        }
        (FieldType::Boolean, Value::Bool(_)) => true,
        _ => false,
    };
    fits.then(|| value.clone())
}

/// The listed leaves of a token object, each at its own path in the same nested shape.
fn public_token(fields: &[PublicField], token: &Map<String, Value>) -> Map<String, Value> {
    let mut output = Map::new();
    for field in fields {
        if let Some(value) = lookup(token, &field.path).and_then(|value| public_leaf(field, value))
        {
            let keys: Vec<&str> = field.path.split('.').collect();
            insert_at(&mut output, &keys, value);
        }
    }
    output
}

/// Writes `value` at the path `keys` of `output`, creating the objects on the way.
fn insert_at(output: &mut Map<String, Value>, keys: &[&str], value: Value) {
    match keys {
        [] => {}
        [last] => {
            output.insert((*last).to_string(), value);
        }
        [first, rest @ ..] => {
            let nested = output
                .entry((*first).to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            if let Value::Object(nested) = nested {
                insert_at(nested, rest, value);
            }
        }
    }
}

/// The listed claims of the `id_token` of a token object.
fn public_claims(fields: &[PublicField], token: &Map<String, Value>) -> Map<String, Value> {
    let mut claims = Map::new();
    if fields.is_empty() {
        return claims;
    }
    // The body of the JWT is read without verifying its signature: the TLS connection to the
    // token address vouches for where it came from. A body whose parsed form would take more
    // room than a token object may take is not parsed, and gives no claim.
    let body = token
        .get("id_token")
        .and_then(Value::as_str)
        .and_then(|jwt| jwt.split('.').nth(1))
        .and_then(|part| URL_SAFE_NO_PAD.decode(part.trim_end_matches('=')).ok())
        .filter(|bytes| parsed_bound(bytes) <= TOKEN_OBJECT_ROOM_BYTES)
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
    if let Some(Value::Object(body)) = body {
        for field in fields {
            if let Some(value) = body
                .get(&field.path)
                .and_then(|value| public_leaf(field, value))
            {
                claims.insert(field.path.clone(), value);
            }
        }
    }
    claims
}

/// Collects the strings at `access_token`, `refresh_token` and `id_token` of a token object,
/// at the top level and in the token place.
fn token_strings<'a>(token: &'a Map<String, Value>, container: &str, tokens: &mut Vec<&'a str>) {
    let nested = if container.is_empty() {
        None
    } else {
        token.get(container).and_then(Value::as_object)
    };
    for place in std::iter::once(token).chain(nested) {
        for key in TOKEN_KEYS {
            if let Some(Value::String(text)) = place.get(key) {
                if !text.is_empty() {
                    tokens.push(text);
                }
            }
        }
    }
}

/// The length in bytes of the longest token of a token object under `definition`: the
/// strings [`token_strings`] collects, and the strings at the paths its injection rules name.
fn longest_token(token: &Map<String, Value>, definition: &Definition) -> usize {
    let mut tokens = Vec::new();
    token_strings(token, &definition.token_container, &mut tokens);
    let injected = definition
        .inject
        .iter()
        .flat_map(|rule| &rule.paths)
        .filter_map(|path| lookup(token, path).and_then(Value::as_str));
    tokens
        .into_iter()
        .chain(injected)
        .map(str::len)
        .max()
        .unwrap_or(0)
}

/// True when a string value of `fields`, at any depth, contains one of `tokens`.
fn carries_any(fields: &Map<String, Value>, tokens: &[&str], forms: &Forms) -> bool {
    fields.values().any(|value| match value {
        Value::String(text) => {
            tokens.iter().any(|token| text.contains(token)) || forms.found_in(text.as_bytes())
        }
        Value::Object(nested) => carries_any(nested, tokens, forms),
        _ => false,
    })
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::egress::HeaderText;
    use serde_json::json;

    fn definition(name: &str) -> Definition {
        crate::testing::definitions().get(name).unwrap().clone()
    }

    fn object(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    fn client_secret() -> Secret<String> {
        Secret::new("s3cr&t".to_string())
    }

    fn client(secret: &Secret<String>) -> ClientValues<'_> {
        ClientValues {
            client_id: ClientId::Configured("client id"),
            client_secret: secret,
            publishable_key: "pk_live_1",
        }
    }

    fn header(request: &OutboundRequest, name: &str) -> Option<String> {
        request
            .headers()
            .iter()
            .find(|header| header.name == name)
            .map(|header| match &header.value {
                HeaderText::Plain(text) => text.clone(),
                HeaderText::Secret(text) => text.expose_secret().clone(),
            })
    }

    fn body(request: &OutboundRequest) -> String {
        match request.body() {
            OutboundBody::Plain(bytes) => String::from_utf8(bytes.to_vec()).unwrap(),
            OutboundBody::Secret(bytes) => {
                String::from_utf8(bytes.expose_secret().clone()).unwrap()
            }
        }
    }

    /// A plaintext of kind `oauth` with the given token object, obtained at 77.
    fn issued(token: Value) -> OauthPlaintext {
        let room = parsed_bound(&to_json(&token));
        OauthPlaintext::from_parts(TokenKind::Issued, object(token), 77, None, room)
    }

    /// The response of a token address of a definition whose text is public that the node
    /// took: the object `response`.
    fn answered(response: Value) -> TokenResponse {
        let room = parsed_bound(&to_json(&response));
        TokenResponse(Secret::new(response), room, TokenKind::Issued)
    }

    fn public(definition: &Definition, token: Value) -> Value {
        serde_json::to_value(issued(token).public_fields(definition, None).unwrap()).unwrap()
    }

    #[test]
    fn percent_encoding_keeps_unreserved_characters_only() {
        assert_eq!(percent_encode("AZaz09-._~"), "AZaz09-._~");
        assert_eq!(percent_encode("a b"), "a%20b");
        assert_eq!(percent_encode("a+b&c=d/e?f#g"), "a%2Bb%26c%3Dd%2Fe%3Ff%23g");
        assert_eq!(percent_encode("한"), "%ED%95%9C");
        assert_eq!(
            percent_encode("https://a.example/cb"),
            "https%3A%2F%2Fa.example%2Fcb"
        );
    }

    #[test]
    fn the_authorization_address_has_the_fixed_parameter_order() {
        let google = definition("google_workspace");
        let params = check_params(
            &google,
            &object(json!({
                "scope": "openid https://www.googleapis.com/auth/gmail.readonly",
                "prompt": "consent select_account",
                "access_type": "offline",
                "include_granted_scopes": "true",
            })),
        )
        .unwrap();
        let url = authorization_url(
            &google,
            "client.apps.example",
            "https://api.example/api/integrations/google_workspace/oauth/callback",
            "bm9kZQ.operator-state",
            Some("challenge-value"),
            "",
            &params,
        );
        assert_eq!(
            url,
            concat!(
                "https://accounts.google.com/o/oauth2/v2/auth",
                "?response_type=code",
                "&client_id=client.apps.example",
                "&redirect_uri=https%3A%2F%2Fapi.example%2Fapi%2Fintegrations%2Fgoogle_workspace%2Foauth%2Fcallback",
                "&state=bm9kZQ.operator-state",
                "&code_challenge=challenge-value",
                "&code_challenge_method=S256",
                "&access_type=offline",
                "&include_granted_scopes=true",
                "&prompt=consent%20select_account",
                "&scope=openid%20https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fgmail.readonly"
            )
        );
    }

    #[test]
    fn fixed_pairs_and_the_publishable_key_come_before_the_caller_parameters() {
        let notion = definition("notion");
        let url = authorization_url(
            &notion,
            "c",
            "https://a/cb",
            "s.o",
            None,
            "",
            &BTreeMap::new(),
        );
        assert_eq!(
            url,
            "https://api.notion.com/v1/oauth/authorize?response_type=code&client_id=c&redirect_uri=https%3A%2F%2Fa%2Fcb&state=s.o&owner=user"
        );
        let link = definition("link");
        let params = check_params(&link, &object(json!({"scope": "a b"}))).unwrap();
        let url = authorization_url(
            &link,
            "c",
            "https://a/cb",
            "s.o",
            Some("ch"),
            "pk_1",
            &params,
        );
        assert!(url.ends_with("&code_challenge=ch&code_challenge_method=S256&key=pk_1&scope=a%20b"));
        let granola = definition("granola");
        let url = authorization_url(
            &granola,
            "dyn",
            "https://a/cb",
            "s.o",
            Some("ch"),
            "",
            &BTreeMap::new(),
        );
        assert!(url
            .ends_with("&code_challenge_method=S256&resource=https%3A%2F%2Fmcp.granola.ai%2Fmcp"));
    }

    #[test]
    fn parameters_outside_the_definition_are_not_allowed() {
        let google = definition("google_workspace");
        let denied = [
            json!({"redirect_uri": "https://evil.example"}),
            json!({"state": "x"}),
            json!({"client_id": "x"}),
            json!({"response_type": "token"}),
            json!({"hd": "example.com"}),
            json!({"scope": 5}),
            json!({"scope": "a\nb"}),
            json!({"scope": "s".repeat(1025)}),
        ];
        for params in denied {
            assert_eq!(
                check_params(&google, &object(params.clone())),
                Err(ProtocolError::NotAllowed),
                "{params}"
            );
        }
        assert!(check_params(&google, &object(json!({"scope": "s".repeat(1024)}))).is_ok());
        assert!(check_params(&definition("notion"), &object(json!({}))).is_ok());
        assert_eq!(
            check_params(
                &definition("notion"),
                &object(json!({"owner": "workspace"}))
            ),
            Err(ProtocolError::NotAllowed)
        );
    }

    #[test]
    fn a_definition_with_scopes_limits_the_requested_scopes() {
        let mut slack = definition("slack");
        slack.scopes = Some(vec!["chat:write".to_string(), "users:read".to_string()]);
        assert!(check_params(
            &slack,
            &object(json!({"user_scope": "chat:write,users:read"}))
        )
        .is_ok());
        assert_eq!(
            check_params(&slack, &object(json!({"user_scope": "chat:write,admin"}))),
            Err(ProtocolError::NotAllowed)
        );
    }

    #[test]
    fn the_challenge_of_a_verifier_is_its_s256_hash() {
        let verifier = PkceVerifier::new(&Secret::new([0x5a; 32]));
        let text = b64u(&[0x5a; 32]);
        assert_eq!(text.len(), 43);
        assert_eq!(verifier.challenge(), b64u(&Sha256::digest(text.as_bytes())));
        // The verifier reaches the token request and nothing else.
        let secret = client_secret();
        let request = token_request(
            &definition("google_workspace"),
            &client(&secret),
            &TokenGrant::Exchange {
                code: "c",
                redirect_uri: "https://a.example/cb",
                code_verifier: Some(&verifier),
            },
        )
        .unwrap();
        assert!(body(&request).contains(&format!("&code_verifier={text}&")));
    }

    #[test]
    fn a_form_exchange_carries_the_client_values_in_the_body() {
        let google = definition("google_workspace");
        let secret = client_secret();
        let verifier = PkceVerifier::new(&Secret::new([0x01; 32]));
        let request = token_request(
            &google,
            &client(&secret),
            &TokenGrant::Exchange {
                code: "4/code",
                redirect_uri: "https://a.example/cb",
                code_verifier: Some(&verifier),
            },
        )
        .unwrap();
        assert_eq!(request.host(), "oauth2.googleapis.com");
        assert_eq!(request.method(), "POST");
        assert_eq!(request.target(), "/token");
        assert_eq!(
            body(&request),
            format!(
                concat!(
                    "grant_type=authorization_code&code=4%2Fcode",
                    "&redirect_uri=https%3A%2F%2Fa.example%2Fcb&code_verifier={}",
                    "&client_id=client%20id&client_secret=s3cr%26t"
                ),
                b64u(&[0x01; 32])
            )
        );
        assert!(matches!(request.body(), OutboundBody::Secret(_)));
        assert_eq!(
            header(&request, "content-type").as_deref(),
            Some("application/x-www-form-urlencoded")
        );
        assert_eq!(header(&request, "authorization"), None);
    }

    #[test]
    fn basic_json_and_bearer_variants_follow_the_definition() {
        let secret = client_secret();
        let refresh_token = Secret::new("r".to_string());
        let notion = definition("notion");
        let request = token_request(
            &notion,
            &client(&secret),
            &TokenGrant::Exchange {
                code: "c",
                redirect_uri: "https://a.example/cb",
                code_verifier: None,
            },
        )
        .unwrap();
        assert_eq!(
            body(&request),
            r#"{"grant_type":"authorization_code","code":"c","redirect_uri":"https://a.example/cb"}"#
        );
        assert_eq!(
            header(&request, "content-type").as_deref(),
            Some("application/json")
        );
        assert_eq!(
            header(&request, "Notion-Version").as_deref(),
            Some("2025-09-03")
        );
        assert_eq!(
            header(&request, "authorization"),
            Some(format!("Basic {}", STANDARD.encode("client id:s3cr&t")))
        );
        // A header that carries the client secret is a secret of the request.
        assert!(request.headers().iter().any(|header| {
            header.name == "authorization" && matches!(header.value, HeaderText::Secret(_))
        }));

        let x = definition("x");
        let request = token_request(
            &x,
            &client(&secret),
            &TokenGrant::Refresh {
                refresh_token: &refresh_token,
            },
        )
        .unwrap();
        assert_eq!(body(&request), "grant_type=refresh_token&refresh_token=r");
        assert!(header(&request, "authorization")
            .unwrap()
            .starts_with("Basic "));

        let link = definition("link");
        let request = token_request(
            &link,
            &client(&secret),
            &TokenGrant::Refresh {
                refresh_token: &refresh_token,
            },
        )
        .unwrap();
        assert_eq!(
            body(&request),
            "grant_type=refresh_token&refresh_token=r&client_id=client%20id&client_secret=s3cr%26t"
        );
        assert_eq!(
            header(&request, "authorization").as_deref(),
            Some("Bearer pk_live_1")
        );

        // A dynamically registered client refreshes with the client id its record holds.
        let granola = definition("granola");
        let recorded = Secret::new("recorded client".to_string());
        let request = token_request(
            &granola,
            &ClientValues {
                client_id: ClientId::Recorded(&recorded),
                client_secret: &secret,
                publishable_key: "",
            },
            &TokenGrant::Refresh {
                refresh_token: &refresh_token,
            },
        )
        .unwrap();
        assert_eq!(
            body(&request),
            "grant_type=refresh_token&refresh_token=r&client_id=recorded%20client&resource=https%3A%2F%2Fmcp.granola.ai%2Fmcp"
        );
        assert_eq!(header(&request, "authorization"), None);
    }

    #[test]
    fn revocation_requests_follow_the_definition() {
        let secret = client_secret();
        let token = Secret::new("tok".to_string());
        let google = definition("google_workspace");
        let request = revoke_request(
            google.revoke.as_ref().unwrap(),
            google.revoke_destination().unwrap(),
            &client(&secret),
            &token,
            "refresh_token",
        );
        assert_eq!(request.host(), "oauth2.googleapis.com");
        assert_eq!(request.target(), "/revoke");
        assert_eq!(body(&request), "token=tok&token_type_hint=refresh_token");
        assert_eq!(header(&request, "authorization"), None);

        let x = definition("x");
        let request = revoke_request(
            x.revoke.as_ref().unwrap(),
            x.revoke_destination().unwrap(),
            &client(&secret),
            &token,
            "access_token",
        );
        assert_eq!(body(&request), "token=tok&token_type_hint=access_token");
        assert!(header(&request, "authorization")
            .unwrap()
            .starts_with("Basic "));

        let link = definition("link");
        let request = revoke_request(
            link.revoke.as_ref().unwrap(),
            link.revoke_destination().unwrap(),
            &client(&secret),
            &token,
            "refresh_token",
        );
        assert_eq!(
            body(&request),
            "token=tok&token_type_hint=refresh_token&client_id=client%20id&client_secret=s3cr%26t"
        );
        assert_eq!(
            header(&request, "authorization").as_deref(),
            Some("Bearer pk_live_1")
        );
    }

    #[test]
    fn the_provider_error_is_a_word_of_the_closed_vocabulary() {
        let word = |response: Value| provider_error(&response).as_str();
        // The error string is read from `error` first and from the top-level `code` last.
        assert_eq!(
            word(json!({"error": "invalid_grant", "error_description": "x"})),
            "invalid_grant"
        );
        assert_eq!(
            word(json!({"error": {"code": "token_expired", "message": "m"}})),
            "token_expired"
        );
        assert_eq!(
            word(json!({"error": {"message": "refresh_token not found"}})),
            "refresh_token not found"
        );
        assert_eq!(
            word(json!({"object": "error", "code": "unauthorized", "message": "m"})),
            "unauthorized"
        );
        assert_eq!(
            word(json!({"ok": false, "error": "invalid_auth"})),
            "invalid_auth"
        );
        // For an object `error`, `code` and then `message` are compared: the first that is in
        // the list is the word, and a listed message counts when the code is not listed.
        assert_eq!(
            word(json!({"error": {"code": "unknown_code", "message": "refresh_token not found"}})),
            "refresh_token not found"
        );
        assert_eq!(
            word(json!({"error": {"code": "invalid_grant", "message": "anything"}})),
            "invalid_grant"
        );
        assert_eq!(
            word(json!({"error": {"code": "x", "message": "y"}})),
            "other"
        );
        // A string that is not in the list leaves as `other`, whatever it holds.
        assert_eq!(
            word(json!({"error": {"code": "", "message": "m"}})),
            "other"
        );
        assert_eq!(word(json!({"error": "", "code": "fallback"})), "other");
        assert_eq!(word(json!({"error": "invalid_grant "})), "other");
        // The words of the token address of GitHub (a failure comes with status 200).
        assert_eq!(
            word(json!({"error": "bad_refresh_token"})),
            "bad_refresh_token"
        );
        assert_eq!(
            word(json!({"error": "bad_verification_code"})),
            "bad_verification_code"
        );
        assert_eq!(
            word(json!({"error": "incorrect_client_credentials"})),
            "incorrect_client_credentials"
        );
        assert_eq!(word(json!({"error": "INVALID_GRANT"})), "other");
        assert_eq!(
            word(json!({"error": "1//refresh-token-in-the-error-field"})),
            "other"
        );
        // No error string: the empty word.
        assert_eq!(word(json!({"error": 5})), "");
        assert_eq!(word(json!({"message": "only a message"})), "");
        assert_eq!(word(json!(["error"])), "");
        assert_eq!(word(json!("error")), "");
        // Every word of the vocabulary maps to itself, and the two special words are not in it.
        for listed in ProviderError::VOCABULARY {
            assert_eq!(word(json!({"error": listed})), listed);
            assert!(!listed.is_empty() && listed != "other");
        }
        assert_eq!(ProviderError::VOCABULARY.len(), 42);
        assert_eq!(ProviderError::NONE.as_str(), "");
        assert_eq!(ProviderError::OTHER.as_str(), "other");
    }

    #[test]
    fn a_refused_token_response_gives_its_status_and_word_only() {
        let google = definition("google_workspace");
        let judge = |status: u16, text: &str| {
            judge_token_response(&google, status, &Secret::new(text.as_bytes().to_vec()))
                .map(|_| ())
        };
        assert_eq!(
            judge(
                400,
                r#"{"error":"invalid_grant","error_description":"1//refresh-token"}"#
            ),
            Err(TokenFailure {
                status: 400,
                error: ProviderError("invalid_grant"),
                sent: true,
            })
        );
        assert_eq!(
            judge(400, r#"{"error":"1//refresh-token"}"#),
            Err(TokenFailure {
                status: 400,
                error: ProviderError::OTHER,
                sent: true,
            })
        );
        assert_eq!(
            judge(502, "<html>bad gateway</html>"),
            Err(TokenFailure {
                status: 502,
                error: ProviderError::NONE,
                sent: true,
            })
        );
        // A 200 response without an access token is a failure.
        assert_eq!(
            judge(200, r#"{"token_type":"Bearer"}"#),
            Err(TokenFailure {
                status: 200,
                error: ProviderError::NONE,
                sent: true,
            })
        );
        assert_eq!(judge(200, r#"{"access_token":"ya29.a"}"#), Ok(()));
        // Slack answers a refusal with status 200 and `ok: false`.
        let slack = definition("slack");
        assert_eq!(
            judge_token_response(
                &slack,
                200,
                &Secret::new(br#"{"ok":false,"error":"invalid_code"}"#.to_vec())
            )
            .map(|_| ()),
            Err(TokenFailure {
                status: 200,
                error: ProviderError("invalid_code"),
                sent: true,
            })
        );
    }

    #[test]
    fn a_refresh_overlays_the_response_and_applies_the_scope_and_expiry_rules() {
        let old = object(json!({
            "access_token": "old-access",
            "refresh_token": "old-refresh",
            "expires_in": 3600,
            "scope": "a b",
            "token_type": "Bearer",
            "id_token": "old.id.token",
        }));
        // A response with a new expiry, without scope and without refresh token.
        let merged = merge_refresh(
            &old,
            &object(
                json!({"access_token": "new-access", "expires_in": 1800, "token_type": "Bearer"}),
            ),
            "",
        );
        assert_eq!(
            Value::Object(merged),
            json!({
                "access_token": "new-access",
                "refresh_token": "old-refresh",
                "expires_in": 1800,
                "scope": "a b",
                "token_type": "Bearer",
                "id_token": "old.id.token",
            })
        );
        // A response without expires_in removes the key. A rotated refresh token and a new
        // scope replace the old values. An empty scope counts as absent.
        let merged = merge_refresh(
            &old,
            &object(json!({"access_token": "n", "refresh_token": "rotated", "scope": "a"})),
            "",
        );
        assert_eq!(merged.get("expires_in"), None);
        assert_eq!(merged["refresh_token"], "rotated");
        assert_eq!(merged["scope"], "a");
        let merged = merge_refresh(&old, &object(json!({"access_token": "n", "scope": ""})), "");
        assert_eq!(merged["scope"], "a b");
    }

    #[test]
    fn a_refresh_of_a_nested_token_writes_into_the_container() {
        let old = object(json!({
            "ok": true,
            "app_id": "A1",
            "team": {"id": "T1", "name": "Team"},
            "authed_user": {
                "id": "U1",
                "scope": "chat:write",
                "access_token": "xoxe.xoxp-old",
                "refresh_token": "xoxe-1-old",
                "expires_in": 43200,
                "token_type": "user",
            },
        }));
        // Slack answers a refresh with a flat object.
        let response = object(json!({
            "ok": true,
            "access_token": "xoxe.xoxp-new",
            "refresh_token": "xoxe-1-new",
            "expires_in": 43000,
            "token_type": "user",
        }));
        let merged = merge_refresh(&old, &response, "authed_user");
        assert_eq!(
            merged["authed_user"],
            json!({
                "id": "U1",
                "scope": "chat:write",
                "access_token": "xoxe.xoxp-new",
                "refresh_token": "xoxe-1-new",
                "expires_in": 43000,
                "token_type": "user",
            })
        );
        assert_eq!(merged["team"], json!({"id": "T1", "name": "Team"}));
        let slack = definition("slack");
        assert_eq!(
            inject_token(slack.inject_rule("slack.com").unwrap(), &merged),
            Some("xoxe.xoxp-new")
        );
        // A response that nests the tokens itself is merged into the same place, and a
        // response without expires_in removes the key from the container.
        let nested = object(
            json!({"ok": true, "authed_user": {"access_token": "a2", "refresh_token": "r2"}}),
        );
        let merged = merge_refresh(&old, &nested, "authed_user");
        assert_eq!(merged["authed_user"]["access_token"], "a2");
        assert_eq!(merged["authed_user"]["id"], "U1");
        assert_eq!(merged["authed_user"].get("expires_in"), None);
    }

    #[test]
    fn a_reconnect_without_a_refresh_token_takes_the_previous_one() {
        let previous = object(json!({"access_token": "a1", "refresh_token": "r1"}));
        let mut new = object(json!({"access_token": "a2"}));
        merge_reconnect(&mut new, &previous, "");
        assert_eq!(new["refresh_token"], "r1");
        assert_eq!(new["access_token"], "a2");
        // A new refresh token is kept.
        let mut new = object(json!({"access_token": "a2", "refresh_token": "r2"}));
        merge_reconnect(&mut new, &previous, "");
        assert_eq!(new["refresh_token"], "r2");
        // Nested place.
        let previous =
            object(json!({"authed_user": {"access_token": "a1", "refresh_token": "r1"}}));
        let mut new = object(json!({"authed_user": {"access_token": "a2"}}));
        merge_reconnect(&mut new, &previous, "authed_user");
        assert_eq!(new["authed_user"]["refresh_token"], "r1");
        assert_eq!(new.get("refresh_token"), None);
        // Nothing to take.
        let mut new = object(json!({"access_token": "a2"}));
        merge_reconnect(&mut new, &object(json!({"access_token": "a1"})), "");
        assert_eq!(new.get("refresh_token"), None);
    }

    fn jwt(claims: Value) -> String {
        format!(
            "{}.{}.signature",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256"}"#),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        )
    }

    #[test]
    fn public_fields_carry_only_the_listed_leaves() {
        let google = definition("google_workspace");
        let token = json!({
            "access_token": "ya29.secret-access",
            "refresh_token": "1//secret-refresh",
            "expires_in": 3599,
            "scope": "openid email",
            "token_type": "Bearer",
            "id_token": jwt(json!({
                "sub": "1", "email": "a@example.com", "email_verified": true,
                "at_hash": "hash", "aud": "client", "name": "A",
            })),
            "unexpected": "value",
        });
        let public = public(&google, token);
        assert_eq!(
            public,
            json!({
                "token": {"scope": "openid email", "expires_in": 3599, "token_type": "Bearer"},
                "id_token_claims": {"sub": "1", "email": "a@example.com", "email_verified": true, "name": "A"},
                "obtained_ms": 77,
                "has_refresh_token": true,
            })
        );
        let text = public.to_string();
        for secret in [
            "ya29.secret-access",
            "1//secret-refresh",
            "at_hash",
            "unexpected",
            "id_token\"",
        ] {
            assert!(!text.contains(secret), "{secret}");
        }
        assert_eq!(
            text,
            concat!(
                r#"{"token":{"scope":"openid email","expires_in":3599,"token_type":"Bearer"},"#,
                r#""id_token_claims":{"sub":"1","email":"a@example.com","email_verified":true,"name":"A"},"#,
                r#""obtained_ms":77,"has_refresh_token":true}"#
            )
        );
    }

    #[test]
    fn nested_public_leaves_keep_their_place_and_objects_do_not_leave() {
        let slack = definition("slack");
        let token = json!({
            "ok": true,
            "app_id": "A1",
            "team": {"id": "T1", "name": "Team", "internal": "not listed"},
            "enterprise": null,
            "is_enterprise_install": false,
            "authed_user": {
                "id": "U1", "scope": "chat:write", "access_token": "xoxp-secret-access",
                "refresh_token": "xoxe-secret-refresh", "expires_in": 43200, "token_type": "user",
            },
            "access_token": "xoxb-secret-bot",
            "scope": "bot:scope",
        });
        let fields = issued(token).public_fields(&slack, None).unwrap();
        let public = serde_json::to_value(&fields).unwrap();
        assert_eq!(
            public["token"],
            json!({
                "team": {"id": "T1", "name": "Team"},
                "app_id": "A1",
                "is_enterprise_install": false,
                "authed_user": {"id": "U1", "scope": "chat:write", "expires_in": 43200, "token_type": "user"},
            })
        );
        assert_eq!(public["id_token_claims"], json!({}));
        assert_eq!(public["has_refresh_token"], true);
        assert!(!public.to_string().contains("secret"));

        // Notion: the leaves under `owner` are listed one by one.
        let notion = definition("notion");
        let public = self::public(
            &notion,
            json!({
                "access_token": "ntn_secret-access",
                "workspace_id": "W1",
                "workspace_name": "Space",
                "bot_id": "B1",
                "owner": {
                    "type": "user",
                    "user": {
                        "object": "user", "id": "N1", "name": "N", "type": "person",
                        "person": {"email": "n@example.com"},
                        "access_token": "ntn_nested-secret",
                    },
                },
            }),
        );
        assert_eq!(
            public["token"],
            json!({
                "workspace_id": "W1",
                "workspace_name": "Space",
                "bot_id": "B1",
                "owner": {
                    "type": "user",
                    "user": {"id": "N1", "name": "N", "type": "person", "person": {"email": "n@example.com"}},
                },
            })
        );
        assert!(!public.to_string().contains("secret"));
    }

    #[test]
    fn a_public_leaf_of_another_type_or_above_its_limit_is_left_out() {
        let google = definition("google_workspace");
        // A string field that holds an object, an array or a number, and a string above its
        // limit, are left out. The call does not fail.
        for scope in [
            json!({"nested": "x"}),
            json!(["a", "b"]),
            json!(5),
            json!(null),
            json!("s".repeat(8193)),
        ] {
            let public = public(
                &google,
                json!({"access_token": "ya29.long-access", "scope": scope, "token_type": "Bearer"}),
            );
            assert_eq!(public["token"], json!({"token_type": "Bearer"}), "{scope}");
        }
        let public = self::public(
            &google,
            json!({"access_token": "ya29.long-access", "scope": "s".repeat(8192)}),
        );
        assert_eq!(public["token"]["scope"].as_str().unwrap().len(), 8192);
        // An integer is a JSON integer or a string of 1 to 20 digits.
        for (expires_in, kept) in [
            (json!(3599), true),
            (json!("3599"), true),
            (json!("1".repeat(20)), true),
            (json!(0), true),
            (json!(3599.5), false),
            (json!("3599s"), false),
            (json!(""), false),
            (json!("1".repeat(21)), false),
            (json!(true), false),
            (json!({"n": 1}), false),
        ] {
            let public = self::public(
                &google,
                json!({"access_token": "ya29.long-access", "expires_in": expires_in}),
            );
            assert_eq!(
                public["token"].get("expires_in").is_some(),
                kept,
                "{expires_in}"
            );
        }
        // A boolean claim is a JSON boolean.
        let claims = |email_verified: Value| {
            self::public(
                &google,
                json!({
                    "access_token": "ya29.long-access",
                    "id_token": jwt(json!({"sub": "1", "email_verified": email_verified})),
                }),
            )["id_token_claims"]
                .clone()
        };
        assert_eq!(
            claims(json!(true)),
            json!({"sub": "1", "email_verified": true})
        );
        assert_eq!(claims(json!("true")), json!({"sub": "1"}));
        assert_eq!(claims(json!({"x": 1})), json!({"sub": "1"}));
    }

    #[test]
    fn public_fields_that_contain_a_token_are_withheld() {
        let google = definition("google_workspace");
        let withheld = |token: Value| issued(token).public_fields(&google, None) == Err(Withheld);
        // The provider put a token into a listed field.
        assert!(withheld(json!({
            "access_token": "ya29.access-token-value",
            "scope": "openid ya29.access-token-value",
        })));
        assert!(withheld(json!({
            "access_token": "ya29.access-token-value",
            "refresh_token": "1//refresh-token-value",
            "token_type": "1//refresh-token-value",
        })));
        // The provider put a token into a listed claim.
        assert!(withheld(json!({
            "access_token": "ya29.access-token-value",
            "refresh_token": "1//refresh-token-value",
            "id_token": jwt(json!({"sub": "1", "email": "x 1//refresh-token-value y"})),
        })));
        // The raw id_token inside a listed field.
        let id_token = jwt(json!({"sub": "1"}));
        assert!(withheld(json!({
            "access_token": "ya29.access-token-value",
            "id_token": id_token,
            "scope": id_token,
        })));
        // A token of the token place of a nested provider.
        let slack = definition("slack");
        assert_eq!(
            issued(json!({
                "ok": true,
                "team": {"id": "T1", "name": "xoxp-user-token-value"},
                "authed_user": {"id": "U1", "access_token": "xoxp-user-token-value"},
            }))
            .public_fields(&slack, None),
            Err(Withheld)
        );
        // A response without such a field passes.
        assert!(!withheld(json!({
            "access_token": "ya29.access-token-value",
            "refresh_token": "1//refresh-token-value",
            "scope": "openid email",
            "token_type": "Bearer",
        })));
        // A refresh: the tokens of the response count as well as those of the merged object.
        let old = issued(json!({
            "access_token": "ya29.old-access",
            "refresh_token": "1//old-refresh",
            "scope": "openid",
        }));
        let response = answered(json!({
            "access_token": "ya29.new-access",
            "refresh_token": "1//rotated-refresh",
            "scope": "openid 1//rotated-refresh",
        }));
        let renewed = old.refreshed(&response, "", 78);
        assert_eq!(
            renewed.public_fields(&google, Some(&response)),
            Err(Withheld)
        );
    }

    #[test]
    fn a_missing_or_broken_id_token_gives_no_claims() {
        let google = definition("google_workspace");
        for token in [
            json!({"access_token": "ya29.long-access"}),
            json!({"access_token": "ya29.long-access", "id_token": "not-a-jwt"}),
            json!({"access_token": "ya29.long-access", "id_token": "a.%%%.c"}),
            json!({"access_token": "ya29.long-access", "id_token": 5}),
        ] {
            let public = public(&google, token);
            assert_eq!(public["id_token_claims"], json!({}));
            assert_eq!(public["has_refresh_token"], false);
        }
    }

    #[test]
    fn the_injected_token_is_at_the_first_path_that_exists() {
        let slack = definition("slack");
        assert_eq!(
            inject_token(
                slack.inject_rule("slack.com").unwrap(),
                &object(json!({"access_token": "xoxb"}))
            ),
            Some("xoxb")
        );
        assert_eq!(
            inject_token(
                slack.inject_rule("slack.com").unwrap(),
                &object(json!({"authed_user": {"access_token": "xoxp"}, "access_token": "xoxb"}))
            ),
            Some("xoxp")
        );
        assert_eq!(
            inject_token(
                slack.inject_rule("slack.com").unwrap(),
                &object(json!({"authed_user": {"id": "U1"}}))
            ),
            None
        );
        assert_eq!(
            inject_token(
                slack.inject_rule("slack.com").unwrap(),
                &object(json!({"access_token": ""}))
            ),
            None
        );
        // The credential is the token, and the header value is the prefix and the token.
        let (header, token) = issued(json!({"access_token": "xoxb-token"}))
            .credential(slack.inject_rule("slack.com").unwrap())
            .unwrap()
            .into_parts();
        assert_eq!(header.expose_secret(), "Bearer xoxb-token");
        assert_eq!(token.expose_secret(), "xoxb-token");
        let unusable = |token: Value| {
            issued(token)
                .credential(slack.inject_rule("slack.com").unwrap())
                .err()
        };
        assert_eq!(
            unusable(json!({"token_type": "Bearer"})),
            Some(Unusable::Invalid)
        );
        // A token of the longest length a node handles is a credential, and one byte more is
        // not: the node makes no copy of it.
        let longest = "t".repeat(limits::TOKEN_BYTES);
        assert_eq!(unusable(json!({"access_token": longest})), None);
        assert_eq!(
            unusable(json!({"access_token": format!("{longest}t")})),
            Some(Unusable::AboveBounds)
        );
    }

    #[test]
    fn a_plaintext_keeps_its_kind_and_its_key_order() {
        // A token response becomes a plaintext of kind `oauth`, with `client_id` for a
        // dynamically registered client.
        let response = answered(json!({"access_token": "ya29.long-access"}));
        let plaintext = response.into_plaintext(5, Some("dyn-client"));
        assert_eq!(plaintext.kind, TokenKind::Issued);
        assert_eq!(
            String::from_utf8(to_json(plaintext.plaintext.expose_secret())).unwrap(),
            r#"{"token":{"access_token":"ya29.long-access"},"obtained_ms":5,"client_id":"dyn-client"}"#
        );
        assert_eq!(plaintext.client_id().unwrap().expose_secret(), "dyn-client");
        // An imported plaintext stays imported through a refresh.
        let imported = OauthPlaintext::from_parts(
            TokenKind::Imported,
            object(json!({"access_token": "ya29.old-access", "refresh_token": "1//old-refresh"})),
            1,
            None,
            0,
        );
        let response = answered(json!({"access_token": "ya29.new-access"}));
        let renewed = imported.refreshed(&response, "", 9);
        assert_eq!(renewed.kind, TokenKind::Imported);
        assert_eq!(TokenKind::Imported.kind(), Kind::OauthImported);
        assert_eq!(TokenKind::Issued.kind(), Kind::Oauth);
        assert_eq!(
            renewed.refresh_token("").unwrap().expose_secret(),
            "1//old-refresh"
        );
        let (token, hint) = renewed.revocation_token("").unwrap();
        assert_eq!(
            (token.expose_secret().as_str(), hint),
            ("1//old-refresh", "refresh_token")
        );
        let (token, hint) = issued(json!({"access_token": "ya29.only-access"}))
            .revocation_token("")
            .unwrap();
        assert_eq!(
            (token.expose_secret().as_str(), hint),
            ("ya29.only-access", "access_token")
        );
        for kind in [
            Kind::VaultPassword,
            Kind::VaultTotp,
            Kind::VaultCard,
            Kind::VaultSecret,
        ] {
            assert_eq!(TokenKind::of(kind), None);
        }
    }

    /// An opened record of kind `oauth` with the given plaintext.
    fn opened(plaintext: &[u8]) -> OauthRecord {
        OauthRecord {
            kind: TokenKind::Issued,
            plaintext: Secret::new(plaintext.to_vec()),
        }
    }

    /// A token object with `count` arrays of one element beside its access token: many
    /// values in a text of few bytes.
    fn of_many_values(count: usize) -> Value {
        json!({"access_token": "ya29.access", "more": vec![json!([0]); count]})
    }

    #[test]
    fn a_plaintext_is_parsed_within_the_room_of_a_token_object() {
        let plaintext = |token: Value| to_json(&json!({"token": token, "obtained_ms": 1}));
        // The room of a parsed plaintext is the room of its text: for a text of 56 bytes with
        // two objects and one comma, its bytes, 512 bytes for each object and 448 for the
        // comma.
        let small = plaintext(json!({"access_token": "ya29.access"}));
        assert_eq!(small.len(), 56);
        let parsed = opened(&small).parse().unwrap();
        assert_eq!(parsed.room(), 56 + 2 * 512 + 448);
        // A plaintext that is no token object.
        for text in [
            &b"[]"[..],
            b"{\"obtained_ms\":1}",
            b"{\"token\":5}",
            b"not json",
        ] {
            assert_eq!(opened(text).parse().err(), Some(Unusable::Invalid));
        }
        // A plaintext of many small values is parsed as long as its parsed form stays within
        // the room of a token object, and is not parsed above it: 400 arrays in 1,700 bytes
        // of text take more.
        let within = plaintext(of_many_values(200));
        let room = parsed_bound(&within);
        assert!(room <= TOKEN_OBJECT_ROOM_BYTES, "{room}");
        assert_eq!(opened(&within).parse().unwrap().room(), room);
        let above = plaintext(of_many_values(400));
        assert!(above.len() < 2000, "{}", above.len());
        assert!(parsed_bound(&above) > TOKEN_OBJECT_ROOM_BYTES);
        assert_eq!(opened(&above).parse().err(), Some(Unusable::AboveBounds));
        // The room is judged before the text is parsed: a text above it that is no JSON text
        // is above the bounds, not invalid.
        let mut broken = above.clone();
        broken.push(b'}');
        assert_eq!(opened(&broken).parse().err(), Some(Unusable::AboveBounds));
        // A long string is no structure: a plaintext of 60,000 bytes in one string is parsed.
        let long = plaintext(json!({"access_token": "ya29.access", "icon": "i".repeat(60_000)}));
        assert!(opened(&long).parse().is_ok());
    }

    #[test]
    fn no_token_of_a_plaintext_is_longer_than_a_node_handles() {
        let google = definition("google_workspace");
        let slack = definition("slack");
        let longest = "t".repeat(limits::TOKEN_BYTES);
        let longer = format!("{longest}t");
        let bounded =
            |definition: &Definition, token: Value| issued(token).within_bounds(definition);
        assert_eq!(
            bounded(
                &google,
                json!({"access_token": longest, "refresh_token": longest, "id_token": longest})
            ),
            Ok(())
        );
        for key in TOKEN_KEYS {
            let mut token = json!({"access_token": "ya29.access"});
            token[key] = json!(longer);
            assert_eq!(bounded(&google, token), Err(Unusable::AboveBounds), "{key}");
        }
        // The tokens of the token place of a definition, and the token its rule injects.
        assert_eq!(
            bounded(
                &slack,
                json!({"access_token": "xoxb", "authed_user": {"access_token": longer}})
            ),
            Err(Unusable::AboveBounds)
        );
        assert_eq!(
            bounded(
                &slack,
                json!({"access_token": "xoxb", "authed_user": {"refresh_token": longer}})
            ),
            Err(Unusable::AboveBounds)
        );
        // Another string of the token object is no token: its length is not judged here.
        assert_eq!(
            bounded(
                &google,
                json!({"access_token": "ya29.access", "workspace_icon": "i".repeat(40_000)})
            ),
            Ok(())
        );
    }

    #[test]
    fn a_token_response_is_taken_within_the_bounds_of_a_node() {
        let google = definition("google_workspace");
        let judge = |response: &Value| {
            judge_token_response(&google, 200, &Secret::new(to_json(response)))
                .map(|response| response.1)
        };
        let unread = Err(TokenFailure {
            status: 200,
            error: ProviderError::NONE,
            sent: true,
        });
        let longest = "t".repeat(limits::TOKEN_BYTES);
        let longer = format!("{longest}t");
        // The room of a response the node took is the room of its text.
        let response = json!({"access_token": longest, "refresh_token": longest});
        assert_eq!(judge(&response), Ok(parsed_bound(&to_json(&response))));
        // A token of one byte more: the response is not taken.
        for key in TOKEN_KEYS {
            let mut response = json!({"access_token": "ya29.access"});
            response[key] = json!(longer);
            assert_eq!(judge(&response), unread, "{key}");
        }
        // A response of more values than a token object may hold is not taken: its kept part
        // would take more room than a token object may take. And a response whose parsed form
        // would take more room than a node gives a response is not parsed.
        assert!(judge(&of_many_values(200)).is_ok());
        assert_eq!(judge(&of_many_values(400)), unread);
        let many = of_many_values(2_000);
        assert!(to_json(&many).len() < 10_000);
        assert!(parsed_bound(&to_json(&many)) > TOKEN_RESPONSE_ROOM_BYTES);
        assert_eq!(judge(&many), unread);
        // A response of the longest length whose kept part is what a token object may take
        // is parsed and taken: 127 strings of 8,193 bytes, which a node does not keep, and
        // 560 further elements.
        let mut elements = vec![json!("l".repeat(8193)); 127];
        elements.extend(vec![json!(0); 560]);
        let response = json!({"access_token": "ya29.access", "more": elements});
        let kept = json!({"access_token": "ya29.access", "more": vec![json!(0); 560]});
        assert!(to_json(&response).len() <= TOKEN_RESPONSE_LIMIT_BYTES);
        assert!(parsed_bound(&to_json(&response)) <= TOKEN_RESPONSE_ROOM_BYTES);
        assert_eq!(judge(&response), Ok(parsed_bound(&to_json(&kept))));
        // More than 32 arrays and objects inside one another: the response is not parsed.
        let mut nested = json!("x");
        for _ in 0..32 {
            nested = json!([nested]);
        }
        assert_eq!(
            judge(&json!({"access_token": "ya29.access", "more": nested})),
            unread
        );
        // A long string that is no token is no reason of a failure: the response is taken
        // without it, and its room is that of what the node keeps of it.
        let response = json!({"access_token": "ya29.access", "workspace_icon": "i".repeat(40_000)});
        assert_eq!(
            judge(&response),
            Ok(parsed_bound(&to_json(
                &json!({"access_token": "ya29.access"})
            )))
        );
        // So is a response of the longest length a node reads that is one such string, with
        // tokens of the longest length a node handles.
        let frame = to_json(&json!({
            "access_token": longest, "refresh_token": longest, "id_token": longest, "icon": "",
        }))
        .len();
        let response = json!({
            "access_token": longest, "refresh_token": longest, "id_token": longest,
            "icon": "i".repeat(TOKEN_RESPONSE_LIMIT_BYTES - frame),
        });
        assert_eq!(to_json(&response).len(), TOKEN_RESPONSE_LIMIT_BYTES);
        assert!(judge(&response).is_ok());
        assert_eq!(TOKEN_RESPONSE_LIMIT_BYTES, 1_048_576);
        assert_eq!(TOKEN_RESPONSE_ROOM_BYTES, 1_048_576 + 262_144 + 262_144);
    }

    #[test]
    fn a_node_keeps_the_tokens_and_the_short_values_of_a_token_response() {
        // What a node keeps of a response it takes, as JSON text: the text shows the order of
        // the members as well.
        let kept = |definition: &Definition, response: Value| {
            judge_token_response(definition, 200, &Secret::new(to_json(&response)))
                .map(|response| serde_json::to_string(response.0.expose_secret()).unwrap())
                .map_err(|failure| failure.status)
        };
        let text = |value: Value| Ok(serde_json::to_string(&value).unwrap());
        let google = definition("google_workspace");
        let slack = definition("slack");
        assert_eq!(TOKEN_RESPONSE_STRING_BYTES, 8192);
        let short = "s".repeat(8192);
        let long = "l".repeat(8193);
        let token = "t".repeat(limits::TOKEN_BYTES);

        // A token stays whatever its length within the longest token. A string that is no
        // token stays up to 8,192 bytes and is left out above, at every depth, and so is a
        // member whose name is longer. Every other value stays as it is, in its order.
        assert_eq!(
            kept(
                &google,
                json!({
                    "access_token": token, "refresh_token": token, "id_token": token,
                    "scope": short, "icon": long, "expires_in": 3599, "ok": true, "none": null,
                    "owner": {
                        "user": {"name": "Ada", "avatar_url": long, "access_token": long},
                        "tags": ["a", long, 7, {"note": long, "kept": short}, [long, "b"]],
                    },
                    long.as_str(): "a member with a long name",
                    "last": "z",
                })
            ),
            text(json!({
                "access_token": token, "refresh_token": token, "id_token": token,
                "scope": short, "expires_in": 3599, "ok": true, "none": null,
                "owner": {
                    "user": {"name": "Ada"},
                    "tags": ["a", 7, {"kept": short}, ["b"]],
                },
                "last": "z",
            }))
        );
        // The tokens of the token place of a definition, and the token its rules inject, stay
        // as well; another string of that place does not.
        assert_eq!(
            kept(
                &slack,
                json!({
                    "ok": true, "access_token": long,
                    "authed_user": {
                        "access_token": long, "refresh_token": long, "id_token": long,
                        "scope": short, "more": long,
                    },
                    "team": {"access_token": long, "name": "T"},
                })
            ),
            text(json!({
                "ok": true, "access_token": long,
                "authed_user": {
                    "access_token": long, "refresh_token": long, "id_token": long,
                    "scope": short,
                },
                "team": {"name": "T"},
            }))
        );
        // What a node makes public of a response does not change with what it leaves out: no
        // public field is a string of more than 8,192 bytes.
        let fields = |response: Value| {
            let token: Value = serde_json::from_str(&kept(&google, response).unwrap()).unwrap();
            public(&google, token)
        };
        let response = json!({
            "access_token": "ya29.access", "refresh_token": "1//refresh", "scope": short,
            "expires_in": 3599, "token_type": "Bearer",
        });
        let mut with_more = response.clone();
        with_more["workspace_icon"] = json!("i".repeat(500_000));
        assert_eq!(fields(with_more), fields(response.clone()));
        assert_eq!(fields(response)["token"]["scope"], json!(short));
        // A response of many strings a node keeps is not taken when they take more room than
        // a token object may take: 40 strings of 8,192 bytes.
        let mut many = json!({"access_token": "ya29.access"});
        for index in 0..40 {
            many[format!("value_{index}")] = json!(short);
        }
        assert_eq!(kept(&google, many), Err(200));
    }

    #[test]
    fn a_node_creates_no_record_it_would_not_read() {
        let view = View {
            key_id: "0123456789abcdef".to_string(),
            user_id: "user-1".to_string(),
            sign_pk: [1; 32],
            log_pk: [2; 32],
            user_key: Secret::new([3; 32]),
            name_key: Secret::new([6; 32]),
            instance: 1,
            hashed_alone: false,
            peers_mark: false,
            marker: crate::state::ChangeMarker::Unread,
        };
        let sealed = |plaintext: &OauthPlaintext| {
            plaintext.seal(&view, &[4; 16], &[5; 12], "google_workspace")
        };
        // The plaintext of a record is at most 65,536 bytes: a string of the token object
        // that is no token fills it.
        let token =
            |filler: usize| json!({"access_token": "ya29.access", "icon": "i".repeat(filler)});
        let frame = to_json(&json!({"token": token(0), "obtained_ms": 77})).len();
        let of_bytes = |bytes: usize| issued(token(bytes - frame));
        let record = sealed(&of_bytes(limits::RECORD_PLAINTEXT_BYTES)).unwrap();
        assert_eq!(record.ct.len(), limits::RECORD_CT_CHARS);
        assert!(Record::from_value(&serde_json::to_value(&record).unwrap()).is_ok());
        assert!(sealed(&of_bytes(limits::RECORD_PLAINTEXT_BYTES + 1)).is_none());
        // A plaintext whose parsed form takes more room than a token object may take: the
        // rule by which a node refuses to parse the plaintext of a record.
        assert!(sealed(&issued(of_many_values(200))).is_some());
        assert!(sealed(&issued(of_many_values(400))).is_none());
        // The merge of two token objects that each lie within the bounds can lie above them:
        // the plaintext of a record of an earlier release with a long string, and a response
        // with four strings of the longest length a node keeps.
        let old = issued(
            json!({"access_token": "ya29.old", "refresh_token": "1//refresh",
            "old": "o".repeat(40_000)}),
        );
        let kept = "n".repeat(TOKEN_RESPONSE_STRING_BYTES);
        let response = judge_token_response(
            &definition("google_workspace"),
            200,
            &Secret::new(to_json(&json!({
                "access_token": "ya29.new", "a": kept, "b": kept, "c": kept, "d": kept,
            }))),
        )
        .unwrap();
        assert!(sealed(&old).is_some());
        assert!(sealed(&old.refreshed(&response, "", 78)).is_none());
        // The same response on a record without that string gives a record.
        let short = issued(json!({"access_token": "ya29.old", "refresh_token": "1//refresh"}));
        assert!(sealed(&short.refreshed(&response, "", 78)).is_some());
    }

    #[test]
    fn the_body_of_an_id_token_is_read_within_the_room_of_a_token_object() {
        let google = definition("google_workspace");
        let claims = |body: Value| {
            let token = json!({"access_token": "ya29.long-access", "id_token": jwt(body)});
            public(&google, token)["id_token_claims"].clone()
        };
        // The body of an id_token with 200 group identifiers is read.
        let groups = vec![json!("0f8fad5b-d9cb-469f-a165-70867728950e"); 200];
        assert_eq!(
            claims(json!({"sub": "1234", "email": "a@example.com", "groups": groups})),
            json!({"sub": "1234", "email": "a@example.com"})
        );
        // A body whose parsed form would take more room than a token object may take is not
        // parsed, and gives no claim.
        let many = vec![json!([0]); 400];
        assert_eq!(
            claims(json!({"sub": "1234", "email": "a@example.com", "more": many})),
            json!({})
        );
    }
}
