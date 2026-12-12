//! Provider definitions: the data that says what a node does for one provider, the rules a
//! definition file keeps, and the check of the address of a request that carries a token.
//!
//! A node sends an OAuth token to the addresses its provider definition names and to no other
//! address. The definitions are not part of the node program: a definition release is a tag of
//! the public repository with the file `definitions/definitions.json`, and a node takes one
//! after it verified its proof and its operator signature
//! ([`crate::verification::verify_definitions`]). The rules of this module are part of the
//! node program, so they are bound to its measurement: a node uses a definition file only when
//! it knows the meaning of everything in it. A node that passed over an item it does not know
//! could send a token to an address that item was there to keep it from.
//!
//! The file is one JSON object. Its keys are the names of the providers, and each value is the
//! definition of that provider:
//!
//! | Key | Meaning |
//! | --- | --- |
//! | `client` | `static` or `dynamic`. A `static` client is one the operator registered with the provider, and a call carries its id and its secret. A `dynamic` client has no secret, and a call carries its `client_id` |
//! | `authorize.url` | the authorization address |
//! | `authorize.fixed` | `[name, value]` pairs that are always part of the authorization address |
//! | `authorize.allowed` | the names of the parameters a caller may set |
//! | `authorize.key_param` | the name of the parameter that carries the `publishable_key` of a call, or the empty string |
//! | `scope_param`, `scope_delimiter` | the name of the parameter that carries the scopes, and what stands between two of them |
//! | `scopes` | optional: the scope values a caller may ask for. Without it a node does not judge scope values |
//! | `pkce` | `S256` or `none` |
//! | `token.url` | the token address |
//! | `token.client_auth` | how a client states itself at the token address: `body` (`client_id` and `client_secret` in the body), `basic` (HTTP Basic) or `none` (`client_id` in the body) |
//! | `token.body` | the form of the body of a token request: `form` or `json` |
//! | `token.headers` | `[name, value]` header pairs of a token request |
//! | `token.bearer` | `publishable_key` or the empty string. With `publishable_key` a token request carries `Authorization: Bearer {the publishable_key of the call}` |
//! | `token.fixed` | `[name, value]` pairs that are always part of the body of a token request |
//! | `token.ok_field` | when not empty, a response of status 200 whose value of this name is `false` is a failure |
//! | `token_container` | when not empty, the tokens of a token response are inside the object of this name |
//! | `revoke` | the revocation address: `{"url", "client_auth", "bearer"}`, or null |
//! | `inject` | how `forward` puts the credential into a request: one rule or a list of rules, each `{"host", "header", "prefix", "basic_user", "paths"}` (`host` and `basic_user` are optional) |
//! | `public`, `id_token_claims` | the values of a token response a node hands to its caller as public fields |
//! | `api` | the addresses a request with a token of the provider can go to: a list of rules, each `{"host", "prefixes", "exact"}` with the optional `encoded_slash`, `denied` and `suffixes` |
//!
//! A file states a definition in one of two forms. A definition **stated in full** is an
//! object of the table above. A **hidden definition** is a member whose name is `hidden_` and
//! 64 lower-case hexadecimal characters and whose value is the empty object `{}`: the name is
//! the hash of an opening, and the file states neither the definition nor the host of the
//! provider. An **opening** is at most 4,096 bytes and one JSON object of these keys and no
//! other:
//!
//! | Key | Value |
//! | --- | --- |
//! | `salt` | 32 random bytes, in base64url (43 characters) |
//! | `host` | the one host of the provider: a DNS name in lower case of at most 253 bytes, with two labels or more ([`crate::vault::is_host`]) |
//! | `client` | `static` or `dynamic` |
//! | `client_auth` | `none`, `basic` or `body`: how a client states itself at the token address and at the revocation address. `none` for the client `dynamic` |
//! | `authorize` | the path of the authorization address |
//! | `token` | the path of the token address |
//! | `revoke` | the path of the revocation address, or null |
//! | `resource` | the empty string, or `https://`, the host and one path of `paths` |
//! | `paths` | the paths of the host a request with a token of the provider can go to: 1 to 16 paths, each once |
//!
//! A path starts with `/` and holds no `//`, `?`, `#` or `%`.
//!
//! ```text
//! name = "hidden_" + hex(SHA-256(UTF-8("pickle.secure.v4.definition-commitment\n") || the bytes of the opening))
//! ```
//!
//! A node uses a hidden definition only with its opening ([`Definitions::open`]): the hash of
//! the bytes of the opening is the name the file states. A node does not read the definition
//! out of the opening: it makes the definition
//! ([`Opening::read`]). What an opening chooses is one host and paths of that host. How an
//! authorization is made (PKCE with `S256`), the parameters of an authorization request and of
//! a token request (`scope` from the caller, and `resource`), the header a token travels in
//! (`Authorization: Bearer`) and the values of a token response that leave the node (`scope`,
//! `expires_in`, `token_type`) are fixed here. Nobody outside the operator reads a hidden
//! definition, so what a reader of a definition stated in full checks is what this module
//! leaves an opening no choice in:
//!
//! - Every address of a hidden definition lies on the one host of its opening. A token that was
//!   issued under a hidden definition goes to the host that issued it and to no other host.
//! - The name of a hidden definition is the hash of its whole opening. The record of a token is
//!   bound to the name of its provider, so a token that was issued under an opening is used
//!   under that opening and under no other. An opening that differs in one byte is another
//!   definition under another name, and a user makes the connection to it anew.
//! - The record of a token of a hidden definition has a kind of its own, `oauth_hidden`
//!   ([`crate::record::Kind`]), and a record names that kind exactly when its provider is the
//!   name of a hidden definition. A node release that does not know hidden definitions does
//!   not know that kind and opens no such record, so no node release reads a definition of
//!   another form under the name such a record is bound to.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::encoding::{b64u_decode_array, hex, is_hex, read_strict_json};
use crate::record::MAIL_PROVIDER;
use crate::vault::is_host;
use crate::{is_valid_name, limits, purpose, ProtocolError};

/// How many times the comparison with the denied paths of a rule decodes the percent escapes
/// of a path: it reads a path that was encoded up to three times.
const DENIED_DECODINGS: usize = 3;

/// True when `text` is an HTTP token (RFC 9110 5.6.2): the characters of a header name.
pub fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Where the client identifier of a provider comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientKind {
    /// The operator configuration holds the client identifier and secret.
    Static,
    /// A public client without a secret: the caller passes the `client_id`.
    Dynamic,
}

/// PKCE of the authorization request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
pub enum Pkce {
    S256,
    #[serde(rename = "none")]
    None,
}

/// How a client authenticates to the token address or the revocation address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientAuth {
    /// `client_id` and `client_secret` in the body.
    Body,
    /// HTTP Basic.
    Basic,
    /// `client_id` only, in the body.
    None,
}

/// The body format of a token request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BodyFormat {
    Form,
    Json,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authorize {
    pub url: String,
    /// `[name, value]` pairs that are always part of the authorization address.
    pub fixed: Vec<(String, String)>,
    /// Parameter names a caller may choose.
    pub allowed: Vec<String>,
    /// Parameter name that carries the operator's `publishable_key`. Empty when unused.
    pub key_param: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Token {
    pub url: String,
    pub client_auth: ClientAuth,
    pub body: BodyFormat,
    /// `[name, value]` header pairs of a token request.
    pub headers: Vec<(String, String)>,
    /// `publishable_key` adds `Authorization: Bearer {publishable_key}`. Empty when unused.
    pub bearer: String,
    /// `[name, value]` pairs that are always part of an exchange and a refresh body.
    pub fixed: Vec<(String, String)>,
    /// When not empty, a 200 response whose field of this name is `false` is a failure.
    pub ok_field: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revoke {
    pub url: String,
    pub client_auth: ClientAuth,
    pub bearer: String,
}

/// One rule of the credential header that `forward` sets. A definition has one rule, or one
/// rule per host when the hosts of its `api` list take the token in different forms.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Inject {
    /// The host this rule applies to. The empty string applies to every host of the definition.
    #[serde(default)]
    pub host: String,
    pub header: String,
    /// The text in front of the token in the header value (`Bearer `, `token `). Empty when
    /// `basic_user` is set.
    pub prefix: String,
    /// When not empty, the header value is HTTP Basic: `Basic ` and the base64 of
    /// `{basic_user}:{token}` (the git addresses of GitHub take the token only this way).
    #[serde(default)]
    pub basic_user: String,
    /// Dot-joined key paths into the token object. The first path that exists is used.
    pub paths: Vec<String>,
}

/// `inject` of a definition: one rule as an object, or a list of rules.
fn one_or_many_rules<'de, D>(deserializer: D) -> Result<Vec<Inject>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(Inject),
        Many(Vec<Inject>),
    }
    Ok(match OneOrMany::deserialize(deserializer)? {
        OneOrMany::One(rule) => vec![rule],
        OneOrMany::Many(rules) => rules,
    })
}

/// The type of a public field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FieldType {
    /// A JSON string of at most `max` bytes.
    String,
    /// A JSON integer, or a string of 1 to 20 ASCII digits.
    Integer,
    /// A JSON boolean.
    Boolean,
}

/// One value of a token response that a node hands to its caller as a public field: the path
/// of a leaf, its type and, for a string, its longest length in bytes.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicField {
    /// Object keys joined by `.`. For a claim of the `id_token` it is the claim name.
    pub path: String,
    #[serde(rename = "type")]
    pub kind: FieldType,
    /// Longest value of a `string` field, in bytes of UTF-8: 1 to [`PUBLIC_STRING_BYTES`].
    /// Absent for the other types.
    #[serde(default)]
    pub max: Option<usize>,
}

/// The largest `max` of a public field of type `string`: 8,192 bytes. A node keeps no string
/// of a token response that is longer, unless it is a token, so a public field with a larger
/// limit would name values a node does not keep.
pub const PUBLIC_STRING_BYTES: usize = 8192;

/// The keys of a token object that hold a token. A definition cannot list them as public.
pub const TOKEN_KEYS: [&str; 3] = ["access_token", "refresh_token", "id_token"];

/// The paths of one host a credential may be sent to.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiRule {
    pub host: String,
    pub prefixes: Vec<String>,
    pub exact: Vec<String>,
    /// Path ends of this host that are allowed whatever comes before them: the git smart HTTP
    /// addresses of GitHub (`/{owner}/{repo}.git/info/refs`, `.../git-upload-pack`,
    /// `.../git-receive-pack`), whose front names a repository. A suffix starts with `/`, so it
    /// matches at a segment boundary only.
    #[serde(default)]
    pub suffixes: Vec<String>,
    /// True when a path of this host may carry an encoded `/` (`%2F`, `%2f`). The host of
    /// such a rule takes a value with a `/` in it as one path segment.
    #[serde(default)]
    pub encoded_slash: bool,
    /// Paths under a prefix of this rule that are refused all the same: an address that
    /// carries other requests in its body, which the entry of the call would not describe.
    #[serde(default)]
    pub denied: Vec<String>,
}

impl ApiRule {
    /// True when `path` equals an exact path, lies under a prefix, or ends with a suffix (with
    /// at least one segment in front of it).
    pub fn allows(&self, path: &str) -> bool {
        self.exact.iter().any(|exact| exact == path)
            || self.under_prefix(path)
            || self
                .suffixes
                .iter()
                .any(|suffix| path.len() > suffix.len() && path.ends_with(suffix.as_str()))
    }

    /// True when `path` lies under a prefix. A prefix that does not end with `/` matches at a
    /// segment boundary only: the path equals the prefix or continues with `/`.
    fn under_prefix(&self, path: &str) -> bool {
        self.prefixes.iter().any(|prefix| {
            path.starts_with(prefix.as_str())
                && (prefix.ends_with('/')
                    || path.len() == prefix.len()
                    || path.as_bytes().get(prefix.len()) == Some(&b'/'))
        })
    }

    /// True when a path is a denied path of this rule or continues one with `/`. `decoded` is
    /// the path with its percent escapes decoded once.
    ///
    /// A list of refusals holds only when no other spelling of a denied path passes. So the
    /// comparison does not read the path as it was received. It reads the path with its
    /// escapes decoded once, twice and three times, and each of these with every segment cut
    /// at its first `;` and with its letters in lower case ([`lenient_path`]): the spellings
    /// that a server may take for the same address.
    fn denies(&self, decoded: &[u8]) -> bool {
        if self.denied.is_empty() {
            return false;
        }
        let mut reading = decoded.to_vec();
        for _ in 0..DENIED_DECODINGS {
            let lenient = lenient_path(&reading);
            let denied = self.denied.iter().any(|denied| {
                lenient.starts_with(denied.as_bytes())
                    && (lenient.len() == denied.len() || lenient.get(denied.len()) == Some(&b'/'))
            });
            if denied {
                return true;
            }
            reading = decode_escapes(&reading);
        }
        false
    }
}

/// One provider definition.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    pub client: ClientKind,
    pub authorize: Authorize,
    pub scope_param: String,
    pub scope_delimiter: String,
    /// Optional list of scope values a caller may request.
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
    pub pkce: Pkce,
    pub token: Token,
    /// When not empty, the access token, the refresh token and `expires_in` are inside the
    /// object of this name in a token response.
    pub token_container: String,
    pub revoke: Option<Revoke>,
    /// The credential header rules: one for every host of `api`, or one for all.
    #[serde(deserialize_with = "one_or_many_rules")]
    pub inject: Vec<Inject>,
    /// The leaves of a token response that leave the node as public fields.
    pub public: Vec<PublicField>,
    /// The claims of the `id_token` that leave the node as public fields.
    pub id_token_claims: Vec<PublicField>,
    /// Every address a credential of this provider may be sent to.
    pub api: Vec<ApiRule>,
    /// The token address and the revocation address as destinations. They are set when a
    /// definition file was read ([`Definitions`]) or an opening was read ([`Opening`]), after
    /// the definition kept the rules: a definition that did not come from there has none, and
    /// no token request can be made for it.
    #[serde(skip)]
    token_destination: Option<Destination>,
    #[serde(skip)]
    revoke_destination: Option<Destination>,
    /// The one host of the definition, when the definition was made of the opening of a hidden
    /// definition ([`Opening`]). A definition that a file states in full has none: its
    /// addresses may lie on several hosts.
    #[serde(skip)]
    hidden_host: Option<String>,
    /// The bytes of the opening the definition was made of, for a hidden definition. A node
    /// writes them into the record of the token exchange, so the user of the connection holds
    /// the opening: its hash is the name a public definition file states.
    #[serde(skip)]
    hidden_opening: Option<Arc<[u8]>>,
}

/// The host and the request target of a request to a provider.
///
/// A request that carries an OAuth token is addressed to a `Destination` and to nothing else,
/// and only this module creates one, from an address of a provider definition that kept the
/// rules: an address that passed the check of `forward` ([`Target::destination`]), the token
/// address ([`Definition::token_destination`]) and the revocation address
/// ([`Definition::revoke_destination`]). No other code of the node can name the host a token
/// is sent to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Destination {
    host: String,
    request_target: String,
}

impl Destination {
    /// The provider host: the TLS server name and the `Host` header.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The request target in origin form: the path, with `?` and the query when present.
    pub fn request_target(&self) -> &str {
        &self.request_target
    }

    fn of(endpoint: Endpoint) -> Destination {
        Destination {
            host: endpoint.host,
            request_target: endpoint.path,
        }
    }
}

/// An address that passed the check, split the way it is sent. Only
/// [`Definition::check_address`] creates one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    /// The host, lowercase.
    host: String,
    /// The path exactly as received.
    path: String,
    /// The query exactly as received, without the `?`. Empty when there is none.
    query: String,
    /// The request target: the path, and `?` with the query when the address has a `?`.
    request_target: String,
}

impl Target {
    /// The host, lowercase.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The path exactly as received.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The query exactly as received, without the `?`. Empty when there is none.
    pub fn query(&self) -> &str {
        &self.query
    }

    /// Where the request of `forward` goes: the checked host and the request target as
    /// received.
    pub fn destination(&self) -> Destination {
        Destination {
            host: self.host.clone(),
            request_target: self.request_target.clone(),
        }
    }
}

/// The host and path of a definition address (authorization, token, revocation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub path: String,
}

/// Splits an `https://host/path` address of a definition. Such an address has no user
/// information, port, query or fragment.
pub fn endpoint(address: &str) -> Result<Endpoint, String> {
    let parsed = url::Url::parse(address).map_err(|_| format!("{address}: not an address"))?;
    let host = match parsed.host() {
        Some(url::Host::Domain(host)) => host.to_string(),
        _ => return Err(format!("{address}: the host is not a DNS name")),
    };
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.port().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || !is_host_name(&host)
        || format!("https://{host}{}", parsed.path()) != address
    {
        return Err(format!("{address}: not a plain https address"));
    }
    Ok(Endpoint {
        host,
        path: parsed.path().to_string(),
    })
}

/// True for a lowercase DNS name without a trailing dot that is not an IP literal.
fn is_host_name(host: &str) -> bool {
    !host.is_empty()
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.contains("..")
        && host.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'.' || byte == b'-'
        })
        && !is_ip_literal(host)
}

/// True when a host would be read as an IPv4 address: its last label is a number (decimal, or
/// hexadecimal with a `0x` prefix). IPv6 literals never reach this function: `[` is rejected
/// before.
fn is_ip_literal(host: &str) -> bool {
    let last = host.rsplit('.').next().unwrap_or(host);
    if last.is_empty() {
        return false;
    }
    if last.bytes().all(|byte| byte.is_ascii_digit()) {
        return true;
    }
    match last.strip_prefix("0x") {
        Some(hex) => hex.bytes().all(|byte| byte.is_ascii_hexdigit()),
        None => false,
    }
}

/// True when every `%` of `text` starts a two-digit hexadecimal escape.
fn has_valid_escapes(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut index = 0;
    while let Some(byte) = bytes.get(index) {
        if *byte == b'%' {
            let valid = bytes.get(index + 1).is_some_and(u8::is_ascii_hexdigit)
                && bytes.get(index + 2).is_some_and(u8::is_ascii_hexdigit);
            if !valid {
                return false;
            }
            index += 3;
        } else {
            index += 1;
        }
    }
    true
}

/// The bytes of a path with every percent escape decoded once.
///
/// This is the path as a server reads it after decoding: a dot may be written `%2e`, and on a
/// host whose rule takes an encoded `/` a segment boundary may be written `%2F`.
fn decode_escapes(bytes: &[u8]) -> Vec<u8> {
    let hex = |byte: Option<&u8>| byte.and_then(|byte| char::from(*byte).to_digit(16));
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while let Some(literal) = bytes.get(index).copied() {
        let escape = match (
            literal,
            hex(bytes.get(index + 1)),
            hex(bytes.get(index + 2)),
        ) {
            (b'%', Some(high), Some(low)) => u8::try_from(high * 16 + low).ok(),
            _ => None,
        };
        match escape {
            Some(byte) => {
                decoded.push(byte);
                index += 3;
            }
            None => {
                decoded.push(literal);
                index += 1;
            }
        }
    }
    decoded
}

/// True when the path holds `%25` in front of `2e`, `2f` or `5c`, in either case of the
/// letters: the escape of `.`, of `/` or of `\` with its `%` encoded once more. A server that
/// decodes a path twice reads a dot or a separator there.
fn has_twice_encoded_separator(path: &str) -> bool {
    path.as_bytes().windows(5).any(|window| match window {
        [b'%', b'2', b'5', high, low] => matches!(
            (high, low.to_ascii_lowercase()),
            (b'2', b'e') | (b'2', b'f') | (b'5', b'c')
        ),
        _ => false,
    })
}

/// A segment of a decoded path up to its first `;`. What follows a `;` is a path parameter
/// to a server that takes them, and such a server reads the segment without it.
fn without_parameters(segment: &[u8]) -> &[u8] {
    segment
        .split(|byte| *byte == b';')
        .next()
        .unwrap_or(segment)
}

/// True when the decoded path has a segment that is `.` or `..` up to its first `;`: `..`,
/// `..;` and `..;x` alike. A path whose decoded form has no such segment stays below the
/// prefix it was compared with, also on a server that leaves path parameters out.
fn has_dot_segment(decoded: &[u8]) -> bool {
    decoded
        .split(|byte| *byte == b'/')
        .map(without_parameters)
        .any(|segment| segment == b"." || segment == b"..")
}

/// A decoded path in the form the denied paths of a rule are compared with: every segment ends
/// at its first `;` (what follows it is a path parameter), and the ASCII letters are in lower
/// case.
fn lenient_path(decoded: &[u8]) -> Vec<u8> {
    let mut lenient = Vec::with_capacity(decoded.len());
    for (index, segment) in decoded.split(|byte| *byte == b'/').enumerate() {
        if index > 0 {
            lenient.push(b'/');
        }
        lenient.extend(
            without_parameters(segment)
                .iter()
                .map(u8::to_ascii_lowercase),
        );
    }
    lenient
}

impl Definition {
    /// The address check of `forward`: the addresses that pass are all the addresses a
    /// request with a token of this provider can go to. Every violation is `not_allowed`.
    ///
    /// - The address is read as the string it was received as: nothing is written anew, and
    ///   the path and the query are sent exactly as they were checked. It is at most 8,192
    ///   bytes of printable ASCII (0x21 to 0x7e) without a fragment (`#`).
    /// - The scheme is `https` and the port is absent or 443. An address with user
    ///   information, with an IP address as its host or with a host that ends with a dot is
    ///   refused. The host is compared in lower case and is, as a whole, the `host` of one
    ///   rule of `api`: the rule of the address.
    /// - The path starts with `/`. A path is refused that holds `%2f` or `%2F` (unless the
    ///   rule has `encoded_slash`), `%5c`, `%5C`, `\`, `//`, a `%` that is not followed by two
    ///   hexadecimal digits, or `%25` in front of `2e`, `2f` or `5c` in either case of the
    ///   letters. So is a path that has, with its percent escapes decoded once, a segment that
    ///   is `.` or `..` up to its first `;`. The last two keep a server that reads a path in
    ///   another way than the node (one that decodes it twice, or one that drops path
    ///   parameters) from reaching a path outside the prefix the node compared.
    /// - The same address is read once more by a WHATWG URL parser, and the scheme, the host,
    ///   the port and the path of that reading are those of the first one.
    /// - No reading of the path is a denied path of the rule or continues one with `/`: the
    ///   path with its escapes decoded once, twice and three times, each with every segment
    ///   cut at its first `;` and in lower case.
    /// - The path lies under a prefix of the rule (compared as received, at a segment
    ///   boundary), equals one of its exact paths, or ends with one of its suffixes and is
    ///   longer than it.
    /// - The query is sent as it was received.
    pub fn check_address(&self, address: &str) -> Result<Target, ProtocolError> {
        const DENIED: ProtocolError = ProtocolError::NotAllowed;
        if address.len() > limits::ADDRESS_BYTES
            || !address.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
        {
            return Err(DENIED);
        }
        let rest = address.strip_prefix("https://").ok_or(DENIED)?;
        if rest.contains('#') {
            return Err(DENIED);
        }
        let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(authority_end);
        if authority.contains(['@', '[', ']', '\\']) {
            return Err(DENIED);
        }
        let raw_host = match authority.rsplit_once(':') {
            Some((host, "443")) => host,
            Some(_) => return Err(DENIED),
            None => authority,
        };
        if raw_host.contains(':') {
            return Err(DENIED);
        }
        let host = raw_host.to_ascii_lowercase();
        if !is_host_name(&host) {
            return Err(DENIED);
        }
        let (path, query, has_query) = match tail.split_once('?') {
            Some((path, query)) => (path, query, true),
            None => (tail, "", false),
        };
        if !path.starts_with('/') {
            return Err(DENIED);
        }
        let rule = self
            .api
            .iter()
            .find(|rule| rule.host == host)
            .ok_or(DENIED)?;
        // An encoded `/` is refused unless the rule of the host takes it. The prefix comparison
        // below reads the path as received either way: an encoded `/` is not a segment
        // boundary there.
        let encoded_slash = path.contains("%2f") || path.contains("%2F");
        if (encoded_slash && !rule.encoded_slash)
            || ["%5c", "%5C", "\\", "//"]
                .iter()
                .any(|pattern| path.contains(pattern))
            || !has_valid_escapes(path)
            || has_twice_encoded_separator(path)
        {
            return Err(DENIED);
        }
        let decoded = decode_escapes(path.as_bytes());
        if has_dot_segment(&decoded) {
            return Err(DENIED);
        }
        if !rule.allows(path) || rule.denies(&decoded) {
            return Err(DENIED);
        }
        // A second reading with a WHATWG URL parser must see the same host, port and path.
        // An address that two parsers read differently is not sent anywhere.
        let parsed = url::Url::parse(address).map_err(|_| DENIED)?;
        if parsed.scheme() != "https"
            || parsed.host_str() != Some(host.as_str())
            || parsed.port_or_known_default() != Some(443)
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.path() != path
        {
            return Err(DENIED);
        }
        let mut request_target = path.to_string();
        if has_query {
            request_target.push('?');
            request_target.push_str(query);
        }
        Ok(Target {
            host,
            path: path.to_string(),
            query: query.to_string(),
            request_target,
        })
    }

    /// Sets the token address and the revocation address as destinations: the step a
    /// definition takes once it kept the rules ([`Definition::validate`]).
    fn settle(&mut self) -> Result<(), String> {
        self.token_destination = Some(Destination::of(endpoint(&self.token.url)?));
        self.revoke_destination = match &self.revoke {
            Some(revoke) => Some(Destination::of(endpoint(&revoke.url)?)),
            None => None,
        };
        Ok(())
    }

    /// Where a token request goes: the token address of the definition.
    pub fn token_destination(&self) -> Result<Destination, ProtocolError> {
        self.token_destination
            .clone()
            .ok_or(ProtocolError::NotAllowed)
    }

    /// Where a revocation request goes: the revocation address of the definition, when it has
    /// one.
    pub fn revoke_destination(&self) -> Option<Destination> {
        self.revoke_destination.clone()
    }

    /// The one host of a hidden definition: the host every address of it lies on. None for a
    /// definition that a file states in full. A node writes this host into every event of a
    /// provider of a hidden definition, so the user reads it in each of them.
    pub fn hidden_host(&self) -> Option<&str> {
        self.hidden_host.as_deref()
    }

    /// The bytes of the opening of a hidden definition. None for a definition that a file
    /// states in full. A node writes them into the event of the token exchange of such a
    /// provider: the user who made the connection reads there what the definition is, and
    /// anyone the user hands them to can compare their hash with the name the public
    /// definition file states.
    pub fn hidden_opening(&self) -> Option<&[u8]> {
        self.hidden_opening.as_deref()
    }

    /// True when the address `host` + `path` is one a credential may be sent to.
    pub fn allows(&self, host: &str, path: &str) -> bool {
        self.api
            .iter()
            .any(|rule| rule.host == host && rule.allows(path))
    }

    /// The credential header rule of a host: the first rule whose host is the empty string or
    /// equals `host`. Every host of `api` has one (the validation of the definition).
    pub fn inject_rule(&self, host: &str) -> Option<&Inject> {
        self.inject
            .iter()
            .find(|rule| rule.host.is_empty() || rule.host == host)
    }

    /// The rules a definition keeps, besides the form of its JSON (the keys of the table of
    /// [`Definitions`] and no other key, in any object of the definition).
    fn validate(&self, name: &str) -> Result<(), String> {
        let fail = |what: &str| Err(format!("{name}: {what}"));
        // `naver_mail` is the name the source of the node program gives the mail service: a
        // definition of that name would make the `provider` of a record of the credential
        // log name two things.
        if !is_valid_name(name) || name == MAIL_PROVIDER {
            return fail("the provider name is not a valid name");
        }
        let authorize = endpoint(&self.authorize.url)?;
        let token = endpoint(&self.token.url)?;
        if authorize.path.is_empty() || token.path.is_empty() {
            return fail("an address has no path");
        }
        // A client without a secret states its `client_id` only.
        if self.client == ClientKind::Dynamic && self.token.client_auth != ClientAuth::None {
            return fail("a dynamic client with a client secret");
        }
        // The token address and the revocation address return or accept tokens: `forward`
        // must not be able to reach them, or it would hand a response with a new token to its
        // caller.
        if self.allows(&token.host, &token.path) {
            return fail("the token address is reachable by forward");
        }
        if let Some(revoke) = &self.revoke {
            let address = endpoint(&revoke.url)?;
            if self.allows(&address.host, &address.path) {
                return fail("the revocation address is reachable by forward");
            }
            if !matches!(revoke.bearer.as_str(), "" | "publishable_key") {
                return fail("unknown revoke.bearer");
            }
        }
        if !matches!(self.token.bearer.as_str(), "" | "publishable_key") {
            return fail("unknown token.bearer");
        }
        let pairs = self.authorize.fixed.iter().chain(self.token.fixed.iter());
        for (key, _) in pairs {
            if key.is_empty() {
                return fail("an empty fixed parameter name");
            }
        }
        let reserved = [
            "response_type",
            "client_id",
            "redirect_uri",
            "state",
            "code_challenge",
            "code_challenge_method",
        ];
        let fixed: HashSet<&str> = self
            .authorize
            .fixed
            .iter()
            .map(|(key, _)| key.as_str())
            .collect();
        for allowed in &self.authorize.allowed {
            if allowed.is_empty()
                || reserved.contains(&allowed.as_str())
                || fixed.contains(allowed.as_str())
                || *allowed == self.authorize.key_param
            {
                return fail("an allowed parameter collides with a parameter the node sets");
            }
        }
        if !self.scope_param.is_empty() && !self.authorize.allowed.contains(&self.scope_param) {
            return fail("scope_param is not an allowed parameter");
        }
        if self.scopes.is_some() && (self.scope_param.is_empty() || self.scope_delimiter.is_empty())
        {
            return fail("scopes needs scope_param and scope_delimiter");
        }
        for (header, value) in &self.token.headers {
            if !is_token(header) || value.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
                return fail("an invalid token header");
            }
        }
        if self.inject.is_empty() {
            return fail("no inject rule");
        }
        for rule in &self.inject {
            // Exactly one of `prefix` and `basic_user` is not empty.
            if !is_token(&rule.header)
                || rule.paths.is_empty()
                || rule.paths.iter().any(String::is_empty)
                || rule.basic_user.is_empty() == rule.prefix.is_empty()
                || rule.basic_user.contains(':')
                || (!rule.host.is_empty() && !self.api.iter().any(|api| api.host == rule.host))
            {
                return fail("an invalid inject rule");
            }
        }
        if let Some(position) = self.inject.iter().position(|rule| rule.host.is_empty()) {
            // A rule without a host applies to every host: a rule after it would never be used.
            if position + 1 != self.inject.len() {
                return fail("an inject rule without a host that is not the last");
            }
        }
        if self
            .api
            .iter()
            .any(|api| self.inject_rule(&api.host).is_none())
        {
            return fail("an api host without an inject rule");
        }
        // The public fields are leaves with a type and a limit. A path that names a token, a
        // path the node injects as a credential, a path listed twice and a path that is the
        // parent of another one (an object) are refused.
        for (fields, nested) in [(&self.public, true), (&self.id_token_claims, false)] {
            let mut seen = HashSet::new();
            for field in fields {
                let segments: Vec<&str> = if nested {
                    field.path.split('.').collect()
                } else {
                    vec![field.path.as_str()]
                };
                let valid_limit = match field.kind {
                    FieldType::String => field
                        .max
                        .is_some_and(|max| (1..=PUBLIC_STRING_BYTES).contains(&max)),
                    FieldType::Integer | FieldType::Boolean => field.max.is_none(),
                };
                if segments.iter().any(|segment| segment.is_empty())
                    || !valid_limit
                    || !seen.insert(field.path.as_str())
                    || segments
                        .last()
                        .is_some_and(|last| TOKEN_KEYS.contains(last))
                    || self
                        .inject
                        .iter()
                        .any(|rule| rule.paths.contains(&field.path))
                {
                    return fail("an invalid public field");
                }
            }
            for field in fields {
                let parent = format!("{}.", field.path);
                if nested && fields.iter().any(|other| other.path.starts_with(&parent)) {
                    return fail("a public field is the parent of another public field");
                }
            }
        }
        if self.api.is_empty() {
            return fail("no api rule");
        }
        let mut hosts = HashSet::new();
        for rule in &self.api {
            if !is_host_name(&rule.host) || !hosts.insert(rule.host.as_str()) {
                return fail("an invalid or repeated api host");
            }
            if rule.prefixes.is_empty() && rule.exact.is_empty() && rule.suffixes.is_empty() {
                return fail("an api host without paths");
            }
            let paths = rule
                .prefixes
                .iter()
                .chain(&rule.exact)
                .chain(&rule.suffixes)
                .chain(&rule.denied);
            for path in paths {
                if !path.starts_with('/') || path.contains("//") || path.contains(['?', '#', '%']) {
                    return fail("an invalid api path");
                }
            }
            // A denied path takes something away from a prefix of the same rule, and it is
            // written in the form it is compared in: lower case, without a path parameter.
            for denied in &rule.denied {
                if !rule.under_prefix(denied)
                    || denied.contains(';')
                    || denied.bytes().any(|byte| byte.is_ascii_uppercase())
                {
                    return fail("an invalid denied path");
                }
            }
            // The comparison with a prefix reads a path as it was received, so on a host that
            // takes an encoded `/` the end of a path and its denied paths have no one reading.
            if rule.encoded_slash && (!rule.suffixes.is_empty() || !rule.denied.is_empty()) {
                return fail("a rule that takes an encoded slash with suffixes or denied paths");
            }
        }
        Ok(())
    }
}

/// The front of the name of a hidden definition. The name of a definition that is stated in
/// full does not begin with it.
pub const HIDDEN_PREFIX: &str = "hidden_";

/// True for the name of a hidden definition: [`HIDDEN_PREFIX`] and 64 lower-case hexadecimal
/// characters.
pub fn is_hidden_name(name: &str) -> bool {
    name.strip_prefix(HIDDEN_PREFIX)
        .is_some_and(|digest| is_hex(digest, 64))
}

/// The name of the hidden definition of an opening: [`HIDDEN_PREFIX`] and the SHA-256 of the
/// purpose string of the commitment and the bytes of the opening, in lower-case hexadecimal.
/// A definition file states a hidden definition by this name, so the name commits the file to
/// every byte of the opening.
pub fn hidden_name(opening: &[u8]) -> String {
    let mut hashed = Sha256::new();
    hashed.update(purpose::DEFINITION_COMMITMENT.as_bytes());
    hashed.update(opening);
    format!("{HIDDEN_PREFIX}{}", hex(&hashed.finalize()))
}

/// The provider definitions of one definition file: the definitions the file states in full,
/// and the name of every hidden definition of the file. Only [`Definitions::parse`] creates a
/// value, so every definition of it kept the rules.
#[derive(Clone, Debug)]
pub struct Definitions {
    providers: BTreeMap<String, Definition>,
    /// The name of every hidden definition of the file.
    hidden: BTreeSet<String>,
}

impl Definitions {
    /// Reads definition bytes and checks that they keep every rule. The error says which rule
    /// a file breaks, and a file that breaks one is not used at all.
    ///
    /// - The bytes are at most 262,144 bytes of UTF-8 and one JSON object, with at most 32
    ///   arrays and objects inside one another and no object that names a key twice. The name
    ///   of a provider keeps the rule of the names and is not `naver_mail`.
    /// - A member whose name is `hidden_` and 64 lower-case hexadecimal characters is a hidden
    ///   definition, and its value is the empty object. Every other member is a definition
    ///   stated in full, its name does not begin with `hidden_`, and the rules below are its
    ///   rules.
    /// - A definition holds the keys of the table of this module and no other key, in any of
    ///   its objects, and each value is one the table names.
    /// - The authorization address, the token address and the revocation address have the
    ///   form `https://host/path`: the host is a DNS name in lower case, and there is no user
    ///   information, port, query or fragment.
    /// - The `token.client_auth` of a definition with the client `dynamic` is `none`.
    /// - The token address and the revocation address cannot be reached by the rules of `api`
    ///   of the same definition.
    /// - No name of `authorize.allowed` is the name of a parameter the node sets itself:
    ///   `response_type`, `client_id`, `redirect_uri`, `state`, `code_challenge`,
    ///   `code_challenge_method`, the names of `authorize.fixed` and `authorize.key_param`.
    /// - The `header` of a rule of `inject` is made of the token characters of HTTP, and
    ///   `paths` holds one path or more. Exactly one of `prefix` and `basic_user` is not
    ///   empty, and `basic_user` holds no `:`. The `host` of a rule that has one is a host of
    ///   `api`, a rule without a host is the last rule, and every host of `api` has a rule.
    /// - An element of `public` and of `id_token_claims` is `{"path", "type", "max"}`: a
    ///   `string` has a `max` from 1 to 8,192 and the other types have none. The last key of
    ///   a path of `public` is not `access_token`, `refresh_token` or `id_token`, and the path
    ///   is no path of `inject`. No list holds a path twice, and no path of `public` is the
    ///   front of another.
    /// - The `host` of a rule of `api` is a DNS name in lower case and occurs once. The paths
    ///   of `prefixes`, `exact`, `suffixes` and `denied` start with `/`. A denied path lies
    ///   under a prefix of the same rule, is written in lower case and holds neither `;` nor
    ///   a percent escape. A rule with `encoded_slash` has neither `suffixes` nor `denied`.
    pub fn parse(bytes: &[u8]) -> Result<Definitions, String> {
        if bytes.len() > limits::DEFINITIONS_BYTES {
            return Err("the definitions are longer than 262,144 bytes".to_string());
        }
        let Some(Value::Object(members)) = read_strict_json(bytes) else {
            return Err(
                "the definitions are not one JSON object that is read in one way".to_string(),
            );
        };
        let mut providers = BTreeMap::new();
        let mut hidden = BTreeSet::new();
        for (name, member) in members {
            if is_hidden_name(&name) {
                if member.as_object().is_none_or(|object| !object.is_empty()) {
                    return Err(format!(
                        "{name}: the value of a hidden definition is the empty object"
                    ));
                }
                hidden.insert(name);
                continue;
            }
            if name.starts_with(HIDDEN_PREFIX) {
                return Err(format!(
                    "{name}: a name that begins with hidden_ is hidden_ and 64 lower-case \
                     hexadecimal characters"
                ));
            }
            let mut definition: Definition =
                serde_json::from_value(member).map_err(|error| format!("{name}: {error}"))?;
            definition.validate(&name)?;
            definition.settle()?;
            providers.insert(name, definition);
        }
        Ok(Definitions { providers, hidden })
    }

    /// The definition of a provider the file states in full.
    pub fn get(&self, provider: &str) -> Option<&Definition> {
        self.providers.get(provider)
    }

    /// True when the file states a hidden definition of this name.
    pub fn states_hidden(&self, name: &str) -> bool {
        self.hidden.contains(name)
    }

    /// The names of the providers, in byte order: the definitions stated in full and the
    /// hidden definitions.
    pub fn names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self
            .providers
            .keys()
            .chain(self.hidden.iter())
            .map(String::as_str)
            .collect();
        names.sort_unstable();
        names
    }

    /// Opens a hidden definition of this file: reads the opening ([`Opening::read`]) and takes
    /// it when the file states the name the opening gives. The name is the hash of the bytes
    /// of the opening, so the definition a node uses for that name is the one the definition
    /// release committed to, whatever opening its caller carries.
    pub fn open(&self, opening: &[u8]) -> Result<Opening, String> {
        let opening = Opening::read(opening)?;
        if self.hidden.contains(&opening.name) {
            Ok(opening)
        } else {
            Err(format!(
                "{}: the file states no hidden definition of the name of the opening",
                opening.name
            ))
        }
    }
}

/// What an opening states: the keys of the table of this module, every one of them, and no
/// other key.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpeningText {
    salt: String,
    host: String,
    client: String,
    client_auth: String,
    authorize: String,
    token: String,
    #[serde(deserialize_with = "path_or_null")]
    revoke: Option<String>,
    resource: String,
    paths: Vec<String>,
}

/// A path or `null` under a key that stands in the object: read through this function, a key
/// that is absent is an error and not `null`.
fn path_or_null<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer)
}

/// True for a path of an opening: it starts with `/` and holds no `//`, `?`, `#` or `%`, the
/// rule of the paths of `api`.
fn is_opening_path(path: &str) -> bool {
    path.starts_with('/') && !path.contains("//") && !path.contains(['?', '#', '%'])
}

/// The opening of a hidden definition, read: the name the opening gives and the definition
/// this module makes of it.
///
/// Only [`Opening::read`] creates a value. So the definition of an opening kept the rules of a
/// definition that is stated in full, every address of it lies on the one host of the opening,
/// and what the module doc lists as fixed is the same for every hidden definition.
#[derive(Clone, Debug)]
pub struct Opening {
    name: String,
    host: String,
    stated_in_full: Value,
    definition: Definition,
}

impl Opening {
    /// Reads the bytes of an opening and makes its definition. The error says which rule the
    /// opening breaks, and an opening that breaks one gives no definition.
    ///
    /// - The bytes are at most 4,096 bytes of UTF-8 and one JSON object that names no key
    ///   twice. The object holds the keys of the table of this module, every one of them, and
    ///   no other key.
    /// - `salt` is 32 bytes in base64url. `host` is a DNS name in lower case of at most 253
    ///   bytes with two labels or more ([`crate::vault::is_host`]): a user reads this host as
    ///   the name of the provider.
    /// - `authorize`, `token`, `revoke` (unless it is null) and every path of `paths` start
    ///   with `/` and hold no `//`, `?`, `#` or `%`. `paths` holds 1 to 16 paths, each once.
    /// - No path of `paths` is read as the token path or the revocation path: the reading cuts
    ///   every segment at its first `;`, takes the ASCII letters in lower case and drops one
    ///   `/` at the end. A server that reads a path in that way would take a request to such a
    ///   path at its token address, and the paths of an opening are read by no one but the
    ///   node.
    /// - Every path of `paths` is a path the address check of `forward` passes
    ///   ([`Definition::check_address`]): printable ASCII without `\` and without a segment
    ///   that is `.` or `..`. So an opening that is read names no path that can never be
    ///   reached.
    /// - `resource` is the empty string, or `https://`, the host and one path of `paths`.
    /// - The definition made of these values keeps every rule of a definition that is stated
    ///   in full ([`Definitions::parse`]), under the name the opening gives. Among them: the
    ///   `client_auth` of the client `dynamic` is `none`, and neither the token path nor the
    ///   revocation path is a path of `paths`.
    pub fn read(bytes: &[u8]) -> Result<Opening, String> {
        let fail = |what: &str| Err(format!("the opening: {what}"));
        if bytes.len() > limits::OPENING_BYTES {
            return fail("it is longer than 4,096 bytes");
        }
        let Some(value) = read_strict_json(bytes).filter(Value::is_object) else {
            return fail("it is not one JSON object that is read in one way");
        };
        let stated: OpeningText =
            serde_json::from_value(value).map_err(|error| format!("the opening: {error}"))?;
        if b64u_decode_array::<32>(&stated.salt).is_err() {
            return fail("the salt is not 32 bytes in base64url");
        }
        if !is_host(&stated.host) {
            return fail(
                "the host is not a DNS name in lower case of at most 253 bytes with two labels \
                 or more",
            );
        }
        let endpoints = [
            Some(&stated.authorize),
            Some(&stated.token),
            stated.revoke.as_ref(),
        ];
        if endpoints
            .into_iter()
            .flatten()
            .chain(&stated.paths)
            .any(|path| !is_opening_path(path))
        {
            return fail("a path does not start with / or holds //, ?, # or %");
        }
        let distinct: HashSet<&str> = stated.paths.iter().map(String::as_str).collect();
        if stated.paths.is_empty()
            || stated.paths.len() > limits::OPENING_PATHS
            || distinct.len() != stated.paths.len()
        {
            return fail("paths does not hold 1 to 16 paths, each once");
        }
        // A path a server may read as the token path or the revocation path is no path a token
        // goes to. The reading is the one the denied paths of a rule are compared in, without
        // one `/` at the end.
        let reading = |path: &String| {
            let mut read = lenient_path(path.as_bytes());
            if read.len() > 1 && read.last() == Some(&b'/') {
                read.pop();
            }
            read
        };
        let kept_apart: Vec<Vec<u8>> = [Some(&stated.token), stated.revoke.as_ref()]
            .into_iter()
            .flatten()
            .map(reading)
            .collect();
        if stated
            .paths
            .iter()
            .any(|path| kept_apart.contains(&reading(path)))
        {
            return fail("a path of paths is read as the token path or the revocation path");
        }
        let origin = format!("https://{}", stated.host);
        let names_a_path = stated
            .paths
            .iter()
            .any(|path| stated.resource == format!("{origin}{path}"));
        if !stated.resource.is_empty() && !names_a_path {
            return fail("the resource is not the address of one of the paths");
        }
        // The definition is written here as the definition a file would state in full, and it
        // is read by the reader and judged by the rules of such a definition.
        let fixed = if stated.resource.is_empty() {
            json!([])
        } else {
            json!([["resource", stated.resource]])
        };
        let revoke = match &stated.revoke {
            Some(path) => json!({"url": format!("{origin}{path}"),
                                 "client_auth": stated.client_auth, "bearer": ""}),
            None => Value::Null,
        };
        let stated_in_full = json!({
            "client": stated.client,
            "authorize": {"url": format!("{origin}{}", stated.authorize), "fixed": fixed,
                          "allowed": ["scope"], "key_param": ""},
            "scope_param": "scope",
            "scope_delimiter": " ",
            "pkce": "S256",
            "token": {"url": format!("{origin}{}", stated.token),
                      "client_auth": stated.client_auth, "body": "form", "headers": [],
                      "bearer": "", "fixed": fixed, "ok_field": ""},
            "token_container": "",
            "revoke": revoke,
            "inject": {"header": "Authorization", "prefix": "Bearer ", "paths": ["access_token"]},
            "public": [{"path": "scope", "type": "string", "max": 8192},
                       {"path": "expires_in", "type": "integer"},
                       {"path": "token_type", "type": "string", "max": 32}],
            "id_token_claims": [],
            "api": [{"host": stated.host, "prefixes": [], "exact": stated.paths}],
        });
        let name = hidden_name(bytes);
        let mut definition: Definition = serde_json::from_value(stated_in_full.clone())
            .map_err(|error| format!("the opening: {error}"))?;
        definition.validate(&name)?;
        definition.settle()?;
        // What the address check of `forward` refuses in a path (a blank, a character outside
        // printable ASCII, `\`, a segment that is `.` or `..`) is no path of an opening.
        if stated.paths.iter().any(|path| {
            definition
                .check_address(&format!("{origin}{path}"))
                .is_err()
        }) {
            return fail("a path of paths is no path a request can carry");
        }
        definition.hidden_host = Some(stated.host.clone());
        definition.hidden_opening = Some(Arc::from(bytes));
        Ok(Opening {
            name,
            host: stated.host,
            stated_in_full,
            definition,
        })
    }

    /// The name of the hidden definition: the hash of the bytes of the opening, the name a
    /// definition file states the definition under.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The one host of the definition.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The definition made of the opening.
    pub fn definition(&self) -> &Definition {
        &self.definition
    }

    /// The definition made of the opening, as the JSON value a definition file would state in
    /// full.
    pub fn stated_in_full(&self) -> &Value {
        &self.stated_in_full
    }

    /// The name and the definition, for whoever keeps the opened definition.
    pub fn into_definition(self) -> (String, Definition) {
        (self.name, self.definition)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRST_RELEASE: &[u8] = include_bytes!("../../definitions/definitions.json");

    #[test]
    fn the_definitions_of_the_first_release_keep_the_rules() {
        let definitions = Definitions::parse(FIRST_RELEASE).unwrap();
        // The file states these definitions in full, and every other name of it is the name of
        // a hidden definition.
        let (hidden, in_full): (Vec<&str>, Vec<&str>) = definitions
            .names()
            .into_iter()
            .partition(|name| is_hidden_name(name));
        assert_eq!(
            in_full,
            vec![
                "github",
                "google_workspace",
                "granola",
                "link",
                "mercury",
                "microsoft",
                "notion",
                "slack",
                "x",
            ]
        );
        assert!(!hidden.is_empty());
        assert!(hidden
            .iter()
            .all(|name| definitions.states_hidden(name) && definitions.get(name).is_none()));
        let google = definitions.get("google_workspace").unwrap();
        assert_eq!(google.pkce, Pkce::S256);
        assert_eq!(
            google.token_destination().unwrap().host(),
            "oauth2.googleapis.com"
        );
        assert!(definitions.get("naver_mail").is_none());
    }

    /// One definition that keeps the rules, as a JSON value a test changes.
    fn sample() -> serde_json::Value {
        serde_json::json!({
            "client": "static",
            "authorize": {"url": "https://auth.provider.test/authorize", "fixed": [["access_type", "offline"]],
                          "allowed": ["scope"], "key_param": ""},
            "scope_param": "scope",
            "scope_delimiter": " ",
            "pkce": "S256",
            "token": {"url": "https://auth.provider.test/token", "client_auth": "body", "body": "form",
                      "headers": [], "bearer": "", "fixed": [], "ok_field": ""},
            "token_container": "",
            "revoke": {"url": "https://auth.provider.test/revoke", "client_auth": "none", "bearer": ""},
            "inject": {"header": "Authorization", "prefix": "Bearer ", "paths": ["access_token"]},
            "public": [{"path": "scope", "type": "string", "max": 8192}, {"path": "expires_in", "type": "integer"}],
            "id_token_claims": [{"path": "email", "type": "string", "max": 320}],
            "api": [
                {"host": "api.provider.test", "prefixes": ["/v1/", "/v2"], "exact": ["/me"],
                 "denied": ["/v1/batch"]},
                {"host": "files.provider.test", "prefixes": ["/files"], "exact": [], "encoded_slash": true},
                {"host": "git.provider.test", "prefixes": [], "exact": [], "suffixes": ["/info/refs"]},
            ],
        })
    }

    fn parse(definition: &serde_json::Value) -> Result<Definitions, String> {
        Definitions::parse(&serde_json::to_vec(&serde_json::json!({"sample": definition})).unwrap())
    }

    #[test]
    fn a_file_that_breaks_a_rule_is_not_used_at_all() {
        assert!(parse(&sample()).is_ok());
        let broken = |change: fn(&mut serde_json::Value)| {
            let mut definition = sample();
            change(&mut definition);
            parse(&definition).is_err()
        };
        use serde_json::json;
        // A key no reader of this source knows, in the definition and inside one of its
        // objects.
        assert!(broken(|d| d["later"] = json!(true)));
        assert!(broken(|d| d["token"]["later"] = json!(true)));
        assert!(broken(|d| d["api"][0]["later"] = json!(true)));
        assert!(broken(|d| d["inject"]["later"] = json!(true)));
        assert!(broken(|d| d["public"][0]["later"] = json!(true)));
        // A value the table does not name.
        assert!(broken(|d| d["client"] = json!("public")));
        assert!(broken(|d| d["pkce"] = json!("plain")));
        assert!(broken(|d| d["token"]["bearer"] = json!("client_secret")));
        // The addresses.
        assert!(broken(
            |d| d["authorize"]["url"] = json!("http://auth.provider.test/authorize")
        ));
        assert!(broken(
            |d| d["token"]["url"] = json!("https://auth.provider.test:8443/token")
        ));
        assert!(broken(
            |d| d["token"]["url"] = json!("https://Auth.provider.test/token")
        ));
        assert!(broken(
            |d| d["revoke"]["url"] = json!("https://auth.provider.test/revoke?x=1")
        ));
        assert!(broken(
            |d| d["token"]["url"] = json!("https://user@auth.provider.test/token")
        ));
        // A dynamic client states no secret.
        assert!(broken(|d| d["client"] = json!("dynamic")));
        // The token address and the revocation address are out of the reach of forward.
        assert!(broken(
            |d| d["token"]["url"] = json!("https://api.provider.test/v1/token")
        ));
        assert!(broken(
            |d| d["revoke"]["url"] = json!("https://api.provider.test/me")
        ));
        // A caller does not set a parameter the node sets.
        assert!(broken(
            |d| d["authorize"]["allowed"] = json!(["scope", "state"])
        ));
        assert!(broken(
            |d| d["authorize"]["allowed"] = json!(["scope", "access_type"])
        ));
        // The rules of inject.
        assert!(broken(|d| d["inject"]["header"] = json!("Author ization")));
        assert!(broken(|d| d["inject"]["paths"] = json!([])));
        assert!(broken(|d| d["inject"]["prefix"] = json!("")));
        assert!(broken(|d| d["inject"]["basic_user"] = json!("user")));
        assert!(broken(|d| {
            d["inject"] = json!({"header": "Authorization", "prefix": "", "basic_user": "a:b", "paths": ["access_token"]})
        }));
        assert!(broken(|d| {
            d["inject"] = json!([{"header": "Authorization", "prefix": "Bearer ", "paths": ["access_token"]},
                                 {"host": "api.provider.test", "header": "Authorization", "prefix": "token ", "paths": ["access_token"]}])
        }));
        assert!(broken(|d| {
            d["inject"] = json!([{"host": "api.provider.test", "header": "Authorization", "prefix": "token ", "paths": ["access_token"]}])
        }));
        assert!(broken(|d| {
            d["inject"] = json!([{"host": "other.provider.test", "header": "Authorization", "prefix": "token ", "paths": ["access_token"]},
                                 {"header": "Authorization", "prefix": "Bearer ", "paths": ["access_token"]}])
        }));
        // The public fields.
        assert!(broken(|d| d["public"][0]["max"] = json!(8193)));
        assert!(broken(|d| d["public"][1]["max"] = json!(10)));
        assert!(broken(|d| d["public"][0]["path"] = json!("access_token")));
        assert!(broken(
            |d| d["public"][0]["path"] = json!("authed_user.refresh_token")
        ));
        assert!(broken(|d| d["public"][1]["path"] = json!("scope")));
        assert!(broken(|d| d["public"][1]["path"] = json!("scope.inner")));
        assert!(broken(|d| d["public"][0]["type"] = json!("object")));
        // The rules of api.
        assert!(broken(|d| d["api"][1]["host"] = json!("api.provider.test")));
        assert!(broken(|d| d["api"][0]["host"] = json!("API.provider.test")));
        assert!(broken(|d| d["api"][0]["prefixes"] = json!(["v1/"])));
        assert!(broken(|d| d["api"][0]["denied"] = json!(["/v3/batch"])));
        assert!(broken(|d| d["api"][0]["denied"] = json!(["/v1/Batch"])));
        assert!(broken(|d| d["api"][0]["denied"] = json!(["/v1/batch;x"])));
        assert!(broken(|d| d["api"][0]["denied"] = json!(["/v1/b%61tch"])));
        assert!(broken(|d| d["api"][1]["denied"] = json!(["/files/x"])));
        assert!(broken(|d| d["api"][1]["suffixes"] = json!(["/info/refs"])));

        // The name of a provider, a key that stands twice, and the length of the file.
        let named = |name: &str| {
            Definitions::parse(&serde_json::to_vec(&json!({name: sample()})).unwrap()).is_err()
        };
        assert!(named("naver_mail"));
        assert!(named(""));
        let text = serde_json::to_string(&json!({"sample": sample()})).unwrap();
        let twice = text.replacen(
            "\"pkce\":\"S256\"",
            "\"pkce\":\"none\",\"pkce\":\"S256\"",
            1,
        );
        assert_ne!(twice, text);
        assert!(Definitions::parse(twice.as_bytes()).is_err());
        assert!(Definitions::parse(b"[]").is_err());
        let long = format!("{text}{}", " ".repeat(limits::DEFINITIONS_BYTES));
        assert!(Definitions::parse(long.as_bytes()).is_err());
    }

    #[test]
    fn the_address_of_a_request_passes_only_under_the_rules_of_its_host() {
        let definitions = parse(&sample()).unwrap();
        let definition = definitions.get("sample").unwrap();
        let passes = |address: &str| definition.check_address(address).is_ok();
        let target = definition
            .check_address("https://API.provider.test:443/v1/items?a=b%20c")
            .unwrap();
        assert_eq!(
            (target.host(), target.path(), target.query()),
            ("api.provider.test", "/v1/items", "a=b%20c")
        );
        assert_eq!(target.destination().request_target(), "/v1/items?a=b%20c");
        for address in [
            "https://api.provider.test/v1/",
            "https://api.provider.test/v2",
            "https://api.provider.test/v2/x",
            "https://api.provider.test/me",
            "https://files.provider.test/files/a%2Fb",
            "https://git.provider.test/owner/repo.git/info/refs",
        ] {
            assert!(passes(address), "{address}");
        }
        for address in [
            // Another scheme, port, host, and forms of a host.
            "http://api.provider.test/v1/x",
            "https://api.provider.test:8443/v1/x",
            "https://other.provider.test/v1/x",
            "https://api.provider.test./v1/x",
            "https://user@api.provider.test/v1/x",
            "https://127.0.0.1/v1/x",
            "https://api.provider.test/v1/x#fragment",
            "https://api.provider.test/v1/x y",
            // Outside the paths of the rule, and a prefix that ends inside a segment.
            "https://api.provider.test/v3/x",
            "https://api.provider.test/v2x",
            "https://api.provider.test/me/x",
            "https://git.provider.test/info/refs",
            // The spellings of a path a server may read in another way.
            "https://api.provider.test/v1/a%2fb",
            "https://api.provider.test/v1/a%5cb",
            "https://api.provider.test/v1/a\\b",
            "https://api.provider.test/v1//x",
            "https://api.provider.test/v1/%zz",
            "https://api.provider.test/v1/%252e%252e/x",
            "https://api.provider.test/v1/%252Fx",
            "https://api.provider.test/v1/../v3/x",
            "https://api.provider.test/v1/%2e%2e/x",
            "https://api.provider.test/v1/..;x/x",
            "https://api.provider.test/v1/./x",
            // The denied path, in the spellings of it.
            "https://api.provider.test/v1/batch",
            "https://api.provider.test/v1/batch/x",
            "https://api.provider.test/v1/BATCH",
            "https://api.provider.test/v1/b%61tch",
            "https://api.provider.test/v1/b%2561tch",
            "https://api.provider.test/v1/batch;v=1",
        ] {
            assert!(!passes(address), "{address}");
        }
        // A path that only begins like the denied one.
        assert!(passes("https://api.provider.test/v1/batches"));
        // An encoded slash is taken on the host whose rule says so, and nowhere else.
        assert!(!passes("https://api.provider.test/v1/a%2Fb"));
        let long = format!("https://api.provider.test/v1/{}", "a".repeat(8_200));
        assert!(!passes(&long));
    }

    #[test]
    fn the_credential_header_of_a_host_is_the_first_rule_of_that_host() {
        let mut definition = sample();
        definition["inject"] = serde_json::json!([
            {"host": "git.provider.test", "header": "Authorization", "prefix": "", "basic_user": "x-access-token", "paths": ["access_token"]},
            {"header": "Authorization", "prefix": "Bearer ", "paths": ["authed_user.access_token", "access_token"]},
        ]);
        let definitions = parse(&definition).unwrap();
        let definition = definitions.get("sample").unwrap();
        assert_eq!(
            definition
                .inject_rule("git.provider.test")
                .unwrap()
                .basic_user,
            "x-access-token"
        );
        assert_eq!(
            definition.inject_rule("api.provider.test").unwrap().prefix,
            "Bearer "
        );
        assert!(is_token("X-Api-Key") && !is_token("a b") && !is_token(""));
    }

    /// One opening, as the bytes a definition file commits to.
    const OPENING: &str = r#"{"salt":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc","host":"mcp.provider.test","client":"dynamic","client_auth":"none","authorize":"/oauth/authorize","token":"/oauth/token","revoke":"/oauth/revoke","resource":"https://mcp.provider.test/mcp","paths":["/mcp"]}"#;
    /// The name of that opening, computed apart from this crate.
    const OPENING_NAME: &str =
        "hidden_1586a46553dc358de3b3e7b3b834cb0c6ea5f0b92caf27e6fba93b678328013b";

    fn opening() -> serde_json::Value {
        serde_json::from_str(OPENING).unwrap()
    }

    fn opening_bytes(opening: &serde_json::Value) -> Vec<u8> {
        serde_json::to_vec(opening).unwrap()
    }

    /// A definition file that states `sample` in full and one hidden definition.
    fn file_with(name: &str) -> Result<Definitions, String> {
        Definitions::parse(
            &serde_json::to_vec(&serde_json::json!({
                "sample": sample(),
                name: {},
            }))
            .unwrap(),
        )
    }

    #[test]
    fn an_opening_gives_the_name_and_the_definition_of_one_host() {
        use serde_json::json;
        let opened = Opening::read(OPENING.as_bytes()).unwrap();
        assert_eq!(opened.name(), OPENING_NAME);
        assert_eq!(hidden_name(OPENING.as_bytes()), OPENING_NAME);
        assert_eq!(opened.host(), "mcp.provider.test");
        // The definition is the one a file would state in full with these values.
        assert_eq!(
            *opened.stated_in_full(),
            json!({
                "client": "dynamic",
                "authorize": {"url": "https://mcp.provider.test/oauth/authorize",
                              "fixed": [["resource", "https://mcp.provider.test/mcp"]],
                              "allowed": ["scope"], "key_param": ""},
                "scope_param": "scope",
                "scope_delimiter": " ",
                "pkce": "S256",
                "token": {"url": "https://mcp.provider.test/oauth/token", "client_auth": "none",
                          "body": "form", "headers": [], "bearer": "",
                          "fixed": [["resource", "https://mcp.provider.test/mcp"]], "ok_field": ""},
                "token_container": "",
                "revoke": {"url": "https://mcp.provider.test/oauth/revoke", "client_auth": "none",
                           "bearer": ""},
                "inject": {"header": "Authorization", "prefix": "Bearer ", "paths": ["access_token"]},
                "public": [{"path": "scope", "type": "string", "max": 8192},
                           {"path": "expires_in", "type": "integer"},
                           {"path": "token_type", "type": "string", "max": 32}],
                "id_token_claims": [],
                "api": [{"host": "mcp.provider.test", "prefixes": [], "exact": ["/mcp"]}],
            })
        );
        // A token of the definition goes to the host of the opening and to no other.
        let definition = opened.definition();
        assert_eq!(definition.pkce, Pkce::S256);
        let token = definition.token_destination().unwrap();
        assert_eq!(
            (token.host(), token.request_target()),
            ("mcp.provider.test", "/oauth/token")
        );
        let revoke = definition.revoke_destination().unwrap();
        assert_eq!(
            (revoke.host(), revoke.request_target()),
            ("mcp.provider.test", "/oauth/revoke")
        );
        assert!(definition
            .check_address("https://mcp.provider.test/mcp")
            .is_ok());
        for address in [
            "https://mcp.provider.test/mcp/other",
            "https://mcp.provider.test/oauth/token",
            "https://mcp.provider.test/oauth/revoke",
            "https://other.provider.test/mcp",
            "https://provider.test/mcp",
        ] {
            assert!(definition.check_address(address).is_err(), "{address}");
        }

        // An opening without a revocation address and without a resource, of a client the
        // operator registered, and with the most paths.
        let mut other = opening();
        other["client"] = json!("static");
        other["client_auth"] = json!("basic");
        other["revoke"] = json!(null);
        other["resource"] = json!("");
        other["paths"] = json!((0..16).map(|at| format!("/mcp/{at}")).collect::<Vec<_>>());
        let opened = Opening::read(&opening_bytes(&other)).unwrap();
        // The salt and the host are the same and the name is another one: the name is of
        // every byte of the opening.
        assert!(is_hidden_name(opened.name()));
        assert_ne!(opened.name(), OPENING_NAME);
        assert_eq!(opened.stated_in_full()["revoke"], json!(null));
        assert_eq!(opened.stated_in_full()["authorize"]["fixed"], json!([]));
        assert_eq!(opened.stated_in_full()["token"]["fixed"], json!([]));
        assert_eq!(
            opened.stated_in_full()["token"]["client_auth"],
            json!("basic")
        );
        assert!(opened.definition().revoke_destination().is_none());
        let mut body = opening();
        body["client"] = json!("static");
        body["client_auth"] = json!("body");
        assert!(Opening::read(&opening_bytes(&body)).is_ok());

        // The same values in another writing are another opening: the name is of the bytes.
        assert_ne!(
            Opening::read(format!("{OPENING} ").as_bytes())
                .unwrap()
                .name(),
            OPENING_NAME
        );
    }

    #[test]
    fn an_opening_that_breaks_a_rule_gives_no_definition() {
        use serde_json::json;
        let broken = |change: fn(&mut serde_json::Value)| {
            let mut opening = opening();
            change(&mut opening);
            Opening::read(&opening_bytes(&opening)).is_err()
        };
        // A key no reader of this source knows, and a key that is absent.
        assert!(broken(|o| o["pkce"] = json!("none")));
        assert!(broken(|o| o["public"] = json!([])));
        for key in [
            "salt",
            "host",
            "client",
            "client_auth",
            "authorize",
            "token",
            "revoke",
            "resource",
            "paths",
        ] {
            let mut opening = opening();
            opening.as_object_mut().unwrap().remove(key);
            assert!(Opening::read(&opening_bytes(&opening)).is_err(), "{key}");
        }
        // The salt.
        assert!(broken(
            |o| o["salt"] = json!(crate::encoding::b64u(&[7u8; 31]))
        ));
        assert!(broken(
            |o| o["salt"] = json!(crate::encoding::b64u(&[7u8; 33]))
        ));
        assert!(broken(|o| o["salt"] = json!(hex(&[7u8; 32]))));
        // The host.
        assert!(broken(|o| o["host"] = json!("MCP.provider.test")));
        assert!(broken(|o| o["host"] = json!("mcp.provider.test:8443")));
        assert!(broken(|o| o["host"] = json!("mcp.provider.test.")));
        assert!(broken(|o| o["host"] = json!("127.0.0.1")));
        assert!(broken(|o| o["host"] = json!("user@mcp.provider.test")));
        assert!(broken(|o| o["host"] = json!("mcp.provider.test/x")));
        assert!(broken(|o| o["host"] = json!("")));
        // A user reads the host as the name of the provider: two labels or more, a label of
        // at most 63 characters that neither begins nor ends with `-`, at most 253 bytes.
        assert!(broken(|o| o["host"] = json!("provider")));
        assert!(broken(|o| o["host"] = json!("-mcp.provider.test")));
        assert!(broken(|o| o["host"] = json!("mcp-.provider.test")));
        assert!(broken(
            |o| o["host"] = json!(format!("{}.provider.test", "a".repeat(64)))
        ));
        assert!(broken(
            |o| o["host"] = json!(format!("{}provider.test", "a.".repeat(121)))
        ));
        // The client.
        assert!(broken(|o| o["client"] = json!("public")));
        assert!(broken(|o| o["client_auth"] = json!("bearer")));
        assert!(broken(|o| o["client_auth"] = json!("basic")));
        assert!(broken(|o| o["client_auth"] = json!("body")));
        // The paths of the three addresses.
        assert!(broken(|o| o["authorize"] = json!("oauth/authorize")));
        assert!(broken(|o| o["authorize"] = json!("")));
        assert!(broken(|o| o["authorize"] = json!("/oauth//authorize")));
        assert!(broken(|o| o["authorize"] = json!("/oauth/authorize?x=1")));
        assert!(broken(|o| o["token"] = json!("/oauth/token#x")));
        assert!(broken(|o| o["token"] = json!("/oauth/t%6fken")));
        assert!(broken(|o| o["token"] = json!("/oauth/../token")));
        assert!(broken(|o| o["token"] = json!("/oauth/to ken")));
        assert!(broken(
            |o| o["token"] = json!("https://other.provider.test/token")
        ));
        assert!(broken(|o| o["revoke"] = json!("oauth/revoke")));
        assert!(broken(|o| o["revoke"] = json!(7)));
        // The token address and the revocation address are out of the reach of forward, in
        // every reading a server may make of a path: a path parameter, another case of the
        // letters and one `/` at the end.
        assert!(broken(|o| o["token"] = json!("/mcp")));
        assert!(broken(|o| o["revoke"] = json!("/mcp")));
        for path in [
            "/oauth/token;x",
            "/oauth/token/",
            "/OAuth/Token",
            "/oauth;v=1/token",
            "/oauth/revoke;",
            "/oauth/Revoke/",
        ] {
            let mut opening = opening();
            opening["paths"] = json!(["/mcp", path]);
            assert!(Opening::read(&opening_bytes(&opening)).is_err(), "{path}");
        }
        // A path next to them that no reading takes for one of them is a path.
        let mut near = opening();
        near["paths"] = json!(["/mcp", "/oauth/tokens", "/oauth/token/info"]);
        assert!(Opening::read(&opening_bytes(&near)).is_ok());
        // The paths a token goes to.
        assert!(broken(|o| o["paths"] = json!([])));
        assert!(broken(|o| o["paths"] = json!(["/mcp", "/mcp"])));
        assert!(broken(|o| o["paths"] = json!(["mcp"])));
        assert!(broken(|o| o["paths"] = json!(["/mcp?x=1"])));
        assert!(broken(|o| o["paths"] = json!(["/mcp", "/a//b"])));
        assert!(broken(|o| o["paths"] = json!("/mcp")));
        // A path a request cannot carry is no path of an opening.
        assert!(broken(|o| o["paths"] = json!(["/mcp", "/a b"])));
        assert!(broken(|o| o["paths"] = json!(["/mcp", "/a\nb"])));
        assert!(broken(|o| o["paths"] = json!(["/mcp", "/경로"])));
        assert!(broken(|o| o["paths"] = json!(["/mcp", "/a\\b"])));
        assert!(broken(|o| o["paths"] = json!(["/mcp", "/a/../b"])));
        assert!(broken(|o| o["paths"] = json!(["/mcp", "/a/./b"])));
        assert!(broken(|o| {
            o["paths"] = json!((0..17).map(|at| format!("/mcp/{at}")).collect::<Vec<_>>());
            o["resource"] = json!("");
        }));
        // The resource.
        assert!(broken(
            |o| o["resource"] = json!("https://other.provider.test/mcp")
        ));
        assert!(broken(
            |o| o["resource"] = json!("https://mcp.provider.test/other")
        ));
        assert!(broken(
            |o| o["resource"] = json!("http://mcp.provider.test/mcp")
        ));
        assert!(broken(
            |o| o["resource"] = json!("https://mcp.provider.test/mcp/")
        ));
        assert!(broken(|o| o["resource"] = json!(null)));
        // The bytes: a key that stands twice, a value that is no object, and the length.
        let twice = OPENING.replacen("\"host\":", "\"host\":\"a.provider.test\",\"host\":", 1);
        assert_ne!(twice, OPENING);
        assert!(Opening::read(twice.as_bytes()).is_err());
        assert!(Opening::read(format!("[{OPENING}]").as_bytes()).is_err());
        assert!(Opening::read(b"").is_err());
        let fits = format!(
            "{OPENING}{}",
            " ".repeat(limits::OPENING_BYTES - OPENING.len())
        );
        assert!(Opening::read(fits.as_bytes()).is_ok());
        assert!(Opening::read(format!("{fits} ").as_bytes()).is_err());
    }

    #[test]
    fn a_file_states_a_definition_in_full_or_by_the_name_of_its_opening() {
        use serde_json::json;
        let definitions = file_with(OPENING_NAME).unwrap();
        // The names are the names of both forms, and a hidden definition is no definition
        // before it is opened.
        assert_eq!(definitions.names(), vec![OPENING_NAME, "sample"]);
        assert!(definitions.get("sample").is_some());
        assert!(definitions.get(OPENING_NAME).is_none());
        assert!(definitions.states_hidden(OPENING_NAME));
        assert!(!definitions.states_hidden("sample"));
        assert!(is_hidden_name(OPENING_NAME) && !is_hidden_name("sample"));

        // The value of a hidden definition is the empty object and nothing else.
        let parse =
            |file: serde_json::Value| Definitions::parse(&serde_json::to_vec(&file).unwrap());
        assert!(parse(json!({OPENING_NAME: {}})).is_ok());
        assert!(parse(json!({OPENING_NAME: null})).is_err());
        assert!(parse(json!({OPENING_NAME: []})).is_err());
        assert!(parse(json!({OPENING_NAME: ""})).is_err());
        assert!(parse(json!({OPENING_NAME: {"client": "static"}})).is_err());
        assert!(parse(json!({OPENING_NAME: sample()})).is_err());
        // The name of a hidden definition is hidden_ and 64 hexadecimal characters in lower
        // case. No other name begins with hidden_, and no other name states a hidden
        // definition.
        for name in [
            "sample",
            "hidden_",
            "hidden_1586",
            &OPENING_NAME.to_uppercase(),
            &OPENING_NAME.replace("hidden_", "Hidden_"),
            &format!("{OPENING_NAME}0"),
        ] {
            assert!(parse(json!({name: {}})).is_err(), "{name}");
        }
        assert!(parse(json!({"hidden_sample": sample()})).is_err());
        assert!(parse(json!({"hiddensample": sample()})).is_ok());
    }

    #[test]
    fn a_file_opens_only_the_hidden_definition_it_states() {
        use serde_json::json;
        let definitions = file_with(OPENING_NAME).unwrap();
        let opened = definitions.open(OPENING.as_bytes()).unwrap();
        assert_eq!(opened.name(), OPENING_NAME);
        let (name, definition) = opened.into_definition();
        assert_eq!(name, OPENING_NAME);
        assert!(definition
            .check_address("https://mcp.provider.test/mcp")
            .is_ok());

        // The same values in another writing are another opening: the name is of the bytes.
        assert!(definitions.open(format!("{OPENING} ").as_bytes()).is_err());
        // Another path of the same host under the same salt, another host, another salt: each
        // is an opening of another name, and the file does not state that name.
        let mut widened = opening();
        widened["paths"] = json!(["/mcp", "/admin"]);
        let mut moved = opening();
        moved["host"] = json!("other.provider.test");
        moved["resource"] = json!("https://other.provider.test/mcp");
        let mut salted = opening();
        salted["salt"] = json!(crate::encoding::b64u(&[8u8; 32]));
        for other in [&widened, &moved, &salted] {
            let other = opening_bytes(other);
            assert_ne!(Opening::read(&other).unwrap().name(), OPENING_NAME);
            assert!(definitions.open(&other).is_err());
        }
        // A file that states the name of another opening does not open with this one.
        let moved = opening_bytes(&moved);
        let renamed = file_with(Opening::read(&moved).unwrap().name()).unwrap();
        assert!(renamed.open(OPENING.as_bytes()).is_err());
        assert!(renamed.open(&moved).is_ok());
        // An opening that breaks a rule opens nothing, whatever the file states.
        let mut broken = opening();
        broken["token"] = json!("/mcp");
        let broken = opening_bytes(&broken);
        let stated = file_with(&hidden_name(&broken)).unwrap();
        assert!(stated.open(&broken).is_err());
    }

    #[test]
    fn the_definition_of_an_opening_is_the_definition_a_file_states_in_full() {
        use serde_json::{json, Value};
        // The definitions of this repository that have the form of a hidden definition: the
        // opening of each, made of the host and the paths the file states, gives the
        // definition the file states.
        let file: Value = serde_json::from_slice(FIRST_RELEASE).unwrap();
        let mut compared = 0;
        for name in ["mercury"] {
            let Some(stated) = file.get(name) else {
                continue;
            };
            let host = stated["api"][0]["host"].as_str().unwrap();
            let origin = format!("https://{host}");
            let path = |address: &Value| {
                address
                    .as_str()
                    .unwrap()
                    .strip_prefix(&origin)
                    .unwrap()
                    .to_string()
            };
            let resource = stated["authorize"]["fixed"]
                .as_array()
                .unwrap()
                .first()
                .map_or(json!(""), |pair| pair[1].clone());
            let revoke = match &stated["revoke"] {
                Value::Null => Value::Null,
                revoke => json!(path(&revoke["url"])),
            };
            let opening = json!({
                "salt": crate::encoding::b64u(&[1u8; 32]),
                "host": host,
                "client": stated["client"],
                "client_auth": stated["token"]["client_auth"],
                "authorize": path(&stated["authorize"]["url"]),
                "token": path(&stated["token"]["url"]),
                "revoke": revoke,
                "resource": resource,
                "paths": stated["api"][0]["exact"],
            });
            let opened = Opening::read(&opening_bytes(&opening)).unwrap();
            assert_eq!(opened.stated_in_full(), stated, "{name}");
            compared += 1;
        }
        assert!(compared > 0);
    }
}
