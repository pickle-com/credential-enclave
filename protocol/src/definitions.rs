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
//! A value of the file can also be `null`. Such an entry is a hidden definition: its text is
//! not in the file, and its name is `hidden_` followed by the SHA-256 of its opening. An
//! opening is the text of one hidden definition with a random value, kept by the operator and
//! given to a node together with the file ([`Definitions::opened`]). Nobody can read a hidden
//! definition, so an opening cannot state what a reader checks in a public definition: it
//! holds the keys of [`Opening`] and no other, a label, one host, the paths of that host and
//! how a client states itself, and everything else of the definition is fixed by this module.
//! The name of a hidden definition says nothing to a reader, so the events of its calls state
//! its host and its label in place of the name ([`Hidden`]).

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::encoding::{b64u, b64u_decode, hex, read_strict_json};
use crate::record::MAIL_PROVIDER;
use crate::{is_valid_name, limits, ProtocolError};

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
    /// The token address and the revocation address as destinations. They are set when the
    /// definitions document was validated ([`Definitions`]): a definition that did not come
    /// from there has none, and no token request can be made for it.
    #[serde(skip)]
    token_destination: Option<Destination>,
    #[serde(skip)]
    revoke_destination: Option<Destination>,
    /// The host and the label of a hidden definition: set for a definition made of an
    /// opening ([`Definitions::opened`]) and for no other.
    #[serde(skip)]
    hidden: Option<Hidden>,
}

/// What a hidden definition states of itself in the events of its calls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hidden {
    /// The one host all the addresses of the definition are of.
    pub host: String,
    /// The label of the opening of the definition.
    pub label: String,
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

    /// The host and the label of a hidden definition. `None` for a definition whose text is
    /// in the definition file.
    pub fn hidden(&self) -> Option<&Hidden> {
        self.hidden.as_ref()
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

    /// The definition after it kept the rules of [`Definition::validate`], with the
    /// destinations of its token address and its revocation address.
    fn checked(mut self, name: &str) -> Result<Definition, String> {
        self.validate(name)?;
        self.token_destination = Some(Destination::of(endpoint(&self.token.url)?));
        self.revoke_destination = match &self.revoke {
            Some(revoke) => Some(Destination::of(endpoint(&revoke.url)?)),
            None => None,
        };
        Ok(self)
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

/// The front of the name of a hidden definition.
pub const HIDDEN_PREFIX: &str = "hidden_";

/// True when `name` has the form of the name of a hidden definition: `hidden_` followed by 64
/// lower-case hexadecimal characters.
pub fn is_hidden_name(name: &str) -> bool {
    name.strip_prefix(HIDDEN_PREFIX).is_some_and(|digest| {
        digest.len() == 64
            && digest
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// The name of the hidden definition an opening opens: `hidden_` and the SHA-256 of the bytes
/// of the opening. A name names one text: an opening that differs in one byte has another name.
pub fn hidden_name(opening: &[u8]) -> String {
    format!("{HIDDEN_PREFIX}{}", hex(&Sha256::digest(opening)))
}

/// True when `host` can be the host of a hidden definition: at most 80 bytes, two labels or
/// more, each label 1 to 63 characters of `a` to `z`, `0` to `9` and `-` that neither begins
/// nor ends with `-`, and a last label that begins with a letter.
///
/// The access record of a device shows this host on every row of a use of the definition,
/// and the host is what tells the reader which server the definition is of. So the form is
/// narrower than the one of the host of a public definition: a host that is long enough to be
/// cut on a display, or whose last label a reader could take for a number, is no host of a
/// hidden definition.
pub fn is_hidden_host(host: &str) -> bool {
    if host.len() > limits::HIDDEN_HOST_BYTES {
        return false;
    }
    let labels: Vec<&[u8]> = host.split('.').map(str::as_bytes).collect();
    labels.len() >= 2
        && labels.iter().all(|label| {
            (1..=limits::HOST_LABEL_BYTES).contains(&label.len())
                && label
                    .iter()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
                && label.first() != Some(&b'-')
                && label.last() != Some(&b'-')
        })
        && labels
            .last()
            .and_then(|label| label.first())
            .is_some_and(u8::is_ascii_lowercase)
}

/// True when `label` can be the label of a hidden definition: 1 to 64 characters of `a` to
/// `z`, `0` to `9` and `_`, the first of them a letter.
///
/// The label is the name the operator gave the server of the definition. The access record
/// of a device shows it beside the host, so its form is one a display shows whole and that
/// cannot be taken for a host: it holds no `.`.
pub fn is_hidden_label(label: &str) -> bool {
    (1..=limits::HIDDEN_LABEL_BYTES).contains(&label.len())
        && label
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        && label.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
}

/// True when `path` can be a path of an opening: it begins with `/`, is printable ASCII, and
/// holds neither `//`, `?`, `#`, `%` nor `\`. So `https://{host}{path}` is an address of the
/// host of the opening and of no other host, however an address is read.
fn is_opening_path(path: &str) -> bool {
    path.starts_with('/')
        && path.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
        && !path.contains("//")
        && !path.contains(['?', '#', '%', '\\'])
}

/// The paths of the host of a hidden definition a credential may be sent to.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpeningApi {
    pub exact: Vec<String>,
    pub prefixes: Vec<String>,
}

/// The opening of a hidden definition: everything a hidden definition can state.
///
/// | Key | Meaning |
/// | --- | --- |
/// | `salt` | the base64url of 32 random bytes. It keeps a reader from finding the text of a hidden definition by hashing guesses |
/// | `label` | the name the operator gave the server of the definition ([`is_hidden_label`]). The events of the calls under the definition state it beside the host |
/// | `host` | the host of the definition ([`is_hidden_host`]). Every address of the definition is an address of this host |
/// | `authorize`, `token` | the paths of the authorization address and of the token address |
/// | `revoke` | the path of the revocation address, or null |
/// | `client` | `static` or `dynamic`, as in a public definition |
/// | `client_auth` | how a client states itself at the token address and at the revocation address: `basic`, `body` or `none` |
/// | `resource` | a path, or null. With a path, an authorization address and a token request carry the parameter `resource` with `https://{host}{path}` |
/// | `api` | `{"exact", "prefixes"}`: the paths of the host a request with a token may go to |
///
/// An opening holds these keys, all of them, and no other. What a public definition states
/// besides them is fixed by [`Opening::definition`]: PKCE with `S256`, `scope` as the one
/// parameter a caller may set, a token request with a form body and no further header, the
/// token in `Authorization: Bearer`, and `scope`, `expires_in` and `token_type` as the only
/// values of a token response that leave the node. A reader checks these in a public
/// definition. Nobody reads a hidden one, so it cannot state them.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Opening {
    pub salt: String,
    pub label: String,
    pub host: String,
    pub authorize: String,
    pub token: String,
    pub revoke: Option<String>,
    pub client: ClientKind,
    pub client_auth: ClientAuth,
    pub resource: Option<String>,
    pub api: OpeningApi,
}

/// The keys of an opening.
const OPENING_KEYS: [&str; 10] = [
    "salt",
    "label",
    "host",
    "authorize",
    "token",
    "revoke",
    "client",
    "client_auth",
    "resource",
    "api",
];

impl Opening {
    /// Reads the bytes of an opening: at most 4,096 bytes of UTF-8, one JSON object that is
    /// read in one way and holds the keys of the table of [`Opening`], all of them and no
    /// other. The salt is the base64url of 32 bytes, the label keeps [`is_hidden_label`], and
    /// the host keeps [`is_hidden_host`].
    pub fn read(bytes: &[u8]) -> Result<Opening, String> {
        if bytes.len() > limits::OPENING_BYTES {
            return Err("an opening is longer than 4,096 bytes".to_string());
        }
        let value = read_strict_json(bytes)
            .filter(serde_json::Value::is_object)
            .ok_or("an opening is not one JSON object that is read in one way")?;
        let keys = value.as_object().map_or(0, serde_json::Map::len);
        if keys != OPENING_KEYS.len() || OPENING_KEYS.iter().any(|key| value.get(key).is_none()) {
            return Err("an opening does not hold exactly the keys of an opening".to_string());
        }
        let opening: Opening = serde_json::from_value(value).map_err(|error| error.to_string())?;
        let salt = b64u_decode(&opening.salt).map_err(|_| "the salt is not base64url")?;
        if salt.len() != 32 || b64u(&salt) != opening.salt {
            return Err("the salt is not the base64url of 32 bytes".to_string());
        }
        if !is_hidden_label(&opening.label) {
            return Err("the label is no label of a hidden definition".to_string());
        }
        if !is_hidden_host(&opening.host) {
            return Err("the host is no host of a hidden definition".to_string());
        }
        let paths = [&opening.authorize, &opening.token]
            .into_iter()
            .chain(&opening.revoke)
            .chain(&opening.resource)
            .chain(&opening.api.exact)
            .chain(&opening.api.prefixes);
        for path in paths {
            if !is_opening_path(path) {
                return Err(format!("{path}: no path of an opening"));
            }
        }
        Ok(opening)
    }

    /// The definition this opening states, before the rules of a definition are checked.
    fn definition(&self) -> Definition {
        let address = |path: &str| format!("https://{}{path}", self.host);
        let fixed: Vec<(String, String)> = self
            .resource
            .iter()
            .map(|path| ("resource".to_string(), address(path)))
            .collect();
        let field = |path: &str, kind: FieldType, max: Option<usize>| PublicField {
            path: path.to_string(),
            kind,
            max,
        };
        Definition {
            client: self.client,
            authorize: Authorize {
                url: address(&self.authorize),
                fixed: fixed.clone(),
                allowed: vec!["scope".to_string()],
                key_param: String::new(),
            },
            scope_param: "scope".to_string(),
            scope_delimiter: " ".to_string(),
            scopes: None,
            pkce: Pkce::S256,
            token: Token {
                url: address(&self.token),
                client_auth: self.client_auth,
                body: BodyFormat::Form,
                headers: Vec::new(),
                bearer: String::new(),
                fixed,
                ok_field: String::new(),
            },
            token_container: String::new(),
            revoke: self.revoke.as_ref().map(|path| Revoke {
                url: address(path),
                client_auth: self.client_auth,
                bearer: String::new(),
            }),
            inject: vec![Inject {
                host: String::new(),
                header: "Authorization".to_string(),
                prefix: "Bearer ".to_string(),
                basic_user: String::new(),
                paths: vec!["access_token".to_string()],
            }],
            public: vec![
                field("scope", FieldType::String, Some(PUBLIC_STRING_BYTES)),
                field("expires_in", FieldType::Integer, None),
                field("token_type", FieldType::String, Some(32)),
            ],
            id_token_claims: Vec::new(),
            api: vec![ApiRule {
                host: self.host.clone(),
                prefixes: self.api.prefixes.clone(),
                exact: self.api.exact.clone(),
                suffixes: Vec::new(),
                encoded_slash: false,
                denied: Vec::new(),
            }],
            token_destination: None,
            revoke_destination: None,
            hidden: Some(Hidden {
                host: self.host.clone(),
                label: self.label.clone(),
            }),
        }
    }
}

/// The name and the definition of the hidden definition the bytes of an opening state: what
/// a node makes of an opening. The opening keeps the rules of [`Opening::read`], and the
/// definition it states keeps every rule of a definition.
pub fn hidden_definition(opening: &[u8]) -> Result<(String, Definition), String> {
    let name = hidden_name(opening);
    let definition = Opening::read(opening)
        .map_err(|error| format!("{name}: {error}"))?
        .definition()
        .checked(&name)?;
    Ok((name, definition))
}

/// The provider definitions of one definition file. Only [`Definitions::parse`] and
/// [`Definitions::opened`] create a value, so every definition of it kept the rules.
#[derive(Clone, Debug)]
pub struct Definitions {
    /// The definitions a call can be handled by: those whose text is in the file, and the
    /// hidden ones an opening was given for.
    providers: BTreeMap<String, Definition>,
    /// The names of the hidden definitions of the file, opened or not.
    hidden: BTreeSet<String>,
}

impl Definitions {
    /// Reads definition bytes and checks that they keep every rule. The error says which rule
    /// a file breaks, and a file that breaks one is not used at all.
    ///
    /// - The bytes are at most 262,144 bytes of UTF-8 and one JSON object, with at most 32
    ///   arrays and objects inside one another and no object that names a key twice. The name
    ///   of a provider keeps the rule of the names and is not `naver_mail`.
    /// - A value is a definition or `null`. An entry whose value is `null` is a hidden
    ///   definition, and its name has the form of [`is_hidden_name`]. No other entry has a
    ///   name of that form.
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
        let entries = match read_strict_json(bytes) {
            Some(serde_json::Value::Object(entries)) => entries,
            _ => {
                return Err(
                    "the definitions are not one JSON object that is read in one way".to_string(),
                )
            }
        };
        let mut providers = BTreeMap::new();
        let mut hidden = BTreeSet::new();
        for (name, entry) in entries {
            if entry.is_null() {
                if !is_hidden_name(&name) {
                    return Err(format!(
                        "{name}: a hidden definition whose name is not hidden_ and a SHA-256"
                    ));
                }
                hidden.insert(name);
                continue;
            }
            if is_hidden_name(&name) {
                return Err(format!(
                    "{name}: a definition with the name of a hidden definition"
                ));
            }
            let definition: Definition =
                serde_json::from_value(entry).map_err(|error| format!("{name}: {error}"))?;
            providers.insert(name.clone(), definition.checked(&name)?);
        }
        Ok(Definitions { providers, hidden })
    }

    /// The definitions with the hidden definitions the openings open. An opening is used
    /// only when `hidden_` and the SHA-256 of its bytes is the name of a hidden definition of
    /// this file: so the public ledger, which records the file, binds the whole text of a
    /// hidden definition. The definition an opening states keeps every rule of a definition.
    /// One opening that is not taken refuses all of them, as one rule a file breaks refuses
    /// the file.
    ///
    /// The openings together are at most 262,144 bytes.
    pub fn opened(&self, openings: &[Vec<u8>]) -> Result<Definitions, String> {
        let total: usize = openings.iter().map(Vec::len).sum();
        if total > limits::DEFINITIONS_BYTES {
            return Err("the openings are longer than 262,144 bytes".to_string());
        }
        let mut providers = self.providers.clone();
        for bytes in openings {
            let (name, definition) = hidden_definition(bytes)?;
            if !self.hidden.contains(&name) {
                return Err(format!(
                    "{name}: an opening of no hidden definition of the file"
                ));
            }
            providers.insert(name, definition);
        }
        Ok(Definitions {
            providers,
            hidden: self.hidden.clone(),
        })
    }

    /// The definition of a provider: one whose text is in the file, or a hidden one that was
    /// opened.
    pub fn get(&self, provider: &str) -> Option<&Definition> {
        self.providers.get(provider)
    }

    /// True when `provider` is the name of a hidden definition of the file, opened or not.
    pub fn is_hidden(&self, provider: &str) -> bool {
        self.hidden.contains(provider)
    }

    /// The names of the providers a call can be handled by, in byte order.
    pub fn names(&self) -> Vec<&str> {
        self.providers.keys().map(String::as_str).collect()
    }

    /// The names of the hidden definitions of the file, opened or not, in byte order.
    pub fn hidden_names(&self) -> Vec<&str> {
        self.hidden.iter().map(String::as_str).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRST_RELEASE: &[u8] = include_bytes!("../../definitions/definitions.json");

    #[test]
    fn the_definitions_of_the_first_release_keep_the_rules() {
        let definitions = Definitions::parse(FIRST_RELEASE).unwrap();
        assert_eq!(
            definitions.names(),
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
        // The hidden definitions of the file: no call is handled by one before its opening
        // was given.
        assert_eq!(definitions.hidden_names().len(), 5);
        for name in definitions.hidden_names() {
            assert!(is_hidden_name(name));
            assert!(definitions.get(name).is_none());
        }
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

    /// One opening that keeps the rules, as the bytes of a JSON value a test changes.
    fn opening(change: impl Fn(&mut serde_json::Value)) -> Vec<u8> {
        let mut value = serde_json::json!({
            "salt": b64u(&[7u8; 32]),
            "label": "provider_test",
            "host": "mcp.provider.test",
            "authorize": "/oauth/authorize",
            "token": "/oauth/token",
            "revoke": "/oauth/revoke",
            "client": "dynamic",
            "client_auth": "none",
            "resource": "/mcp",
            "api": {"exact": ["/mcp"], "prefixes": []},
        });
        change(&mut value);
        serde_json::to_vec(&value).unwrap()
    }

    /// A definition file whose one entry is the hidden definition `opening` opens.
    fn hidden_file(opening: &[u8]) -> Definitions {
        let file = serde_json::json!({ hidden_name(opening): null });
        Definitions::parse(&serde_json::to_vec(&file).unwrap()).unwrap()
    }

    #[test]
    fn a_hidden_definition_is_the_text_its_name_is_the_hash_of() {
        let bytes = opening(|_| {});
        let name = hidden_name(&bytes);
        let file = hidden_file(&bytes);
        assert!(file.is_hidden(&name));
        assert!(file.get(&name).is_none());
        assert!(file.names().is_empty());

        let opened = file.opened(std::slice::from_ref(&bytes)).unwrap();
        assert_eq!(opened.names(), vec![name.as_str()]);
        let definition = opened.get(&name).unwrap();
        assert_eq!(
            definition.hidden(),
            Some(&Hidden {
                host: "mcp.provider.test".to_string(),
                label: "provider_test".to_string(),
            })
        );
        assert_eq!(definition.pkce, Pkce::S256);
        assert_eq!(
            definition.authorize.url,
            "https://mcp.provider.test/oauth/authorize"
        );
        let resource = vec![(
            "resource".to_string(),
            "https://mcp.provider.test/mcp".to_string(),
        )];
        assert_eq!(definition.authorize.fixed, resource);
        assert_eq!(definition.token.fixed, resource);
        assert_eq!(definition.authorize.allowed, vec!["scope"]);
        assert!(definition.authorize.key_param.is_empty());
        assert!(definition.token.headers.is_empty());
        assert_eq!(
            definition.token_destination().unwrap().host(),
            "mcp.provider.test"
        );
        assert_eq!(
            definition.revoke_destination().unwrap().host(),
            "mcp.provider.test"
        );
        assert!(definition.allows("mcp.provider.test", "/mcp"));
        assert!(!definition.allows("mcp.provider.test", "/oauth/token"));
        let public: Vec<&str> = definition
            .public
            .iter()
            .map(|field| field.path.as_str())
            .collect();
        assert_eq!(public, vec!["scope", "expires_in", "token_type"]);

        // An opening that differs in one byte has another name: the file does not take it,
        // and one opening that is not taken refuses all of them.
        let other = opening(|value| value["token"] = "/oauth/other".into());
        assert!(file.opened(std::slice::from_ref(&other)).is_err());
        assert!(file.opened(&[bytes.clone(), other]).is_err());
        // An opening with another label is another definition.
        let relabelled = opening(|value| value["label"] = "provider".into());
        assert_ne!(hidden_name(&relabelled), name);
        assert!(file.opened(std::slice::from_ref(&relabelled)).is_err());
        // A definition whose text is in a file is no hidden definition.
        let public = parse(&sample()).unwrap();
        assert_eq!(public.get("sample").unwrap().hidden(), None);
    }

    #[test]
    fn a_hidden_entry_and_a_definition_are_told_apart_by_the_name_and_the_value() {
        let name = hidden_name(&opening(|_| {}));
        let file =
            |value: serde_json::Value| Definitions::parse(&serde_json::to_vec(&value).unwrap());
        use serde_json::json;
        assert!(file(json!({ name.clone(): null, "sample": sample() })).is_ok());
        // A definition under the name of a hidden definition, and null under another name.
        assert!(file(json!({ name.clone(): sample() })).is_err());
        assert!(file(json!({ "sample": null })).is_err());
        assert!(file(json!({ "hidden_abc": null })).is_err());
        assert!(file(json!({ name.to_uppercase(): null })).is_err());
        // A value that is neither a definition nor null.
        assert!(file(json!({ name.clone(): {} })).is_err());
        assert!(file(json!({ name: true })).is_err());
    }

    #[test]
    fn an_opening_states_its_keys_and_nothing_else() {
        let taken = |bytes: &[u8]| hidden_file(bytes).opened(&[bytes.to_vec()]).is_ok();
        assert!(taken(&opening(|_| {})));
        assert!(taken(&opening(
            |value| value["revoke"] = serde_json::Value::Null
        )));
        assert!(taken(&opening(
            |value| value["resource"] = serde_json::Value::Null
        )));
        assert!(taken(&opening(|value| {
            value["client"] = "static".into();
            value["client_auth"] = "basic".into();
        })));
        assert!(taken(&opening(|value| {
            value["api"] = serde_json::json!({"exact": [], "prefixes": ["/v1"]})
        })));
        use serde_json::json;
        let refused: [fn(&mut serde_json::Value); 19] = [
            // A key an opening does not have: what a public definition states besides the
            // keys of an opening is not stated by a hidden one.
            |value| value["pkce"] = json!("none"),
            |value| value["fixed"] = json!([["code_challenge", "known"]]),
            |value| value["headers"] = json!([["Host", "other.test"]]),
            |value| value["public"] = json!([{"path": "secret", "type": "string", "max": 64}]),
            // A key that is missing.
            |value| {
                value.as_object_mut().unwrap().remove("revoke");
            },
            |value| {
                value.as_object_mut().unwrap().remove("resource");
            },
            |value| {
                value.as_object_mut().unwrap().remove("label");
            },
            // The salt, the label and the host.
            |value| value["salt"] = json!("short"),
            |value| value["label"] = json!("Provider"),
            |value| value["host"] = json!("localhost"),
            |value| value["host"] = json!("Mcp.provider.test"),
            // An address of another host cannot be written: a path is a path of the host.
            |value| value["token"] = json!("//other.test/token"),
            |value| value["authorize"] = json!("oauth/authorize"),
            |value| value["resource"] = json!("/mcp?x=1"),
            |value| value["revoke"] = json!("/oauth\\revoke"),
            |value| value["token"] = json!("@other.test/token"),
            // A client without a secret states its id only.
            |value| value["client_auth"] = json!("basic"),
            // The token address is not reachable by a request with a token.
            |value| value["api"] = json!({"exact": ["/oauth/token"], "prefixes": []}),
            |value| value["api"] = json!({"exact": [], "prefixes": []}),
        ];
        for change in refused {
            let bytes = opening(change);
            assert!(!taken(&bytes), "{}", String::from_utf8_lossy(&bytes));
        }
        // More than 4,096 bytes.
        let long = opening(|value| {
            value["api"] = json!({"exact": ["/".to_string() + &"a".repeat(4096)], "prefixes": []})
        });
        assert!(!taken(&long));
    }

    #[test]
    fn the_label_of_a_hidden_definition_is_a_name_that_is_no_host() {
        for label in ["a", "provider", "provider_test", "p2", &"a".repeat(64)] {
            assert!(is_hidden_label(label), "{label}");
        }
        for label in [
            "",
            "Provider",
            "2provider",
            "_provider",
            "provider.test",
            "provider-test",
            "provider test",
            "provider\n",
            &"a".repeat(65),
        ] {
            assert!(!is_hidden_label(label), "{label}");
        }
    }

    #[test]
    fn the_host_of_a_hidden_definition_is_one_a_display_shows_whole() {
        for host in [
            "mcp.provider.test",
            "a.co",
            "dev-api.provider-name.example.co.kr",
            "xn--9t4b11yi5a.kr",
        ] {
            assert!(is_hidden_host(host), "{host}");
        }
        let long = format!("{}.test", "a".repeat(76));
        assert_eq!(long.len(), 81);
        for host in [
            "",
            "localhost",
            "provider.123",
            "provider.0x7f",
            ".provider.test",
            "provider.test.",
            "provider..test",
            "-a.provider.test",
            "a-.provider.test",
            "Provider.test",
            "provider.test:443",
            "provider.test/path",
            "1.2.3.4",
            long.as_str(),
        ] {
            assert!(!is_hidden_host(host), "{host}");
        }
        assert!(is_hidden_host(&format!("{}.test", "a".repeat(63))));
        assert!(!is_hidden_host(&format!("{}.test", "a".repeat(64))));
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
}
