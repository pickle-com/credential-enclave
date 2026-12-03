//! The env and the role of a node, the log store of an env, and the binding: the value a node
//! puts into its attestation document.
//!
//! ```text
//! binding = UTF-8(JSON {"v":4,"sign":b64u(node signing public key),"seal":b64u(node sealing public key),
//!                       "env":"prod","role":"call",
//!                       "log":{"name":"...","region":"...","account":"...","buckets":n},"format":4,
//!                       "seal_hybrid_hash":b64u(SHA-256(node hybrid sealing public key))})
//! ```
//!
//! `env`, `role` and `log` are the values a node received at boot, and `format` is the format
//! number of the credential log in the source of the node program. A node does not change its
//! binding after boot, so the binding a verifier read holds for as long as the node runs.
//!
//! `seal_hybrid_hash` is the last key, and the binding of a node that has no hybrid sealing
//! key does not hold it: the binding of such a node ends with `"format":4}`. The hybrid sealing
//! public key is 1,216 bytes and a binding is at most 512, so the binding states the SHA-256 of
//! the key and the key itself travels beside the attestation document
//! ([`crate::verification`]).

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::encoding::{b64u, b64u_decode_array, hex, to_json};
use crate::keys::NodeKeys;
use crate::{limits, purpose, FORMAT, VERSION};

/// An env: one environment the operator runs apart from the others.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Env {
    Prod,
    Dev,
    Alpha,
    /// The env of a development backend: the local stack of a work machine and a yolo
    /// instance. A node of this env is a development node, which no attestation verifies.
    Local,
}

impl Env {
    /// Every env.
    pub const ALL: [Env; 4] = [Env::Prod, Env::Dev, Env::Alpha, Env::Local];

    /// The value the protocol writes: `prod`, `dev`, `alpha` or `local`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Env::Prod => "prod",
            Env::Dev => "dev",
            Env::Alpha => "alpha",
            Env::Local => "local",
        }
    }

    /// Reads an env value. Any other string is `None`.
    pub fn parse(text: &str) -> Option<Env> {
        Env::ALL.into_iter().find(|env| env.as_str() == text)
    }
}

/// The role of a node: a value it receives at boot and puts into its binding. A node of any
/// role runs the same node program.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    /// The call role: the node takes user keys, handles the commands of devices and the calls
    /// that use credentials.
    Call,
    /// The reserve role: the node takes user keys, handles the commands of devices and their
    /// requests to list records, and takes no call that uses a credential.
    Reserve,
}

impl Role {
    /// Every role. A node of either role takes user keys and delegations.
    pub const ALL: [Role; 2] = [Role::Call, Role::Reserve];

    /// The value the protocol writes: `call` or `reserve`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Role::Call => "call",
            Role::Reserve => "reserve",
        }
    }

    /// Reads a role value. Any other string is `None`.
    pub fn parse(text: &str) -> Option<Role> {
        Role::ALL.into_iter().find(|role| role.as_str() == text)
    }
}

/// The log store of an env: where the records of the credential log of that env are.
///
/// ```json
/// {"name":"<the value the bucket names are made of>","region":"us-west-2","account":"<12 digits>","buckets":1024}
/// ```
///
/// | Key | Form |
/// | --- | --- |
/// | `name` | 3 to 58 characters: lower-case letters, digits and `-`, and neither the first nor the last character is `-` |
/// | `region` | the form of an AWS region name: three parts or more joined by `-`. The first part is two lower-case letters, the last part one or two digits, every part between them lower-case letters |
/// | `account` | 12 decimal digits |
/// | `buckets` | an integer from 1 to 10,000 |
///
/// A value of another form is no log store. Two log stores are the same when their four values
/// are the same. Only [`LogStore::new`] creates one, so a value of this type has this form.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LogStore {
    name: String,
    region: String,
    account: String,
    buckets: u32,
}

/// Most buckets of a log store.
const BUCKETS_MAX: u64 = 10_000;

/// Most characters of the name of a log store whose hashed bucket names Amazon S3 takes: the
/// name of a hashed bucket is that name and 14 characters, and Amazon S3 allows 63.
pub const HASHED_NAME_CHARS: usize = 49;

impl LogStore {
    /// The log store of the four values. `None` when one of them does not have its form.
    pub fn new(name: &str, region: &str, account: &str, buckets: u64) -> Option<LogStore> {
        let named = (3..=58).contains(&name.len())
            && name
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            && !name.starts_with('-')
            && !name.ends_with('-');
        let parts: Vec<&str> = region.split('-').collect();
        let letters =
            |part: &&str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_lowercase());
        let in_a_region = match parts.as_slice() {
            [first, between @ .., last] => {
                first.len() == 2
                    && letters(first)
                    && !between.is_empty()
                    && between.iter().all(letters)
                    && (1..=2).contains(&last.len())
                    && last.bytes().all(|byte| byte.is_ascii_digit())
            }
            _ => false,
        };
        let owned = account.len() == 12 && account.bytes().all(|byte| byte.is_ascii_digit());
        let counted = (1..=BUCKETS_MAX).contains(&buckets);
        (named && in_a_region && owned && counted).then(|| LogStore {
            name: name.to_string(),
            region: region.to_string(),
            account: account.to_string(),
            buckets: buckets as u32,
        })
    }

    /// Reads a log store from parsed JSON: an object with the strings `name`, `region` and
    /// `account` and the integer `buckets`, each of its form. Keys the protocol does not
    /// define are ignored.
    pub fn from_value(value: &Value) -> Option<LogStore> {
        LogStore::new(
            value.get("name")?.as_str()?,
            value.get("region")?.as_str()?,
            value.get("account")?.as_str()?,
            value.get("buckets")?.as_u64()?,
        )
    }

    /// The log store as JSON: the four keys in the order the format writes them.
    pub fn to_value(&self) -> Value {
        serde_json::json!({
            "name": self.name,
            "region": self.region,
            "account": self.account,
            "buckets": self.buckets,
        })
    }

    /// The value the bucket names are made of.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The AWS region of the buckets.
    pub fn region(&self) -> &str {
        &self.region
    }

    /// The AWS account that owns the buckets. A node sends every request to the log store
    /// with the condition that the bucket is owned by this account.
    pub fn account(&self) -> &str {
        &self.account
    }

    /// The number of buckets.
    pub fn buckets(&self) -> u32 {
        self.buckets
    }

    /// The host of the log store: `s3.{region}.amazonaws.com`. The bucket is the first part of
    /// the path of a request.
    pub fn host(&self) -> String {
        format!("s3.{}.amazonaws.com", self.region)
    }

    /// The name of the numbered bucket `index`: the name, `-` and the index in four decimal
    /// digits. `None` for an index that is not below the number of buckets.
    ///
    /// The name is at most 58 characters, so the name of a numbered bucket is at most the 63
    /// characters Amazon S3 allows.
    pub fn numbered_bucket(&self, index: u32) -> Option<String> {
        (index < self.buckets).then(|| format!("{}-{index:04}", self.name))
    }

    /// The name of the hashed bucket `index`: eight characters of a hash, `-` and the name of
    /// the numbered bucket of that index. `None` for an index that is not below the number of
    /// buckets.
    ///
    /// ```text
    /// h8            = the first 8 characters of hex(SHA-256(UTF-8("pickle.secure.v4.log-bucket-name\n" + numbered bucket)))
    /// hashed bucket = h8 + "-" + numbered bucket
    /// ```
    ///
    /// Amazon S3 limits the requests of buckets whose names lie next to each other in the
    /// order of names together: the numbered buckets of one log store differ in their last
    /// characters only and share one such limit. The hash stands in front of the name, so
    /// the hashed buckets of one log store lie apart from each other in that order, and each
    /// takes its requests by itself.
    ///
    /// The name of a hashed bucket is 14 characters longer than the name of the log store:
    /// Amazon S3 takes it for a name of at most [`HASHED_NAME_CHARS`] characters.
    pub fn hashed_bucket(&self, index: u32) -> Option<String> {
        self.numbered_bucket(index)
            .map(|numbered| hashed(&numbered))
    }

    /// The number of the buckets that hold the records of a key: the first 4 bytes of
    /// `SHA-256(UTF-8("pickle.secure.v4.log-bucket\n" + key_id))` as a big-endian unsigned
    /// integer, modulo the number of buckets. The id of the account is not part of it. The
    /// numbered bucket and the hashed bucket of a key have this one number.
    pub fn bucket_index(&self, key_id: &str) -> u32 {
        let mut hashed = Sha256::new();
        hashed.update(purpose::LOG_BUCKET.as_bytes());
        hashed.update(key_id.as_bytes());
        let digest = hashed.finalize();
        let mut first = [0u8; 4];
        for (byte, digest_byte) in first.iter_mut().zip(digest.iter()) {
            *byte = *digest_byte;
        }
        u32::from_be_bytes(first) % self.buckets
    }

    /// The numbered bucket of a key.
    pub fn numbered_bucket_of(&self, key_id: &str) -> String {
        format!("{}-{:04}", self.name, self.bucket_index(key_id))
    }

    /// The hashed bucket of a key.
    pub fn hashed_bucket_of(&self, key_id: &str) -> String {
        hashed(&self.numbered_bucket_of(key_id))
    }
}

/// The name of the hashed bucket of the numbered bucket `numbered`.
fn hashed(numbered: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(purpose::LOG_BUCKET_NAME.as_bytes());
    digest.update(numbered.as_bytes());
    let digest = digest.finalize();
    let front = hex(digest.get(..4).unwrap_or_default());
    format!("{front}-{numbered}")
}

/// What a binding states: the public keys of a node, its env, its role, its log store and the
/// format number of the records it writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    /// The node signing public key (Ed25519). Its base64url form is the node identifier.
    pub sign: [u8; 32],
    /// The node sealing public key (X25519).
    pub seal: [u8; 32],
    pub env: Env,
    pub role: Role,
    pub log: LogStore,
    /// The format number of the credential log the node writes.
    pub format: u64,
    /// The SHA-256 of the node hybrid sealing public key (X-Wing, 1,216 bytes). `None` for a
    /// node that has no such key: a seal to that node is a classical seal.
    pub seal_hybrid_hash: Option<[u8; 32]>,
}

impl Binding {
    /// The binding of a node with the keys `keys` that received `env`, `role` and `log` at
    /// boot. Its format number is the one of this source, and it states the hybrid sealing
    /// key of `keys`.
    pub fn of(keys: &NodeKeys, env: Env, role: Role, log: &LogStore) -> Binding {
        Binding {
            sign: keys.sign_public(),
            seal: keys.seal_public(),
            env,
            role,
            log: log.clone(),
            format: FORMAT,
            seal_hybrid_hash: Some(Sha256::digest(keys.seal_hybrid_public()).into()),
        }
    }

    /// The node identifier: `b64u(node signing public key)`.
    pub fn node(&self) -> String {
        b64u(&self.sign)
    }

    /// The bytes of the binding: the JSON object with its seven keys in the order the format
    /// writes them and, behind them, `seal_hybrid_hash` when the binding states one. They are
    /// at most 512 bytes long for a log store whose `region` is at most 163 characters: 284
    /// bytes and the characters of the region, and 65 bytes more with `seal_hybrid_hash`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut binding = serde_json::json!({
            "v": VERSION,
            "sign": b64u(&self.sign),
            "seal": b64u(&self.seal),
            "env": self.env.as_str(),
            "role": self.role.as_str(),
            "log": self.log.to_value(),
            "format": self.format,
        });
        if let (Some(hash), Some(object)) = (&self.seal_hybrid_hash, binding.as_object_mut()) {
            object.insert("seal_hybrid_hash".to_string(), Value::from(b64u(hash)));
        }
        to_json(&binding)
    }

    /// Reads a binding: at most 512 bytes of a JSON object in which `v` is 4, `sign` and
    /// `seal` are the base64url of 32 bytes, `env` is an env value, `role` a role value, `log`
    /// a log store, `format` an integer and `seal_hybrid_hash`, when the object holds that
    /// key, the base64url of 32 bytes. Every other value is `None`. Keys the protocol does not
    /// define are ignored, so a later node release can add a key and an earlier reader still
    /// reads the binding.
    pub fn from_bytes(binding: &[u8]) -> Option<Binding> {
        if binding.len() > limits::BINDING_BYTES {
            return None;
        }
        let value: Value = serde_json::from_slice(binding).ok()?;
        if !value.is_object() || value.get("v")?.as_u64()? != VERSION {
            return None;
        }
        let format = value.get("format")?.as_u64()?;
        if format > limits::INTEGER_MAX {
            return None;
        }
        let seal_hybrid_hash = match value.get("seal_hybrid_hash") {
            None => None,
            Some(hash) => Some(b64u_decode_array::<32>(hash.as_str()?).ok()?),
        };
        Some(Binding {
            sign: b64u_decode_array::<32>(value.get("sign")?.as_str()?).ok()?,
            seal: b64u_decode_array::<32>(value.get("seal")?.as_str()?).ok()?,
            env: Env::parse(value.get("env")?.as_str()?)?,
            role: Role::parse(value.get("role")?.as_str()?)?,
            log: LogStore::from_value(value.get("log")?)?,
            format,
            seal_hybrid_hash,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn log() -> LogStore {
        LogStore::new(
            "character-credential-log-prod",
            "us-west-2",
            "553424001018",
            1024,
        )
        .unwrap()
    }

    #[test]
    fn a_log_store_has_its_form_or_is_none() {
        assert!(LogStore::new("abc", "us-west-2", "000000000000", 1).is_some());
        assert!(
            LogStore::new(&"a".repeat(58), "ap-southeast-11", "000000000000", 10_000).is_some()
        );
        assert!(LogStore::new("us-gov", "us-gov-west-1", "000000000000", 32).is_some());
        for (name, region, account, buckets) in [
            ("ab", "us-west-2", "000000000000", 1),
            (&"a".repeat(59) as &str, "us-west-2", "000000000000", 1),
            ("-abc", "us-west-2", "000000000000", 1),
            ("abc-", "us-west-2", "000000000000", 1),
            ("Abc", "us-west-2", "000000000000", 1),
            ("a.bc", "us-west-2", "000000000000", 1),
            ("abc", "us-west", "000000000000", 1),
            ("abc", "usa-west-2", "000000000000", 1),
            ("abc", "us-west-222", "000000000000", 1),
            ("abc", "us--2", "000000000000", 1),
            ("abc", "us-West-2", "000000000000", 1),
            ("abc", "us-west-2", "00000000000", 1),
            ("abc", "us-west-2", "00000000000a", 1),
            ("abc", "us-west-2", "000000000000", 0),
            ("abc", "us-west-2", "000000000000", 10_001),
        ] {
            assert!(
                LogStore::new(name, region, account, buckets).is_none(),
                "{name} {region} {account} {buckets}"
            );
        }
        let value = serde_json::json!({
            "name": "character-credential-log-prod", "region": "us-west-2",
            "account": "553424001018", "buckets": 1024, "later": true,
        });
        assert_eq!(LogStore::from_value(&value), Some(log()));
        assert_eq!(
            String::from_utf8(to_json(&log().to_value())).unwrap(),
            r#"{"name":"character-credential-log-prod","region":"us-west-2","account":"553424001018","buckets":1024}"#
        );
        let mut text = value.clone();
        text["buckets"] = serde_json::json!("1024");
        assert_eq!(LogStore::from_value(&text), None);
    }

    #[test]
    fn the_buckets_of_a_key_are_computed_from_its_key_id() {
        // The value of the reference computation of the design for this key_id.
        assert_eq!(log().bucket_index("7d611cd02ac17c7e"), 1);
        assert_eq!(
            log().numbered_bucket_of("7d611cd02ac17c7e"),
            "character-credential-log-prod-0001"
        );
        assert_eq!(
            log().numbered_bucket(1023).as_deref(),
            Some("character-credential-log-prod-1023")
        );
        assert_eq!(log().numbered_bucket(1024), None);
        assert_eq!(log().host(), "s3.us-west-2.amazonaws.com");
        let longest = LogStore::new(&"a".repeat(58), "us-west-2", "000000000000", 10_000).unwrap();
        assert_eq!(longest.numbered_bucket(9_999).unwrap().len(), 63);
    }

    #[test]
    fn the_name_of_a_hashed_bucket_begins_with_a_hash_of_the_numbered_name() {
        // SHA-256("pickle.secure.v4.log-bucket-name\n" + the numbered name), computed apart
        // from this source.
        assert_eq!(
            log().hashed_bucket_of("7d611cd02ac17c7e"),
            "bb2f4bf7-character-credential-log-prod-0001"
        );
        assert_eq!(
            log().hashed_bucket(1023).as_deref(),
            Some("b15c3fa9-character-credential-log-prod-1023")
        );
        assert_eq!(log().hashed_bucket(1024), None);
        // The hashed buckets of one log store do not begin alike: their names lie apart in
        // the order of names.
        let fronts: std::collections::BTreeSet<String> = (0..1024)
            .filter_map(|index| log().hashed_bucket(index))
            .filter_map(|name| name.get(..2).map(str::to_string))
            .collect();
        assert!(fronts.len() > 200, "{}", fronts.len());
        // The longest name whose hashed buckets Amazon S3 takes.
        let longest = LogStore::new(
            &"a".repeat(HASHED_NAME_CHARS),
            "us-west-2",
            "000000000000",
            10_000,
        )
        .unwrap();
        let name = longest.hashed_bucket(9_999).unwrap();
        assert_eq!(name.len(), 63);
        assert!(name.starts_with("c5827936-"));
    }

    #[test]
    fn a_binding_reads_back_and_passes_over_keys_it_does_not_know() {
        let keys = NodeKeys::from_random(&[0x11; 32], &[0x22; 32], &[0x23; 32]);
        // The binding of a node without a hybrid sealing key: the bytes a node of a release
        // before that key wrote.
        let binding = Binding {
            seal_hybrid_hash: None,
            ..Binding::of(&keys, Env::Prod, Role::Call, &log())
        };
        let bytes = binding.to_bytes();
        assert_eq!(
            String::from_utf8(bytes.clone()).unwrap(),
            format!(
                concat!(
                    r#"{{"v":4,"sign":"{}","seal":"{}","env":"prod","role":"call","#,
                    r#""log":{{"name":"character-credential-log-prod","region":"us-west-2","#,
                    r#""account":"553424001018","buckets":1024}},"format":4}}"#
                ),
                b64u(&keys.sign_public()),
                b64u(&keys.seal_public())
            )
        );
        assert!(bytes.len() <= limits::BINDING_BYTES);
        assert_eq!(Binding::from_bytes(&bytes), Some(binding.clone()));
        assert_eq!(binding.node(), keys.node());

        let mut value: Value = serde_json::from_slice(&bytes).unwrap();
        value["later"] = serde_json::json!({"a": 1});
        assert_eq!(Binding::from_bytes(&to_json(&value)), Some(binding));

        let changed = |change: fn(&mut Value)| {
            let mut value: Value = serde_json::from_slice(&bytes).unwrap();
            change(&mut value);
            Binding::from_bytes(&to_json(&value))
        };
        assert_eq!(changed(|value| value["v"] = serde_json::json!(3)), None);
        assert_eq!(
            changed(|value| value["env"] = serde_json::json!("test")),
            None
        );
        assert_eq!(
            changed(|value| value["role"] = serde_json::json!("forward")),
            None
        );
        assert_eq!(
            changed(|value| value["sign"] = serde_json::json!("AQ")),
            None
        );
        assert_eq!(
            changed(|value| value["format"] = serde_json::json!("4")),
            None
        );
        assert_eq!(
            changed(|value| value["log"]["account"] = serde_json::json!("1")),
            None
        );
        assert_eq!(
            changed(|value| {
                value.as_object_mut().unwrap().remove("log");
            }),
            None
        );
        assert!(changed(|value| value["format"] = serde_json::json!(5)).is_some());
        let long = format!(
            "{}{}",
            String::from_utf8(bytes.clone()).unwrap(),
            " ".repeat(512)
        );
        assert_eq!(Binding::from_bytes(long.as_bytes()), None);
    }

    #[test]
    fn a_binding_states_the_hash_of_the_hybrid_sealing_key_behind_its_other_keys() {
        let keys = NodeKeys::from_random(&[0x11; 32], &[0x22; 32], &[0x23; 32]);
        let binding = Binding::of(&keys, Env::Prod, Role::Call, &log());
        let hash: [u8; 32] = Sha256::digest(keys.seal_hybrid_public()).into();
        assert_eq!(binding.seal_hybrid_hash, Some(hash));
        let bytes = binding.to_bytes();
        let classical = Binding {
            seal_hybrid_hash: None,
            ..binding.clone()
        }
        .to_bytes();
        // The bytes of the binding without the key, with the key behind them.
        assert_eq!(
            String::from_utf8(bytes.clone()).unwrap(),
            format!(
                r#"{},"seal_hybrid_hash":"{}"}}"#,
                String::from_utf8(classical.clone())
                    .unwrap()
                    .strip_suffix('}')
                    .unwrap(),
                b64u(&hash)
            )
        );
        assert_eq!(bytes.len(), classical.len() + 65);
        assert_eq!(Binding::from_bytes(&bytes), Some(binding));

        // The longest binding a node of this source writes for a region name of 15 characters.
        let longest =
            LogStore::new(&"a".repeat(58), "ap-southeast-11", "000000000000", 10_000).unwrap();
        let reserve = Binding::of(&keys, Env::Alpha, Role::Reserve, &longest).to_bytes();
        assert_eq!(reserve.len(), 284 + 15 + 65);
        assert!(reserve.len() <= limits::BINDING_BYTES);

        // A key that is there has its form: the binding with another value is no binding.
        let changed = |hash: Value| {
            let mut value: Value = serde_json::from_slice(&bytes).unwrap();
            value["seal_hybrid_hash"] = hash;
            Binding::from_bytes(&to_json(&value))
        };
        assert_eq!(changed(serde_json::json!(b64u(&[1u8; 31]))), None);
        assert_eq!(changed(serde_json::json!(null)), None);
        assert_eq!(changed(serde_json::json!(7)), None);
        assert_eq!(changed(serde_json::json!("")), None);
        assert!(changed(serde_json::json!(b64u(&[1u8; 32]))).is_some());
    }

    #[test]
    fn env_and_role_values_read_back() {
        for env in Env::ALL {
            assert_eq!(Env::parse(env.as_str()), Some(env));
        }
        for role in Role::ALL {
            assert_eq!(Role::parse(role.as_str()), Some(role));
        }
        assert_eq!(Env::parse("production"), None);
        assert_eq!(Role::parse("forward"), None);
        assert_eq!(Role::parse("send"), None);
    }
}
