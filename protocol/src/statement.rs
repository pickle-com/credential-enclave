//! The statements a node signs besides its reply to a command and its list of record names:
//! the statement of an authorization it began.
//!
//! ```text
//! body = UTF-8(JSON {"v":4,"type":"oauth_begin","node":"<node>","user_id":"...","sign_pk":"...","provider":"...",
//!                    "authorization_url":"...","expires_ms":n,"time_ms":n})
//! sig  = Ed25519(node signing key, "pickle.secure.v4.statement\n" || body)
//! ```
//!
//! `sign_pk` is the account signing public key of the delegation the authorization began
//! under. The secure program has the app open `authorization_url` only when the signature is
//! the one of a node it verified and `sign_pk` is the public key of its own key. Without this
//! check the operator domain could have an authorization begun under a key it knows, and
//! receive the issued token as a record encrypted under that key.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::encoding::{b64u, to_json, verify, Signed};
use crate::keys::NodeKeys;
use crate::{purpose, ProtocolError, VERSION};

/// The body of an `oauth_begin` statement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OauthBeginBody {
    pub v: u64,
    #[serde(rename = "type")]
    pub kind: String,
    /// The identifier of the node that began the authorization.
    pub node: String,
    pub user_id: String,
    /// The account signing public key the authorization is bound to, in base64url.
    pub sign_pk: String,
    pub provider: String,
    /// The authorization address the node assembled.
    pub authorization_url: String,
    /// The node time until which the authorization can be completed.
    pub expires_ms: u64,
    pub time_ms: u64,
}

/// Signs the statement that this node began an authorization at `provider` for the account
/// `user_id` under the key `sign_pk`, with the authorization address `authorization_url`.
pub fn oauth_begin(
    keys: &NodeKeys,
    user_id: &str,
    sign_pk: &[u8; 32],
    provider: &str,
    authorization_url: &str,
    expires_ms: u64,
    time_ms: u64,
) -> Signed {
    let body = to_json(&OauthBeginBody {
        v: VERSION,
        kind: "oauth_begin".to_string(),
        node: keys.node(),
        user_id: user_id.to_string(),
        sign_pk: b64u(sign_pk),
        provider: provider.to_string(),
        authorization_url: authorization_url.to_string(),
        expires_ms,
        time_ms,
    });
    keys.sign(purpose::STATEMENT, &body)
}

/// Verifies an `oauth_begin` statement, as the secure program does on the device: the
/// signature is the one of the node signing key `node_sign_public` of a node the device
/// verified. The device then compares `sign_pk` with the public key of its own key. A
/// signature that does not verify is `bad_signature`, a body of another `v` is
/// `unsupported_version`, and every other body is `invalid_request`.
pub fn open_oauth_begin(
    node_sign_public: &[u8; 32],
    statement: &Signed,
) -> Result<OauthBeginBody, ProtocolError> {
    let body = verify(node_sign_public, purpose::STATEMENT, statement)?;
    let value: Value = serde_json::from_slice(&body).map_err(|_| ProtocolError::InvalidRequest)?;
    if value.get("v").and_then(Value::as_u64) != Some(VERSION) {
        return Err(ProtocolError::UnsupportedVersion);
    }
    let body: OauthBeginBody =
        serde_json::from_value(value).map_err(|_| ProtocolError::InvalidRequest)?;
    if body.kind != "oauth_begin" || body.node != b64u(node_sign_public) {
        return Err(ProtocolError::InvalidRequest);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::b64u_decode;

    #[test]
    fn an_oauth_begin_statement_names_the_key_it_is_bound_to() {
        let keys = NodeKeys::from_random(&[0x11; 32], &[0x22; 32], &[0x23; 32]);
        let signed = oauth_begin(
            &keys,
            "user-1",
            &[7u8; 32],
            "google_workspace",
            "https://accounts.google.com/o/oauth2/v2/auth?response_type=code",
            1_800_000_600_000,
            1_800_000_000_000,
        );
        assert_eq!(
            String::from_utf8(b64u_decode(&signed.body).unwrap()).unwrap(),
            format!(
                concat!(
                    r#"{{"v":4,"type":"oauth_begin","node":"{}","user_id":"user-1","sign_pk":"{}","#,
                    r#""provider":"google_workspace","#,
                    r#""authorization_url":"https://accounts.google.com/o/oauth2/v2/auth?response_type=code","#,
                    r#""expires_ms":1800000600000,"time_ms":1800000000000}}"#
                ),
                keys.node(),
                b64u(&[7u8; 32])
            )
        );
        let body = open_oauth_begin(&keys.sign_public(), &signed).unwrap();
        assert_eq!(body.sign_pk, b64u(&[7u8; 32]));
        let other = NodeKeys::from_random(&[0x12; 32], &[0x22; 32], &[0x23; 32]);
        assert_eq!(
            open_oauth_begin(&other.sign_public(), &signed),
            Err(ProtocolError::BadSignature)
        );
        // A reply is not taken for a statement: the purposes differ.
        let reply = keys.sign(purpose::REPLY, &b64u_decode(&signed.body).unwrap());
        assert_eq!(
            open_oauth_begin(&keys.sign_public(), &reply),
            Err(ProtocolError::BadSignature)
        );
    }
}
