//! The credentials of the log store: the host program fetches the temporary credentials a
//! node signs its requests to the log store with, and gives them to the node.
//!
//! The credentials are a value of the operator domain. Which bucket a node writes and what it
//! writes there is decided by the node program, not by the credentials. The operator domain
//! can keep a node from storing records by not giving credentials, and such a node uses no
//! credential of a user.
//!
//! - In the envs `prod`, `dev` and `alpha` the host program fetches credentials with
//!   `AssumeRoleWithWebIdentity` of AWS STS: a `POST` to `https://sts.{AWS_REGION}.amazonaws.com/`
//!   whose form body holds `Action=AssumeRoleWithWebIdentity`, `Version=2011-06-15`, `RoleArn`,
//!   `RoleSessionName`, `WebIdentityToken` (the content of the token file of the service
//!   account of the pod) and `DurationSeconds=3600`. It reads `AccessKeyId`, `SecretAccessKey`,
//!   `SessionToken` and `Expiration` from the XML of the response. The TLS of this request is
//!   done by the host program, with the certificate authorities of `webpki-roots`. Its hello
//!   offers the hybrid key exchange group X25519MLKEM768 first, as the hello of a node does.
//! - In the env `local` the host program gives the key of its environment: the session token
//!   is the empty string, and the credentials end 3,600 seconds after they are given.
//!
//! The host program gives the node new credentials when the ones it gave have less than 20
//! minutes left. When it cannot fetch or give them, it tries again every 10 seconds.
//!
//! Every pod fetches its own credentials. One process that handed credentials to every node
//! would, when it stops, leave every node without credentials within an hour.

use std::sync::Arc;
use std::time::Duration;

use hyper::header::CONTENT_TYPE;
use hyper::Method;
use rustls::pki_types::ServerName;
use serde_json::json;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::http;
use crate::log;
use crate::relay::{BoxFuture, NodeConnector};

/// How long the credentials the host program asks for are valid, in seconds.
const DURATION_SECONDS: u64 = 3_600;
/// The time left of the credentials of the node below which the host program gives new ones.
pub const RENEW_BEFORE_END: Duration = Duration::from_secs(20 * 60);
/// Pause before the host program tries again after it could not fetch or give credentials.
pub const RETRY_PAUSE: Duration = Duration::from_secs(10);
/// Longest time one fetch takes.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest round trip of the call that gives the node its credentials.
const GIVE_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest response body of AWS STS the host program reads.
const STS_REPLY_LIMIT_BYTES: usize = 64 * 1024;
/// The name of the session of the role.
const SESSION_NAME: &str = "credential-enclave-host";

/// Temporary credentials of the log store.
#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: String,
    /// When the credentials end, in milliseconds since the Unix epoch.
    pub expires_ms: u64,
}

impl std::fmt::Debug for Credentials {
    /// The secret access key and the session token are not written.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Credentials")
            .field("access_key_id", &self.access_key_id)
            .field("expires_ms", &self.expires_ms)
            .finish_non_exhaustive()
    }
}

/// Where credentials come from.
pub trait Source: Send + Sync + 'static {
    /// Fetches credentials. `now_ms` is the time of the host program in milliseconds since the
    /// Unix epoch.
    fn fetch(&self, now_ms: u64) -> BoxFuture<'_, Result<Credentials, String>>;
}

/// The key of the env `local`: the key of the store of that env, from the environment.
pub struct LocalKey {
    pub access_key_id: String,
    pub secret_access_key: String,
}

impl Source for LocalKey {
    fn fetch(&self, now_ms: u64) -> BoxFuture<'_, Result<Credentials, String>> {
        Box::pin(async move {
            Ok(Credentials {
                access_key_id: self.access_key_id.clone(),
                secret_access_key: self.secret_access_key.clone(),
                session_token: String::new(),
                expires_ms: now_ms.saturating_add(DURATION_SECONDS * 1000),
            })
        })
    }
}

/// The IAM role of the service account of the pod, as Amazon EKS states it in the environment
/// of a pod whose service account is bound to a role.
pub struct WebIdentity {
    /// `AWS_ROLE_ARN`.
    pub role_arn: String,
    /// `AWS_WEB_IDENTITY_TOKEN_FILE`: the file of the token of the service account.
    pub token_file: String,
    /// `AWS_REGION`: the region of AWS STS.
    pub region: String,
}

/// Percent-encodes a value of a form body: every byte outside the unreserved characters.
fn form_value(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len() * 3);
    for byte in value.bytes() {
        match byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            true => encoded.push(char::from(byte)),
            false => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

/// The form body of the `AssumeRoleWithWebIdentity` request.
fn sts_body(role_arn: &str, token: &str) -> String {
    format!(
        "Action=AssumeRoleWithWebIdentity&Version=2011-06-15&RoleArn={}&RoleSessionName={}\
         &WebIdentityToken={}&DurationSeconds={DURATION_SECONDS}",
        form_value(role_arn),
        form_value(SESSION_NAME),
        form_value(token)
    )
}

/// The text between `<name>` and `</name>` of an XML text, when it holds no markup.
fn element<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let (_, rest) = xml.split_once(&format!("<{name}>"))?;
    let (text, _) = rest.split_once(&format!("</{name}>"))?;
    (!text.is_empty() && !text.contains(['<', '&'])).then_some(text)
}

/// The days from 1970-01-01 to the day `year`-`month`-`day` of the Gregorian calendar.
fn days_from_epoch(year: u64, month: u64, day: u64) -> Option<u64> {
    if year < 1970 || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    // The year begins in March: the leap day is the last day of such a year.
    let year = if month <= 2 { year - 1 } else { year };
    let era = year / 400;
    let year_of_era = year % 400;
    let month_from_march = (month + 9) % 12;
    let day_of_year = (153 * month_from_march + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    (era * 146_097 + day_of_era).checked_sub(719_468)
}

/// Reads a time of the form `YYYY-MM-DDTHH:MM:SSZ`, with or without a fraction of the second,
/// as milliseconds since the Unix epoch. The fraction is not read.
fn timestamp_ms(text: &str) -> Option<u64> {
    let text = text.strip_suffix('Z')?;
    let (date, time) = text.split_once('T')?;
    let time = time.split_once('.').map_or(time, |(whole, _)| whole);
    let number = |part: &str, digits: usize| -> Option<u64> {
        (part.len() == digits && part.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| part.parse().ok())
            .flatten()
    };
    let mut date = date.split('-');
    let (year, month, day) = (
        number(date.next()?, 4)?,
        number(date.next()?, 2)?,
        number(date.next()?, 2)?,
    );
    let mut time = time.split(':');
    let (hour, minute, second) = (
        number(time.next()?, 2)?,
        number(time.next()?, 2)?,
        number(time.next()?, 2)?,
    );
    if date.next().is_some() || time.next().is_some() || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let seconds = days_from_epoch(year, month, day)? * 86_400 + hour * 3_600 + minute * 60 + second;
    seconds.checked_mul(1000)
}

/// Reads the credentials of the XML of an `AssumeRoleWithWebIdentity` response.
fn sts_credentials(xml: &str) -> Option<Credentials> {
    Some(Credentials {
        access_key_id: element(xml, "AccessKeyId")?.to_string(),
        secret_access_key: element(xml, "SecretAccessKey")?.to_string(),
        session_token: element(xml, "SessionToken")?.to_string(),
        expires_ms: timestamp_ms(element(xml, "Expiration")?)?,
    })
}

impl WebIdentity {
    /// The host of AWS STS in the region.
    fn host(&self) -> String {
        format!("sts.{}.amazonaws.com", self.region)
    }

    async fn call(&self) -> Result<Credentials, String> {
        // The file is a few kilobytes on a memory file system of the pod: reading it does not
        // hold the task. Amazon EKS writes a new token into it before the old one ends, so it
        // is read anew for every fetch.
        let token = std::fs::read_to_string(&self.token_file)
            .map_err(|error| format!("the token file cannot be read: {error}"))?;
        let host = self.host();
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|_| "the TLS configuration cannot be built".to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let name =
            ServerName::try_from(host.clone()).map_err(|_| format!("{host} is no host name"))?;
        let stream = TcpStream::connect((host.as_str(), 443))
            .await
            .map_err(|error| format!("no connection to {host}: {error}"))?;
        let stream = TlsConnector::from(Arc::new(config))
            .connect(name, stream)
            .await
            .map_err(|error| format!("no TLS session with {host}: {error}"))?;
        let request = http::request(
            Method::POST,
            &host,
            "/",
            &[(CONTENT_TYPE, "application/x-www-form-urlencoded")],
            sts_body(&self.role_arn, token.trim()).into_bytes(),
        )
        .map_err(|_| "the request cannot be written".to_string())?;
        let reply = http::exchange(stream, request, STS_REPLY_LIMIT_BYTES)
            .await
            .map_err(|error| format!("the call to {host} failed: {error:?}"))?;
        if reply.status != 200 {
            return Err(format!("{host} answered {}", reply.status));
        }
        std::str::from_utf8(&reply.body)
            .ok()
            .and_then(sts_credentials)
            .ok_or_else(|| format!("the response of {host} holds no credentials"))
    }
}

impl Source for WebIdentity {
    fn fetch(&self, _now_ms: u64) -> BoxFuture<'_, Result<Credentials, String>> {
        Box::pin(async move {
            match tokio::time::timeout(FETCH_TIMEOUT, self.call()).await {
                Ok(outcome) => outcome,
                Err(_) => Err(format!("no answer of {} in time", self.host())),
            }
        })
    }
}

/// Gives the node its credentials with `POST /v4/log-store/credentials`. True when the node
/// answered with the status 200.
async fn give(node: &dyn NodeConnector, credentials: &Credentials) -> bool {
    let body = json!({
        "access_key_id": credentials.access_key_id,
        "secret_access_key": credentials.secret_access_key,
        "session_token": credentials.session_token,
        "expires_ms": credentials.expires_ms,
    })
    .to_string()
    .into_bytes();
    let call = http::node_call(node, Method::POST, "/v4/log-store/credentials", Some(body));
    matches!(
        tokio::time::timeout(GIVE_TIMEOUT, call).await,
        Ok(Some(reply)) if reply.status == 200
    )
}

/// Keeps the node supplied with credentials: fetches and gives them, waits until the ones it
/// gave have less than [`RENEW_BEFORE_END`] left, and does it again. After a fetch or a call
/// that failed it tries again after [`RETRY_PAUSE`]. `now_ms` is the clock of the host
/// program, in milliseconds since the Unix epoch. This function does not return.
pub async fn keep_supplied(
    node: Arc<dyn NodeConnector>,
    source: Arc<dyn Source>,
    now_ms: impl Fn() -> u64,
) {
    let mut failing = false;
    loop {
        let fetched = source.fetch(now_ms()).await;
        let given = match &fetched {
            Ok(credentials) => give(node.as_ref(), credentials).await,
            Err(_) => false,
        };
        match (fetched, given) {
            (Ok(credentials), true) => {
                failing = false;
                let left = Duration::from_millis(credentials.expires_ms.saturating_sub(now_ms()));
                log(&format!(
                    "log store credentials: given to the node, they end in {} s",
                    left.as_secs()
                ));
                tokio::time::sleep(left.saturating_sub(RENEW_BEFORE_END)).await;
            }
            (outcome, _) => {
                // One line when the failures begin: a failure that lasts is not written every
                // 10 seconds.
                if !failing {
                    failing = true;
                    match outcome {
                        Err(reason) => {
                            log(&format!("log store credentials: not fetched, {reason}"))
                        }
                        Ok(_) => log("log store credentials: the node did not take them"),
                    }
                }
                tokio::time::sleep(RETRY_PAUSE).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::testing::FakeNode;

    const RESPONSE: &str = r#"<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleWithWebIdentityResult>
    <SubjectFromWebIdentityToken>system:serviceaccount:character:credential-enclave-call-a</SubjectFromWebIdentityToken>
    <Audience>sts.amazonaws.com</Audience>
    <AssumedRoleUser>
      <Arn>arn:aws:sts::000000000000:assumed-role/example/credential-enclave-host</Arn>
      <AssumedRoleId>AROAEXAMPLE:credential-enclave-host</AssumedRoleId>
    </AssumedRoleUser>
    <Credentials>
      <AccessKeyId>ASIAEXAMPLEKEYID</AccessKeyId>
      <SecretAccessKey>example/secret+access/key=</SecretAccessKey>
      <SessionToken>IQoJb3JpZ2luX2VjEXAMPLE//////////token+with/slashes==</SessionToken>
      <Expiration>2026-11-28T13:00:00Z</Expiration>
    </Credentials>
    <Provider>arn:aws:iam::000000000000:oidc-provider/oidc.eks.us-west-2.amazonaws.com/id/EXAMPLE</Provider>
  </AssumeRoleWithWebIdentityResult>
</AssumeRoleWithWebIdentityResponse>"#;

    #[test]
    fn the_credentials_of_an_sts_response_are_read() {
        let credentials = sts_credentials(RESPONSE).unwrap();
        assert_eq!(credentials.access_key_id, "ASIAEXAMPLEKEYID");
        assert_eq!(credentials.secret_access_key, "example/secret+access/key=");
        assert_eq!(
            credentials.session_token,
            "IQoJb3JpZ2luX2VjEXAMPLE//////////token+with/slashes=="
        );
        assert_eq!(credentials.expires_ms, 1_795_870_800_000);
        // What is written of credentials holds neither the secret key nor the token.
        let written = format!("{credentials:?}");
        assert!(written.contains("ASIAEXAMPLEKEYID"), "{written}");
        assert!(!written.contains("secret+access"), "{written}");
        assert!(!written.contains("token+with"), "{written}");

        assert!(sts_credentials("<Error><Code>AccessDenied</Code></Error>").is_none());
        assert!(sts_credentials(&RESPONSE.replace("2026-11-28T13:00:00Z", "soon")).is_none());
        assert!(sts_credentials(&RESPONSE.replace("ASIAEXAMPLEKEYID", "")).is_none());
    }

    #[test]
    fn a_time_of_a_response_is_read_as_milliseconds() {
        assert_eq!(timestamp_ms("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            timestamp_ms("2026-11-28T13:00:00Z"),
            Some(1_795_870_800_000)
        );
        assert_eq!(
            timestamp_ms("2026-11-28T13:00:00.123Z"),
            Some(1_795_870_800_000)
        );
        assert_eq!(
            timestamp_ms("2024-02-29T23:59:59Z"),
            Some(1_709_251_199_000)
        );
        assert_eq!(timestamp_ms("2000-03-01T00:00:00Z"), Some(951_868_800_000));
        for text in [
            "2026-11-28T13:00:00",
            "2026-11-28 13:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-11-28T24:00:00Z",
            "26-11-28T13:00:00Z",
            "1969-12-31T23:59:59Z",
            "",
        ] {
            assert_eq!(timestamp_ms(text), None, "{text}");
        }
    }

    #[test]
    fn the_body_of_the_sts_request_is_a_form_with_the_token_of_the_service_account() {
        assert_eq!(
            sts_body("arn:aws:iam::000000000000:role/example", "eyJh.token+/="),
            "Action=AssumeRoleWithWebIdentity&Version=2011-06-15\
             &RoleArn=arn%3Aaws%3Aiam%3A%3A000000000000%3Arole%2Fexample\
             &RoleSessionName=credential-enclave-host&WebIdentityToken=eyJh.token%2B%2F%3D\
             &DurationSeconds=3600"
        );
    }

    /// A source that hands out credentials valid for an hour of the clock of the test, and
    /// fails while `failing` is set.
    struct Hourly {
        failing: Mutex<bool>,
        fetched: Mutex<Vec<u64>>,
    }

    impl Source for Hourly {
        fn fetch(&self, now_ms: u64) -> BoxFuture<'_, Result<Credentials, String>> {
            Box::pin(async move {
                self.fetched.lock().unwrap().push(now_ms);
                if *self.failing.lock().unwrap() {
                    return Err("no answer".to_string());
                }
                Ok(Credentials {
                    access_key_id: "ASIAEXAMPLEKEYID".to_string(),
                    secret_access_key: "secret".to_string(),
                    session_token: "token".to_string(),
                    expires_ms: now_ms + 3_600_000,
                })
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn new_credentials_are_given_when_less_than_twenty_minutes_are_left() {
        let node = FakeNode::answering(|_| (200, r#"{"credentials_expires_ms":0}"#.to_string()));
        let source = Arc::new(Hourly {
            failing: Mutex::new(false),
            fetched: Mutex::new(Vec::new()),
        });
        let started = tokio::time::Instant::now();
        let clock = move || 1_790_000_000_000 + started.elapsed().as_millis() as u64;
        let task = tokio::spawn(keep_supplied(node.clone(), source.clone(), clock));

        // The first credentials at once, the next ones 40 minutes later: 20 minutes before
        // the end of the first.
        tokio::time::sleep(Duration::from_secs(39 * 60)).await;
        assert_eq!(node.calls().len(), 1);
        let first: serde_json::Value = serde_json::from_slice(&node.calls()[0].body).unwrap();
        assert_eq!(node.calls()[0].path, "/v4/log-store/credentials");
        assert_eq!(first["access_key_id"], "ASIAEXAMPLEKEYID");
        assert_eq!(first["secret_access_key"], "secret");
        assert_eq!(first["session_token"], "token");
        assert_eq!(first["expires_ms"], 1_790_003_600_000u64);
        tokio::time::sleep(Duration::from_secs(2 * 60)).await;
        assert_eq!(node.calls().len(), 2);

        // While the source fails the host program asks every 10 seconds, and the node keeps
        // what it has.
        *source.failing.lock().unwrap() = true;
        tokio::time::sleep(Duration::from_secs(40 * 60)).await;
        assert_eq!(node.calls().len(), 2);
        let fetches = source.fetched.lock().unwrap().len();
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(source.fetched.lock().unwrap().len(), fetches + 6);
        *source.failing.lock().unwrap() = false;
        tokio::time::sleep(Duration::from_secs(11)).await;
        assert_eq!(node.calls().len(), 3);
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn credentials_the_node_did_not_take_are_given_again_after_ten_seconds() {
        let node = FakeNode::answering(|_| {
            (
                503,
                r#"{"code":"not_booted","message":"","used":false}"#.to_string(),
            )
        });
        let source = Arc::new(Hourly {
            failing: Mutex::new(false),
            fetched: Mutex::new(Vec::new()),
        });
        let task = tokio::spawn(keep_supplied(node.clone(), source, || 1_790_000_000_000));
        tokio::time::sleep(Duration::from_secs(25)).await;
        assert_eq!(node.calls().len(), 3);
        task.abort();
    }

    #[tokio::test]
    async fn the_key_of_the_env_local_has_no_session_token_and_ends_after_an_hour() {
        let key = LocalKey {
            access_key_id: "000000000000".to_string(),
            secret_access_key: "local-secret".to_string(),
        };
        let credentials = key.fetch(1_790_000_000_000).await.unwrap();
        assert_eq!(credentials.access_key_id, "000000000000");
        assert_eq!(credentials.session_token, "");
        assert_eq!(credentials.expires_ms, 1_790_003_600_000);
    }
}
