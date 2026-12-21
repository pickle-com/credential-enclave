//! Test-only code: a stand-in for the node that answers HTTP calls over in-memory pipes.

use std::convert::Infallible;
use std::io;
use std::sync::{Arc, Mutex};

use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;

use crate::relay::{BoxFuture, NodeConnector, Stream};

/// Held by a test while it starts a child process, and by a test that expects that a listener
/// it closed takes no connection. No two of these tests run at once.
///
/// A process that is being started holds a copy of every descriptor of this process until the
/// system closes the ones marked close-on-exec for it. A listener a test closes in that time
/// stays open in the child, and a caller that connects to it then gets a connection. That time
/// is short on Linux. On macOS it is long enough that such a test fails often beside a test
/// that starts processes.
pub static CHILD_PROCESSES: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// One call the stand-in received.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Call {
    pub method: String,
    pub path: String,
    pub body: Vec<u8>,
}

/// Answers one call: status and body.
pub type Answer = Arc<dyn Fn(&Call) -> (u16, String) + Send + Sync>;

/// How the stand-in answers a connection.
#[derive(Clone)]
pub enum Behavior {
    /// The connection cannot be opened.
    Unreachable,
    /// The connection opens and no response ever comes.
    Silent,
    /// Every call is answered by the function.
    Answer(Answer),
}

/// A node stand-in. Its behavior can be changed while a test runs.
pub struct FakeNode {
    behavior: Mutex<Behavior>,
    calls: Arc<Mutex<Vec<Call>>>,
    /// The far ends of silent connections, kept open.
    silent: Mutex<Vec<tokio::io::DuplexStream>>,
}

impl FakeNode {
    pub fn new(behavior: Behavior) -> Arc<FakeNode> {
        Arc::new(FakeNode {
            behavior: Mutex::new(behavior),
            calls: Arc::new(Mutex::new(Vec::new())),
            silent: Mutex::new(Vec::new()),
        })
    }

    /// A stand-in that answers every call with `answer`.
    pub fn answering(
        answer: impl Fn(&Call) -> (u16, String) + Send + Sync + 'static,
    ) -> Arc<FakeNode> {
        FakeNode::new(Behavior::Answer(Arc::new(answer)))
    }

    pub fn set(&self, behavior: Behavior) {
        *self.behavior.lock().unwrap() = behavior;
    }

    /// The calls received so far.
    pub fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }
}

/// The values of a `health` body the tests set.
#[derive(Clone, Copy, Debug)]
pub struct Health {
    pub booted: bool,
    pub ready: bool,
    pub closing: bool,
    pub slots_in_use: u64,
    pub pending_authorizations: u64,
    pub credentials_expires_ms: u64,
}

impl Default for Health {
    /// A booted node of the call role that is ready and holds no call.
    fn default() -> Health {
        Health {
            booted: true,
            ready: true,
            closing: false,
            slots_in_use: 0,
            pending_authorizations: 0,
            credentials_expires_ms: 1_790_003_600_000,
        }
    }
}

/// The `health` body of a node with the values `health`, in the form a node answers with.
pub fn health_body(health: &Health) -> String {
    let (env, role) = match health.booted {
        true => (r#""prod""#, r#""call""#),
        false => ("null", "null"),
    };
    format!(
        concat!(
            r#"{{"node":"Sfjul-lckiNHdflBQ1c4Lp3MfWdt50pcNwXjXCLPStw","release":"v3.0.0","platform":"nitro","#,
            r#""booted":{booted},"env":{env},"role":{role},"capabilities":[],"closing":{closing},"#,
            r#""credentials_expires_ms":{credentials_expires_ms},"filled":true,"ready":{ready},"#,
            r#""started_ms":1790000000000,"time_ms":1790000001000,"slots":512,"slots_in_use":{slots_in_use},"#,
            r#""delegations":1200,"pending_authorizations":{pending_authorizations},"lingering_connections":3,"#,
            r#""counts":{{"calls_received":100,"calls_started":90,"calls_succeeded":80,"calls_delegation_absent":4,"#,
            r#""calls_refused_capacity":1,"calls_account_limit":2,"calls_definitions_unknown":0,"commands":30,"#,
            r#""commands_ok":29,"list_reads":7,"transfers_given":2,"transfers_taken":3,"store_writes":95,"#,
            r#""store_write_failures":1,"store_reads":96,"store_read_failures":0,"provider_requests":70,"#,
            r#""provider_failures":5,"lingering_cut":6}},"#,
            r#""memory":{{"total_bytes":4294967296,"available_bytes":3221225472,"body_limit_bytes":2147483648,"#,
            r#""body_in_use_bytes":1048576}},"cpu":{{"user_ms":1234,"system_ms":567,"idle_ms":89012}}}}"#
        ),
        booted = health.booted,
        env = env,
        role = role,
        closing = health.closing,
        credentials_expires_ms = health.credentials_expires_ms,
        ready = health.ready,
        slots_in_use = health.slots_in_use,
        pending_authorizations = health.pending_authorizations,
    )
}

impl NodeConnector for FakeNode {
    fn connect(&self) -> BoxFuture<'_, io::Result<Stream>> {
        Box::pin(async move {
            let behavior = self.behavior.lock().unwrap().clone();
            let (near, far) = tokio::io::duplex(64 * 1024);
            match behavior {
                Behavior::Unreachable => {
                    return Err(io::Error::from(io::ErrorKind::ConnectionRefused));
                }
                Behavior::Silent => self.silent.lock().unwrap().push(far),
                Behavior::Answer(answer) => {
                    let calls = self.calls.clone();
                    tokio::spawn(async move {
                        let service = service_fn(move |request: Request<Incoming>| {
                            let answer = answer.clone();
                            let calls = calls.clone();
                            async move {
                                let method = request.method().to_string();
                                let path = request.uri().path().to_string();
                                let body = request
                                    .into_body()
                                    .collect()
                                    .await
                                    .map(|body| body.to_bytes().to_vec())
                                    .unwrap_or_default();
                                let call = Call { method, path, body };
                                let (status, text) = answer(&call);
                                calls.lock().unwrap().push(call);
                                let response = Response::builder()
                                    .status(status)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from(text)))
                                    .unwrap();
                                Ok::<_, Infallible>(response)
                            }
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(far), service)
                            .await;
                    });
                }
            }
            Ok(Box::new(near) as Stream)
        })
    }
}
