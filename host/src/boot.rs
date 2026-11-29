//! The boot values: what the host program gives the node once, after the node answers.
//!
//! The host program asks `GET /v4/health` of the node every 200 milliseconds until it answers,
//! and then sends `POST /v4/boot` with the values of its environment:
//!
//! ```json
//! {"env":"prod","role":"call","log":{"name":"...","region":"us-west-2","account":"...","buckets":1024},"slots":512}
//! ```
//!
//! In the env `local` the values carry `log_endpoint` as well: the address of the store of
//! that env, which takes the requests a node sends to the log store.
//!
//! A node takes its boot values once. A node that answers `not_allowed` holds other boot
//! values already, and one that answers `invalid_request` does not take these values: in both
//! cases the host program ends with a status that is not 0. A call that got no answer and a
//! call the node answered with a status of 500 or above are sent again.

use std::time::Duration;

use hyper::Method;
use serde_json::{json, Value};

use crate::http;
use crate::log;
use crate::relay::NodeConnector;
use crate::status::{node_health, NodeHealth};

/// Pause between two `health` calls while the host program waits for the first answer.
const FIRST_ANSWER_POLL_PAUSE: Duration = Duration::from_millis(200);
/// When the host program first says that the node does not answer. The time doubles after
/// every such line.
const FIRST_SILENCE_REPORT: Duration = Duration::from_secs(10);
/// Longest round trip of the `boot` call.
const BOOT_TIMEOUT: Duration = Duration::from_secs(10);
/// Pause before a `boot` call that got no answer is sent again.
const BOOT_RETRY_PAUSE: Duration = Duration::from_secs(1);

/// The log store of the boot values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogStore {
    pub name: String,
    pub region: String,
    pub account: String,
    pub buckets: u64,
}

/// The boot values of a node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootValues {
    pub env: String,
    pub role: String,
    pub log: LogStore,
    pub slots: u64,
    /// The address of the store of the env `local`. `None` in every other env.
    pub log_endpoint: Option<String>,
}

impl BootValues {
    /// The body of the `boot` call.
    pub fn body(&self) -> Vec<u8> {
        let mut values = json!({
            "env": self.env,
            "role": self.role,
            "log": {
                "name": self.log.name,
                "region": self.log.region,
                "account": self.log.account,
                "buckets": self.log.buckets,
            },
            "slots": self.slots,
        });
        if let (Some(endpoint), Some(object)) = (&self.log_endpoint, values.as_object_mut()) {
            object.insert("log_endpoint".to_string(), Value::from(endpoint.as_str()));
        }
        values.to_string().into_bytes()
    }
}

/// Waits until the node answers its `health` call, and returns that answer. One line is
/// written when the node first answers, and lines at growing distances while it does not: the
/// log then shows how long the node took to start, or that it did not.
pub async fn first_answer(node: &dyn NodeConnector) -> NodeHealth {
    let started = tokio::time::Instant::now();
    let mut next_report = FIRST_SILENCE_REPORT;
    loop {
        if let Some(health) = node_health(node).await {
            log(&format!(
                "node: answering, {} ms after its start",
                started.elapsed().as_millis()
            ));
            return health;
        }
        if started.elapsed() >= next_report {
            log(&format!(
                "node: no answer to the health call, {} s after its start",
                started.elapsed().as_secs()
            ));
            next_report *= 2;
        }
        tokio::time::sleep(FIRST_ANSWER_POLL_PAUSE).await;
    }
}

/// A node that did not take the boot values: the status and the failure code of its answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub status: u16,
    pub code: String,
}

/// Sends the boot values to the node until it answers them, and returns the identifier of the
/// node. A call without an answer and an answer with a status of 500 or above are followed by
/// another call. An answer with another status that is not 200 is the refusal of the node.
pub async fn give(node: &dyn NodeConnector, values: &BootValues) -> Result<String, Refused> {
    let body = values.body();
    loop {
        let call = http::node_call(node, Method::POST, "/v4/boot", Some(body.clone()));
        match tokio::time::timeout(BOOT_TIMEOUT, call).await {
            Ok(Some(reply)) if reply.status == 200 => {
                return Ok(serde_json::from_slice::<Value>(&reply.body)
                    .ok()
                    .and_then(|answer| answer.get("node")?.as_str().map(str::to_string))
                    .unwrap_or_default());
            }
            Ok(Some(reply)) if reply.status < 500 => {
                return Err(Refused {
                    status: reply.status,
                    code: http::failure_code(&reply.body),
                });
            }
            _ => tokio::time::sleep(BOOT_RETRY_PAUSE).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;

    use super::*;
    use crate::testing::{health_body, Behavior, FakeNode, Health};

    fn values(log_endpoint: Option<&str>) -> BootValues {
        BootValues {
            env: "prod".to_string(),
            role: "call".to_string(),
            log: LogStore {
                name: "credential-log-example".to_string(),
                region: "us-west-2".to_string(),
                account: "000000000000".to_string(),
                buckets: 1024,
            },
            slots: 512,
            log_endpoint: log_endpoint.map(str::to_string),
        }
    }

    #[test]
    fn the_body_of_the_boot_call_holds_the_values_of_the_environment() {
        assert_eq!(
            String::from_utf8(values(None).body()).unwrap(),
            r#"{"env":"prod","role":"call","log":{"name":"credential-log-example","region":"us-west-2","account":"000000000000","buckets":1024},"slots":512}"#
        );
        let local: Value = serde_json::from_slice(
            &values(Some(
                "http://credential-log-store.character.svc.cluster.local:9000",
            ))
            .body(),
        )
        .unwrap();
        assert_eq!(
            local["log_endpoint"],
            "http://credential-log-store.character.svc.cluster.local:9000"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_host_program_waits_for_the_first_answer_of_the_node() {
        let node = FakeNode::new(Behavior::Unreachable);
        let waiting = {
            let node = node.clone();
            tokio::spawn(async move { first_answer(node.as_ref()).await })
        };
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert!(!waiting.is_finished());
        node.set(Behavior::Answer(Arc::new(|_| {
            (
                200,
                health_body(&Health {
                    booted: false,
                    ready: false,
                    ..Health::default()
                }),
            )
        })));
        let health = waiting.await.unwrap();
        assert!(!health.booted);
        assert_eq!(health.release, "v3.0.0");
    }

    #[tokio::test(start_paused = true)]
    async fn a_node_that_takes_the_boot_values_answers_with_its_identifier() {
        let calls = Arc::new(AtomicU32::new(0));
        let counted = calls.clone();
        // The first call gets no usable answer, the second a failure of the node itself.
        let node = FakeNode::answering(move |call| {
            assert_eq!(
                (call.method.as_str(), call.path.as_str()),
                ("POST", "/v4/boot")
            );
            match counted.fetch_add(1, Ordering::SeqCst) {
                0 => (
                    503,
                    r#"{"code":"capacity_unavailable","message":"","used":false}"#.into(),
                ),
                1 => (
                    500,
                    r#"{"code":"internal","message":"","used":false}"#.into(),
                ),
                _ => (200, r#"{"node":"the-node","binding":"e30"}"#.into()),
            }
        });
        assert_eq!(
            give(node.as_ref(), &values(None)).await,
            Ok("the-node".to_string())
        );
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(node.calls()[0].body, values(None).body());
    }

    #[tokio::test(start_paused = true)]
    async fn a_node_that_holds_other_boot_values_refuses_and_is_not_asked_again() {
        for (status, code) in [(403, "not_allowed"), (400, "invalid_request")] {
            let node = FakeNode::answering(move |_| {
                (
                    status,
                    format!(r#"{{"code":"{code}","message":"a fixed text","used":false}}"#),
                )
            });
            assert_eq!(
                give(node.as_ref(), &values(None)).await,
                Err(Refused {
                    status,
                    code: code.to_string()
                })
            );
            assert_eq!(node.calls().len(), 1);
        }
    }
}
