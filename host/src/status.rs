//! The state of the pod and the metrics: the `health` call to the node and the HTTP server on
//! TCP 9091.
//!
//! | Path | Answer |
//! | --- | --- |
//! | `GET /healthz` | 200 when the `health` call of the node answers within 5 seconds, 503 otherwise. The startup probe of the pod reads it |
//! | `GET /livez` | 200 while the node runs, 503 once the watch confirmed that it ended. The answer is given without a call to the node. The liveness probe of the pod reads it |
//! | `GET /readyz` | 200 when `ready` of the `health` call of the node is true and the host program has received no termination signal, 503 otherwise. The readiness probe of the pod reads it |
//! | `GET /metrics` | the values of the `health` call of the node in the Prometheus text format, and the series of the host program itself |
//!
//! The answer of `/readyz` is the ready state of the node: a caller sends calls to a node whose
//! pod is ready, and no process of the backend measures the state of a node on its own.
//!
//! `/livez` does not ask the node. A node that does not answer a call is no node that ended,
//! and a pod that is started anew for that reason loses the delegations of a living node.
//!
//! Every request of `/healthz`, `/readyz` and `/metrics` makes one `health` call over a new
//! connection to the node. Nothing is kept between two requests: an answer says what the node
//! answered just now.
//!
//! The series of the node are named `credential_enclave_{name}` and carry the labels `node`,
//! `release`, `env` and `role`. The gauges are `up` (1 when the `health` call answers),
//! `ready`, `filled`, `closing`, `delegations`, `slots`, `slots_in_use`,
//! `pending_authorizations`, `lingering_connections`, `started_timestamp_seconds`,
//! `credentials_expires_timestamp_seconds`, `memory_total_bytes`, `memory_available_bytes`,
//! `body_limit_bytes` and `body_in_use_bytes`. The counters are the keys of `counts` of the
//! `health` call, each with `_total` behind its name. A counter starts at 0 again when the node
//! starts again: `started_timestamp_seconds` changes then. Three more counters are the CPU time
//! of the kernel the node runs in, from `cpu` of the `health` call, in seconds:
//! `cpu_user_seconds_total`, `cpu_system_seconds_total` and `cpu_idle_seconds_total`. They count
//! from the boot of that kernel, for all its processors together, and are not written for a node
//! whose `health` call states no `cpu`. In an enclave that kernel runs the node and nothing
//! else, so the rate of the first two together is the vCPUs of the enclave in use.
//!
//! The series of the host program are named `credential_enclave_host_{name}` and carry no
//! label of the node: whether its watch sees the node running, its open descriptors and their
//! limit, the socket memory of its container, the counts of its two relays and the panics it
//! contained.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fmt::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::header::CONTENT_TYPE;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::Deserialize;
use serde_json::Value;
use tokio::net::TcpListener;

use crate::descriptors;
use crate::egress::EgressCounters;
use crate::http;
use crate::memory;
use crate::relay::{self, AcceptFailure, InboundCounters, NodeConnector, Pipes};
use crate::watch::EnclaveWatch;

/// Longest round trip of a `health` call that counts as an answer.
pub const HEALTH_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest wait for the head of a request of the status server.
const REQUEST_HEAD_TIMEOUT: Duration = Duration::from_secs(10);

const TEXT: &str = "text/plain; charset=utf-8";
const PROMETHEUS_TEXT: &str = "text/plain; version=0.0.4; charset=utf-8";

/// `memory` of the `health` call.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Memory {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub body_limit_bytes: u64,
    pub body_in_use_bytes: u64,
}

/// `cpu` of the `health` call: the CPU time of the kernel the node runs in since that kernel
/// booted, in milliseconds.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Cpu {
    pub user_ms: u64,
    pub system_ms: u64,
    pub idle_ms: u64,
}

/// What the host program reads of the response of `GET /v4/health`. A key the response does
/// not carry has its zero value, and a key this type does not name is not read.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct NodeHealth {
    pub node: String,
    pub release: String,
    pub booted: bool,
    pub closing: bool,
    pub credentials_expires_ms: u64,
    pub filled: bool,
    pub ready: bool,
    pub started_ms: u64,
    pub slots: u64,
    pub slots_in_use: u64,
    pub delegations: u64,
    pub pending_authorizations: u64,
    pub lingering_connections: u64,
    /// The counts of the node since it started, by their names.
    pub counts: BTreeMap<String, Value>,
    pub memory: Memory,
    /// `None` for a node whose kernel exposes no CPU time, and for a node of a release whose
    /// `health` call has no such key.
    pub cpu: Option<Cpu>,
}

/// Calls `GET /v4/health` of the node. `None` when the connection, the call or the reading of
/// the response fails, when the status is not 200 or when the round trip takes longer than
/// [`HEALTH_TIMEOUT`].
pub async fn node_health(node: &dyn NodeConnector) -> Option<NodeHealth> {
    let call = async {
        let reply = http::node_call(node, Method::GET, "/v4/health", None).await?;
        if reply.status != 200 {
            return None;
        }
        serde_json::from_slice::<NodeHealth>(&reply.body).ok()
    };
    tokio::time::timeout(HEALTH_TIMEOUT, call)
        .await
        .ok()
        .flatten()
}

/// The labels of the series of the node. `env` and `role` are the boot values of the host
/// program, and `node` and `release` are what the node last answered: the empty string until
/// its first answer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Labels {
    pub node: String,
    pub release: String,
    pub env: String,
    pub role: String,
}

/// The value of a label, with the three characters the text format escapes.
fn label_value(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

impl Labels {
    fn text(&self) -> String {
        format!(
            "node=\"{}\",release=\"{}\",env=\"{}\",role=\"{}\"",
            label_value(&self.node),
            label_value(&self.release),
            label_value(&self.env),
            label_value(&self.role)
        )
    }
}

fn head(text: &mut String, kind: &str, name: &str, help: &str) {
    let _ = writeln!(text, "# HELP {name} {help}");
    let _ = writeln!(text, "# TYPE {name} {kind}");
}

/// One series of the node: a sample with the labels of the node.
fn node_sample(
    text: &mut String,
    labels: &Labels,
    kind: &str,
    name: &str,
    help: &str,
    value: std::fmt::Arguments<'_>,
) {
    let name = format!("credential_enclave_{name}");
    head(text, kind, &name, help);
    let _ = writeln!(text, "{name}{{{}}} {value}", labels.text());
}

/// A gauge of seconds from a value in milliseconds, with three decimals.
fn seconds(ms: u64) -> String {
    format!("{}.{:03}", ms / 1000, ms % 1000)
}

/// One series of the host program, without a label.
fn host_gauge(text: &mut String, name: &str, help: &str, value: std::fmt::Arguments<'_>) {
    head(text, "gauge", name, help);
    let _ = writeln!(text, "{name} {value}");
}

fn host_counter(text: &mut String, name: &str, help: &str, value: u64) {
    head(text, "counter", name, help);
    let _ = writeln!(text, "{name} {value}");
}

/// A counter of the host program with one label: one sample per value of the label.
fn host_labeled_counter(
    text: &mut String,
    name: &str,
    help: &str,
    label: &str,
    samples: &[(&str, u64)],
) {
    head(text, "counter", name, help);
    for (value, count) in samples {
        let _ = writeln!(text, "{name}{{{label}=\"{value}\"}} {count}");
    }
}

/// True for the name of a count the text format takes as a part of a metric name.
fn is_count_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

/// The series of the node: `up`, and the values of the `health` call when the node answered.
fn node_series(text: &mut String, labels: &Labels, health: Option<&NodeHealth>) {
    node_sample(
        text,
        labels,
        "gauge",
        "up",
        "1 when the health call of the node answers, 0 when it does not.",
        format_args!("{}", u8::from(health.is_some())),
    );
    let Some(health) = health else {
        return;
    };
    let flags: [(&str, &str, bool); 3] = [
        ("ready", "1 when the node says it is ready.", health.ready),
        (
            "filled",
            "1 when the node was told that it took over the delegations of its accounts.",
            health.filled,
        ),
        (
            "closing",
            "1 when the node began its planned termination.",
            health.closing,
        ),
    ];
    for (name, help, value) in flags {
        node_sample(
            text,
            labels,
            "gauge",
            name,
            help,
            format_args!("{}", u8::from(value)),
        );
    }
    let numbers: [(&str, &str, u64); 9] = [
        (
            "delegations",
            "Delegations the node holds.",
            health.delegations,
        ),
        (
            "slots",
            "Calls that use a credential the node handles at once.",
            health.slots,
        ),
        (
            "slots_in_use",
            "Calls that use a credential the node is handling at this moment.",
            health.slots_in_use,
        ),
        (
            "pending_authorizations",
            "Authorizations the node began and that are not finished.",
            health.pending_authorizations,
        ),
        (
            "lingering_connections",
            "Connections the node is done with and whose peer has not reported its end.",
            health.lingering_connections,
        ),
        (
            "memory_total_bytes",
            "Memory the kernel of the node states.",
            health.memory.total_bytes,
        ),
        (
            "memory_available_bytes",
            "Memory the kernel of the node states as available.",
            health.memory.available_bytes,
        ),
        (
            "body_limit_bytes",
            "Memory the node uses for the bodies of requests and responses at the most.",
            health.memory.body_limit_bytes,
        ),
        (
            "body_in_use_bytes",
            "Memory the bodies of the calls in progress hold at this moment.",
            health.memory.body_in_use_bytes,
        ),
    ];
    for (name, help, value) in numbers {
        node_sample(text, labels, "gauge", name, help, format_args!("{value}"));
    }
    node_sample(
        text,
        labels,
        "gauge",
        "started_timestamp_seconds",
        "Node time at which the node started, in seconds since the Unix epoch.",
        format_args!("{}", seconds(health.started_ms)),
    );
    node_sample(
        text,
        labels,
        "gauge",
        "credentials_expires_timestamp_seconds",
        "Time at which the credentials of the log store the node holds end, in seconds since the Unix epoch, 0 when it holds none.",
        format_args!("{}", seconds(health.credentials_expires_ms)),
    );
    if let Some(cpu) = &health.cpu {
        let times: [(&str, &str, u64); 3] = [
            (
                "cpu_user_seconds_total",
                "CPU time in user mode of the kernel the node runs in since that kernel booted, in seconds.",
                cpu.user_ms,
            ),
            (
                "cpu_system_seconds_total",
                "CPU time in kernel mode of the kernel the node runs in since that kernel booted, in seconds.",
                cpu.system_ms,
            ),
            (
                "cpu_idle_seconds_total",
                "Idle CPU time of the kernel the node runs in since that kernel booted, in seconds.",
                cpu.idle_ms,
            ),
        ];
        for (name, help, ms) in times {
            node_sample(
                text,
                labels,
                "counter",
                name,
                help,
                format_args!("{}", seconds(ms)),
            );
        }
    }
    for (name, value) in &health.counts {
        let Some(count) = value.as_u64().filter(|_| is_count_name(name)) else {
            continue;
        };
        node_sample(
            text,
            labels,
            "counter",
            &format!("{name}_total"),
            "A count of the health call of the node since the node started.",
            format_args!("{count}"),
        );
    }
}

/// The series of the connections one relay holds (`relay` is `egress` or `inbound`, and
/// `peers` names whose connections they are).
fn pipe_series(text: &mut String, relay: &str, peers: &str, pipes: &Pipes) {
    let (oldest_ms, idlest_ms) = pipes.oldest_and_idlest_ms();
    host_gauge(
        text,
        &format!("credential_enclave_host_{relay}_relays_inflight"),
        &format!(
            "Connections of {peers} the {relay} relay of the host program holds at this moment."
        ),
        format_args!("{}", pipes.held()),
    );
    host_gauge(
        text,
        &format!("credential_enclave_host_{relay}_relays_limit"),
        &format!(
            "Most connections of {peers} the {relay} relay of the host program holds at once."
        ),
        format_args!("{}", pipes.limit()),
    );
    host_gauge(
        text,
        &format!("credential_enclave_host_{relay}_relays_oldest_seconds"),
        &format!(
            "Seconds since the {relay} relay of the host program took the connection it has held longest, 0 when it holds none."
        ),
        format_args!("{}", seconds(oldest_ms)),
    );
    host_gauge(
        text,
        &format!("credential_enclave_host_{relay}_relays_idle_seconds"),
        &format!(
            "Longest time in seconds one of the connections the {relay} relay of the host program holds has moved no byte, 0 when it holds none."
        ),
        format_args!("{}", seconds(idlest_ms)),
    );
    host_gauge(
        text,
        &format!("credential_enclave_host_{relay}_relays_large_buffers"),
        &format!(
            "Buffers of 64 KiB the pipes of the {relay} relay of the host program hold at this moment."
        ),
        format_args!("{}", pipes.large_buffers_held()),
    );
    host_labeled_counter(
        text,
        &format!("credential_enclave_host_{relay}_relays_ended_total"),
        &format!(
            "Pipes of the {relay} relay of the host program that ended since it started, by cause."
        ),
        "cause",
        &pipes.ended(),
    );
}

/// What the host program states of itself for `/metrics`.
pub struct HostState<'a> {
    /// The counts of the egress relay. A pod of the env `local` has no egress relay: a
    /// development node opens its connections itself.
    pub egress: Option<&'a EgressCounters>,
    pub inbound: &'a InboundCounters,
    /// What the watch last saw: `Some(false)` when it saw no running node.
    pub node_running: Option<bool>,
    /// The open descriptors of the host program and the limit in force.
    pub descriptors: Option<(u64, u64)>,
    /// The memory of socket buffers charged to the container.
    pub socket_memory: Option<u64>,
}

/// The series of the host program itself.
fn host_series(text: &mut String, host: &HostState<'_>) {
    host_gauge(
        text,
        "credential_enclave_host_node_running",
        "1 while the watch of the host program sees the node running (or has not looked yet), 0 when it saw none.",
        format_args!("{}", u8::from(host.node_running != Some(false))),
    );
    if let Some((open, limit)) = host.descriptors {
        host_gauge(
            text,
            "credential_enclave_host_descriptors_open",
            "Open file descriptors of the host program at this moment.",
            format_args!("{open}"),
        );
        host_gauge(
            text,
            "credential_enclave_host_descriptors_limit",
            "Limit of open file descriptors of the host program in force.",
            format_args!("{limit}"),
        );
    }
    if let Some(bytes) = host.socket_memory {
        host_gauge(
            text,
            "credential_enclave_host_socket_memory_bytes",
            "Memory of socket buffers charged to the container of the host program.",
            format_args!("{bytes}"),
        );
    }
    if let Some(egress) = host.egress {
        host_labeled_counter(
            text,
            "credential_enclave_host_egress_accept_errors_total",
            "Failed accepts of the egress relay of the host program since it started, by cause.",
            "cause",
            &egress.accept_errors(),
        );
        host_labeled_counter(
            text,
            "credential_enclave_host_egress_relays_total",
            "Connections of the node the egress relay of the host program served since it started, by outcome.",
            "outcome",
            &egress.relays(),
        );
        pipe_series(text, "egress", "the node", egress.pipes());
    }
    host_counter(
        text,
        "credential_enclave_host_inbound_node_connect_failures_total",
        "Connections of callers for which the inbound relay of the host program could not open its connection to the node since it started.",
        host.inbound.node_connect_failures(),
    );
    host_counter(
        text,
        "credential_enclave_host_inbound_refused_total",
        "Connections of callers the inbound relay of the host program closed without a byte because it held its limit, since it started.",
        host.inbound.refused(),
    );
    pipe_series(text, "inbound", "callers", host.inbound.pipes());
    host_counter(
        text,
        "credential_enclave_host_contained_panics_total",
        "Panics of the host program that ended one connection and did not end the program, since it started.",
        crate::faults::panics(),
    );
}

/// The text of `/metrics`: the series of the node, then the series of the host program.
pub fn metrics(labels: &Labels, health: Option<&NodeHealth>, host: &HostState<'_>) -> String {
    let mut text = String::new();
    node_series(&mut text, labels, health);
    host_series(&mut text, host);
    text
}

fn respond(status: StatusCode, content_type: &'static str, body: String) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    response.headers_mut().insert(
        CONTENT_TYPE,
        hyper::header::HeaderValue::from_static(content_type),
    );
    response
}

/// What the status server reads.
pub struct Surface {
    pub node: Arc<dyn NodeConnector>,
    pub egress: Option<Arc<EgressCounters>>,
    pub inbound: Arc<InboundCounters>,
    pub watch: Arc<EnclaveWatch>,
    /// True from the termination signal on: the pod is not ready from then on.
    pub terminating: Arc<AtomicBool>,
    /// The env and the role of the boot values.
    pub env: String,
    pub role: String,
    /// The identifier and the release of the node, as it last answered.
    identity: Mutex<(String, String)>,
}

impl Surface {
    pub fn new(
        node: Arc<dyn NodeConnector>,
        egress: Option<Arc<EgressCounters>>,
        inbound: Arc<InboundCounters>,
        watch: Arc<EnclaveWatch>,
        terminating: Arc<AtomicBool>,
        env: &str,
        role: &str,
    ) -> Surface {
        Surface {
            node,
            egress,
            inbound,
            watch,
            terminating,
            env: env.to_string(),
            role: role.to_string(),
            identity: Mutex::new((String::new(), String::new())),
        }
    }

    /// The labels of the series of the node, with what `health` says of the node when it
    /// answered.
    fn labels(&self, health: Option<&NodeHealth>) -> Labels {
        // The two texts are plain values: a panic of another task leaves them as they were.
        let mut identity = self.identity.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(health) = health {
            *identity = (health.node.clone(), health.release.clone());
        }
        Labels {
            node: identity.0.clone(),
            release: identity.1.clone(),
            env: self.env.clone(),
            role: self.role.clone(),
        }
    }
}

async fn answer<B>(request: Request<B>, surface: &Surface) -> Response<Full<Bytes>> {
    let node = surface.node.as_ref();
    let path = request.uri().path();
    if !matches!(path, "/healthz" | "/livez" | "/readyz" | "/metrics") {
        return respond(StatusCode::NOT_FOUND, TEXT, "not found\n".into());
    }
    if request.method() != Method::GET {
        return respond(
            StatusCode::METHOD_NOT_ALLOWED,
            TEXT,
            "method not allowed\n".into(),
        );
    }
    let unavailable =
        |reason: &str| respond(StatusCode::SERVICE_UNAVAILABLE, TEXT, format!("{reason}\n"));
    let ok = || respond(StatusCode::OK, TEXT, "ok\n".into());
    match path {
        "/healthz" => match node_health(node).await {
            Some(_) => ok(),
            None => unavailable("the node does not answer"),
        },
        "/livez" => match surface.watch.ended() {
            true => unavailable("the node ended"),
            false => ok(),
        },
        "/readyz" => {
            if surface.terminating.load(Ordering::SeqCst) {
                return unavailable("the pod is terminating");
            }
            match node_health(node).await {
                Some(health) if health.ready => ok(),
                Some(_) => unavailable("the node is not ready"),
                None => unavailable("the node does not answer"),
            }
        }
        _ => {
            let health = node_health(node).await;
            let labels = surface.labels(health.as_ref());
            let descriptors = descriptors::open_count().zip(descriptors::soft_limit());
            let text = metrics(
                &labels,
                health.as_ref(),
                &HostState {
                    egress: surface.egress.as_deref(),
                    inbound: &surface.inbound,
                    node_running: surface.watch.running(),
                    descriptors,
                    socket_memory: memory::socket_bytes(),
                },
            );
            respond(StatusCode::OK, PROMETHEUS_TEXT, text)
        }
    }
}

/// Serves the status server on every connection of `listener`.
pub async fn serve(listener: TcpListener, surface: Arc<Surface>) {
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                relay::pause_after_failed_accept(AcceptFailure::of(&error)).await;
                continue;
            }
        };
        let surface = surface.clone();
        tokio::spawn(async move {
            let service = service_fn(move |request: Request<Incoming>| {
                let surface = surface.clone();
                async move { Ok::<_, Infallible>(answer(request, &surface).await) }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(REQUEST_HEAD_TIMEOUT)
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt;

    use super::*;
    use crate::testing::{health_body, Behavior, FakeNode, Health};

    fn surface(node: Arc<FakeNode>) -> Surface {
        Surface::new(
            node,
            Some(Arc::new(EgressCounters::default())),
            Arc::new(InboundCounters::default()),
            EnclaveWatch::new(),
            Arc::new(AtomicBool::new(false)),
            "prod",
            "call",
        )
    }

    async fn get(surface: &Surface, path: &str) -> (u16, String) {
        let request = Request::builder()
            .method(Method::GET)
            .uri(path)
            .body(())
            .unwrap();
        let response = answer(request, surface).await;
        let status = response.status().as_u16();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    fn answering(health: Health) -> Arc<FakeNode> {
        FakeNode::answering(move |_| (200, health_body(&health)))
    }

    #[tokio::test(start_paused = true)]
    async fn healthz_says_whether_the_node_answers_within_five_seconds() {
        assert_eq!(
            get(&surface(answering(Health::default())), "/healthz")
                .await
                .0,
            200
        );
        // A node that is not ready and not booted answers all the same.
        let not_ready = Health {
            booted: false,
            ready: false,
            ..Health::default()
        };
        assert_eq!(get(&surface(answering(not_ready)), "/healthz").await.0, 200);
        assert_eq!(
            get(&surface(FakeNode::new(Behavior::Unreachable)), "/healthz")
                .await
                .0,
            503
        );
        // A node that takes the connection and does not answer: 503 after the time limit.
        let started = tokio::time::Instant::now();
        assert_eq!(
            get(&surface(FakeNode::new(Behavior::Silent)), "/healthz")
                .await
                .0,
            503
        );
        assert_eq!(started.elapsed(), HEALTH_TIMEOUT);
        let failing = FakeNode::answering(|_| (500, "{}".to_string()));
        assert_eq!(get(&surface(failing), "/healthz").await.0, 503);
    }

    #[tokio::test]
    async fn readyz_is_the_ready_of_the_node_until_the_termination_signal() {
        let ready = surface(answering(Health::default()));
        assert_eq!(get(&ready, "/readyz").await.0, 200);
        // From the termination signal on the pod is not ready, whatever the node says, and
        // the node is not asked.
        ready.terminating.store(true, Ordering::SeqCst);
        assert_eq!(
            get(&ready, "/readyz").await,
            (503, "the pod is terminating\n".to_string())
        );

        let not_ready = Health {
            ready: false,
            ..Health::default()
        };
        assert_eq!(
            get(&surface(answering(not_ready)), "/readyz").await,
            (503, "the node is not ready\n".to_string())
        );
        assert_eq!(
            get(&surface(FakeNode::new(Behavior::Unreachable)), "/readyz")
                .await
                .0,
            503
        );
    }

    #[tokio::test]
    async fn livez_follows_the_watch_and_does_not_ask_the_node() {
        let node = FakeNode::new(Behavior::Unreachable);
        let surface = surface(node.clone());
        assert_eq!(get(&surface, "/livez").await.0, 200);
        surface.watch.end();
        assert_eq!(get(&surface, "/livez").await.0, 503);
        assert!(node.calls().is_empty());
    }

    #[tokio::test]
    async fn metrics_give_the_values_of_the_health_call_with_the_labels_of_the_node() {
        let surface = surface(answering(Health {
            slots_in_use: 7,
            pending_authorizations: 2,
            ..Health::default()
        }));
        let (status, text) = get(&surface, "/metrics").await;
        assert_eq!(status, 200);
        let labels = r#"{node="Sfjul-lckiNHdflBQ1c4Lp3MfWdt50pcNwXjXCLPStw",release="v3.0.0",env="prod",role="call"}"#;
        for sample in [
            "credential_enclave_up{} 1",
            "credential_enclave_ready{} 1",
            "credential_enclave_filled{} 1",
            "credential_enclave_closing{} 0",
            "credential_enclave_delegations{} 1200",
            "credential_enclave_slots{} 512",
            "credential_enclave_slots_in_use{} 7",
            "credential_enclave_pending_authorizations{} 2",
            "credential_enclave_lingering_connections{} 3",
            "credential_enclave_started_timestamp_seconds{} 1790000000.000",
            "credential_enclave_credentials_expires_timestamp_seconds{} 1790003600.000",
            "credential_enclave_memory_total_bytes{} 4294967296",
            "credential_enclave_memory_available_bytes{} 3221225472",
            "credential_enclave_body_limit_bytes{} 2147483648",
            "credential_enclave_body_in_use_bytes{} 1048576",
            "credential_enclave_cpu_user_seconds_total{} 1.234",
            "credential_enclave_cpu_system_seconds_total{} 0.567",
            "credential_enclave_cpu_idle_seconds_total{} 89.012",
            "credential_enclave_calls_started_total{} 90",
            "credential_enclave_store_write_failures_total{} 1",
            "credential_enclave_calls_refused_capacity_total{} 1",
            "credential_enclave_lingering_cut_total{} 6",
        ] {
            let line = format!("\n{}\n", sample.replace("{}", labels));
            assert!(text.contains(&line), "{sample} in {text}");
        }
        assert!(text.contains("# TYPE credential_enclave_calls_started_total counter\n"));
        assert!(text.contains("# TYPE credential_enclave_delegations gauge\n"));
        assert!(text.contains("# TYPE credential_enclave_cpu_user_seconds_total counter\n"));
        // The series of the host program itself.
        for sample in [
            "credential_enclave_host_node_running 1",
            "credential_enclave_host_inbound_relays_inflight 0",
            "credential_enclave_host_egress_relays_total{outcome=\"relayed\"} 0",
        ] {
            assert!(
                text.contains(&format!("\n{sample}\n")),
                "{sample} in {text}"
            );
        }

        // A node that does not answer: `up` is 0 with the labels it last answered with, and
        // no other series of the node is written.
        let node = answering(Health::default());
        let surface = self::surface(node.clone());
        get(&surface, "/metrics").await;
        node.set(Behavior::Unreachable);
        let (_, text) = get(&surface, "/metrics").await;
        assert!(
            text.contains(&format!("\ncredential_enclave_up{labels} 0\n")),
            "{text}"
        );
        assert!(!text.contains("credential_enclave_ready"), "{text}");
        assert!(text.contains("credential_enclave_host_node_running 1"));
    }

    #[tokio::test]
    async fn a_count_whose_name_or_value_the_text_format_does_not_take_is_left_out() {
        let node = FakeNode::answering(|_| {
            (
                200,
                r#"{"node":"n\"x","release":"v3.0.0","counts":{"later_count":5,"Bad-Name":1,"text":"x"}}"#
                    .to_string(),
            )
        });
        let (_, text) = get(&surface(node), "/metrics").await;
        assert!(text.contains(r#"credential_enclave_later_count_total{node="n\"x",release="v3.0.0",env="prod",role="call"} 5"#), "{text}");
        assert!(!text.contains("Bad-Name"), "{text}");
        assert!(!text.contains("credential_enclave_text_total"), "{text}");
        // The answer of this node states no `cpu`: no series of the CPU time is written.
        assert!(!text.contains("credential_enclave_cpu_"), "{text}");
    }

    #[tokio::test]
    async fn other_paths_and_methods_are_refused() {
        let surface = surface(answering(Health::default()));
        assert_eq!(get(&surface, "/").await.0, 404);
        assert_eq!(get(&surface, "/ready").await.0, 404);
        let request = Request::builder()
            .method(Method::POST)
            .uri("/readyz")
            .body(())
            .unwrap();
        assert_eq!(answer(request, &surface).await.status().as_u16(), 405);
    }
}
