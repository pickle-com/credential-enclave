//! The host program of the credential enclave: the process that runs in the pod of a node.
//!
//! The host program starts the node and moves the bytes between the node and the outside. It
//! is a process of the operator domain. What it moves that is secret is covered by TLS or by an
//! encryption only its recipient opens, so nothing a node guarantees depends on what the host
//! program does. A host program that does not do its work keeps the node from taking calls.
//!
//! In its order, the host program
//!
//! 1. reads its settings from the environment ([`settings`]). A variable that is missing or
//!    does not have its form ends the program with a status that is not 0 and one line that
//!    names the variable;
//! 2. starts the node (`launch`): in the envs `prod`, `dev` and `alpha` an enclave from the
//!    enclave image file of its container image, with the vCPUs and the memory of its
//!    settings, and in the env `local` the node program as a child process;
//! 3. relays the outbound connections of an enclave, vsock port 8443, to internet addresses
//!    (`egress`);
//! 4. gives the node its boot values once it answers (`boot`), and from then on the
//!    credentials of the log store when the node is of the role `call` or `reserve`
//!    (`credentials`);
//! 5. relays TCP `0.0.0.0:8080` to the listener of the node (`relay`): vsock `16:8080` of an
//!    enclave, TCP `127.0.0.1:8081` of a development node;
//! 6. answers the probes of the pod and the metrics on TCP 9091 (`status`);
//! 7. watches the node (`watch`): when the node ended on its own, the host program ends what
//!    is left of it and exits with a status that is not 0, so that the container starts again
//!    with a new node;
//! 8. on a termination signal lets the node finish what it is in the middle of, ends it and
//!    exits with the status 0 (`shutdown`).
//!
//! | Variable | Meaning |
//! | --- | --- |
//! | `CREDENTIAL_ENCLAVE_ENV`, `CREDENTIAL_ENCLAVE_ROLE` | the env (`prod`, `dev`, `alpha` or `local`) and the role (`call`, `reserve` or `send`) of the boot values |
//! | `CREDENTIAL_ENCLAVE_LOG_NAME`, `CREDENTIAL_ENCLAVE_LOG_REGION`, `CREDENTIAL_ENCLAVE_LOG_ACCOUNT`, `CREDENTIAL_ENCLAVE_LOG_BUCKETS` | the log store of the boot values |
//! | `CREDENTIAL_ENCLAVE_SLOTS` | `slots` of the boot values: the calls that use a credential the node handles at once |
//! | `CREDENTIAL_ENCLAVE_CPU_COUNT`, `CREDENTIAL_ENCLAVE_MEMORY_MIB` | the vCPUs and the memory (MiB) of the enclave. Read when the env is not `local` |
//! | `AWS_ROLE_ARN`, `AWS_WEB_IDENTITY_TOKEN_FILE`, `AWS_REGION` | the IAM role the credentials of the log store are fetched for, the file of the token of the service account of the pod, and the region of AWS STS. Read when the env is not `local` and the role is `call` or `reserve` |
//! | `CREDENTIAL_ENCLAVE_LOG_ENDPOINT`, `CREDENTIAL_ENCLAVE_LOG_ACCESS_KEY_ID`, `CREDENTIAL_ENCLAVE_LOG_SECRET_ACCESS_KEY` | the address of the store of the env `local` and the key the requests to that store are signed with. Read when the env is `local` |
//!
//! The size of a node (its vCPUs, its memory and its `slots`) is a value of the environment
//! and no constant of this source or of the source of the node program.

#![forbid(unsafe_code)]
// The node ends with the host program, and a panic ends a connection or the program
// (`faults`). So no input makes the program panic. Its code (not the code of its tests) holds
// no `unwrap`, no `expect`, no `panic!`, and no index or slice expression that can fail. A
// place that keeps one of them says, where it stands, why no input reaches its failure
// (`#[expect(clippy::.., reason = "..")]`).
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

mod boot;
mod credentials;
mod descriptors;
mod egress;
mod faults;
mod http;
mod launch;
mod memory;
mod relay;
mod shutdown;
mod status;
#[cfg(test)]
mod testing;
mod watch;

use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::signal::unix::{signal, Signal, SignalKind};
use tokio::sync::oneshot;

use boot::{BootValues, LogStore};
use credentials::{LocalKey, Source, WebIdentity};
use egress::{EgressCounters, TcpOutbound};
use faults::vital;
use launch::LocalNode;
use relay::{InboundCounters, InboundDoor, NodeConnector, TcpNode, VsockListener, VsockNode};
use status::Surface;
use watch::EnclaveWatch;

/// Where the inbound relay listens.
const INBOUND_PORT: u16 = 8080;
/// Where the status server listens.
const STATUS_PORT: u16 = 9091;

/// Writes one line to the standard output. The lines of the host program are its log.
pub fn log(message: &str) {
    let _ = writeln!(
        std::io::stdout().lock(),
        "credential-enclave-host: {message}"
    );
}

/// Reads one environment variable. An empty value is a missing value.
fn variable(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

/// What the host program reads from its environment.
struct Settings {
    values: BootValues,
    /// The vCPUs and the memory (MiB) of the enclave. `None` in the env `local`, whose node is
    /// a child process.
    enclave: Option<(u32, u32)>,
    /// Where the credentials of the log store come from. `None` for a node of the role
    /// `send`, which writes no record.
    credentials: Option<Arc<dyn Source>>,
}

/// A decimal number without a sign and without a leading zero, from `least` to `most`.
fn number(text: &str, least: u64, most: u64) -> Option<u64> {
    let canonical = !text.is_empty()
        && text.len() <= 10
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    text.parse()
        .ok()
        .filter(|number| canonical && (least..=most).contains(number))
}

/// True for a text of lower-case letters, digits and `-` that neither begins nor ends with
/// `-`: the form of the name of a log store and of an AWS region.
fn is_plain_name(text: &str, least: usize, most: usize) -> bool {
    (least..=most).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && !text.starts_with('-')
        && !text.ends_with('-')
}

/// True for a text without white space and control characters of at most 2,048 bytes.
fn is_plain_text(text: &str) -> bool {
    text.len() <= 2_048
        && !text
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
}

/// Reads the settings from the environment (`variable` reads one variable). The error is the
/// name of the first variable that is missing or does not have its form.
fn settings(variable: &dyn Fn(&str) -> Option<String>) -> Result<Settings, &'static str> {
    let read = |name: &'static str, valid: &dyn Fn(&str) -> bool| {
        variable(name).filter(|value| valid(value)).ok_or(name)
    };
    let count = |name: &'static str, least: u64, most: u64| {
        variable(name)
            .and_then(|value| number(&value, least, most))
            .ok_or(name)
    };
    let env = read("CREDENTIAL_ENCLAVE_ENV", &|value| {
        matches!(value, "prod" | "dev" | "alpha" | "local")
    })?;
    let role = read("CREDENTIAL_ENCLAVE_ROLE", &|value| {
        matches!(value, "call" | "reserve" | "send")
    })?;
    let log = LogStore {
        name: read("CREDENTIAL_ENCLAVE_LOG_NAME", &|value| {
            is_plain_name(value, 3, 58)
        })?,
        region: read("CREDENTIAL_ENCLAVE_LOG_REGION", &|value| {
            is_plain_name(value, 5, 32)
        })?,
        account: read("CREDENTIAL_ENCLAVE_LOG_ACCOUNT", &|value| {
            value.len() == 12 && value.bytes().all(|byte| byte.is_ascii_digit())
        })?,
        buckets: count("CREDENTIAL_ENCLAVE_LOG_BUCKETS", 1, 10_000)?,
    };
    let slots = count("CREDENTIAL_ENCLAVE_SLOTS", 1, 65_536)?;
    let local = env == "local";
    let holds_delegations = role != "send";
    let (enclave, log_endpoint, credentials): (_, _, Option<Arc<dyn Source>>) = match local {
        false => {
            let cpu_count = count("CREDENTIAL_ENCLAVE_CPU_COUNT", 1, 1_024)?;
            let memory_mib = count("CREDENTIAL_ENCLAVE_MEMORY_MIB", 1, 16_777_216)?;
            let size = u32::try_from(cpu_count)
                .ok()
                .zip(u32::try_from(memory_mib).ok());
            let credentials: Option<Arc<dyn Source>> = match holds_delegations {
                true => Some(Arc::new(WebIdentity {
                    role_arn: read("AWS_ROLE_ARN", &is_plain_text)?,
                    token_file: read("AWS_WEB_IDENTITY_TOKEN_FILE", &|value| !value.is_empty())?,
                    region: read("AWS_REGION", &|value| is_plain_name(value, 5, 32))?,
                })),
                false => None,
            };
            (size, None, credentials)
        }
        true => {
            let endpoint = read("CREDENTIAL_ENCLAVE_LOG_ENDPOINT", &|value| {
                is_plain_text(value)
                    && (value.starts_with("http://") || value.starts_with("https://"))
            })?;
            let key = LocalKey {
                access_key_id: read("CREDENTIAL_ENCLAVE_LOG_ACCESS_KEY_ID", &is_plain_text)?,
                secret_access_key: read(
                    "CREDENTIAL_ENCLAVE_LOG_SECRET_ACCESS_KEY",
                    &is_plain_text,
                )?,
            };
            let credentials: Option<Arc<dyn Source>> = match holds_delegations {
                true => Some(Arc::new(key)),
                false => None,
            };
            (None, Some(endpoint), credentials)
        }
    };
    Ok(Settings {
        values: BootValues {
            env,
            role,
            log,
            slots,
            log_endpoint,
        },
        enclave,
        credentials,
    })
}

/// Resolves when the process is asked to end. Returns the name of the signal.
async fn termination(terminate: &mut Signal, interrupt: &mut Signal) -> &'static str {
    tokio::select! {
        _ = terminate.recv() => "SIGTERM",
        _ = interrupt.recv() => "SIGINT",
    }
}

/// The time of the host program, in milliseconds since the Unix epoch.
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}

/// The node the host program started, as the end of the program sees it.
enum Started {
    /// An enclave: `nitro-cli` ends it.
    Enclave,
    /// A development node: the task that holds the child process ends it when it is told to,
    /// and resolves when the process is gone.
    Local {
        end: oneshot::Sender<()>,
        ended: tokio::task::JoinHandle<()>,
    },
}

impl Started {
    /// Ends the node and waits for its end.
    async fn end(self) {
        log("node: ending");
        match self {
            Started::Enclave => {
                match tokio::task::spawn_blocking(launch::terminate_enclave).await {
                    Ok(Ok(())) => log("node: the enclave ended"),
                    Ok(Err(reason)) => log(&format!("node: {reason}")),
                    Err(_) => log("node: the end of the enclave did not complete"),
                }
            }
            Started::Local { end, ended } => {
                let _ = end.send(());
                let _ = ended.await;
                log("node: the development node ended");
            }
        }
    }
}

/// Holds the child process of a development node: confirms the end of the node to `watch`
/// when the process ends on its own, and ends the process when `end` is sent.
async fn hold_local_node(
    mut node: LocalNode,
    watch: Arc<EnclaveWatch>,
    end: oneshot::Receiver<()>,
) {
    tokio::select! {
        reason = node.ended() => {
            log(&format!("node: the development node {reason}"));
            watch.end();
        }
        _ = end => node.end().await,
    }
}

/// Makes the inbound relay take no further connection.
async fn close_the_door(door: &InboundDoor) {
    if door.close().await {
        log("shutdown: the inbound relay takes no further connection");
    }
}

async fn run(settings: Settings) -> Result<(), String> {
    let Settings {
        values,
        enclave,
        credentials,
    } = settings;
    log(&format!("version {}", env!("CARGO_PKG_VERSION")));
    log(&format!(
        "boot values: env {}, role {}, log store {} in {} of the account {} with {} buckets, {} slots",
        values.env,
        values.role,
        values.log.name,
        values.log.region,
        values.log.account,
        values.log.buckets,
        values.slots
    ));
    match descriptors::raise_limit() {
        Some((soft, hard)) => log(&format!("descriptors: limit {soft}, hard limit {hard}")),
        None => log("descriptors: the platform has no limit of open descriptors"),
    }

    // The handlers exist before the node starts: from here on a termination signal is
    // something this function reads.
    let mut terminate = signal(SignalKind::terminate())
        .map_err(|error| format!("cannot handle SIGTERM: {error}"))?;
    let mut interrupt = signal(SignalKind::interrupt())
        .map_err(|error| format!("cannot handle SIGINT: {error}"))?;

    // Every listener is open before the node starts: a port that cannot be opened ends the
    // program before there is a node.
    let status_address = SocketAddr::from((Ipv4Addr::UNSPECIFIED, STATUS_PORT));
    let status_listener = relay::listen_tcp(status_address, relay::LISTEN_BACKLOG)
        .map_err(|error| format!("cannot listen on TCP {status_address}: {error}"))?;
    let inbound_address = SocketAddr::from((Ipv4Addr::UNSPECIFIED, INBOUND_PORT));
    let inbound_listener = relay::listen_tcp(inbound_address, relay::INBOUND_LISTEN_BACKLOG)
        .map_err(|error| format!("cannot listen on TCP {inbound_address}: {error}"))?;
    // An enclave reaches the outside through the egress relay. A development node opens its
    // connections itself.
    let egress = match enclave {
        Some(_) => {
            let listener = VsockListener::bind(egress::EGRESS_PORT).map_err(|error| {
                format!(
                    "cannot listen on vsock port {}: {error}",
                    egress::EGRESS_PORT
                )
            })?;
            // The queue of the listener holds the connections the node opens at once. A kernel
            // that refuses the length leaves the listener with its default queue.
            match listener.widen_backlog() {
                Ok(backlog) => log(&format!("egress: vsock listener backlog {backlog}")),
                Err(error) => log(&format!(
                    "egress: the backlog of the vsock listener stays at the default: {error}"
                )),
            }
            Some((listener, Arc::new(EgressCounters::default())))
        }
        None => None,
    };

    let node: Arc<dyn NodeConnector> = match enclave {
        Some(_) => Arc::new(VsockNode),
        None => Arc::new(TcpNode),
    };
    let inbound_counters = Arc::new(InboundCounters::default());
    let watch = EnclaveWatch::new();
    let terminating = Arc::new(AtomicBool::new(false));
    // The tasks that accept connections serve each connection on a task of its own. The
    // program cannot do without the tasks that accept (`faults::vital`).
    tokio::spawn(vital(status::serve(
        status_listener,
        Arc::new(Surface::new(
            node.clone(),
            egress.as_ref().map(|(_, counters)| counters.clone()),
            inbound_counters.clone(),
            watch.clone(),
            terminating.clone(),
            &values.env,
            &values.role,
        )),
    )));
    if let Some((listener, counters)) = egress {
        tokio::spawn(vital(egress::serve(
            listener,
            Arc::new(TcpOutbound),
            counters,
        )));
    }

    // A termination signal during the start ends the program at once: the node has taken no
    // call yet.
    log("node: starting");
    let started = match enclave {
        Some((cpu_count, memory_mib)) => {
            log(&format!(
                "node: an enclave with {cpu_count} vCPUs and {memory_mib} MiB of memory"
            ));
            tokio::select! {
                outcome = tokio::task::spawn_blocking(move || launch::run_enclave(cpu_count, memory_mib)) => {
                    outcome.map_err(|_| "the start of the enclave did not complete".to_string())??;
                }
                signal_name = termination(&mut terminate, &mut interrupt) => {
                    return Err(format!("{signal_name} during the start of the enclave"));
                }
            }
            tokio::spawn(vital(watch::keep_watching(
                watch.clone(),
                launch::describe_enclaves,
                node.clone(),
            )));
            Started::Enclave
        }
        None => {
            log(&format!("node: the development node {}", launch::NODE_PATH));
            let local = LocalNode::start(launch::NODE_PATH)?;
            let (end, told) = oneshot::channel();
            let ended = tokio::spawn(vital(hold_local_node(local, watch.clone(), told)));
            Started::Local { end, ended }
        }
    };
    log("node: started");

    // The boot values, once the node answers. A termination signal and the end of the node
    // are read here as well: a node that never answers does not hold the program.
    let booting = async {
        boot::first_answer(node.as_ref()).await;
        boot::give(node.as_ref(), &values).await
    };
    let booted = tokio::select! {
        booted = booting => Some(booted),
        signal_name = termination(&mut terminate, &mut interrupt) => {
            log(&format!("{signal_name}: shutting down before the node took its boot values"));
            None
        }
        _ = watch.wait_ended() => {
            started.end().await;
            return Err("the node ended on its own before it took its boot values".to_string());
        }
    };
    match booted {
        None => {
            terminating.store(true, Ordering::SeqCst);
            started.end().await;
            return Ok(());
        }
        Some(Err(refused)) => {
            started.end().await;
            return Err(format!(
                "the node refused its boot values with the status {} {}",
                refused.status, refused.code
            ));
        }
        Some(Ok(identifier)) => log(&format!("boot: the node {identifier} took its boot values")),
    }

    if let Some(source) = credentials {
        tokio::spawn(vital(credentials::keep_supplied(
            node.clone(),
            source,
            now_ms,
        )));
    }
    // The planned termination closes the door of the inbound relay before the node ends.
    let (inbound_door, door_order) = relay::inbound_door();
    tokio::spawn(vital(relay::serve(
        inbound_listener,
        node.clone(),
        inbound_counters.clone(),
        door_order,
    )));

    // The host program ends on a termination signal, or when the watch confirmed that the
    // node ended on its own: the state of the node is gone then, and the one recovery is the
    // restart of the container with a new node.
    let node_ended = tokio::select! {
        signal_name = termination(&mut terminate, &mut interrupt) => {
            log(&format!("{signal_name}: shutting down"));
            false
        }
        _ = watch.wait_ended() => {
            log("node: ended on its own, the container restarts with a new node");
            true
        }
    };
    // From here on the pod is not ready: no caller is to choose it.
    terminating.store(true, Ordering::SeqCst);
    if !node_ended {
        let wait =
            shutdown::Wait::begin(node.as_ref(), inbound_counters.pipes(), &inbound_door).await;
        log(&wait.finish_unless_ended(&watch).await.line());
    }
    // The wait closed the door when the node was in the middle of nothing. A wait that ended
    // at its limit, and a node that ended on its own, close it here: a connection the relay
    // took from now on would reach no node.
    close_the_door(&inbound_door).await;
    started.end().await;
    if node_ended || watch.ended() {
        return Err("the node ended on its own".to_string());
    }
    Ok(())
}

fn main() -> ExitCode {
    // From here on a panic is counted and logged with its place (`faults`).
    faults::report();
    if std::env::args().len() > 1 {
        eprintln!("usage: credential-enclave-host (its settings are environment variables)");
        return ExitCode::from(2);
    }
    let settings = match settings(&variable) {
        Ok(settings) => settings,
        Err(name) => {
            eprintln!("credential-enclave-host: {name} is not set or does not have its form");
            return ExitCode::FAILURE;
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => {
            eprintln!("credential-enclave-host: cannot start the runtime");
            return ExitCode::FAILURE;
        }
    };
    let outcome = runtime.block_on(vital(run(settings)));
    // The relays and the status server end with the process: nothing waits for their tasks.
    runtime.shutdown_background();
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("credential-enclave-host: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn environment(pairs: &[(&'static str, &'static str)]) -> BTreeMap<&'static str, &'static str> {
        pairs.iter().copied().collect()
    }

    fn read(environment: &BTreeMap<&'static str, &'static str>) -> Result<Settings, &'static str> {
        settings(&|name| {
            environment
                .get(name)
                .filter(|value| !value.is_empty())
                .map(|value| value.to_string())
        })
    }

    fn prod_call() -> BTreeMap<&'static str, &'static str> {
        environment(&[
            ("CREDENTIAL_ENCLAVE_ENV", "prod"),
            ("CREDENTIAL_ENCLAVE_ROLE", "call"),
            ("CREDENTIAL_ENCLAVE_CPU_COUNT", "2"),
            ("CREDENTIAL_ENCLAVE_MEMORY_MIB", "4096"),
            ("CREDENTIAL_ENCLAVE_SLOTS", "512"),
            (
                "CREDENTIAL_ENCLAVE_LOG_NAME",
                "character-credential-log-prod",
            ),
            ("CREDENTIAL_ENCLAVE_LOG_REGION", "us-west-2"),
            ("CREDENTIAL_ENCLAVE_LOG_ACCOUNT", "000000000000"),
            ("CREDENTIAL_ENCLAVE_LOG_BUCKETS", "1024"),
            ("AWS_ROLE_ARN", "arn:aws:iam::000000000000:role/example"),
            (
                "AWS_WEB_IDENTITY_TOKEN_FILE",
                "/var/run/secrets/eks.amazonaws.com/serviceaccount/token",
            ),
            ("AWS_REGION", "us-west-2"),
        ])
    }

    fn local(role: &'static str) -> BTreeMap<&'static str, &'static str> {
        environment(&[
            ("CREDENTIAL_ENCLAVE_ENV", "local"),
            ("CREDENTIAL_ENCLAVE_ROLE", role),
            ("CREDENTIAL_ENCLAVE_SLOTS", "64"),
            ("CREDENTIAL_ENCLAVE_LOG_NAME", "credential-log-local"),
            ("CREDENTIAL_ENCLAVE_LOG_REGION", "us-west-2"),
            ("CREDENTIAL_ENCLAVE_LOG_ACCOUNT", "000000000000"),
            ("CREDENTIAL_ENCLAVE_LOG_BUCKETS", "4"),
            (
                "CREDENTIAL_ENCLAVE_LOG_ENDPOINT",
                "http://credential-log-store.character.svc.cluster.local:9000",
            ),
            ("CREDENTIAL_ENCLAVE_LOG_ACCESS_KEY_ID", "000000000000"),
            ("CREDENTIAL_ENCLAVE_LOG_SECRET_ACCESS_KEY", "local-secret"),
        ])
    }

    #[test]
    fn the_settings_of_an_enclave_hold_its_size_and_the_role_of_its_service_account() {
        let settings = read(&prod_call()).ok().unwrap();
        assert_eq!(settings.enclave, Some((2, 4096)));
        assert!(settings.credentials.is_some());
        assert_eq!(
            String::from_utf8(settings.values.body()).unwrap(),
            r#"{"env":"prod","role":"call","log":{"name":"character-credential-log-prod","region":"us-west-2","account":"000000000000","buckets":1024},"slots":512}"#
        );
        // A node of the role send writes no record: its pod reads no role of AWS and gets no
        // credentials.
        let mut send = prod_call();
        send.insert("CREDENTIAL_ENCLAVE_ROLE", "send");
        for name in ["AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_REGION"] {
            send.remove(name);
        }
        let settings = read(&send).ok().unwrap();
        assert!(settings.credentials.is_none());
        assert_eq!(settings.values.role, "send");
    }

    #[test]
    fn the_settings_of_the_env_local_hold_the_store_and_no_enclave() {
        let settings = read(&local("reserve")).ok().unwrap();
        assert_eq!(settings.enclave, None);
        assert!(settings.credentials.is_some());
        assert_eq!(
            settings.values.log_endpoint.as_deref(),
            Some("http://credential-log-store.character.svc.cluster.local:9000")
        );
        assert!(read(&local("send")).ok().unwrap().credentials.is_none());
    }

    #[test]
    fn a_variable_that_is_missing_or_malformed_is_named() {
        for name in prod_call().keys() {
            let mut environment = prod_call();
            environment.remove(name);
            assert_eq!(read(&environment).err(), Some(*name), "{name}");
            let mut environment = prod_call();
            environment.insert(name, "");
            assert_eq!(read(&environment).err(), Some(*name), "{name}");
        }
        for name in local("call").keys() {
            let mut environment = local("call");
            environment.remove(name);
            assert_eq!(read(&environment).err(), Some(*name), "{name}");
        }
        for (name, value) in [
            ("CREDENTIAL_ENCLAVE_ENV", "staging"),
            ("CREDENTIAL_ENCLAVE_ENV", "PROD"),
            ("CREDENTIAL_ENCLAVE_ROLE", "forward"),
            ("CREDENTIAL_ENCLAVE_CPU_COUNT", "0"),
            ("CREDENTIAL_ENCLAVE_CPU_COUNT", "two"),
            ("CREDENTIAL_ENCLAVE_MEMORY_MIB", "04096"),
            ("CREDENTIAL_ENCLAVE_MEMORY_MIB", "4 GiB"),
            ("CREDENTIAL_ENCLAVE_SLOTS", "0"),
            ("CREDENTIAL_ENCLAVE_SLOTS", "65537"),
            ("CREDENTIAL_ENCLAVE_LOG_NAME", "Upper-Case"),
            ("CREDENTIAL_ENCLAVE_LOG_NAME", "ab"),
            ("CREDENTIAL_ENCLAVE_LOG_REGION", "us west 2"),
            ("CREDENTIAL_ENCLAVE_LOG_ACCOUNT", "00000000000"),
            ("CREDENTIAL_ENCLAVE_LOG_ACCOUNT", "00000000000a"),
            ("CREDENTIAL_ENCLAVE_LOG_BUCKETS", "0"),
            ("CREDENTIAL_ENCLAVE_LOG_BUCKETS", "10001"),
            ("AWS_ROLE_ARN", "arn with a blank"),
        ] {
            let mut environment = prod_call();
            environment.insert(name, value);
            assert_eq!(read(&environment).err(), Some(name), "{name}={value}");
        }
        let mut environment = local("call");
        environment.insert(
            "CREDENTIAL_ENCLAVE_LOG_ENDPOINT",
            "credential-log-store:9000",
        );
        assert_eq!(
            read(&environment).err(),
            Some("CREDENTIAL_ENCLAVE_LOG_ENDPOINT")
        );
    }
}
