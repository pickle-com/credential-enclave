//! The credential enclave node program.
//!
//! ```text
//! credential-enclave --platform {nitro|local}
//! ```
//!
//! The platform is the only argument, and the program reads no environment variable. The
//! other values of a node (its env, its role, its log store, its slots) arrive through
//! `POST /v4/boot`. The node keeps its whole state in memory and writes nothing to disk. It
//! writes nothing of a call to its standard output and standard error: what it writes to its
//! console is one fixed line that says why it did not start.

#![forbid(unsafe_code)]
// A node that ends takes the delegations it holds with it. So no input makes the program
// panic: its code (not the code of its tests) holds no `unwrap`, no `expect`, no `panic!` and
// no index or slice expression that can fail. A place that keeps one of them says, where it
// stands, why no input reaches its failure (`#[expect(clippy::.., reason = "..")]`). A panic
// that happens all the same ends the task of the call it happened in, and so the connection
// of that call: the release profile unwinds.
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
#![deny(clippy::print_stdout, clippy::print_stderr, clippy::dbg_macro)]

mod api;
mod clock;
mod cpu;
mod egress;
mod frame;
mod imap;
mod limits;
mod mail;
mod mail_sessions;
mod oauth;
mod platform;
mod response_check;
mod state;
mod store;
#[cfg(test)]
mod testing;
#[cfg(test)]
mod tests;
mod vault;

use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use credential_enclave_protocol::release::Trust;
use rlimit::Resource;

use clock::{Clock, CALIBRATION_INTERVAL};
use egress::Egress;
use platform::{PlatformError, SharedPlatform};
use state::Node;

/// The release of this build: the name of the tag it was built for, which the build passes
/// as `CREDENTIAL_ENCLAVE_RELEASE` at compile time, or `dev` for a build without a tag.
/// `health` and `attestation` give it out, and the caller finds the proof and the operator
/// signature of the node release by it. No program compares it with the release of another
/// node.
const RELEASE: &str = match option_env!("CREDENTIAL_ENCLAVE_RELEASE") {
    Some(tag) if !tag.is_empty() => tag,
    _ => "dev",
};

const USAGE: &str = "usage: credential-enclave --platform {nitro|local}";

/// The interval at which a node erases what passed its time.
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);

/// The open descriptors the node asks the kernel for at its start. Every connection the node
/// accepts or opens holds one, and the kernel of an enclave starts its first process with a
/// limit of 1,024.
const DESCRIPTOR_LIMIT: u64 = 65_536;

/// Reads the platform name from the arguments.
fn platform_argument(mut arguments: impl Iterator<Item = String>) -> Option<String> {
    let first = arguments.next()?;
    let name = match first.strip_prefix("--platform=") {
        Some(name) => name.to_string(),
        None if first == "--platform" => arguments.next()?,
        None => return None,
    };
    if arguments.next().is_some() {
        return None;
    }
    Some(name)
}

/// Raises the limit of open descriptors of this process to [`DESCRIPTOR_LIMIT`]: the soft
/// limit, and the hard limit when it is below the target. When the kernel refuses the
/// target, the soft limit is raised to the hard limit.
fn raise_descriptor_limit() {
    let Ok((soft, hard)) = Resource::NOFILE.get() else {
        return;
    };
    if soft >= DESCRIPTOR_LIMIT {
        return;
    }
    if Resource::NOFILE
        .set(DESCRIPTOR_LIMIT, hard.max(DESCRIPTOR_LIMIT))
        .is_err()
        && soft < hard
    {
        let _ = Resource::NOFILE.set(hard, hard);
    }
}

/// Takes a new clock correction every 60 seconds. A failed read keeps the last correction,
/// and so does a read that panicked: each correction runs on a thread of its own.
async fn keep_calibrating(platform: SharedPlatform, clock: Arc<Clock>) {
    loop {
        tokio::time::sleep(CALIBRATION_INTERVAL).await;
        let platform = platform.clone();
        let clock = clock.clone();
        let _ = tokio::task::spawn_blocking(move || clock.calibrate(platform.as_ref())).await;
    }
}

/// Erases every 30 seconds what passed its time. Each sweep runs on a task of its own, so a
/// sweep that panicked is followed by the next one.
async fn keep_sweeping(node: Arc<Node>) {
    loop {
        tokio::time::sleep(SWEEP_INTERVAL).await;
        let node = node.clone();
        let _ = tokio::spawn(async move { node.sweep() }).await;
    }
}

/// Resolves when the process is asked to end. An enclave is ended by its parent, so this only
/// matters for the local platform, where the host program ends its child process.
async fn terminated() {
    use tokio::signal::unix::{signal, SignalKind};
    let (Ok(mut terminate), Ok(mut interrupt)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        return std::future::pending().await;
    };
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
}

/// Starts the node and serves its calls until the process is asked to end:
///
/// 1. opens the platform;
/// 2. reads and checks the values every verification starts from;
/// 3. sets the node time;
/// 4. creates the signing key and the sealing key of the node from random bytes;
/// 5. accepts calls. Until the boot values arrive the node answers `health` and `boot` and
///    nothing else.
async fn run(platform_name: &str) -> Result<(), PlatformError> {
    raise_descriptor_limit();
    let platform = platform::select(platform_name)?;
    let trust = Trust::embedded().map_err(PlatformError)?;
    let clock = Arc::new(Clock::start(platform.as_ref())?);
    let memory = limits::read_memory();
    let node = Arc::new(Node::start(
        platform.clone(),
        clock.clone(),
        Egress::new(clock.clone()),
        trust,
        RELEASE,
        memory,
        api::connections_for(memory.map(|memory| memory.total)),
    )?);
    let listener = platform.listen(node.inbound_connections).await?;
    tokio::spawn(keep_calibrating(platform, clock));
    tokio::spawn(keep_sweeping(node.clone()));
    tokio::select! {
        _ = api::serve(listener, api::router(node.clone()), node) => {}
        _ = terminated() => {}
    }
    Ok(())
}

/// Writes why the node did not start to the standard error. The text is a fixed string of
/// the source: no value of a call can reach it.
#[allow(clippy::print_stderr)]
fn diagnostic(text: &'static str) {
    eprintln!("credential-enclave: {text}");
}

fn main() -> ExitCode {
    // A panic writes nothing: its message can hold a value of the call it happened in.
    std::panic::set_hook(Box::new(|_| {}));
    let Some(platform_name) = platform_argument(std::env::args().skip(1)) else {
        diagnostic(USAGE);
        return ExitCode::from(2);
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => {
            diagnostic("cannot start the runtime");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(&platform_name)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(PlatformError(reason)) => {
            diagnostic(reason);
            ExitCode::FAILURE
        }
    }
}
