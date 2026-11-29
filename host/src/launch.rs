//! The start and the end of the node: an enclave through `nitro-cli`, or, in the env `local`,
//! the node program as a child process.
//!
//! ```text
//! nitro-cli run-enclave --eif-path /opt/credential-enclave/enclave.eif \
//!     --cpu-count {CREDENTIAL_ENCLAVE_CPU_COUNT} --memory {CREDENTIAL_ENCLAVE_MEMORY_MIB} --enclave-cid 16
//! nitro-cli describe-enclaves
//! nitro-cli terminate-enclave --all
//!
//! /opt/credential-enclave/credential-enclave --platform local
//! ```
//!
//! The size of the enclave (its vCPUs and its memory) is given by the environment and is no
//! constant of this source. The enclave is never started with the argument of the debug mode.
//! `nitro-cli` writes to the standard output and the standard error of the host program, so
//! its messages and error codes are part of the container log.
//!
//! A development node is the same node program outside an enclave, started by the host program
//! as well: so the boot values, the credentials of the log store, the state of the pod and the
//! planned termination are the same code in every env.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

use crate::relay::ENCLAVE_CID;

/// The program that starts and ends enclaves, found through `PATH`.
const NITRO_CLI: &str = "nitro-cli";
/// The enclave image file of the host image.
pub const EIF_PATH: &str = "/opt/credential-enclave/enclave.eif";
/// The node program of the host image: the development node of the env `local`.
pub const NODE_PATH: &str = "/opt/credential-enclave/credential-enclave";
/// Longest output of `describe-enclaves` the host program puts into its log line.
const DESCRIBE_LINE_BYTES: usize = 4096;

/// Where `nitro-cli` keeps the socket of a running enclave.
const SOCKET_DIRECTORY: &str = "/run/nitro_enclaves";
/// Where `nitro-cli` writes its log and the details of its errors.
const LOG_DIRECTORY: &str = "/var/log/nitro_enclaves";
/// How much of the end of each `nitro-cli` log file is printed after a failed start.
const LOG_TAIL_BYTES: usize = 16 * 1024;

/// The arguments of the start, with the vCPUs of the enclave and its memory in MiB.
fn run_enclave_arguments(cpu_count: u32, memory_mib: u32) -> Vec<String> {
    [
        "run-enclave",
        "--eif-path",
        EIF_PATH,
        "--cpu-count",
        &cpu_count.to_string(),
        "--memory",
        &memory_mib.to_string(),
        "--enclave-cid",
        &ENCLAVE_CID.to_string(),
    ]
    .map(str::to_string)
    .to_vec()
}

/// The arguments of the end: every enclave of this container, which is the one enclave the
/// host program started.
fn terminate_enclave_arguments() -> Vec<String> {
    ["terminate-enclave", "--all"].map(str::to_string).to_vec()
}

/// The arguments of the description: the running enclaves of this container, a JSON list.
fn describe_enclaves_arguments() -> Vec<String> {
    ["describe-enclaves"].map(str::to_string).to_vec()
}

/// The standard output of a program that ran to its end, as one line: every run of whitespace
/// is one space, and the text is cut at [`DESCRIBE_LINE_BYTES`].
fn output_line(program: &str, arguments: &[String]) -> Result<String, String> {
    let output = Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .output()
        .map_err(|error| format!("cannot start {program}: {error}"))?;
    if !output.status.success() {
        let action = arguments.first().map(String::as_str).unwrap_or_default();
        return Err(format!("{program} {action} ended with {}", output.status));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut line = String::new();
    for word in text.split_whitespace() {
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    if line.len() > DESCRIBE_LINE_BYTES {
        let mut end = DESCRIBE_LINE_BYTES;
        while !line.is_char_boundary(end) {
            end -= 1;
        }
        line.truncate(end);
    }
    Ok(line)
}

/// Runs a program to its end with the output streams of the host program.
fn run(program: &str, arguments: &[String]) -> Result<(), String> {
    let status = Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .status()
        .map_err(|error| format!("cannot start {program}: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        let action = arguments.first().map(String::as_str).unwrap_or_default();
        Err(format!("{program} {action} ended with {status}"))
    }
}

/// The end of every `.log` file of a directory, in the order of the file names.
fn log_tails(directory: &Path) -> Vec<(PathBuf, String)> {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "log"))
        .collect();
    paths.sort();
    paths
        .into_iter()
        .filter_map(|path| {
            let bytes = std::fs::read(&path).ok()?;
            let tail = bytes
                .get(bytes.len().saturating_sub(LOG_TAIL_BYTES)..)
                .unwrap_or_default();
            let text = String::from_utf8_lossy(tail).into_owned();
            Some((path, text))
        })
        .collect()
}

/// Starts the enclave with `cpu_count` vCPUs and `memory_mib` MiB of memory and waits until
/// `nitro-cli` reports the start. This call blocks.
///
/// After a failure the log files of `nitro-cli` are printed to the standard error: the files
/// are gone when the container restarts, and the container log is what remains.
pub fn run_enclave(cpu_count: u32, memory_mib: u32) -> Result<(), String> {
    for directory in [SOCKET_DIRECTORY, LOG_DIRECTORY] {
        let _ = std::fs::create_dir_all(directory);
    }
    let outcome = run(NITRO_CLI, &run_enclave_arguments(cpu_count, memory_mib));
    if outcome.is_err() {
        for (path, text) in log_tails(Path::new(LOG_DIRECTORY)) {
            eprintln!("---- {} ----\n{}", path.display(), text.trim_end());
        }
    }
    outcome
}

/// The running enclaves of this container as `nitro-cli` describes them, on one line: the
/// JSON list of enclave objects, `[]` when none runs. This call blocks.
pub fn describe_enclaves() -> Result<String, String> {
    output_line(NITRO_CLI, &describe_enclaves_arguments())
}

/// Ends the enclave. This call blocks.
pub fn terminate_enclave() -> Result<(), String> {
    run(NITRO_CLI, &terminate_enclave_arguments())
}

/// A development node: the node program as a child process of the host program. The process
/// ends when this value is dropped.
pub struct LocalNode {
    child: tokio::process::Child,
}

impl LocalNode {
    /// Starts `program --platform local` with the output streams of the host program.
    pub fn start(program: &str) -> Result<LocalNode, String> {
        LocalNode::start_with(program, &["--platform", "local"])
    }

    fn start_with(program: &str, arguments: &[&str]) -> Result<LocalNode, String> {
        tokio::process::Command::new(program)
            .args(arguments)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map(|child| LocalNode { child })
            .map_err(|error| format!("cannot start {program}: {error}"))
    }

    /// Resolves when the process ended on its own, with how it ended.
    pub async fn ended(&mut self) -> String {
        match self.child.wait().await {
            Ok(status) => describe_exit(status),
            Err(error) => format!("its end cannot be read: {error}"),
        }
    }

    /// Ends the process and waits for its end.
    pub async fn end(&mut self) {
        let _ = self.child.start_kill();
        let _ = self.child.wait().await;
    }
}

fn describe_exit(status: ExitStatus) -> String {
    format!("ended with {status}")
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    /// A new empty directory for one test.
    fn test_directory(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "credential-enclave-host-{name}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        directory
    }

    #[test]
    fn the_enclave_starts_with_the_size_of_the_environment_and_without_the_debug_mode() {
        assert_eq!(
            run_enclave_arguments(2, 4096).join(" "),
            "run-enclave --eif-path /opt/credential-enclave/enclave.eif --cpu-count 2 \
             --memory 4096 --enclave-cid 16"
        );
        assert_eq!(
            run_enclave_arguments(4, 8192).join(" "),
            "run-enclave --eif-path /opt/credential-enclave/enclave.eif --cpu-count 4 \
             --memory 8192 --enclave-cid 16"
        );
        assert_eq!(
            terminate_enclave_arguments().join(" "),
            "terminate-enclave --all"
        );
        assert_eq!(describe_enclaves_arguments(), ["describe-enclaves"]);
    }

    #[test]
    fn a_program_that_fails_or_is_missing_is_an_error() {
        let _alone = crate::testing::CHILD_PROCESSES.blocking_lock();
        let arguments = ["run-enclave".to_string()];
        assert_eq!(run("true", &arguments), Ok(()));
        let failure = run("false", &arguments).unwrap_err();
        assert!(
            failure.starts_with("false run-enclave ended with exit"),
            "{failure}"
        );
        let missing = run("/nonexistent/nitro-cli", &arguments).unwrap_err();
        assert!(
            missing.starts_with("cannot start /nonexistent/nitro-cli: "),
            "{missing}"
        );
    }

    #[test]
    fn the_output_of_a_program_is_one_line() {
        let _alone = crate::testing::CHILD_PROCESSES.blocking_lock();
        let arguments = [
            "[\n  {\n    \"EnclaveID\": \"i-0\",\n    \"State\": \"RUNNING\"\n  }\n]\n".to_string(),
        ];
        assert_eq!(
            output_line("echo", &arguments),
            Ok("[ { \"EnclaveID\": \"i-0\", \"State\": \"RUNNING\" } ]".to_string())
        );
        assert_eq!(
            output_line("echo", &["[]".to_string()]),
            Ok("[]".to_string())
        );
        assert_eq!(output_line("true", &[]), Ok(String::new()));
        let failure = output_line("false", &["describe-enclaves".to_string()]).unwrap_err();
        assert!(
            failure.starts_with("false describe-enclaves ended with exit"),
            "{failure}"
        );
        // A long output is cut at the limit of the line.
        let long = "x".repeat(DESCRIBE_LINE_BYTES + 100);
        let line = output_line("echo", &[long]).unwrap();
        assert_eq!(line.len(), DESCRIBE_LINE_BYTES);
    }

    #[test]
    fn the_ends_of_the_log_files_are_collected() {
        let directory = test_directory("logs");
        std::fs::write(directory.join("nitro_enclaves.log"), "second file\n").unwrap();
        std::fs::write(directory.join("err2026.log"), "first file\n").unwrap();
        std::fs::write(directory.join("other.txt"), "not a log\n").unwrap();
        let long = "x".repeat(LOG_TAIL_BYTES) + "the end";
        std::fs::write(directory.join("z.log"), &long).unwrap();

        let tails = log_tails(&directory);
        let names: Vec<&str> = tails
            .iter()
            .map(|(path, _)| path.file_name().unwrap().to_str().unwrap())
            .collect();
        assert_eq!(names, ["err2026.log", "nitro_enclaves.log", "z.log"]);
        assert_eq!(tails[0].1, "first file\n");
        assert_eq!(tails[1].1, "second file\n");
        assert_eq!(tails[2].1.len(), LOG_TAIL_BYTES);
        assert!(tails[2].1.ends_with("the end"));

        assert!(log_tails(&directory.join("missing")).is_empty());
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[tokio::test]
    async fn a_development_node_is_a_child_process_that_ends_on_its_own_or_is_ended() {
        let _alone = crate::testing::CHILD_PROCESSES.lock().await;
        // A program that ends at once: what `--platform local` means to it does not matter.
        let mut ended = LocalNode::start("true").unwrap();
        assert!(ended.ended().await.starts_with("ended with exit"));
        // A program that stays until it is ended.
        let mut running = LocalNode::start_with("sleep", &["600"]).unwrap();
        let started = std::time::Instant::now();
        running.end().await;
        assert!(running.ended().await.starts_with("ended with signal"));
        assert!(started.elapsed() < std::time::Duration::from_secs(60));
        assert!(LocalNode::start("/nonexistent/credential-enclave").is_err());
    }
}
