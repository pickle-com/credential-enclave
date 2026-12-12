//! `credential-enclave-verify`: the program with which anyone outside the operator verifies a
//! node and a release of the credential enclave.
//!
//! ```text
//! credential-enclave-verify node MATERIAL --env ENV --log-name NAME --log-region REGION
//!                                --log-account ACCOUNT --log-buckets COUNT
//! credential-enclave-verify proof PROOF --kind KIND [--file FILE]
//!                                [--operator-signature SIGNATURE --env ENV]
//! credential-enclave-verify definitions FILE [--opening OPENING]...
//! credential-enclave-verify hidden OPENING
//! credential-enclave-verify statement STATEMENT PROOF
//! ```
//!
//! | Subcommand | What it does |
//! | --- | --- |
//! | `node` | verifies a node from its verification material, as a device and another node do before they hand it a key: the attestation document, the proof of its node release, the operator signature, and the env and the log store it writes its records to |
//! | `proof` | verifies the proof of a release and writes its release statement. With `--file` the SHA-256 of that file is the one the statement states. With `--operator-signature` and `--env` the operator signature approves that release for that env |
//! | `definitions` | judges whether a definition file keeps the rules of the provider definitions. With `--opening`, judges whether each opening gives the name of a hidden definition of the file, and writes the definition a node makes of it |
//! | `hidden` | judges whether the opening of a hidden definition keeps the rules of openings, and writes the name a definition file states it by (the hash of the bytes of the opening) and the definition a node makes of it |
//! | `statement` | judges whether the release statement of a proof is the `statement.json` of a build of your own: the same release, the same commit and the same measurement |
//!
//! The tool calls the functions of the `protocol` crate a node calls, with the trust that is
//! compiled into the node program (`protocol/trust/`). So its verdict is the verdict of a node
//! built from the same commit. It sends no request: it reads the files of its arguments and
//! judges.
//!
//! The verification material of a node is what the backend hands to a signed-in account for
//! the nodes that account uses, in the form a device receives it. The four values of the log
//! store of an env are published in the README of the repository.
//!
//! The verdict goes to the standard output and what explains it to the standard error. `proof`
//! writes the release statement it verified, as one line of JSON, and nothing else to the
//! standard output, and it writes nothing there for a proof that does not verify.
//!
//! Exit status: 0 verified, 1 not verified, 2 no verdict (the arguments, or a file that cannot
//! be read).

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr, clippy::dbg_macro)]

mod arguments;
mod commands;

use std::io::Write;
use std::process::ExitCode;

use arguments::USAGE;
use commands::{End, NO_VERDICT};

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let end = match arguments::parse(&arguments) {
        Ok(command) => commands::run(&command),
        Err(reason) => End {
            status: NO_VERDICT,
            output: String::new(),
            error: format!("credential-enclave-verify: {reason}\n{USAGE}\n"),
        },
    };
    // A reader that closed its end takes nothing more: the status is the verdict either way.
    let _ = std::io::stdout().write_all(end.output.as_bytes());
    let _ = std::io::stderr().write_all(end.error.as_bytes());
    ExitCode::from(end.status)
}
