//! `credential-enclave-verify`: the program with which anyone outside the operator verifies a
//! node and a release of the credential enclave.
//!
//! ```text
//! credential-enclave-verify node MATERIAL --env ENV --log-name NAME --log-region REGION
//!                                --log-account ACCOUNT --log-buckets COUNT
//! credential-enclave-verify proof PROOF --kind KIND [--file FILE]
//!                                [--operator-signature SIGNATURE --env ENV]
//! credential-enclave-verify definitions FILE
//! credential-enclave-verify opening OPENING
//! credential-enclave-verify statement STATEMENT PROOF
//! credential-enclave-verify binding
//! ```
//!
//! | Subcommand | What it does |
//! | --- | --- |
//! | `node` | verifies a node from its verification material, as a device and another node do before they hand it a key: the attestation document, the proof of its node release, the operator signature, and the env and the log store it writes its records to |
//! | `proof` | verifies the proof of a release and writes its release statement. With `--file` the SHA-256 of that file is the one the statement states. With `--operator-signature` and `--env` the operator signature approves that release for that env |
//! | `definitions` | judges whether a definition file keeps the rules of the provider definitions, and writes the names of its providers and of its hidden definitions |
//! | `opening` | judges whether a file is the opening of a hidden definition a node takes, and writes the name of that definition, its host and its label. The name is the entry of the definition file that opening opens |
//! | `statement` | judges whether the release statement of a proof is the `statement.json` of a build of your own: the same release, the same commit and the same measurement |
//! | `binding` | writes the rules a node built from this commit states in its binding, as one line of JSON: `{"mark":1}` for a source whose nodes keep rule 1 of marking a change of a setting, `{}` for a source whose nodes state no rule. It reads no file and verifies nothing: what it writes is a constant of the source |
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
//! standard output, and it writes nothing there for a proof that does not verify. `binding`
//! writes its one line there.
//!
//! Exit status: 0 verified, 1 not verified, 2 no verdict (the arguments, or a file that cannot
//! be read). `binding` ends with 0. A tool built from a commit before this subcommand ends
//! `binding` with 2 and the words `binding is no subcommand`: a node of such a commit states no
//! rule in its binding.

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
