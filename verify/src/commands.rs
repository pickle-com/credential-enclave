//! The subcommands: five read the files of their arguments and end with a verdict, and
//! `binding` writes a constant of the source.

use std::fmt::Write as _;

use credential_enclave_protocol::binding::{Env, LogStore};
use credential_enclave_protocol::definitions::{hidden_definition, Definitions};
use credential_enclave_protocol::encoding::{hex, read_strict_json};
use credential_enclave_protocol::release::{
    read_statement, verify_operator_signature, verify_proof, ReleaseKind, ReleaseStatement, Trust,
};
use credential_enclave_protocol::verification::{examine_node, Outcome, Verifier};
use credential_enclave_protocol::{FORMAT, MARK};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::arguments::Command;

/// The exit status of a verification that passed.
pub const VERIFIED: u8 = 0;
/// The exit status of a verification that did not pass.
pub const NOT_VERIFIED: u8 = 1;
/// The exit status of a run without a verdict.
pub const NO_VERDICT: u8 = 2;

/// The end of a run: the exit status and what goes to the standard output and to the standard
/// error.
#[derive(Debug, PartialEq, Eq)]
pub struct End {
    pub status: u8,
    pub output: String,
    pub error: String,
}

impl End {
    fn not_verified(reason: impl Into<String>) -> End {
        End {
            status: NOT_VERIFIED,
            output: String::new(),
            error: format!("not verified: {}\n", reason.into()),
        }
    }

    fn no_verdict(reason: impl Into<String>) -> End {
        End {
            status: NO_VERDICT,
            output: String::new(),
            error: format!("credential-enclave-verify: {}\n", reason.into()),
        }
    }
}

/// The bytes of a file. A file that cannot be read ends the run without a verdict.
fn read(path: &str) -> Result<Vec<u8>, End> {
    std::fs::read(path).map_err(|error| End::no_verdict(format!("{path}: {error}")))
}

/// The JSON value of a file, read strictly: one value, and no object names a key twice. A file
/// that is no such value states nothing that verifies.
fn read_json(path: &str) -> Result<Value, End> {
    read_strict_json(&read(path)?)
        .ok_or_else(|| End::not_verified(format!("{path} is not one JSON value")))
}

/// The rules a node built from this source states in its binding, as one line of JSON: the
/// members of a binding that are numbers of rules, with the values the source gives them. The
/// one such member is `mark`, the number of the rule by which the node marks a change of a
/// setting in the log store ([`MARK`]). A source without that rule writes a binding without
/// that member, and this line is `{}` then.
///
/// A release pin names a node release, and the file of the pin that states what the nodes of
/// that release state in their binding is this line of the tool built from the commit of that
/// release.
fn binding() -> End {
    let mut stated = serde_json::Map::new();
    let mark = MARK;
    if mark != 0 {
        stated.insert("mark".to_string(), Value::from(mark));
    }
    End {
        status: VERIFIED,
        output: format!("{}\n", Value::Object(stated)),
        error: String::new(),
    }
}

/// The trust that is compiled into this tool.
fn trust() -> Result<Trust, End> {
    Trust::embedded()
        .map_err(|reason| End::no_verdict(format!("the trust of this build: {reason}")))
}

/// Runs a command.
pub fn run(command: &Command) -> End {
    let ended = match command {
        Command::Node { material, env, log } => node(material, *env, log),
        Command::Proof {
            proof,
            kind,
            file,
            operator_signature,
        } => self::proof(
            proof,
            *kind,
            file.as_deref(),
            operator_signature
                .as_ref()
                .map(|(path, env)| (path.as_str(), *env)),
        ),
        Command::Definitions { file } => definitions(file),
        Command::Opening { file } => opening(file),
        Command::Statement { statement, proof } => statement_of_a_build(statement, proof),
        Command::Binding => Ok(binding()),
    };
    ended.unwrap_or_else(|end| end)
}

/// One line of a report: a name, padded, and a value.
fn line(report: &mut String, name: &str, value: &str) {
    let _ = writeln!(report, "{name:<20}{value}");
}

fn node(material: &str, env: Env, log: &LogStore) -> Result<End, End> {
    let material = read_json(material)?;
    let trust = trust()?;
    let verifier = Verifier {
        trust: &trust,
        env,
        log,
        format: FORMAT,
        local: env == Env::Local,
    };
    let examined = examine_node(&material, &verifier);
    let mut report = String::new();
    for (condition, outcome) in &examined.outcomes {
        let result = match outcome {
            Outcome::Passed => "passed".to_string(),
            Outcome::Failed(reason) => format!("failed: {reason}"),
            Outcome::NotChecked => "not checked".to_string(),
        };
        line(&mut report, condition.name(), &result);
    }
    if let Some(binding) = &examined.binding {
        line(&mut report, "node", &binding.node());
        line(&mut report, "node env", binding.env.as_str());
        line(&mut report, "node role", binding.role.as_str());
        line(
            &mut report,
            "node log",
            &format!(
                "{} {} {} {}",
                binding.log.name(),
                binding.log.region(),
                binding.log.account(),
                binding.log.buckets()
            ),
        );
        line(&mut report, "node format", &binding.format.to_string());
    }
    if let Some(pcrs) = &examined.pcrs {
        for (name, pcr) in ["pcr0", "pcr1", "pcr2"].into_iter().zip(pcrs) {
            line(&mut report, name, &hex(pcr));
        }
    }
    if let Some(statement) = &examined.statement {
        line(&mut report, "release", &statement.release);
        line(&mut report, "git_commit", &statement.git_commit);
    }
    let (status, verdict) = match (examined.failure(), &examined.binding) {
        (Some(unverified), _) => (NOT_VERIFIED, format!("not verified: {unverified}")),
        (None, None) => (
            NOT_VERIFIED,
            "not verified: the binding of the node is not known".to_string(),
        ),
        (None, Some(_)) if verifier.local => (
            VERIFIED,
            "read as a development node: the attestation, the proof and the operator signature \
             are not checked"
                .to_string(),
        ),
        (None, Some(_)) => (VERIFIED, "verified".to_string()),
    };
    let _ = writeln!(report, "{verdict}");
    Ok(End {
        status,
        output: report,
        error: String::new(),
    })
}

fn proof(
    proof: &str,
    kind: ReleaseKind,
    file: Option<&str>,
    operator_signature: Option<(&str, Env)>,
) -> Result<End, End> {
    let proof = read_json(proof)?;
    let trust = trust()?;
    let statement = verify_proof(&proof, kind, &trust).map_err(|error| {
        End::not_verified(format!("check {} of the proof: {error}", error.check()))
    })?;
    let mut notes = format!(
        "verified: the proof of the {} release {} at the commit {}\n",
        kind.as_str(),
        statement.release,
        statement.git_commit
    );
    if let Some(path) = file {
        let digest: [u8; 32] = Sha256::digest(read(path)?).into();
        if statement.sha256() != Some(digest) {
            return Err(End::not_verified(format!(
                "the SHA-256 of {path} is {}, and the release statement states another",
                hex(&digest)
            )));
        }
        let _ = writeln!(
            notes,
            "verified: {path} is the file the release statement states"
        );
    }
    if let Some((path, env)) = operator_signature {
        let signature = read_json(path)?;
        verify_operator_signature(&signature, &statement, env, &trust)
            .map_err(|error| End::not_verified(error.to_string()))?;
        let _ = writeln!(
            notes,
            "verified: the operator signature approves this release for the env {}",
            env.as_str()
        );
    }
    Ok(End {
        status: VERIFIED,
        output: format!("{}\n", statement.to_value()),
        error: notes,
    })
}

fn definitions(file: &str) -> Result<End, End> {
    let bytes = read(file)?;
    let definitions = Definitions::parse(&bytes).map_err(End::not_verified)?;
    let mut report = String::new();
    line(&mut report, "sha256", &hex(&Sha256::digest(&bytes)));
    line(&mut report, "providers", &definitions.names().join(" "));
    line(&mut report, "hidden", &definitions.hidden_names().join(" "));
    let _ = writeln!(
        report,
        "the file keeps the rules of the provider definitions"
    );
    Ok(End {
        status: VERIFIED,
        output: report,
        error: String::new(),
    })
}

/// Judges the opening of a hidden definition as a node does, and names the definition it
/// opens: the entry a definition file has for it, the one host of its addresses, and its
/// label.
fn opening(file: &str) -> Result<End, End> {
    let bytes = read(file)?;
    let (name, definition) = hidden_definition(&bytes).map_err(End::not_verified)?;
    let hidden = definition.hidden();
    let mut report = String::new();
    line(&mut report, "name", &name);
    line(
        &mut report,
        "host",
        hidden.map_or("", |hidden| hidden.host.as_str()),
    );
    line(
        &mut report,
        "label",
        hidden.map_or("", |hidden| hidden.label.as_str()),
    );
    let _ = writeln!(report, "the file keeps the rules of an opening");
    Ok(End {
        status: VERIFIED,
        output: report,
        error: String::new(),
    })
}

/// The release statement a file states, of whatever kind it names.
fn statement_of(path: &str) -> Result<ReleaseStatement, End> {
    let value = read_json(path)?;
    value
        .get("kind")
        .and_then(Value::as_str)
        .and_then(ReleaseKind::parse)
        .and_then(|kind| read_statement(&value, kind))
        .ok_or_else(|| End::not_verified(format!("{path} is no release statement")))
}

fn statement_of_a_build(statement: &str, proof: &str) -> Result<End, End> {
    let built = statement_of(statement)?;
    let proof = read_json(proof)?;
    let trust = trust()?;
    let proved = verify_proof(&proof, built.kind(), &trust).map_err(|error| {
        End::not_verified(format!("check {} of the proof: {error}", error.check()))
    })?;
    let mut report = String::new();
    line(&mut report, "this build", &built.to_value().to_string());
    line(&mut report, "the proof", &proved.to_value().to_string());
    if built != proved {
        let differing: Vec<String> = match (built.to_value(), proved.to_value()) {
            (Value::Object(built), Value::Object(proved)) => built
                .iter()
                .filter(|(key, value)| proved.get(*key) != Some(*value))
                .map(|(key, _)| key.clone())
                .collect(),
            _ => Vec::new(),
        };
        let _ = writeln!(
            report,
            "not verified: the release statement of the proof states another {}",
            differing.join(", ")
        );
        return Ok(End {
            status: NOT_VERIFIED,
            output: report,
            error: String::new(),
        });
    }
    let _ = writeln!(
        report,
        "verified: the release statement of the proof is the one of this build"
    );
    Ok(End {
        status: VERIFIED,
        output: report,
        error: String::new(),
    })
}
