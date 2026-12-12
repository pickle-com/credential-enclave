//! The arguments of the tool: one subcommand, its files and its options.

use credential_enclave_protocol::binding::{Env, LogStore};
use credential_enclave_protocol::release::ReleaseKind;

/// How the tool is called.
pub const USAGE: &str = "\
usage:
  credential-enclave-verify node MATERIAL --env ENV --log-name NAME --log-region REGION
                                 --log-account ACCOUNT --log-buckets COUNT
  credential-enclave-verify proof PROOF --kind KIND [--file FILE]
                                 [--operator-signature SIGNATURE --env ENV]
  credential-enclave-verify definitions FILE [--opening OPENING]...
  credential-enclave-verify hidden OPENING
  credential-enclave-verify statement STATEMENT PROOF

  MATERIAL   the verification material of a node:
             {\"document\": ..., \"proof\": ..., \"operator_signature\": ...}
  PROOF      the proof of a release (proof.json)
  KIND       node, program or definitions
  FILE       the source of a secure program or a definition file
  OPENING    the opening of a hidden definition
  SIGNATURE  an operator signature: {\"v\":4,\"env\":...,\"key\":...,\"sig\":...}
  STATEMENT  the statement.json of a build of your own
  ENV        prod, dev, alpha or local

exit status: 0 verified, 1 not verified, 2 no verdict (the arguments or a file)";

/// What the tool is asked to do.
#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    /// Verify a node from its verification material.
    Node {
        material: String,
        env: Env,
        log: LogStore,
    },
    /// Verify the proof of a release.
    Proof {
        proof: String,
        kind: ReleaseKind,
        file: Option<String>,
        /// The file of an operator signature and the env it is verified for.
        operator_signature: Option<(String, Env)>,
    },
    /// Judge a definition file by the rules of the provider definitions, and the openings of
    /// hidden definitions by that file.
    Definitions { file: String, openings: Vec<String> },
    /// Judge the opening of a hidden definition by the rules of openings, and write the name,
    /// the commitment and the definition it gives.
    Hidden { opening: String },
    /// Compare the statement of a build of one's own with the statement of a proof.
    Statement { statement: String, proof: String },
}

/// The options a command line may give more than once.
const REPEATED: [&str; 1] = ["opening"];

/// The words of a command line behind the subcommand: the files in their order, and the
/// options with their values.
struct Words {
    files: Vec<String>,
    options: Vec<(String, String)>,
}

impl Words {
    fn read(words: &[String]) -> Result<Words, String> {
        let mut files = Vec::new();
        let mut options = Vec::new();
        let mut rest = words.iter();
        while let Some(word) = rest.next() {
            match word.strip_prefix("--") {
                Some(name) => {
                    let value = rest
                        .next()
                        .ok_or_else(|| format!("--{name} needs a value"))?;
                    if !REPEATED.contains(&name) && options.iter().any(|(known, _)| known == name) {
                        return Err(format!("--{name} is given twice"));
                    }
                    options.push((name.to_string(), value.clone()));
                }
                None => files.push(word.clone()),
            }
        }
        Ok(Words { files, options })
    }

    /// Takes the value of an option out of the words.
    fn take(&mut self, name: &str) -> Option<String> {
        let index = self.options.iter().position(|(known, _)| known == name)?;
        Some(self.options.remove(index).1)
    }

    /// Takes every value of an option that may be given more than once, in their order.
    fn take_all(&mut self, name: &str) -> Vec<String> {
        let mut values = Vec::new();
        while let Some(value) = self.take(name) {
            values.push(value);
        }
        values
    }

    fn required(&mut self, name: &str) -> Result<String, String> {
        self.take(name)
            .ok_or_else(|| format!("--{name} is missing"))
    }

    /// The files of the command, when there are exactly `count` of them and no option is left.
    fn files<const N: usize>(self) -> Result<[String; N], String> {
        if let Some((name, _)) = self.options.first() {
            return Err(format!("--{name} is no option of this subcommand"));
        }
        <[String; N]>::try_from(self.files)
            .map_err(|files| format!("{} files are given, not {N}", files.len()))
    }
}

fn env(text: &str) -> Result<Env, String> {
    Env::parse(text).ok_or_else(|| format!("{text} is no env: prod, dev, alpha or local"))
}

/// Reads the arguments of the program, without its own name.
pub fn parse(arguments: &[String]) -> Result<Command, String> {
    let (subcommand, rest) = arguments
        .split_first()
        .ok_or_else(|| "no subcommand".to_string())?;
    let mut words = Words::read(rest)?;
    match subcommand.as_str() {
        "node" => {
            let env = env(&words.required("env")?)?;
            let name = words.required("log-name")?;
            let region = words.required("log-region")?;
            let account = words.required("log-account")?;
            let buckets = words.required("log-buckets")?;
            let buckets: u64 = buckets
                .parse()
                .map_err(|_| format!("{buckets} is no number of buckets"))?;
            let log = LogStore::new(&name, &region, &account, buckets)
                .ok_or_else(|| "the four --log values are no log store".to_string())?;
            let [material] = words.files()?;
            Ok(Command::Node { material, env, log })
        }
        "proof" => {
            let kind = words.required("kind")?;
            let kind = ReleaseKind::parse(&kind)
                .ok_or_else(|| format!("{kind} is no kind: node, program or definitions"))?;
            let file = words.take("file");
            if file.is_some() && kind == ReleaseKind::Node {
                return Err(
                    "--file is the source of a program release or the file of a definition \
                     release: a node release has none"
                        .to_string(),
                );
            }
            let operator_signature = match (words.take("operator-signature"), words.take("env")) {
                (Some(signature), Some(stated)) => Some((signature, env(&stated)?)),
                (None, None) => None,
                _ => return Err("--operator-signature and --env are given together".to_string()),
            };
            let [proof] = words.files()?;
            Ok(Command::Proof {
                proof,
                kind,
                file,
                operator_signature,
            })
        }
        "definitions" => {
            let openings = words.take_all("opening");
            let [file] = words.files()?;
            Ok(Command::Definitions { file, openings })
        }
        "hidden" => {
            let [opening] = words.files()?;
            Ok(Command::Hidden { opening })
        }
        "statement" => {
            let [statement, proof] = words.files()?;
            Ok(Command::Statement { statement, proof })
        }
        other => Err(format!("{other} is no subcommand")),
    }
}
