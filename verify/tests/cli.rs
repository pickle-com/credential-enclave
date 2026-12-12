//! The exit status and the output of the tool, as a workflow and a script read them. The inputs
//! are the cases of `protocol/vectors.json`. Those cases were made under a trust of the tests,
//! so under the trust that is compiled into the tool they are refused at the check that reads
//! the trust, and the cases that fail before that check fail at their own check.

use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::{json, Value};

fn vectors() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../protocol/vectors.json");
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// A file of the test `name` with the content `content`.
fn file(name: &str, content: &[u8]) -> String {
    let directory =
        std::env::temp_dir().join(format!("credential-enclave-verify-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let path: PathBuf = directory.join(name);
    std::fs::write(&path, content).unwrap();
    path.to_str().unwrap().to_string()
}

fn run(arguments: &[&str]) -> (i32, String, String) {
    let Output {
        status,
        stdout,
        stderr,
    } = Command::new(env!("CARGO_BIN_EXE_credential-enclave-verify"))
        .args(arguments)
        .output()
        .unwrap();
    (
        status.code().unwrap(),
        String::from_utf8(stdout).unwrap(),
        String::from_utf8(stderr).unwrap(),
    )
}

#[test]
fn a_node_is_judged_by_its_material_and_the_values_of_the_verifier() {
    let vectors = vectors();
    let mut judged = 0;
    for (index, case) in vectors["verification"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let verifier = &case["verifier"];
        let material = file(
            &format!("material-{index}.json"),
            case["material"].to_string().as_bytes(),
        );
        let buckets = verifier["log"]["buckets"].to_string();
        let (status, output, _) = run(&[
            "node",
            &material,
            "--env",
            verifier["env"].as_str().unwrap(),
            "--log-name",
            verifier["log"]["name"].as_str().unwrap(),
            "--log-region",
            verifier["log"]["region"].as_str().unwrap(),
            "--log-account",
            verifier["log"]["account"].as_str().unwrap(),
            "--log-buckets",
            &buckets,
        ]);
        let name = case["name"].as_str().unwrap();
        let condition = case["condition"].as_str().unwrap();
        if verifier["local"] == true {
            // The reading a development node makes, with the verdict of the case.
            judged += 1;
            assert_eq!(status, i32::from(!condition.is_empty()), "{name}\n{output}");
            if condition.is_empty() {
                assert!(
                    output.contains(&format!(
                        "node                {}",
                        vectors["binding"]["node"].as_str().unwrap()
                    )),
                    "{name}\n{output}"
                );
                assert!(
                    output.contains("attestation         not checked"),
                    "{output}"
                );
            } else {
                assert!(
                    output.contains(&format!("not verified: {condition}: ")),
                    "{name}\n{output}"
                );
            }
        } else {
            // A document under a root of the tests is no document of an enclave of AWS.
            assert_eq!(status, 1, "{name}\n{output}");
            assert!(
                output.contains("attestation         failed: "),
                "{name}\n{output}"
            );
        }
    }
    assert!(judged >= 3);
}

#[test]
fn a_proof_that_does_not_verify_names_its_check_and_writes_no_statement() {
    let vectors = vectors();
    for (index, case) in vectors["verification"]["proofs"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let proof = file(
            &format!("proof-{index}.json"),
            case["proof"].to_string().as_bytes(),
        );
        let (status, output, error) =
            run(&["proof", &proof, "--kind", case["kind"].as_str().unwrap()]);
        // The checks 1 to 3 do not read the trust. From check 4 on, a proof of the tests is
        // refused at check 4: no certificate authority of the trust issued its certificate.
        let check = match case["check"].as_u64().unwrap() {
            check @ 1..=3 => check,
            _ => 4,
        };
        let name = case["name"].as_str().unwrap();
        assert_eq!(status, 1, "{name}");
        assert_eq!(output, "", "{name}");
        assert!(
            error.starts_with(&format!("not verified: check {check} of the proof: ")),
            "{name}: {error}"
        );
    }
}

#[test]
fn a_definition_file_is_judged_by_the_rules() {
    let committed = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../definitions/definitions.json"
    );
    let (status, output, _) = run(&["definitions", committed]);
    assert_eq!(status, 0, "{output}");
    assert!(output.ends_with("the file keeps the rules of the provider definitions\n"));
    assert!(output.starts_with("sha256              "));

    // A key the rules do not know.
    let unknown = file("definitions-unknown.json", br#"{"example":{"later":1}}"#);
    let (status, output, error) = run(&["definitions", &unknown]);
    assert_eq!((status, output.as_str()), (1, ""));
    assert!(error.starts_with("not verified: "), "{error}");
}

/// The value of a line of a report, by the name the line begins with.
fn reported<'a>(output: &'a str, name: &str) -> Option<&'a str> {
    output
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{name:<20}")))
}

#[test]
fn an_opening_is_judged_by_the_rules_of_openings_and_by_the_file_that_states_it() {
    let vectors = vectors();
    let hidden = &vectors["hidden_definition"];
    let committed = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../definitions/definitions.json"
    );
    let stated: Value = serde_json::from_slice(&std::fs::read(committed).unwrap()).unwrap();
    let cases = hidden["cases"].as_array().unwrap();
    // The opening a file states for a name: two cases of one host under one salt have one
    // name, and a file states one commitment for it.
    let mut openings = std::collections::BTreeMap::new();
    let mut every = stated.clone();
    for (index, case) in cases.iter().enumerate() {
        let name = case["definition_name"].as_str().unwrap();
        let commitment = case["commitment"].as_str().unwrap();
        let opening = file(
            &format!("opening-{index}.json"),
            case["opening_text"].as_str().unwrap().as_bytes(),
        );
        // The opening by itself: the name and the commitment a definition file states it by,
        // and the definition a node makes of it.
        let (status, output, _) = run(&["hidden", &opening]);
        assert_eq!(status, 0, "{output}");
        assert_eq!(reported(&output, "name"), Some(name));
        assert_eq!(reported(&output, "commitment"), Some(commitment));
        let made: Value = serde_json::from_str(reported(&output, "definition").unwrap()).unwrap();
        assert_eq!(made, case["definition"]);
        assert!(
            output.ends_with("the opening keeps the rules of the openings of hidden definitions\n")
        );

        // A file that states the hidden definition takes the opening, and the committed file,
        // which does not state it, does not.
        let mut stating = stated.clone();
        stating[name] = json!({"commitment": commitment});
        every[name] = json!({"commitment": commitment});
        let stating = file(
            &format!("stating-{index}.json"),
            stating.to_string().as_bytes(),
        );
        let (status, output, _) = run(&["definitions", &stating, "--opening", &opening]);
        assert_eq!(status, 0, "{output}");
        assert_eq!(reported(&output, "name"), Some(name));
        assert!(output.ends_with(
            "every opening gives the name and the commitment of a hidden definition of the file\n"
        ));
        let (status, output, error) = run(&["definitions", committed, "--opening", &opening]);
        assert_eq!((status, output.as_str()), (1, ""));
        assert!(error.starts_with("not verified: "), "{error}");
        // A file that states another commitment under that name does not take it either.
        let mut other = stated.clone();
        other[name] = json!({"commitment": "0".repeat(64)});
        let other = file(&format!("other-{index}.json"), other.to_string().as_bytes());
        let (status, output, _) = run(&["definitions", &other, "--opening", &opening]);
        assert_eq!((status, output.as_str()), (1, ""));
        openings.insert(name, opening);
    }
    // Every opening of a file at once.
    let every = file("stating-every.json", every.to_string().as_bytes());
    let mut arguments = vec!["definitions", every.as_str()];
    for opening in openings.values() {
        arguments.extend(["--opening", opening.as_str()]);
    }
    let (status, output, _) = run(&arguments);
    assert_eq!(status, 0, "{output}");
    assert_eq!(
        output
            .lines()
            .filter(|line| line.starts_with("commitment"))
            .count(),
        openings.len()
    );
    assert!(openings.len() > 1 && openings.len() < cases.len());

    // An opening that breaks a rule gives no name and no definition.
    for (index, case) in hidden["refused"].as_array().unwrap().iter().enumerate() {
        let opening = file(
            &format!("refused-opening-{index}.json"),
            case["opening_text"].as_str().unwrap().as_bytes(),
        );
        let (status, output, error) = run(&["hidden", &opening]);
        let name = case["name"].as_str().unwrap();
        assert_eq!((status, output.as_str()), (1, ""), "{name}");
        assert!(error.starts_with("not verified: "), "{name}: {error}");
    }
}

#[test]
fn a_run_without_a_verdict_ends_with_the_status_2() {
    let proof = file("unread-proof.json", b"{}");
    for arguments in [
        &[][..],
        &["proof", &proof],
        &["proof", &proof, "--kind", "image"],
        &["proof", &proof, "--kind", "node", "--file", &proof],
        &["proof", &proof, "--kind", "node", "--env", "prod"],
        &["proof", &proof, "--kind", "node", "--kind", "node"],
        &["proof", "/no/such/file", "--kind", "node"],
        &["node", &proof, "--env", "prod"],
        &["definitions"],
        &["definitions", &proof, "--opening"],
        &["definitions", &proof, "--opening", "/no/such/file"],
        &["definitions", &proof, "--kind", "node"],
        &["hidden"],
        &["hidden", "/no/such/file"],
        &["hidden", &proof, "--opening", &proof],
        &["statement", &proof],
        &["attest", &proof],
    ] {
        let (status, output, error) = run(arguments);
        assert_eq!((status, output.as_str()), (2, ""), "{arguments:?}");
        assert!(error.starts_with("credential-enclave-verify: "), "{error}");
    }
    // A file that is read and states nothing that verifies is a verdict.
    let (status, _, error) = run(&["proof", &proof, "--kind", "node"]);
    assert_eq!(status, 1, "{error}");
    let twice = file("twice.json", br#"{"a":1,"a":2}"#);
    let (status, _, error) = run(&["proof", &twice, "--kind", "node"]);
    assert_eq!(status, 1);
    assert!(error.contains("is not one JSON value"), "{error}");
    let (status, _, error) = run(&["statement", &proof, &proof]);
    assert_eq!(status, 1);
    assert!(error.contains("is no release statement"), "{error}");
}
