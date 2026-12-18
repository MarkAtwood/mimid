//! Offline conformance for the committed IRC client-pack artifacts.
//!
//! The generator and these tests share one catalogue, but the tests read
//! the installed files back rather than trusting the generator: a stale
//! file, a missing file, or a secret/media/operator command in any common
//! table fails. The language helpers under `clients/irc/harness` hold the
//! sent-line assertion the client-specific suites reuse.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use mimid_agent_irc::client_pack::{self, Class};

fn clients_irc() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../clients/irc")
}

fn read(relative: &str) -> String {
    let path = clients_irc().join(relative);
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn common_names() -> Vec<String> {
    client_pack::common()
        .map(|entry| entry.name.to_owned())
        .collect()
}

fn python_names(source: &str) -> Vec<String> {
    source
        .lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("    \"")?;
            let (name, _) = rest.split_once("\": {")?;
            Some(name.to_owned())
        })
        .collect()
}

fn perl_names(source: &str) -> Vec<String> {
    source
        .lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("    '")?;
            let (name, _) = rest.split_once("' => {")?;
            Some(name.to_owned())
        })
        .collect()
}

fn goguma_names(source: &str) -> Vec<String> {
    source
        .lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("| `")?;
            let (name, _) = rest.split_once("` |")?;
            Some(name.to_owned())
        })
        .collect()
}

#[test]
fn committed_artifacts_match_the_generator() {
    let root = clients_irc();
    for artifact in client_pack::artifacts() {
        let path = root.join(artifact.path);
        let committed = std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        assert_eq!(
            committed,
            artifact.contents,
            "{} is stale; run `cargo run -p mimid-agent-irc --example client_packs`",
            path.display()
        );
    }
}

#[test]
fn json_holds_the_common_catalogue_and_nothing_else() {
    let value: serde_json::Value =
        serde_json::from_str(&read("verbs.json")).expect("verbs.json is JSON");
    let verbs = value["verbs"].as_array().expect("a verbs array");
    let actual: Vec<(String, String, String)> = verbs
        .iter()
        .map(|verb| {
            (
                verb["name"].as_str().expect("a name").to_owned(),
                verb["usage"].as_str().expect("a usage").to_owned(),
                verb["summary"].as_str().expect("a summary").to_owned(),
            )
        })
        .collect();
    let expected: Vec<(String, String, String)> = client_pack::common()
        .map(|entry| {
            (
                entry.name.to_owned(),
                entry.usage.to_owned(),
                entry.summary.to_owned(),
            )
        })
        .collect();
    assert_eq!(actual, expected);
}

#[test]
fn every_client_table_has_exactly_the_common_command_set() {
    let expected = common_names();
    for (path, actual) in [
        (
            "weechat/mimi_commands.py",
            python_names(&read("weechat/mimi_commands.py")),
        ),
        (
            "irssi/mimi_commands.pl",
            perl_names(&read("irssi/mimi_commands.pl")),
        ),
        (
            "goguma/COMMANDS.md",
            goguma_names(&read("goguma/COMMANDS.md")),
        ),
    ] {
        assert_eq!(actual, expected, "{path}");
    }
}

#[test]
fn no_secret_media_operator_or_excluded_name_is_in_a_common_table() {
    let common: BTreeSet<&str> = client_pack::common().map(|entry| entry.name).collect();
    for entry in client_pack::CATALOGUE
        .iter()
        .filter(|entry| entry.class != Class::Common)
    {
        assert!(
            !common.contains(entry.name),
            "{} ({}) is in the common command set",
            entry.name,
            entry.class.as_str()
        );
    }
    assert_eq!(
        client_pack::CATALOGUE
            .iter()
            .filter(|entry| entry.class == Class::Secret)
            .map(|entry| entry.name)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(["media-secret", "password", "passwords"])
    );
    assert_eq!(
        client_pack::CATALOGUE
            .iter()
            .filter(|entry| entry.class == Class::Media)
            .map(|entry| entry.name)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(["call", "call-signal", "rekey", "start-call"])
    );
}

#[test]
fn the_pack_harness_has_sent_line_assertions_for_both_script_clients() {
    for path in ["harness/sent_lines.py", "harness/MIMI/Test/SentLines.pm"] {
        let source = read(path);
        for name in [
            "assert_sent_lines",
            "mimid_line",
            "squery_line",
            "privmsg_line",
            "service_reply_texts",
        ] {
            assert!(
                source.contains(name),
                "{path} does not define {name} for the packs"
            );
        }
    }
}
