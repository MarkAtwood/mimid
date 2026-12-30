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

/// The verbs the Halloy alias file names, each once, with the `-all`
/// variants folded back into the verb they belong to: the file is a
/// table of alias names, and the set under test is the command set.
fn halloy_names(source: &str) -> Vec<String> {
    let mut names = Vec::new();
    for line in source.lines() {
        let Some((alias, _)) = line.split_once(" = ") else {
            continue;
        };
        let Some(verb) = alias.strip_prefix("mimi-") else {
            continue;
        };
        let verb = verb.strip_suffix("-all").unwrap_or(verb);
        if names.last().map(String::as_str) != Some(verb) {
            names.push(verb.to_owned());
        }
    }
    names
}

/// The verbs Halloy's command card names, the same way.
fn halloy_card_names(source: &str) -> Vec<String> {
    let mut names = Vec::new();
    for line in source.lines() {
        let Some(rest) = line.strip_prefix("| `/mimi-") else {
            continue;
        };
        let Some((alias, _)) = rest.split_once("` |") else {
            continue;
        };
        let verb = alias.strip_suffix("-all").unwrap_or(alias);
        if names.last().map(String::as_str) != Some(verb) {
            names.push(verb.to_owned());
        }
    }
    names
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
        (
            "halloy/aliases.toml",
            halloy_names(&read("halloy/aliases.toml")),
        ),
        (
            "halloy/COMMANDS.md",
            halloy_card_names(&read("halloy/COMMANDS.md")),
        ),
    ] {
        assert_eq!(actual, expected, "{path}");
    }
}

/// The Lounge loads its table from its own package directory, so the
/// pack carries a copy. A copy that drifts is a pack that offers
/// commands the service does not have, or hides ones it does.
#[test]
fn the_lounge_s_packaged_json_is_byte_identical_to_the_root_one() {
    assert_eq!(read("thelounge/verbs.json"), read("verbs.json"));
}

/// Halloy sends nothing for a `$1-` alias with no argument and drops
/// what follows an alias with no placeholder, so which form a verb gets
/// is decided by its usage line and not by hand.
#[test]
fn halloy_aliases_take_arguments_exactly_where_the_usage_line_does() {
    let source = read("halloy/aliases.toml");
    let body = |alias: &str| -> String {
        source
            .lines()
            .find_map(|line| {
                line.strip_prefix(&format!("{alias} = "))?
                    .strip_prefix('"')?
                    .strip_suffix('"')
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| panic!("{alias} is not in halloy/aliases.toml"))
    };
    for entry in client_pack::common() {
        let alias = format!("mimi-{}", entry.name);
        let rest = entry
            .usage
            .strip_prefix(entry.name)
            .unwrap_or_default()
            .trim();
        match rest.chars().next() {
            // `rooms`: no placeholder, and nothing after the verb.
            None => assert_eq!(body(&alias), format!("/raw MIMID {}", entry.name)),
            // `catalogue [<text>]`: both forms, because `$1-` alone
            // would refuse the bare command and a bare alias alone
            // would drop the text.
            Some('[') => {
                assert_eq!(body(&alias), format!("/raw MIMID {} $1-", entry.name));
                assert_eq!(
                    body(&format!("{alias}-all")),
                    format!("/raw MIMID {}", entry.name)
                );
            }
            // `ban <room> <user>`: one form, which requires an argument.
            Some(_) => assert_eq!(body(&alias), format!("/raw MIMID {} $1-", entry.name)),
        }
        assert!(!body(&alias).ends_with(' '), "{alias} ends in a space");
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

/// Every pack suite asserts exact sent lines through the helper for its
/// language, so one pack cannot quietly compare something weaker. Each
/// language spells the names its own way; what must match is the set of
/// things a suite can ask for.
#[test]
fn the_pack_harness_has_sent_line_assertions_for_every_script_language() {
    for (path, names) in [
        (
            "harness/sent_lines.py",
            [
                "assert_sent_lines",
                "mimid_line",
                "squery_line",
                "privmsg_line",
                "service_reply_texts",
            ],
        ),
        (
            "harness/MIMI/Test/SentLines.pm",
            [
                "assert_sent_lines",
                "mimid_line",
                "squery_line",
                "privmsg_line",
                "service_reply_texts",
            ],
        ),
        (
            "harness/sent_lines.js",
            [
                "assertSentLines",
                "mimidLine",
                "squeryLine",
                "privmsgLine",
                "serviceReplyTexts",
            ],
        ),
    ] {
        let source = read(path);
        for name in names {
            assert!(
                source.contains(name),
                "{path} does not define {name} for the packs"
            );
        }
    }
}
