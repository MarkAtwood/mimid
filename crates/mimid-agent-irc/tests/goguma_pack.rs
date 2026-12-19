//! Offline conformance for the config-only Goguma pack.
//!
//! The test reads the files a user installs, not the generator's idea of
//! them: every common MIMI verb must be on the generated command card,
//! no secret, media, operator or transport-only verb may appear there,
//! and the README must point at `setup goguma`, the `ircs://` URL, the
//! raw `MIMID` and `SQUERY` service forms, and the client-log risk.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use mimid_agent_irc::client_pack::{self, Class};

fn goguma_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../clients/irc/goguma")
}

fn read(name: &str) -> String {
    let path = goguma_dir().join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// The command names in the card's table, in file order.
fn card_names(card: &str) -> Vec<String> {
    card.lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("| `")?;
            let (name, _) = rest.split_once("` |")?;
            Some(name.to_owned())
        })
        .collect()
}

/// Whether `name` occurs in `text` as a command word rather than as part
/// of another word (`call` in `recall`, for example).
fn mentions_command(text: &str, name: &str) -> bool {
    let is_word = |c: char| c.is_ascii_alphanumeric() || c == '-';
    text.match_indices(name).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + name.len()..].chars().next();
        !before.is_some_and(is_word) && !after.is_some_and(is_word)
    })
}

#[test]
fn the_card_holds_every_common_verb_and_no_other_verb() {
    let card = read("COMMANDS.md");
    let expected: Vec<String> = client_pack::common()
        .map(|entry| entry.name.to_owned())
        .collect();
    assert_eq!(card_names(&card), expected);

    for entry in client_pack::common() {
        let row = format!(
            "| `{}` | `{}` | {} |",
            entry.name,
            entry.usage.replace('|', "\\|"),
            entry.summary.replace('|', "\\|")
        );
        assert!(
            card.lines().any(|line| line == row),
            "COMMANDS.md has no exact row for {}: {row:?}",
            entry.name
        );
    }

    for entry in client_pack::CATALOGUE
        .iter()
        .filter(|entry| entry.class != Class::Common)
    {
        assert!(
            !mentions_command(&card, entry.name),
            "{} ({}) appears in the common command card",
            entry.name,
            entry.class.as_str()
        );
    }
}

#[test]
fn the_readme_points_at_setup_the_url_and_the_raw_service_forms() {
    let readme = read("README.md");
    // Markdown source wraps; judge the rendered words rather than the
    // line breaks between them.
    let flat = readme.split_whitespace().collect::<Vec<_>>().join(" ");
    for needle in [
        "mimid-agent <config> setup goguma <device>",
        "app password",
        "TLS",
        "SASL PLAIN",
        "QR code",
        "ircs://<nick>@<host>:<port>",
        "/quote MIMID <usage>",
        "/quote PRIVMSG *mimid :<usage>",
        "SQUERY *mimid :<usage>",
        "NOTICE",
        "no extension API",
        "Client-log warning",
        "Never send a secret command to a room",
    ] {
        assert!(flat.contains(needle), "README.md does not say {needle:?}");
    }
}

#[test]
fn the_readme_states_the_exclusions_and_gives_no_secret_alias() {
    let readme = read("README.md");
    for needle in [
        "**Secret:** `password`, `passwords` and `media-secret`",
        "**Media:** `call`, `start-call`, `call-signal` and `rekey`",
        "**Operator:** `users`",
        "**Transport-only:** `dcc` and `xdcc`",
    ] {
        assert!(
            readme.contains(needle),
            "README.md does not list {needle:?}"
        );
    }

    // The exclusions may be named, but no secret command may be offered
    // as a client-side alias or a ready-made service line.
    for entry in client_pack::CATALOGUE
        .iter()
        .filter(|entry| entry.class == Class::Secret)
    {
        for pattern in [
            format!("/mimi {}", entry.name),
            format!("/alias {}", entry.name),
            format!("/quote MIMID {}", entry.name),
            format!("/quote PRIVMSG *mimid :{}", entry.name),
            format!("/msg *mimid {}", entry.name),
        ] {
            assert!(
                !readme.contains(&pattern),
                "README.md presents a secret command as a command to run: {pattern:?}"
            );
        }
    }
    assert!(
        !readme.contains("/mimi <usage>"),
        "Goguma has no extension API and therefore no /mimi alias"
    );
}
