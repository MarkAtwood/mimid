//! The parser and the help filter. Oracles: the IRC service's match as it
//! stood before the parser moved here (mimid-agent-irc's `service`
//! before bead mimid-7n7n.31), whose IRC tests still pass through it,
//! and decision mimid-1wgh.220's list.

use super::*;

const IRC: Dialect = Dialect {
    user: "nick, user URI or name@domain",
    short: "nick",
};

#[test]
fn a_call_description_is_the_rest_of_the_line() {
    assert_eq!(
        after_words(" call  #c\thttps://example.com/j  Join the  Foo ", 3),
        "Join the  Foo "
    );
    assert_eq!(after_words("call #c https://example.com/j", 3), "");
    assert_eq!(after_words("call", 3), "");
}

#[test]
fn commands_parse_as_the_irc_service_read_them() {
    assert_eq!(parse("", &IRC), Command::Help);
    assert_eq!(parse("   ", &IRC), Command::Help);
    assert_eq!(parse("HELP me", &IRC), Command::Help);
    assert_eq!(
        parse("Allow bob@a.example", &IRC),
        Command::Allow("bob@a.example")
    );
    assert_eq!(
        parse("deny", &IRC),
        Command::Usage("usage: deny <nick, user URI or name@domain>".to_owned())
    );
    assert_eq!(
        parse("verify bob code 12345", &IRC),
        Command::Verify("bob", vec!["code", "12345"])
    );
    assert_eq!(
        parse("burn #c   hi  there ", &IRC),
        Command::Burn {
            channel: "#c",
            text: "hi  there "
        }
    );
    assert_eq!(
        parse("burn #c", &IRC),
        Command::Burn {
            channel: "#c",
            text: ""
        }
    );
    assert_eq!(
        parse("call #c", &IRC),
        Command::Usage(CALL_USAGE.to_owned())
    );
    assert_eq!(
        parse("kick #c bob why", &IRC),
        Command::Kick {
            channel: "#c",
            nicks: "bob"
        }
    );
    assert_eq!(
        parse("link #c m1 x", &IRC),
        Command::Link {
            channel: "#c",
            msgid: "m1",
            index: None
        }
    );
    assert_eq!(parse("xdcc SEND #3", &IRC), Command::XdccSend(3));
    assert_eq!(
        parse("xdcc send #0", &IRC),
        Command::Usage("usage: xdcc send #<n>".to_owned())
    );
    assert_eq!(parse("password list", &IRC), Command::Passwords);
    // The sub-command word is compared as typed, as IRC always did.
    assert_eq!(
        parse("password LIST", &IRC),
        Command::Usage("usage: passwords, password add <name>, password revoke <name>".to_owned())
    );
    assert_eq!(
        parse("password add phone", &IRC),
        Command::PasswordAdd("phone")
    );
    assert_eq!(parse("tailnet deny n1", &IRC), Command::TailnetDeny("n1"));
    assert_eq!(parse("frob", &IRC), Command::Unknown("frob".to_owned()));
}

/// Hostile text (AGENTS.md, "Test hostile input"): at and past the
/// limit, NUL and other control characters, bidi and zero-width
/// characters, Unicode whitespace, a flood of words, a non-ASCII command
/// word. Every one parses to something and none panics; what is quoted
/// back is quoted with `{:?}`.
#[test]
fn hostile_text_never_breaks_the_parser() {
    let at = format!("allow {}", "x".repeat(MAX_COMMAND_BYTES - 6));
    assert_eq!(at.len(), MAX_COMMAND_BYTES);
    assert!(matches!(parse(&at, &IRC), Command::Allow(_)));
    let past = format!("{at}x");
    assert_eq!(parse(&past, &IRC), Command::TooLong);
    assert_eq!(
        irc_only(&format!("burn {past}")),
        None,
        "too long is never run"
    );
    // A multi-byte character straddling the limit is counted in bytes.
    let wide = "\u{1F600}".repeat(MAX_COMMAND_BYTES / 4 + 1);
    assert_eq!(parse(&wide, &IRC), Command::TooLong);

    assert_eq!(
        parse("allow\0bob", &IRC),
        Command::Unknown("allow\0bob".to_owned()),
        "NUL is no whitespace: one word"
    );
    assert_eq!(
        parse("\u{202e}help", &IRC),
        Command::Unknown("\u{202e}help".to_owned())
    );
    assert_eq!(
        parse("he\u{200b}lp", &IRC),
        Command::Unknown("he\u{200b}lp".to_owned())
    );
    // Unicode whitespace separates words as ASCII space does.
    assert_eq!(parse("\u{3000}version\u{3000}", &IRC), Command::Version);
    assert_eq!(parse("\u{85}sync", &IRC), Command::Sync);
    // ASCII lowercase only: a Turkish dotted capital I stays itself.
    assert_eq!(
        parse("\u{130}NVITES", &IRC),
        Command::Unknown("\u{130}nvites".to_owned())
    );
    // A flood of words within the limit.
    let flood = format!("verify bob {}", "1 ".repeat(500));
    match parse(&flood, &IRC) {
        Command::Verify(name, rest) => {
            assert_eq!(name, "bob");
            assert_eq!(rest.len(), 500);
        }
        other => panic!("{other:?}"),
    }
    // Quoting an unknown word with {:?} escapes what a terminal or a
    // client would act on.
    let quoted = format!("{:?}", "\u{1b}[2J\0\u{202e}");
    assert!(
        !quoted.contains('\u{1b}') && !quoted.contains('\0'),
        "{quoted}"
    );
    assert!(!quoted.contains('\u{202e}'), "{quoted}");
    // Nothing is a user that cannot be one.
    for bad in [
        "@a.example",
        "bob@",
        "bob@.a",
        "bob@a.",
        "b\0b@a.example",
        "b/b@a.example",
    ] {
        assert_eq!(parse_user_address(bad), None, "{bad:?}");
    }
    for bad in [
        "mimi://a.example/u/",
        "mimi:///u/bob",
        "mimi://a.example/u/b/c",
        "https://a/u/b",
    ] {
        assert_eq!(parse_user_uri(bad), None, "{bad:?}");
    }
    assert_eq!(
        one_line_data("a\r\nb\0c\u{1}d\u{1b}e"),
        "a  b\u{2400}c\u{2401}d e"
    );
}

/// Oracle: decision mimid-1wgh.220's list.
#[test]
fn the_irc_only_commands_are_known_by_their_word() {
    for word in IRC_ONLY {
        assert_eq!(
            irc_only(&format!("  {} x", word.to_uppercase())).as_deref(),
            Some(*word)
        );
    }
    for shared in [
        "help",
        "allow x",
        "identity x",
        "sync",
        "passwords",
        "password add x",
    ] {
        assert_eq!(irc_only(shared), None, "{shared}");
    }
    assert_eq!(irc_only(""), None);
}

/// The system Chat's help lists the commands it takes, each with its
/// continuation lines, and nothing of IRC's.
#[test]
fn the_system_chat_help_lists_what_it_takes() {
    let help = help_for_system_chat();
    let text = help.join("\n");
    assert_eq!(help[0], HELP[0]);
    for taken in [
        "  allow",
        "  identity",
        "  verify <user> code",
        "  password revoke",
        "  whoami",
    ] {
        assert!(text.contains(taken), "{taken}: {text}");
    }
    assert!(
        text.contains("                did:webvh DID, the comparison code"),
        "a continuation line stays with its command: {text}"
    );
    for gone in [
        "  burn",
        "  tailnet",
        "  xdcc",
        "DCC",
        "  password add",
        "JOIN",
        "nick",
    ] {
        assert!(!text.contains(gone), "{gone}: {text}");
    }
}
