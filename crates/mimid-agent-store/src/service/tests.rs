//! The parser and the help filter. Oracles: the IRC service's match as it
//! stood before the parser moved here (mimid-agent-irc's `service`
//! before bead mimid-7n7n.31), whose IRC tests still pass through it,
//! and decision mimid-1wgh.220's list.

use super::*;

const IRC: Dialect = Dialect {
    user: "nick, user URI or name@domain",
    short: "nick",
    room: IRC_ROOM,
    room_name: RoomName::Channel,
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
    // Bead mimid-1wgh.138.3: either form of a message's id, as typed;
    // the handler, not the parser, says which form it is.
    assert_eq!(
        parse("MSGID 01ARZ3NDEKTSV4RRFFQ69G5FAV", &IRC),
        Command::Msgid("01ARZ3NDEKTSV4RRFFQ69G5FAV")
    );
    assert_eq!(parse("msgid x y", &IRC), Command::Msgid("x"));
    assert_eq!(parse("msgid", &IRC), Command::Usage(MSGID_USAGE.to_owned()));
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
        "  catalogue [<text>]",
        "                numbered: links in messages",
        "  lookup <room> [again]",
        "  join <room>",
        "  forget-room <room>",
        "  access <room>",
        "                change whether a room you are in",
    ] {
        assert!(text.contains(taken), "{taken}: {text}");
    }
    assert!(
        text.contains("                did:webvh DID, the comparison code"),
        "a continuation line stays with its command: {text}"
    );
    // create in the system Chat's form (decision mimid-1wgh.344), once.
    let at = help
        .iter()
        .position(|l| l.trim_start().starts_with("create"))
        .unwrap();
    assert_eq!(
        help[at..at + SYSTEM_CHAT_CREATE_HELP.len()],
        *SYSTEM_CHAT_CREATE_HELP
    );
    assert_eq!(text.matches("  create").count(), 1, "{text}");
    for gone in [
        "  burn",
        "  tailnet",
        "  xdcc",
        "DCC",
        "  password add",
        "JOIN",
        "nick",
        "#",
        "find, join, or both (public)\n",
    ] {
        assert!(!text.contains(gone), "{gone}: {text}");
    }
}

/// Decision mimid-1wgh.344 items 1 and 3: with a free-text name, `create`
/// takes every word before the trailing flags as the name, as typed, and
/// at least one word; the usage lines say what a room is in the dialect.
#[test]
fn a_free_text_name_is_every_word_before_the_flags() {
    const TEXT: Dialect = Dialect {
        user: "user URI or name@domain",
        short: "user",
        room: "a room URI or a Chat id",
        room_name: RoomName::Text,
    };
    let create = |name, discoverable, open_join| Command::Create {
        name,
        access: RoomAccess {
            discoverable,
            open_join,
        },
    };
    assert_eq!(
        parse("create Book  club public", &TEXT),
        create("Book  club", true, true)
    );
    assert_eq!(
        parse(" CREATE  #quiet\tplace  ", &TEXT),
        create("#quiet\tplace", false, false)
    );
    assert_eq!(
        parse("create open house Open DISCOVERABLE", &TEXT),
        create("open house", true, true),
        "a flag word inside the name stays in it"
    );
    assert_eq!(parse("create open", &TEXT), create("open", false, false));
    assert_eq!(
        parse("create a\u{202e}b\u{200b} discoverable", &TEXT),
        create("a\u{202e}b\u{200b}", true, false)
    );
    for usage in [
        "create",
        "create   ",
        "create x discoverable private",
        "create x public invite",
    ] {
        assert_eq!(
            parse(usage, &TEXT),
            Command::Usage(create_usage(&TEXT)),
            "{usage}"
        );
    }
    assert!(create_usage(&TEXT).starts_with("usage: create <name> "));
    assert_eq!(
        lookup_usage(&TEXT),
        "usage: lookup <room> [again]; a room is a room URI or a Chat id"
    );
    assert_eq!(
        parse("join", &TEXT),
        Command::Usage("usage: join <room>; a room is a room URI or a Chat id".to_owned())
    );
}

/// Oracle: decisions mimid-1wgh.319 and mimid-1wgh.328, the words of
/// each command; mimid-1wgh.343 item 8, contradictory or unknown words
/// give the usage line.
#[test]
fn the_catalogue_commands_parse() {
    assert_eq!(parse("catalogue", &IRC), Command::Catalogue(None));
    assert_eq!(
        parse("Catalogue  club house ", &IRC),
        Command::Catalogue(Some("club house"))
    );
    assert_eq!(
        parse("lookup #c", &IRC),
        Command::Lookup {
            room: "#c",
            again: false
        }
    );
    assert_eq!(
        parse("lookup 3 AGAIN", &IRC),
        Command::Lookup {
            room: "3",
            again: true
        }
    );
    for usage in ["lookup", "lookup #c now", "lookup #c again again"] {
        assert_eq!(
            parse(usage, &IRC),
            Command::Usage(lookup_usage(&IRC)),
            "{usage}"
        );
    }
    assert_eq!(
        parse("join mimi://a.example/r/x", &IRC),
        Command::Join("mimi://a.example/r/x")
    );
    assert_eq!(parse("join", &IRC), Command::Usage(join_usage(&IRC)));
    assert_eq!(parse("join #a #b", &IRC), Command::Usage(join_usage(&IRC)));
    assert_eq!(parse("forget-room 2", &IRC), Command::ForgetRoom("2"));
    assert_eq!(
        parse("forget-room", &IRC),
        Command::Usage(forget_room_usage(&IRC))
    );
    let both = RoomAccess {
        discoverable: true,
        open_join: true,
    };
    assert_eq!(
        parse("create #pub public", &IRC),
        Command::Create {
            name: "pub",
            access: both
        }
    );
    assert_eq!(
        parse("create pub OPEN discoverable open", &IRC),
        Command::Create {
            name: "pub",
            access: both
        }
    );
    assert_eq!(
        parse("create #quiet", &IRC),
        Command::Create {
            name: "quiet",
            access: RoomAccess::default()
        }
    );
    for usage in [
        "create",
        "create #",
        "create #x loud",
        "create #x discoverable private",
        "create #x public invite",
    ] {
        assert_eq!(
            parse(usage, &IRC),
            Command::Usage(create_usage(&IRC)),
            "{usage}"
        );
    }
    assert_eq!(
        parse("access #c", &IRC),
        Command::Access {
            room: "#c",
            discoverable: None,
            open_join: None
        }
    );
    assert_eq!(
        parse("access #c PRIVATE invite", &IRC),
        Command::Access {
            room: "#c",
            discoverable: Some(false),
            open_join: Some(false)
        }
    );
    assert_eq!(
        parse("access 4 open", &IRC),
        Command::Access {
            room: "4",
            discoverable: None,
            open_join: Some(true)
        }
    );
    for usage in ["access", "access #c public private", "access #c everyone"] {
        assert_eq!(
            parse(usage, &IRC),
            Command::Usage(ACCESS_USAGE.to_owned()),
            "{usage}"
        );
    }
    // None of them is IRC's alone (decision mimid-1wgh.220).
    for word in [
        "catalogue",
        "lookup",
        "join",
        "forget-room",
        "create",
        "access",
    ] {
        assert_eq!(irc_only(word), None, "{word}");
    }
}

/// Bead mimid-1wgh.138.2: `leave` and `unplug` take one room each, in any
/// ASCII case; anything else is their usage, which says a one-to-one
/// room is named by its other user. Both are the system Chat's too.
#[test]
fn leave_and_unplug_parse() {
    assert_eq!(parse("leave #c", &IRC), Command::Leave("#c"));
    assert_eq!(
        parse("LEAVE bob-a-s5ov", &IRC),
        Command::Leave("bob-a-s5ov")
    );
    assert_eq!(
        parse("unplug mimi://a.example/r/x", &IRC),
        Command::Unplug("mimi://a.example/r/x")
    );
    assert_eq!(parse(" Unplug\t3 ", &IRC), Command::Unplug("3"));
    for (text, command) in [
        ("leave", "leave"),
        ("leave #c now", "leave"),
        ("unplug", "unplug"),
        ("unplug #c #d", "unplug"),
    ] {
        let Command::Usage(line) = parse(text, &IRC) else {
            panic!("{text}");
        };
        assert_eq!(line, leave::usage(command, IRC_ROOM, IRC.user), "{text}");
        assert!(
            line.starts_with(&format!("usage: {command} <room>")),
            "{line}"
        );
        assert!(line.contains("one-to-one room the other user"), "{line}");
    }
    assert_eq!(irc_only("leave #c"), None);
    assert_eq!(irc_only("unplug #c"), None);
    let help = help_for_system_chat().join("\n");
    assert!(help.contains("  leave <room>"), "{help}");
    assert!(help.contains("  unplug <room>"), "{help}");
    assert!(
        help.contains("                participant; the others see"),
        "{help}"
    );
}

/// Oracle: decision mimid-1wgh.315's words for each way a room is met,
/// and mimid-1wgh.343 item 3 for one the user asked about; the date is
/// UTC (1 000 000 000 s is 2001-09-09T01:46:40Z).
#[test]
fn how_a_room_was_met_is_said_as_decided() {
    use crate::record::{Sighting, SightingKind};
    let sighting = |kind, by: Option<&str>| Sighting {
        id: 0,
        uri: "mimi://a.example/r/x".to_owned(),
        kind,
        at: 1_000_000_000,
        by: by.map(str::to_owned),
        message: None,
        name: None,
    };
    let mut nick = |user: &str| format!("<{user}>");
    let bob = Some("mimi://b.example/u/bob");
    for (kind, by, said) in [
        (
            SightingKind::Message,
            bob,
            "link from <mimi://b.example/u/bob>",
        ),
        (
            SightingKind::Declined,
            bob,
            "invite from <mimi://b.example/u/bob> declined",
        ),
        (SightingKind::Lapsed, bob, "invite lapsed"),
        (SightingKind::Member, None, "was in it"),
        (SightingKind::Directory, None, "listed by a.example"),
        (SightingKind::Requested, None, "asked about"),
    ] {
        assert_eq!(
            catalogue::how_met(&sighting(kind, by), &mut nick),
            said,
            "{kind:?}"
        );
    }
    assert_eq!(catalogue::day(1_000_000_000), "2001-09-09");
    assert_eq!(catalogue::day(0), "1970-01-01");
}

/// [`VERBS`] is the parser's list (decision mimid-1wgh.357): every word
/// in it is a command [`parse`] takes, in any case, and every command a
/// [`HELP`] entry names is in it. Oracles: [`parse`]'s `Unknown`, and
/// the help text's own layout (two spaces begin an entry).
#[test]
fn verbs_is_every_command_word_parse_takes() {
    assert!(
        VERBS.windows(2).all(|w| w[0] < w[1]),
        "VERBS is sorted, with no word twice"
    );
    for verb in VERBS {
        assert!(
            !matches!(parse(verb, &IRC), Command::Unknown(_)),
            "{verb} is in VERBS and parse does not take it"
        );
        assert!(
            !matches!(parse(&verb.to_ascii_uppercase(), &IRC), Command::Unknown(_)),
            "{verb} in upper case"
        );
    }
    for word in IRC_ONLY {
        assert!(VERBS.contains(word), "{word} is IRC_ONLY and not in VERBS");
    }
    let mut named = 0;
    for line in HELP {
        let Some(entry) = line.strip_prefix("  ") else {
            continue;
        };
        if entry.starts_with(' ') {
            continue;
        }
        let word = entry.split_whitespace().next().unwrap_or_default();
        // The prose that sits at an entry's indent ("A DCC SEND ...")
        // begins with a capital; a command never does.
        if word.bytes().all(|b| b.is_ascii_lowercase() || b == b'-') {
            assert!(VERBS.contains(&word), "help names {word}, not in VERBS");
            named += 1;
        }
    }
    assert!(named > 30, "the help entries were read: {named}");
    // A word in neither is the parser's Unknown, which is how a CTCP
    // query of it is told apart.
    assert_eq!(parse("stats", &IRC), Command::Unknown("stats".to_owned()));
}
