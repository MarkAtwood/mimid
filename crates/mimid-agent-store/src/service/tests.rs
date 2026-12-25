//! The parser and the help filter. Oracles: the IRC service's match as it
//! stood before the parser moved here (mimid-agent-irc's `service`
//! before bead mimid-7n7n.31), whose IRC tests still pass through it,
//! and decision mimid-1wgh.220's list.

use super::*;
use mimid_agent_core::SignalKind;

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
        Command::Allow {
            user: "bob@a.example",
            room: None
        }
    );
    assert_eq!(
        parse("allow bob@a.example mimi://a.example/r/one", &IRC),
        Command::Allow {
            user: "bob@a.example",
            room: Some("mimi://a.example/r/one")
        }
    );
    assert_eq!(
        parse("deny bob mimi://a.example/r/one extra", &IRC),
        Command::Usage("usage: deny <nick, user URI or name@domain> [<room URI>]".to_owned())
    );
    assert_eq!(
        parse("deny", &IRC),
        Command::Usage("usage: deny <nick, user URI or name@domain> [<room URI>]".to_owned())
    );
    assert_eq!(
        parse("verify bob code 12345", &IRC),
        Command::Verify("bob", vec!["code", "12345"])
    );
    assert_eq!(
        parse("burn #c   hi  there ", &IRC),
        Command::Burn {
            room: "#c",
            text: "hi  there "
        }
    );
    // Bead mimid-1wgh.138.14: no text is the usage, not an empty send.
    assert_eq!(
        parse("burn #c  ", &IRC),
        Command::Usage("usage: burn #channel <text>".to_owned())
    );
    assert_eq!(
        parse("call #c", &IRC),
        Command::Usage(CALL_USAGE.to_owned())
    );
    assert_eq!(
        parse("kick #c bob why", &IRC),
        Command::Kick {
            room: "#c",
            nicks: "bob"
        }
    );
    assert_eq!(
        parse("link #c m1 x", &IRC),
        Command::Link {
            room: "#c",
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
    assert!(matches!(parse(&at, &IRC), Command::Allow { .. }));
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
    // The room commands in the system Chat's form (bead
    // mimid-1wgh.138.14), each once.
    for (word, entry) in SYSTEM_CHAT_ROOM_HELP {
        let at = help
            .iter()
            .position(|l| l.trim_start().starts_with(word))
            .unwrap_or_else(|| panic!("{word}: {text}"));
        assert_eq!(help[at..at + entry.len()], **entry, "{word}");
        assert_eq!(
            help.iter()
                .filter(|l| l.starts_with(&format!("  {word} ")))
                .count(),
            1,
            "{word}: {text}"
        );
    }
    for gone in [
        "  dcc",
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

/// Bead mimid-1wgh.138.17: `plug` takes one room, as `unplug` does, and
/// its usage is theirs; the system Chat takes it, and its help entry is
/// not `unplug`'s.
#[test]
fn plug_parses() {
    assert_eq!(parse("plug #c", &IRC), Command::Plug("#c"));
    assert_eq!(
        parse(" PLUG\tbob-a-s5ov ", &IRC),
        Command::Plug("bob-a-s5ov")
    );
    assert_eq!(
        parse("plug mimi://a.example/r/x", &IRC),
        Command::Plug("mimi://a.example/r/x")
    );
    for text in ["plug", "plug #c #d"] {
        assert_eq!(
            parse(text, &IRC),
            Command::Usage(leave::usage("plug", IRC_ROOM, IRC.user)),
            "{text}"
        );
    }
    assert_eq!(irc_only("plug #c"), None);
    let help = help_for_system_chat().join("\n");
    assert!(help.contains("\n  plug <room>"), "{help}");
    assert!(help.contains("plug on the same device undoes it"), "{help}");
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

/// Moved from mimid-agent-irc's `service` with `parse_duration`, which a
/// ban's expiry now reads too (bead mimid-1wgh.138.9).
#[test]
fn durations_parse_with_units_and_off() {
    assert_eq!(parse_duration("off"), Some(None));
    assert_eq!(parse_duration("OFF"), Some(None));
    assert_eq!(parse_duration("0"), Some(None));
    assert_eq!(parse_duration("0h"), Some(None));
    assert_eq!(parse_duration("90"), Some(Some(90)));
    assert_eq!(parse_duration("90s"), Some(Some(90)));
    assert_eq!(parse_duration("30m"), Some(Some(1_800)));
    assert_eq!(parse_duration("12h"), Some(Some(43_200)));
    assert_eq!(parse_duration("7d"), Some(Some(604_800)));
    assert_eq!(parse_duration("2W"), Some(Some(1_209_600)));
    assert_eq!(parse_duration("365d"), Some(Some(31_536_000)));
    for bad in [
        "",
        "m",
        "-5",
        "5x",
        "1.5h",
        "366d",
        "99999999999999999999w",
        "5 m",
    ] {
        assert_eq!(parse_duration(bad), None, "{bad:?}");
    }
    assert_eq!(show_duration(90), "90s");
    assert_eq!(show_duration(1_800), "30m");
    assert_eq!(show_duration(1_209_600), "2w");
}

/// Bead mimid-1wgh.138.9: a ban's third word is its expiry only when it
/// is a duration with its unit; otherwise the reason begins there.
#[test]
fn ban_unban_and_role_parse() {
    assert_eq!(
        parse("ban #c bob 7d spamming  links ", &IRC),
        Command::Ban {
            room: "#c",
            user: "bob",
            expiry: Some(604_800),
            reason: "spamming  links",
        }
    );
    assert_eq!(
        parse("BAN #c bob", &IRC),
        Command::Ban {
            room: "#c",
            user: "bob",
            expiry: None,
            reason: "",
        }
    );
    // A bare number, `off` and a word are the reason's.
    for (text, reason) in [
        ("ban #c bob 3 strikes", "3 strikes"),
        ("ban #c bob off topic", "off topic"),
        ("ban #c bob spam", "spam"),
        ("ban #c bob 7days", "7days"),
    ] {
        assert_eq!(
            parse(text, &IRC),
            Command::Ban {
                room: "#c",
                user: "bob",
                expiry: None,
                reason,
            },
            "{text}"
        );
    }
    // Shaped as an expiry, but zero or past a year: refused whole.
    for text in ["ban #c bob 0d", "ban #c bob 366d", "ban #c", "ban"] {
        assert_eq!(
            parse(text, &IRC),
            Command::Usage(BAN_USAGE.to_owned()),
            "{text}"
        );
    }
    assert_eq!(
        parse("unban #c bob", &IRC),
        Command::Unban {
            room: "#c",
            user: "bob"
        }
    );
    for text in ["unban", "unban #c", "unban #c bob extra"] {
        assert_eq!(
            parse(text, &IRC),
            Command::Usage(UNBAN_USAGE.to_owned()),
            "{text}"
        );
    }
    assert_eq!(
        parse("role #c", &IRC),
        Command::Role {
            room: "#c",
            user: None,
            role: "",
        }
    );
    assert_eq!(
        parse("role #c bob  floor manager ", &IRC),
        Command::Role {
            room: "#c",
            user: Some("bob"),
            role: "floor manager",
        }
    );
    assert_eq!(parse("role", &IRC), Command::Usage(ROLE_USAGE.to_owned()));
    // None is IRC's alone: the system Chat takes all three.
    for word in ["ban", "unban", "role"] {
        assert_eq!(irc_only(&format!("{word} x y")), None);
        assert!(
            help_for_system_chat()
                .iter()
                .any(|l| l.starts_with(&format!("  {word} "))),
            "{word}"
        );
    }
}

/// Bead mimid-hehk.64: a reason whose first word ends in a multi-octet
/// character is the reason, not a panic; nor do a bidi control, a
/// zero-width character or a non-ASCII digit make a word an expiry.
#[test]
fn ban_reason_may_start_with_non_ascii() {
    for (text, reason) in [
        ("ban #c bob 迷惑", "迷惑"),
        ("ban #c bob café", "café"),
        ("ban #c bob spam…", "spam…"),
        ("ban #c bob é", "é"),
        ("ban #c bob 7d\u{200b}", "7d\u{200b}"),
        ("ban #c bob 7\u{200b}d", "7\u{200b}d"),
        ("ban #c bob \u{202e}d7 spam", "\u{202e}d7 spam"),
        ("ban #c bob 7d\u{202e}", "7d\u{202e}"),
        ("ban #c bob ７d", "７d"),
        ("ban #c bob 7ｄ", "7ｄ"),
    ] {
        assert_eq!(
            parse(text, &IRC),
            Command::Ban {
                room: "#c",
                user: "bob",
                expiry: None,
                reason,
            },
            "{text:?}"
        );
    }
    // An expiry still reads before a non-ASCII reason.
    assert_eq!(
        parse("ban #c bob 2w 迷惑\u{200b}", &IRC),
        Command::Ban {
            room: "#c",
            user: "bob",
            expiry: Some(1_209_600),
            reason: "迷惑\u{200b}",
        }
    );
    for text in ["ban #c bob 0d 迷惑", "ban #c bob 366d café"] {
        assert_eq!(
            parse(text, &IRC),
            Command::Usage(BAN_USAGE.to_owned()),
            "{text}"
        );
    }
}

/// Bead mimid-1wgh.138.8: `decline`, `delete-local` and `forget-read`
/// take one word each, in any ASCII case; anything else is their usage.
/// None is IRC's alone, and the system Chat's help lists all three. The
/// local delete's word is not `forget-room`'s, which is the catalogue's.
#[test]
fn local_housekeeping_parses() {
    assert_eq!(parse("decline 3", &IRC), Command::Decline("3"));
    assert_eq!(
        parse(" DECLINE\t&invite-3 ", &IRC),
        Command::Decline("&invite-3")
    );
    assert_eq!(parse("decline #plans", &IRC), Command::Decline("#plans"));
    assert_eq!(
        parse("delete-local #plans", &IRC),
        Command::DeleteLocal("#plans")
    );
    assert_eq!(
        parse("Delete-Local mimi://a.example/r/x", &IRC),
        Command::DeleteLocal("mimi://a.example/r/x")
    );
    assert_eq!(
        parse("forget-read bob-a-s5ov", &IRC),
        Command::ForgetRead("bob-a-s5ov")
    );
    assert_eq!(
        parse("forget-room #plans", &IRC),
        Command::ForgetRoom("#plans")
    );
    for text in ["decline", "decline 3 4"] {
        assert_eq!(
            parse(text, &IRC),
            Command::Usage(housekeeping::decline_usage(&IRC)),
            "{text}"
        );
    }
    for (text, command) in [
        ("delete-local", "delete-local"),
        ("delete-local #c #d", "delete-local"),
        ("forget-read", "forget-read"),
        ("forget-read #c now", "forget-read"),
    ] {
        assert_eq!(
            parse(text, &IRC),
            Command::Usage(leave::usage(command, IRC_ROOM, IRC.user)),
            "{text}"
        );
    }
    assert!(housekeeping::decline_usage(&IRC).contains("&invite-<number>"));
    for word in ["decline", "delete-local", "forget-read"] {
        assert_eq!(irc_only(&format!("{word} x")), None);
        assert!(
            help_for_system_chat()
                .iter()
                .any(|l| l.starts_with(&format!("  {word} "))),
            "{word}"
        );
    }
    let help = HELP.join("\n");
    assert!(help.contains("delete-local <room>"), "{help}");
    assert!(help.contains("local only"), "{help}");
}

/// Bead mimid-1wgh.138.10: `consent` and `contact` take a subcommand, in
/// any ASCII case; `consents` and `contacts` list, as `consent list` and
/// `contact list` do. A contact's name is the rest of the line, trimmed;
/// the verbs without a name take one user and nothing more. Neither is
/// IRC's alone, and the system Chat's help lists both.
#[test]
fn consent_and_contact_parse() {
    use contacts::{ConsentVerb, ContactVerb, consent_usage, contact_usage};
    assert_eq!(parse("consents", &IRC), Command::Consents);
    assert_eq!(parse("Consent LIST", &IRC), Command::Consents);
    assert_eq!(
        parse("consent request bob@a.example", &IRC),
        Command::Consent {
            verb: ConsentVerb::Request,
            user: "bob@a.example"
        }
    );
    assert_eq!(
        parse(" CONSENT\tCancel  bob ", &IRC),
        Command::Consent {
            verb: ConsentVerb::Cancel,
            user: "bob"
        }
    );
    assert_eq!(
        parse("consent policy", &IRC),
        Command::ConsentPolicy { mode: None }
    );
    assert_eq!(
        parse("consent POLICY Explicit", &IRC),
        Command::ConsentPolicy {
            mode: Some(mimid_agent_core::ConsentMode::Explicit)
        }
    );
    assert_eq!(
        parse("consent policy implicit", &IRC),
        Command::ConsentPolicy {
            mode: Some(mimid_agent_core::ConsentMode::Implicit)
        }
    );
    for text in [
        "consent",
        "consent request",
        "consent request bob carol",
        "consent grant bob",
        "consent policy allow",
        "consent policy explicit now",
    ] {
        assert_eq!(
            parse(text, &IRC),
            Command::Usage(consent_usage("nick")),
            "{text}"
        );
    }
    assert_eq!(parse("contacts", &IRC), Command::Contacts);
    assert_eq!(parse("contact list", &IRC), Command::Contacts);
    assert_eq!(
        parse("contact add bob  Bob  the Builder ", &IRC),
        Command::Contact {
            verb: ContactVerb::Add,
            user: "bob",
            name: "Bob  the Builder"
        }
    );
    assert_eq!(
        parse("contact add mimi://a.example/u/bob", &IRC),
        Command::Contact {
            verb: ContactVerb::Add,
            user: "mimi://a.example/u/bob",
            name: ""
        }
    );
    assert_eq!(
        parse("Contact Rename bob", &IRC),
        Command::Contact {
            verb: ContactVerb::Rename,
            user: "bob",
            name: ""
        }
    );
    for (word, verb) in [
        ("block", ContactVerb::Block),
        ("unblock", ContactVerb::Unblock),
        ("forget", ContactVerb::Forget),
    ] {
        assert_eq!(
            parse(&format!("contact {word} bob"), &IRC),
            Command::Contact {
                verb,
                user: "bob",
                name: ""
            }
        );
        assert_eq!(
            parse(&format!("contact {word} bob now"), &IRC),
            Command::Usage(contact_usage("nick"))
        );
    }
    for text in ["contact", "contact add", "contact mute bob"] {
        assert_eq!(
            parse(text, &IRC),
            Command::Usage(contact_usage("nick")),
            "{text}"
        );
    }
    // The words around them keep their meanings.
    assert_eq!(
        parse("deny bob", &IRC),
        Command::Deny {
            user: "bob",
            room: None
        }
    );
    assert_eq!(
        parse("deny bob mimi://a.example/r/one", &IRC),
        Command::Deny {
            user: "bob",
            room: Some("mimi://a.example/r/one")
        }
    );
    assert_eq!(parse("forget-device 7", &IRC), Command::ForgetDevice("7"));
    for word in ["consents", "consent", "contacts", "contact"] {
        assert_eq!(irc_only(&format!("{word} x")), None);
    }
    let chat = help_for_system_chat();
    for entry in [
        "  consents ",
        "  consent request ",
        "  consent cancel ",
        "  contacts ",
        "  contact add ",
        "  contact block ",
        "  contact forget ",
    ] {
        assert!(chat.iter().any(|l| l.starts_with(entry)), "{entry}");
    }
    let help = HELP.join("\n");
    assert!(help.contains("a local mute, not deny"), "{help}");
}

/// Bead mimid-1wgh.138.11: `key-packages` alone counts, `key-packages
/// publish <n>` takes a number from 1 to the limit in decimal digits only;
/// `did-webvh` takes `refresh` alone; `epoch` and `resync` one room each.
/// Anything else is the command's usage. None is IRC's alone, and the
/// system Chat's help lists all four.
#[test]
fn repair_verbs_parse() {
    assert_eq!(
        parse("key-packages", &IRC),
        Command::KeyPackages(KeyPackagesVerb::Count)
    );
    assert_eq!(
        parse(" KEY-PACKAGES  Publish\t2 ", &IRC),
        Command::KeyPackages(KeyPackagesVerb::Publish(2))
    );
    assert_eq!(
        parse("key-packages publish 64", &IRC),
        Command::KeyPackages(KeyPackagesVerb::Publish(MAX_PUBLISH_KEY_PACKAGES))
    );
    for text in [
        "key-packages publish",
        "key-packages publish 0",
        "key-packages publish 65",
        "key-packages publish +2",
        "key-packages publish -1",
        "key-packages publish 2 3",
        "key-packages publish 99999999999999999999",
        "key-packages publish ２",
        "key-packages count",
        "key-packages 2",
    ] {
        assert_eq!(
            parse(text, &IRC),
            Command::Usage(KEY_PACKAGES_USAGE.to_owned()),
            "{text}"
        );
    }
    assert_eq!(parse("did-webvh refresh", &IRC), Command::DidWebvhRefresh);
    assert_eq!(parse("DID-WEBVH Refresh", &IRC), Command::DidWebvhRefresh);
    for text in ["did-webvh", "did-webvh refresh now", "did-webvh show"] {
        assert_eq!(
            parse(text, &IRC),
            Command::Usage(DID_WEBVH_USAGE.to_owned()),
            "{text}"
        );
    }
    assert_eq!(parse("epoch #plans", &IRC), Command::Epoch("#plans"));
    assert_eq!(
        parse("Resync mimi://a.example/r/x", &IRC),
        Command::Resync("mimi://a.example/r/x")
    );
    for (text, command) in [
        ("epoch", "epoch"),
        ("epoch #a #b", "epoch"),
        ("resync", "resync"),
        ("resync #a now", "resync"),
    ] {
        assert_eq!(
            parse(text, &IRC),
            Command::Usage(leave::usage(command, IRC_ROOM, IRC.user)),
            "{text}"
        );
    }
    for word in ["key-packages", "did-webvh", "epoch", "resync"] {
        assert_eq!(irc_only(&format!("{word} x")), None);
        assert!(
            help_for_system_chat()
                .iter()
                .any(|l| l.starts_with(&format!("  {word} "))),
            "{word}"
        );
    }
    let help = HELP.join("\n");
    assert!(help.contains("resync <room>"), "{help}");
    assert!(help.contains("epoch authenticator"), "{help}");
}

/// Bead mimid-1wgh.138.14: the room commands are no longer IRC's alone;
/// only `dcc` and `xdcc` are, and the system Chat's usage
/// lines name a `<room>` and a `<user>`, never a channel or a nick.
#[test]
fn the_room_commands_are_shared_and_read_rooms_by_any_name() {
    for word in [
        "invites", "rooms", "expire", "burn", "call", "report", "remove", "kick", "link",
    ] {
        assert_eq!(irc_only(&format!("{word} x y")), None, "{word}");
    }
    for word in ["dcc", "xdcc"] {
        assert_eq!(irc_only(&format!("{word} x")).as_deref(), Some(word));
    }
    const CHAT: Dialect = Dialect {
        user: "user URI or name@domain",
        short: "user",
        room: "a room URI",
        room_name: RoomName::Text,
    };
    assert_eq!(
        parse("expire mimi://a.example/r/x 2h", &CHAT),
        Command::Expire {
            room: "mimi://a.example/r/x",
            duration: Some("2h")
        }
    );
    assert_eq!(
        parse("report 3 01ARZ3NDEKTSV4RRFFQ69G5FAV 7 spam", &CHAT),
        Command::Report {
            room: "3",
            rest: vec!["01ARZ3NDEKTSV4RRFFQ69G5FAV", "7", "spam"]
        }
    );
    assert_eq!(
        parse("remove r bob@a.example,carol@a.example why", &CHAT),
        Command::Remove {
            room: "r",
            nicks: "bob@a.example,carol@a.example"
        }
    );
    for (text, usage) in [
        ("expire", "usage: expire <room> [<duration> or off]"),
        ("burn r", "usage: burn <room> <text>"),
        (
            "report",
            "usage: report <room> <msgid>... [<reason 0-255>] [<note>]",
        ),
        ("kick r", "usage: kick <room> <user> [<reason>]"),
        ("remove", "usage: remove <room> <user> [<reason>]"),
        ("link r", "usage: link <room> <msgid> [<n>]"),
        ("call r", CALL_USAGE_ROOM),
    ] {
        assert_eq!(
            parse(text, &CHAT),
            Command::Usage(usage.to_owned()),
            "{text}"
        );
    }
    // IRC's usage lines as they were.
    assert_eq!(
        parse("remove #c", &IRC),
        Command::Usage("usage: remove #channel <nick> [<reason>]".to_owned())
    );
    assert_eq!(
        parse("link", &IRC),
        Command::Usage("usage: link #channel <msgid> [<n>]".to_owned())
    );
    assert_eq!(
        parse("expire", &IRC),
        Command::Usage("usage: expire #channel [<duration> or off]".to_owned())
    );
}

/// Bead mimid-1wgh.138.13: the real-time call verbs. `start-call` takes
/// an optional comma-separated subset of the parent's users;
/// `call-signal` takes the kind and the SDP as the rest of the line;
/// `rekey` and `media-secret` take one call room. A call room is named
/// by the URI `start-call` answered with.
#[test]
fn real_time_call_verbs_parse() {
    const CHAT: Dialect = Dialect {
        user: "user URI or name@domain",
        short: "user",
        room: "a room URI",
        room_name: RoomName::Text,
    };
    assert_eq!(
        parse("start-call #plans", &IRC),
        Command::StartCall {
            room: "#plans",
            among: None
        }
    );
    assert_eq!(
        parse(" START-CALL  #plans  bob,alice@example.org ", &IRC),
        Command::StartCall {
            room: "#plans",
            among: Some("bob,alice@example.org")
        }
    );
    assert_eq!(
        parse("start-call", &IRC),
        Command::Usage(start_call_usage(&IRC))
    );
    assert_eq!(
        parse("start-call mimi://a.example/r/chat bob@a.example", &CHAT),
        Command::StartCall {
            room: "mimi://a.example/r/chat",
            among: Some("bob@a.example")
        }
    );
    assert_eq!(
        parse(
            "call-signal mimi://a.example/r/call OFFER v=0\r\ns=-\r\n",
            &IRC
        ),
        Command::CallSignal {
            room: "mimi://a.example/r/call",
            kind: SignalKind::Offer,
            sdp: "v=0\r\ns=-"
        }
    );
    assert_eq!(
        parse("call-signal mimi://a.example/r/call answer v=0", &CHAT),
        Command::CallSignal {
            room: "mimi://a.example/r/call",
            kind: SignalKind::Answer,
            sdp: "v=0"
        }
    );
    for text in [
        "call-signal",
        "call-signal mimi://a.example/r/call",
        "call-signal mimi://a.example/r/call video v=0",
        "call-signal mimi://a.example/r/call offer",
        "call-signal mimi://a.example/r/call offer   ",
    ] {
        assert_eq!(
            parse(text, &IRC),
            Command::Usage(call_command_usage("call-signal")),
            "{text}"
        );
    }
    assert_eq!(
        parse("rekey mimi://a.example/r/call", &IRC),
        Command::Rekey("mimi://a.example/r/call")
    );
    assert_eq!(
        parse("media-secret mimi://a.example/r/call", &CHAT),
        Command::MediaSecret("mimi://a.example/r/call")
    );
    for (text, verb) in [
        ("rekey", "rekey"),
        ("rekey #a #b", "rekey"),
        ("media-secret", "media-secret"),
        ("media-secret #a extra", "media-secret"),
    ] {
        assert_eq!(
            parse(text, &IRC),
            Command::Usage(call_command_usage(verb)),
            "{text}"
        );
    }
    for word in ["start-call", "call-signal", "rekey", "media-secret"] {
        assert_eq!(irc_only(&format!("{word} x")), None, "{word}");
    }
    let chat = help_for_system_chat().join("\n");
    for entry in [
        "  start-call <room>",
        "  call-signal <call>",
        "  rekey <call>",
    ] {
        assert!(chat.contains(entry), "{entry}: {chat}");
    }
    assert!(!chat.contains("  media-secret"), "{chat}");
    assert!(!chat.contains('#'), "{chat}");
}

/// The lines `burn` answers over the socket, written out by hand, read
/// back to the room and msgid; any other line, and one whose room or
/// msgid is not one word, is not one of them (bead mimid-1wgh.138.22).
#[test]
fn a_sent_line_is_read_back_to_its_room_and_msgid() {
    assert_eq!(
        sent_line("sent to mimi://a.example/r/x1: msgid 01ARZ3NDEKTSV4RRFFQ69G5FAV"),
        Some(SentLine::Sent {
            room: "mimi://a.example/r/x1",
            msgid: "01ARZ3NDEKTSV4RRFFQ69G5FAV"
        })
    );
    assert_eq!(
        sent_line(
            "not sent yet: your message to mimi://a.example/r/x1 is queued and is sent when \
             your provider can be reached; msgid 01ARZ3NDEKTSV4RRFFQ69G5FAV"
        ),
        Some(SentLine::Queued {
            room: "mimi://a.example/r/x1",
            msgid: "01ARZ3NDEKTSV4RRFFQ69G5FAV"
        })
    );
    for line in [
        "",
        "sent to ",
        "sent to : msgid 01ARZ3NDEKTSV4RRFFQ69G5FAV",
        "sent to mimi://a.example/r/x1: msgid ",
        "sent to mimi://a.example/r/x1 \"deck\": msgid 01ARZ3NDEKTSV4RRFFQ69G5FAV",
        "sent to mimi://a.example/r/x1: msgid 01ARZ3 trailing",
        "mimi://a.example/r/x1: not sent: no such room",
        "not sent yet: your message to mimi://a.example/r/x1 is queued and is sent when your \
         provider can be reached",
    ] {
        assert_eq!(sent_line(line), None, "{line:?}");
    }
}

/// Bead mimid-1wgh.138.12: `edit <room> <msgid> <text>`, the text the
/// rest of the line with its inner spaces kept and its trailing ones cut
/// (as the line reaches the agent out of process); without a text it is
/// a usage line in each front end's words; the system Chat takes it.
#[test]
fn edit_parses() {
    const CHAT: Dialect = Dialect {
        user: "user URI or name@domain",
        short: "user",
        room: "a room URI",
        room_name: RoomName::Text,
    };
    assert_eq!(
        parse(
            " EDIT  #c\t01ARZ3NDEKTSV4RRFFQ69G5FAV  hello  there \t",
            &IRC
        ),
        Command::Edit {
            room: "#c",
            msgid: "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            text: "hello  there",
        }
    );
    assert_eq!(
        parse("edit mimi://a.example/r/x 00ff fixed", &CHAT),
        Command::Edit {
            room: "mimi://a.example/r/x",
            msgid: "00ff",
            text: "fixed",
        }
    );
    for text in ["edit", "edit #c", "edit #c 01ARZ3NDEKTSV4RRFFQ69G5FAV  "] {
        assert_eq!(
            parse(text, &IRC),
            Command::Usage("usage: edit #channel <msgid> <text>".to_owned()),
            "{text}"
        );
        assert_eq!(
            parse(text, &CHAT),
            Command::Usage("usage: edit <room> <msgid> <text>".to_owned()),
            "{text}"
        );
    }
    assert_eq!(irc_only("edit #c x y"), None);
    assert!(
        HELP.iter()
            .any(|l| l.starts_with("  edit #channel <msgid> <text>")),
        "IRC's help"
    );
    assert!(
        help_for_system_chat()
            .iter()
            .any(|l| l.starts_with("  edit <room> <msgid> <text>")),
        "the system Chat's help"
    );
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

/// `push` and `push drop <id>` (beads mimid-hehk.254,
/// mimid-hehk.326), with hostile ids: a sign, a word, a second word, a
/// non-ASCII digit, a zero-width character, and an id shorter than
/// `push` prints or longer than a full one. Resolution is the handler's
/// (`push::drop_id`).
#[test]
fn push_parses() {
    let full = "a".repeat(push::FULL_ID_HEX);
    let too_long = format!("push drop {}", "a".repeat(push::FULL_ID_HEX + 1));
    for dialect in [&IRC, &SOCKET_DIALECT] {
        assert_eq!(parse("push", dialect), Command::Push);
        assert_eq!(parse("PUSH list", dialect), Command::Push);
        assert_eq!(
            parse("push drop deadbeef", dialect),
            Command::PushDrop("deadbeef")
        );
        assert_eq!(
            parse("push DROP DEADBEEF", dialect),
            Command::PushDrop("DEADBEEF")
        );
        assert_eq!(
            parse(&format!("push drop {full}"), dialect),
            Command::PushDrop(full.as_str())
        );
        for bad in [
            "push drop",
            "push drop -1",
            "push drop +1",
            "push drop x",
            "push drop 1x",
            "push drop 1",
            "push drop 1 2",
            "push drop 99999999999999999999999999 1",
            "push drop \u{0661}",
            "push drop 1\u{200b}",
            "push drop deadbee",
            "push drop gggggggg",
            "push drop deadbeef deadbeef",
            "push list 1",
            "push frob",
        ] {
            assert_eq!(
                parse(bad, dialect),
                Command::Usage(push::PUSH_USAGE.to_owned()),
                "{bad:?}"
            );
        }
        assert_eq!(
            parse(&too_long, dialect),
            Command::Usage(push::PUSH_USAGE.to_owned())
        );
    }
}

/// Bead mimid-9pkw: the operator's users commands parse as the CLI takes
/// them, and the flag itself is not one of them.
#[test]
fn the_operator_users_commands_parse() {
    use crate::operator::UsersCommand;

    assert_eq!(
        parse("users list", &IRC),
        Command::Users(UsersCommand::List)
    );
    assert_eq!(
        parse("users add bob", &IRC),
        Command::Users(UsersCommand::Add("bob"))
    );
    assert_eq!(
        parse("users disable bob", &IRC),
        Command::Users(UsersCommand::Disable("bob"))
    );
    assert_eq!(
        parse("users enable bob", &IRC),
        Command::Users(UsersCommand::Enable("bob"))
    );
    assert_eq!(
        parse("users password bob", &IRC),
        Command::Users(UsersCommand::Password("bob"))
    );
    assert_eq!(
        parse("users remove bob", &IRC),
        Command::Users(UsersCommand::Remove {
            name: "bob",
            abandon: false
        })
    );
    assert_eq!(
        parse("users remove bob --abandon", &IRC),
        Command::Users(UsersCommand::Remove {
            name: "bob",
            abandon: true
        })
    );
    assert_eq!(
        parse("users remove --abandon bob", &IRC),
        Command::Users(UsersCommand::Remove {
            name: "bob",
            abandon: true
        })
    );
    for text in [
        "users",
        "users list extra",
        "users add",
        "users add a b",
        "users remove",
        "users remove bob --force",
        "users frob",
    ] {
        assert_eq!(
            parse(text, &IRC),
            Command::Usage(USERS_USAGE.to_owned()),
            "{text}"
        );
    }
    assert!(
        matches!(parse("users operator bob", &IRC), Command::Usage(line) if line.contains("CLI only")),
        "the flag is the CLI's"
    );
}

/// Bead mimid-49fe.4: the shared hub-admin commands are the CLI's
/// parser after `admin`; the secret ones are those
/// `mimid_admin::Command::output_is_secret` names, and the system Chat
/// also refuses `danger sql` through
/// `mimid_admin::Command::allowed_in_system_chat` (decision
/// mimid-1wgh.386).
#[test]
fn the_shared_admin_commands_parse_after_admin() {
    use mimid_admin::{Command as Admin, ViewKind};

    assert_eq!(parse("admin rooms", &IRC), Command::Admin(Admin::Rooms));
    assert_eq!(
        parse("ADMIN token mimi://a.example/u/bob phone", &IRC),
        Command::Admin(Admin::Token {
            user: "mimi://a.example/u/bob".to_owned(),
            name: Some("phone".to_owned()),
        })
    );
    assert_eq!(
        parse("admin provider-key --private", &IRC),
        Command::Admin(Admin::ProviderKeyPrivate)
    );
    assert_eq!(
        parse("admin dump token --to /tmp/key-material.json", &IRC),
        Command::Admin(Admin::DumpTable {
            table: "token".to_owned(),
            to: Some("/tmp/key-material.json".into()),
        })
    );
    assert_eq!(
        parse(
            "admin danger sql DELETE FROM outbox WHERE domain = 'x'",
            &IRC
        ),
        Command::Admin(Admin::DangerSql(
            "DELETE FROM outbox WHERE domain = 'x'".to_owned()
        ))
    );
    assert_eq!(
        parse("admin views peers", &IRC),
        Command::Admin(Admin::Views(ViewKind::Peers))
    );
    assert_eq!(
        parse("admin consent-policy mimi://a.example/u/bob implicit", &IRC),
        Command::Admin(Admin::ConsentPolicy {
            user: "mimi://a.example/u/bob".to_owned(),
            mode: Some(mimid_admin::ConsentMode::Implicit),
        })
    );
    // The full CLI surface is reachable, so no shared command is
    // silently left out of a front end.
    for command in [
        "admin hub-sender",
        "admin rooms",
        "admin room mimi://a.example/r/x",
        "admin remove mimi://a.example/r/x mimi://a.example/u/bob",
        "admin ban mimi://a.example/r/x mimi://a.example/u/bob",
        "admin close-room mimi://a.example/r/x",
        "admin drop-proposals mimi://a.example/r/x",
        "admin users",
        "admin add-user mimi://a.example/u/carol",
        "admin token mimi://a.example/u/bob",
        "admin tokens mimi://a.example/u/bob",
        "admin revoke-token 0123",
        "admin consent",
        "admin consent-policy mimi://a.example/u/bob",
        "admin consent-policy mimi://a.example/u/bob implicit",
        "admin provider-key",
        "admin provider-key --private",
        "admin dump tables",
        "admin dump account",
        "admin dump token --to /tmp/x",
        "admin danger sql DELETE FROM outbox WHERE 0",
        "admin views room mimi://a.example/r/x",
        "admin views retention",
        "admin views followers",
        "admin views outbox",
        "admin views peers",
        "admin user mimi://a.example/u/bob",
        "admin set-name mimi://a.example/u/bob Robert",
        "admin set-attr mimi://a.example/u/bob key value",
        "admin delete-user mimi://a.example/u/carol",
        "admin peers",
        "admin peers forget b.example",
        "admin peers forget b.example v1",
    ] {
        assert!(
            matches!(parse(command, &IRC), Command::Admin(_)),
            "{command}"
        );
    }
    for bad in ["admin", "admin frob", "admin token", "admin dump"] {
        assert_eq!(
            parse(bad, &IRC),
            Command::Usage(ADMIN_USAGE.to_owned()),
            "{bad}"
        );
    }

    for secret in [
        "admin token mimi://a.example/u/bob",
        "admin provider-key --private",
        "admin dump hub_secret",
        "admin dump token --to /tmp/x",
        "admin dump provider_signing_key",
    ] {
        let Command::Admin(command) = parse(secret, &IRC) else {
            panic!("{secret} did not parse as admin");
        };
        assert!(command.output_is_secret(), "{secret}");
        assert!(!command.allowed_in_system_chat(), "{secret}");
    }
    for public in [
        "admin hub-sender",
        "admin rooms",
        "admin users",
        "admin provider-key",
        "admin dump account",
        "admin tokens mimi://a.example/u/bob",
        "admin consent-policy mimi://a.example/u/bob",
        "admin danger sql DELETE FROM outbox WHERE 0",
    ] {
        let Command::Admin(command) = parse(public, &IRC) else {
            panic!("{public} did not parse as admin");
        };
        assert!(!command.output_is_secret(), "{public}");
        if matches!(command, Admin::DangerSql(_)) {
            // The answer is counts only; arbitrary SQL still has no
            // undo, so the system Chat refuses it before execution.
            assert!(!command.allowed_in_system_chat(), "{public}");
        } else {
            assert!(command.allowed_in_system_chat(), "{public}");
        }
    }
}
