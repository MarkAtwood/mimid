//! The IRC client packs' shared command catalogue and generated tables.
//!
//! Every word in [`mimid_agent_store::service::VERBS`] is classified for
//! the WeeChat, irssi and Goguma packs (epic mimid-1wgh.138.29) and for
//! the second wave's HexChat, Halloy and The Lounge packs (epic
//! mimid-b26j; decision mimid-1wgh.403). Only
//! [`Class::Common`] entries are emitted into the installable tables.
//! [`Class::Secret`] commands answer with key material, [`Class::Media`]
//! commands drive a real-time media stack, [`Class::Operator`] commands
//! need the agent's operator flag, and [`Class::Excluded`] commands are
//! IRC transport mechanisms rather than MIMI service aliases.
//!
//! The catalogue is the single source of `clients/irc/verbs.json`, the
//! Python and Perl command tables, Goguma's and Halloy's command cards,
//! Halloy's aliases and The Lounge's packaged copy of the JSON. The
//! `client_packs` example writes them; it is never run by Cargo. The
//! committed files are installable without a Rust toolchain. HexChat
//! needs no table of its own: it installs `verbs.json` under the name
//! `addons/mimi_verbs.json`, because HexChat autoloads every `.py` in
//! that directory.
//!
//! # Limitations
//!
//! - The generated tables are data, not client adapters: each client's
//!   registration, completion and reply routing live in its own pack.
//! - A usage line names the first form shown in
//!   [`mimid_agent_store::service::HELP`]. Commands with subcommands keep
//!   their alternates in the summary; the tables do not rewrite them.

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Class {
    /// Safe to alias and list for every user of a client pack.
    Common,
    /// Answers with or manages secret key material; never aliased.
    Secret,
    /// Drives a real-time call through an external media stack.
    Media,
    /// Needs the agent's operator flag.
    Operator,
    /// An IRC transport mechanism, not a MIMI service alias.
    Excluded,
}

impl Class {
    /// The class's stable name for pack metadata and documentation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Common => "common",
            Self::Secret => "secret",
            Self::Media => "media",
            Self::Operator => "operator",
            Self::Excluded => "excluded",
        }
    }

    /// Whether this class belongs in the generated common tables.
    #[must_use]
    pub const fn in_common_tables(self) -> bool {
        matches!(self, Self::Common)
    }
}

/// One service verb's IRC-pack classification, usage and summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verb {
    /// The lowercase command word, exactly as
    /// [`mimid_agent_store::service::VERBS`] spells it.
    pub name: &'static str,
    /// Whether and why the packs carry it.
    pub class: Class,
    /// A usage line present in [`mimid_agent_store::service::HELP`].
    pub usage: &'static str,
    /// One line a client can show in a command list or completion menu.
    pub summary: &'static str,
}

const fn verb(
    name: &'static str,
    class: Class,
    usage: &'static str,
    summary: &'static str,
) -> Verb {
    Verb {
        name,
        class,
        usage,
        summary,
    }
}

/// Every service verb, sorted by name, with its IRC-pack classification.
///
/// This is deliberately a separate list from
/// [`mimid_agent_store::service::VERBS`]: adding a service command must
/// make a human decide which packs, if any, expose it. The tests below
/// require the two lists to hold the same names, and require each
/// [`Verb::usage`] to be a command entry in
/// [`mimid_agent_store::service::HELP`].
pub const CATALOGUE: &[Verb] = &[
    verb(
        "accept",
        Class::Common,
        "accept <user> <scid>",
        "Accept a new did:webvh identity a contact presents; accepting is not verifying.",
    ),
    verb(
        "access",
        Class::Common,
        "access <room> [discoverable|private] [open|invite] [public]",
        "Show or change whether a room can be found and joined.",
    ),
    verb(
        "admin",
        Class::Operator,
        "admin <command> [argument ...]",
        "Run one of the hub's admin commands through the agent's provider admin API.",
    ),
    verb(
        "allow",
        Class::Common,
        "allow <user> [room URI]",
        "Let this user's invites in, for the named room or each outstanding request's scope, joined at the next sync.",
    ),
    verb(
        "ban",
        Class::Common,
        "ban <room> <user> [<expiry>] [<reason>]",
        "Ban a user with the room's banned role, an optional expiry and a local reason.",
    ),
    verb(
        "burn",
        Class::Common,
        "burn #channel <text>",
        "Send text each mimid recipient deletes after reading once.",
    ),
    verb(
        "call",
        Class::Media,
        "call #channel <url> [<description>]",
        "Send a link to a call hosted elsewhere.",
    ),
    verb(
        "call-signal",
        Class::Media,
        "call-signal <call> <offer|answer|candidate> <sdp>",
        "Send one SDP offer, answer or candidate in a call room.",
    ),
    verb(
        "catalogue",
        Class::Common,
        "catalogue [<text>]",
        "List rooms you have met, newest first and numbered.",
    ),
    verb(
        "consent",
        Class::Common,
        "consent request <user>",
        "Ask a user for consent to invite them, or cancel that request.",
    ),
    verb(
        "consents",
        Class::Common,
        "consents",
        "List the consent records your provider holds.",
    ),
    verb(
        "contact",
        Class::Common,
        "contact add <user> [<name>]",
        "Add, rename, block, unblock or forget a local contact.",
    ),
    verb(
        "contacts",
        Class::Common,
        "contacts",
        "List the contacts kept here and your names for them.",
    ),
    verb(
        "create",
        Class::Common,
        "create #name [discoverable] [open] [public]",
        "Host a new room that may be discoverable, open, or both.",
    ),
    verb(
        "dcc",
        Class::Excluded,
        "dcc #channel <msgid> [<n>]",
        "Offer an attachment to this IRC client over DCC.",
    ),
    verb(
        "decline",
        Class::Common,
        "decline <invite>",
        "Turn down a pending invite by leaving as leave or unplug does.",
    ),
    verb(
        "delete-local",
        Class::Common,
        "delete-local <room>",
        "Delete a room's messages and record from this agent only.",
    ),
    verb(
        "deny",
        Class::Common,
        "deny <user> [room URI]",
        "Refuse this user's invites at your provider, for the named room or each outstanding request's scope.",
    ),
    verb(
        "devices",
        Class::Common,
        "devices [<user>]",
        "List your devices or a contact's, each with its fingerprint.",
    ),
    verb(
        "did-webvh",
        Class::Common,
        "did-webvh refresh",
        "Read the configured did:webvh log now and take a newer log.",
    ),
    verb(
        "edit",
        Class::Common,
        "edit #channel <msgid> <text>",
        "Replace one of your messages with new text.",
    ),
    verb(
        "epoch",
        Class::Common,
        "epoch <room>",
        "Show a room's MLS epoch and epoch authenticator here.",
    ),
    verb(
        "expire",
        Class::Common,
        "expire #channel [<duration>|off]",
        "Show or set how long messages are kept here.",
    ),
    verb(
        "forget-device",
        Class::Common,
        "forget-device <id>",
        "Forget a lost device, unbind it and remove it from your rooms.",
    ),
    verb(
        "forget-read",
        Class::Common,
        "forget-read <room>",
        "Forget where you read up to in a room here.",
    ),
    verb(
        "forget-room",
        Class::Common,
        "forget-room <room>",
        "Delete a room from the catalogue.",
    ),
    verb("help", Class::Common, "help", "List the service commands."),
    verb(
        "identity",
        Class::Common,
        "identity <user>",
        "Show a user's DID, comparison code and devices.",
    ),
    verb(
        "invites",
        Class::Common,
        "invites",
        "List pending invites, which JOIN of their channel accepts.",
    ),
    verb(
        "join",
        Class::Common,
        "join <room>",
        "Join a room from outside, or come back to one you were kicked from.",
    ),
    verb(
        "key-packages",
        Class::Common,
        "key-packages",
        "Count this device's KeyPackages, or publish more now.",
    ),
    verb(
        "kick",
        Class::Common,
        "kick #channel <nick> [<reason>]",
        "Take someone's devices out of a room while they stay a participant.",
    ),
    verb(
        "leave",
        Class::Common,
        "leave <room>",
        "Stop being a participant, with every device, until a new invite.",
    ),
    verb(
        "link",
        Class::Common,
        "link #channel <msgid> [<n>]",
        "Make an expiring browser link to an attachment.",
    ),
    verb(
        "lookup",
        Class::Common,
        "lookup <room> [again]",
        "Ask a room's hub what the room is now.",
    ),
    verb(
        "media-secret",
        Class::Secret,
        "media-secret <call>",
        "Show a call room's current media secret for an external media stack.",
    ),
    verb(
        "msgid",
        Class::Common,
        "msgid <id>",
        "Resolve a shown msgid or message ID to its message details.",
    ),
    verb(
        "password",
        Class::Secret,
        "password add <name>",
        "Add an app password, shown once, or revoke one.",
    ),
    verb(
        "passwords",
        Class::Secret,
        "passwords",
        "List your app passwords and the agent token.",
    ),
    verb(
        "plug",
        Class::Common,
        "plug <room>",
        "Bring this device back into a room it unplugged.",
    ),
    verb(
        "push",
        Class::Common,
        "push",
        "List Web Push subscriptions or drop one by its short id.",
    ),
    verb(
        "rekey",
        Class::Media,
        "rekey <call>",
        "Move a call's room to a new epoch and a fresh media secret.",
    ),
    verb(
        "remove",
        Class::Common,
        "remove #channel <nick> [<reason>]",
        "Take someone off a room's participant list and remove their devices.",
    ),
    verb(
        "report",
        Class::Common,
        "report #channel <msgid>... [<reason>]",
        "Report messages to a room's hub as abusive.",
    ),
    verb(
        "resync",
        Class::Common,
        "resync <room>",
        "Rejoin an out-of-sync room or one behind a gap.",
    ),
    verb(
        "role",
        Class::Common,
        "role <room> [<user> [<role>]]",
        "List room roles or give a user a role.",
    ),
    verb(
        "rooms",
        Class::Common,
        "rooms",
        "List your rooms and their state.",
    ),
    verb(
        "start-call",
        Class::Media,
        "start-call #channel [<nick>[,<nick>...]]",
        "Start a real-time call in its own room and name the call URI.",
    ),
    verb(
        "status",
        Class::Common,
        "status",
        "Show queued sends, out-of-sync rooms and gaps.",
    ),
    verb(
        "sync",
        Class::Common,
        "sync",
        "Sync now and say what the last sync did.",
    ),
    verb(
        "unban",
        Class::Common,
        "unban <room> <user>",
        "Give a banned user the room's member role again.",
    ),
    verb(
        "unplug",
        Class::Common,
        "unplug <room>",
        "Take every device of yours out of a room and stay a participant.",
    ),
    verb(
        "unverify",
        Class::Common,
        "unverify <user> [<digits>]",
        "Take back an identity or device verification.",
    ),
    verb(
        "users",
        Class::Operator,
        "users",
        "List, add, disable, enable, re-password or remove users.",
    ),
    verb(
        "verify",
        Class::Common,
        "verify <user> code <check>",
        "Confirm an identity comparison code or a device fingerprint.",
    ),
    verb(
        "version",
        Class::Common,
        "version",
        "Show this agent's version.",
    ),
    verb(
        "whoami",
        Class::Common,
        "whoami",
        "Show your user, provider, state location and binding.",
    ),
    verb(
        "xdcc",
        Class::Excluded,
        "xdcc list [#channel]",
        "List attachments to fetch over XDCC.",
    ),
];

/// The common catalogue entries, in catalogue order.
pub fn common() -> impl Iterator<Item = &'static Verb> {
    CATALOGUE
        .iter()
        .filter(|entry| entry.class.in_common_tables())
}

/// One file the generator writes below `clients/irc`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Artifact {
    /// Its path relative to `clients/irc`.
    pub path: &'static str,
    /// Its complete bytes, as UTF-8, including the final newline.
    pub contents: String,
}

const GENERATED: &str =
    "Generated by `cargo run -p mimid-agent-irc --example client_packs`; do not edit.";

/// The generated common-verb artifacts, in their deterministic write order.
#[must_use]
pub fn artifacts() -> Vec<Artifact> {
    vec![
        Artifact {
            path: "verbs.json",
            contents: json_artifact(),
        },
        Artifact {
            path: "weechat/mimi_commands.py",
            contents: python_artifact(),
        },
        Artifact {
            path: "irssi/mimi_commands.pl",
            contents: perl_artifact(),
        },
        Artifact {
            path: "goguma/COMMANDS.md",
            contents: goguma_artifact(),
        },
        Artifact {
            path: "halloy/aliases.toml",
            contents: halloy_aliases_artifact(),
        },
        Artifact {
            path: "halloy/COMMANDS.md",
            contents: halloy_commands_artifact(),
        },
        // Byte-identical to `verbs.json`, inside the installable
        // package: The Lounge loads the plugin from its own directory,
        // so the table has to travel with it. A conformance test
        // compares the two.
        Artifact {
            path: "thelounge/verbs.json",
            contents: json_artifact(),
        },
    ]
}

/// What a verb's usage line says about its first argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FirstArgument {
    /// `rooms`: the verb takes none.
    Absent,
    /// `catalogue [<text>]`: the verb may be sent bare or with text.
    Optional,
    /// `ban <room> <user> [<expiry>]`: it needs at least one.
    Required,
}

/// Which of the three `entry`'s usage line describes.
///
/// A usage line always begins with the verb; what follows it is empty,
/// starts with `[` for an optional argument, or names a required one.
fn first_argument(entry: &Verb) -> FirstArgument {
    let rest = entry
        .usage
        .strip_prefix(entry.name)
        .unwrap_or_default()
        .trim();
    match rest.chars().next() {
        None => FirstArgument::Absent,
        Some('[') => FirstArgument::Optional,
        Some(_) => FirstArgument::Required,
    }
}

/// The alias name and body for each form a verb gets in Halloy.
///
/// Halloy's `$1-` requires at least one word and sends nothing without
/// it, and an alias with no placeholder drops whatever is typed after
/// it. A verb whose first argument is optional therefore needs both
/// forms, rather than one that silently loses arguments or one that a
/// `$1?-` empty expansion would leave a trailing space on the wire.
fn halloy_forms(entry: &Verb) -> Vec<(String, String)> {
    let bare = (
        format!("mimi-{}", entry.name),
        format!("/raw MIMID {}", entry.name),
    );
    let with_arguments = (
        format!("mimi-{}", entry.name),
        format!("/raw MIMID {} $1-", entry.name),
    );
    match first_argument(entry) {
        FirstArgument::Absent => vec![bare],
        FirstArgument::Required => vec![with_arguments],
        FirstArgument::Optional => vec![
            with_arguments,
            (
                format!("mimi-{}-all", entry.name),
                format!("/raw MIMID {}", entry.name),
            ),
        ],
    }
}

fn halloy_aliases_artifact() -> String {
    let mut out = format!(
        "# MIMI aliases for Halloy\n\
         #\n\
         # {GENERATED}\n\
         #\n\
         # Merge the marked entries into your own\n\
         # `[buffer.commands.aliases]`; do not add a second copy of the\n\
         # table. Update replaces the marked entries and uninstall\n\
         # removes only them, so unrelated aliases survive.\n\
         #\n\
         # Halloy aliases are global, not per-server: one typed in\n\
         # another server's buffer is sent to that server. Use them in\n\
         # the mimid buffer. See README.md.\n\
         \n\
         [buffer.commands.aliases]\n\
         # BEGIN MIMID PACK\n"
    );
    for entry in common() {
        for (name, body) in halloy_forms(entry) {
            out.push_str(&format!("{name} = {}\n", json_string(&body)));
        }
    }
    out.push_str("# END MIMID PACK\n");
    out
}

fn halloy_commands_artifact() -> String {
    let mut out = format!(
        "# MIMI command card for Halloy\n\n{GENERATED}\n\n\
         Common MIMI service verbs only, as the aliases in `aliases.toml`\n\
         spell them. An alias is global: type it in the mimid buffer, or\n\
         it is sent to whichever server that buffer belongs to.\n\n\
         Exact bytes on the wire are not exact free text at the service.\n\
         `/raw MIMID <command>` is the compatibility form, and mimid\n\
         rejoins its parameters with single spaces; for a command whose\n\
         text tail must arrive as typed, send\n\
         `/raw PRIVMSG *mimid :<command>`. Halloy's own `/msg` combines\n\
         its arguments and is not that path.\n\n\
         | Alias | Usage | What it does |\n|---|---|---|\n"
    );
    for entry in common() {
        for (name, _) in halloy_forms(entry) {
            // An `-all` alias takes no argument, so its usage is the
            // bare verb and not the catalogue's line for it.
            let usage = if name.ends_with("-all") {
                entry.name
            } else {
                entry.usage
            };
            out.push_str(&format!(
                "| `/{}` | `{}` | {} |\n",
                name,
                markdown_cell(usage),
                markdown_cell(entry.summary)
            ));
        }
    }
    out
}

fn json_string(text: &str) -> String {
    serde_json::to_string(text).expect("a string always serializes as JSON")
}

fn json_artifact() -> String {
    let mut out = String::from("{\n  \"verbs\": [\n");
    let entries: Vec<&Verb> = common().collect();
    for (index, entry) in entries.iter().enumerate() {
        out.push_str("    {\n");
        out.push_str(&format!("      \"name\": {},\n", json_string(entry.name)));
        out.push_str(&format!("      \"usage\": {},\n", json_string(entry.usage)));
        out.push_str(&format!(
            "      \"summary\": {}\n",
            json_string(entry.summary)
        ));
        out.push_str(if index + 1 == entries.len() {
            "    }\n"
        } else {
            "    },\n"
        });
    }
    out.push_str("  ]\n}\n");
    out
}

fn python_artifact() -> String {
    let mut out =
        format!("# {GENERATED}\n# Common MIMI service verbs only.\n\nMIMI_COMMANDS = {{\n");
    for entry in common() {
        out.push_str(&format!("    {}: {{\n", json_string(entry.name)));
        out.push_str(&format!(
            "        \"usage\": {},\n",
            json_string(entry.usage)
        ));
        out.push_str(&format!(
            "        \"summary\": {},\n",
            json_string(entry.summary)
        ));
        out.push_str("    },\n");
    }
    out.push_str("}\n");
    out
}

fn perl_quote(text: &str) -> String {
    format!("'{}'", text.replace('\\', "\\\\").replace('\'', "\\'"))
}

fn perl_artifact() -> String {
    let mut out = format!(
        "# {GENERATED}\n# Common MIMI service verbs only.\n\npackage MIMI::Commands;\n\nuse strict;\nuse warnings;\n\nour %COMMANDS = (\n"
    );
    for entry in common() {
        out.push_str(&format!("    {} => {{\n", perl_quote(entry.name)));
        out.push_str(&format!("        usage => {},\n", perl_quote(entry.usage)));
        out.push_str(&format!(
            "        summary => {},\n",
            perl_quote(entry.summary)
        ));
        out.push_str("    },\n");
    }
    out.push_str(");\n\n1;\n");
    out
}

fn markdown_cell(text: &str) -> String {
    text.replace('|', "\\|")
}

fn goguma_artifact() -> String {
    let mut out = format!(
        "# MIMI command card\n\n{GENERATED}\n\nCommon MIMI service verbs only. Send one as `/quote MIMID <usage>` or\n`/quote PRIVMSG *mimid :<usage>`; replies arrive from the `*mimid` service nick.\n\n| Command | Usage | What it does |\n|---|---|---|\n"
    );
    for entry in common() {
        out.push_str(&format!(
            "| `{}` | `{}` | {} |\n",
            entry.name,
            markdown_cell(entry.usage),
            markdown_cell(entry.summary)
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use mimid_agent_store::service;

    /// Every usage in [`service::HELP`], as its command-entry prefix.
    fn help_usages() -> BTreeSet<&'static str> {
        service::HELP
            .iter()
            .filter_map(|line| {
                let entry = line.strip_prefix("  ")?;
                if entry.starts_with(' ') {
                    return None;
                }
                let end = entry.find("  ").unwrap_or(entry.len());
                Some(&entry[..end])
            })
            .collect()
    }

    #[test]
    fn catalogue_names_are_exactly_the_service_verbs() {
        assert!(
            CATALOGUE.windows(2).all(|pair| pair[0].name < pair[1].name),
            "the catalogue is sorted and has no name twice"
        );
        let catalogued: BTreeSet<&str> = CATALOGUE.iter().map(|entry| entry.name).collect();
        let service: BTreeSet<&str> = service::VERBS.iter().copied().collect();
        let missing: Vec<_> = service.difference(&catalogued).collect();
        let extra: Vec<_> = catalogued.difference(&service).collect();
        assert!(missing.is_empty(), "not classified: {missing:?}");
        assert!(extra.is_empty(), "not service verbs: {extra:?}");
        assert_eq!(CATALOGUE.len(), service::VERBS.len());
    }

    #[test]
    fn every_usage_is_a_command_entry_in_help() {
        let usages = help_usages();
        for entry in CATALOGUE {
            // HELP does not list `help` itself; every other usage is
            // an entry a user can find there.
            if entry.name == "help" {
                assert_eq!(entry.usage, "help");
            } else {
                assert!(
                    usages.contains(entry.usage),
                    "{} has no usage line in service::HELP: {:?}",
                    entry.name,
                    entry.usage
                );
            }
            assert_eq!(
                entry.usage.split_whitespace().next(),
                Some(entry.name),
                "the usage of {} names another verb",
                entry.name
            );
            assert!(!entry.summary.is_empty(), "{} has no summary", entry.name);
            assert!(
                !entry.summary.contains(['\r', '\n']),
                "{} has a multi-line summary",
                entry.name
            );
        }
    }

    #[test]
    fn the_epic_classes_are_exact() {
        let names = |class: Class| -> BTreeSet<&'static str> {
            CATALOGUE
                .iter()
                .filter(|entry| entry.class == class)
                .map(|entry| entry.name)
                .collect()
        };
        assert_eq!(
            names(Class::Secret),
            BTreeSet::from(["media-secret", "password", "passwords"])
        );
        assert_eq!(
            names(Class::Media),
            BTreeSet::from(["call", "call-signal", "rekey", "start-call"])
        );
        assert_eq!(names(Class::Operator), BTreeSet::from(["admin", "users"]));
        assert_eq!(names(Class::Excluded), BTreeSet::from(["dcc", "xdcc"]));

        let special: BTreeSet<&str> = [
            "admin",
            "media-secret",
            "password",
            "passwords",
            "call",
            "call-signal",
            "rekey",
            "start-call",
            "users",
            "dcc",
            "xdcc",
        ]
        .into_iter()
        .collect();
        let expected_common: BTreeSet<&str> = service::VERBS
            .iter()
            .copied()
            .filter(|name| !special.contains(name))
            .collect();
        assert_eq!(names(Class::Common), expected_common);
    }

    #[test]
    fn common_tables_hold_only_common_verbs() {
        let names: Vec<&str> = common().map(|entry| entry.name).collect();
        assert!(!names.is_empty());
        assert!(common().all(|entry| entry.class == Class::Common));
        for entry in CATALOGUE
            .iter()
            .filter(|entry| entry.class != Class::Common)
        {
            assert!(!names.contains(&entry.name), "{} leaked", entry.name);
        }
    }

    #[test]
    fn generated_artifacts_are_deterministic() {
        assert_eq!(artifacts(), artifacts());
        assert_eq!(
            artifacts().iter().map(|file| file.path).collect::<Vec<_>>(),
            [
                "verbs.json",
                "weechat/mimi_commands.py",
                "irssi/mimi_commands.pl",
                "goguma/COMMANDS.md",
                "halloy/aliases.toml",
                "halloy/COMMANDS.md",
                "thelounge/verbs.json",
            ]
        );
    }

    /// Only `catalogue` and `devices` may take an argument or not, so
    /// only those two get the pair of Halloy aliases. A third would
    /// mean a usage line changed and the pack's README with it.
    #[test]
    fn two_verbs_have_an_optional_first_argument() {
        assert_eq!(
            common()
                .filter(|entry| first_argument(entry) == FirstArgument::Optional)
                .map(|entry| entry.name)
                .collect::<Vec<_>>(),
            ["catalogue", "devices"]
        );
    }

    /// The Lounge's packaged table is the root one, not a second
    /// rendering of the catalogue that could drift from it.
    #[test]
    fn the_lounge_s_table_is_the_root_table() {
        let by_path = |path: &str| {
            artifacts()
                .into_iter()
                .find(|file| file.path == path)
                .unwrap_or_else(|| panic!("{path} is generated"))
                .contents
        };
        assert_eq!(by_path("thelounge/verbs.json"), by_path("verbs.json"));
    }
}
