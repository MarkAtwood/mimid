//! The system Chat's commands (bead mimid-7n7n.31): a Message the owner
//! creates in the system Chat is a request to the agent, read and run by
//! the commands the IRC `*mimid` service takes
//! ([`mimid_agent_store::service`]), and its answer is one notice in the
//! system Chat. draft-atwood-jmap-chat-00 §The System Chat: the server
//! "MAY accept `Message/set` create in the system Chat from the owner,
//! and MAY treat such a Message as a request to the server; it MUST NOT
//! forward it". Neither the request nor the answer is sent anywhere:
//! both are local records ([`Store::record_system_request`],
//! [`Store::answer_in_system_chat`]).
//!
//! - A user is named by user URI or `name@domain`, and the lines an
//!   answer asks to type back name them as `name@domain` where that
//!   stands for their URI, else by URI. This front end knows no nicks.
//! - The commands of [`IRC_ONLY`], which name a room by its IRC channel,
//!   a message by its IRC `msgid` or ask about the IRC connection,
//!   answer that they are IRC's (decision mimid-1wgh.220).
//! - `password add` is refused: its answer would carry a secret, and an
//!   answer is a stored notice that every client of the account reads,
//!   a push may carry and IRC replays (decision mimid-1wgh.221).
//!   `AppPassword/set` and the CLI make one and keep no copy.
//! - The owner's request stays in the Chat as their Message, above its
//!   answer (decision mimid-1wgh.222).
//!
//! # Limitations
//!
//! - An answer is at most [`MAX_ANSWER_LINES`] lines; past that it is
//!   cut, and says so.
//! - Each line is data on one line ([`one_line_data`]): a control
//!   character a user name or a peer's text brought into it is a space.

use std::sync::Arc;

use mimid_agent_store::Store;
use mimid_agent_store::credentials::Credentials;
use mimid_agent_store::service::{
    self, Caller, Command, Dialect, IRC_ONLY, one_line_data, parse_user_address, parse_user_uri,
};

/// This front end's name and version, as `version` and `whoami` say it.
pub(crate) const VERSION: &str = concat!("mimid-agent-jmap-", env!("CARGO_PKG_VERSION"));

/// The most lines one answer has. INVENTED, NOT FROM SPEC: more than any
/// answer of the commands taken here is in practice (a `devices` of a
/// contact with hundreds of devices), so that one command cannot make an
/// unbounded notice.
pub const MAX_ANSWER_LINES: usize = 512;

/// How a user is named in a usage line here.
const DIALECT: Dialect = Dialect {
    user: "user URI or name@domain",
    short: "user",
};

/// The lines that close `help` here, in place of IRC's prose.
const HELP_HERE: &[&str] = &[
    "Write a command as a message in this Chat; the answer comes back here, and neither \
     leaves this agent.",
    "A <user> is a user URI (mimi://domain/u/name) or name@domain, which stands for \
     mimi://domain/u/name.",
    "The room commands (invites, rooms, expire, burn, call, report, remove, kick, link, dcc, \
     xdcc) and tailnet are IRC's: your client does each with the room's Chat.",
    "password add is not taken here: make an app password with AppPassword/set or \
     `mimid-agent <config> app-password add`.",
];

/// The answer to `password add` (decision mimid-1wgh.221).
const NO_PASSWORD_ADD: &str = "password add is not taken here: its answer would carry the \
     password, and an answer is a stored notice, read by every client of your account and \
     shown again on IRC. Make an app password with your client's AppPassword/set, or \
     `mimid-agent <config> app-password add`, or /msg *mimid password add from IRC; each \
     shows it once and keeps no copy.";

/// The system Chat as the commands' [`Caller`]: it collects the answer.
struct SystemChat {
    store: Arc<Store>,
    credentials: Option<Arc<Credentials>>,
    lines: Vec<String>,
    /// Whether lines past [`MAX_ANSWER_LINES`] were dropped.
    cut: bool,
}

impl Caller for SystemChat {
    fn store(&self) -> Arc<Store> {
        Arc::clone(&self.store)
    }

    fn credentials(&self) -> Option<Arc<Credentials>> {
        self.credentials.clone()
    }

    fn say(&mut self, line: &str) {
        if self.lines.len() < MAX_ANSWER_LINES {
            self.lines.push(one_line_data(line));
        } else {
            self.cut = true;
        }
    }

    fn user(&mut self, name: &str) -> Option<String> {
        if let Some(uri) = parse_user_address(name) {
            return Some(uri);
        }
        if parse_user_uri(name).is_some() {
            return Some(name.to_owned());
        }
        self.say(&format!(
            "{name} is no user; give the user URI (mimi://<domain>/u/<name>) or <name>@<domain>"
        ));
        None
    }

    fn handle(&self, user: &str) -> String {
        address_of(user)
    }

    fn version(&self) -> &str {
        VERSION
    }

    fn credential_label(&self) -> String {
        // As AppPassword/set records it (crate::app_password in
        // mimid-agent).
        "jmap".to_owned()
    }
}

/// `user` as `name@domain` if that stands for it
/// ([`parse_user_address`]), else the URI itself.
pub(crate) fn address_of(user: &str) -> String {
    if let Some((domain, local)) = parse_user_uri(user) {
        let short = format!("{local}@{domain}");
        if parse_user_address(&short).as_deref() == Some(user) {
            return short;
        }
    }
    user.to_owned()
}

/// Runs `text`, a request the owner wrote in the system Chat, and returns
/// the lines of its answer.
pub(crate) async fn answer(
    store: Arc<Store>,
    credentials: Option<Arc<Credentials>>,
    text: &str,
) -> Vec<String> {
    let mut chat = SystemChat {
        store,
        credentials,
        lines: Vec::new(),
        cut: false,
    };
    if let Some(word) = service::irc_only(text) {
        chat.say(&format!(
            "{word} is a command of the IRC front end: it names a room by its IRC channel, a \
             message by its IRC msgid, or asks about the IRC connection. Your client does it \
             with the room's Chat; or /msg *mimid {word} from IRC."
        ));
        return chat.lines;
    }
    match service::run(&mut chat, service::parse(text, &DIALECT)).await {
        None => {}
        Some(Command::Help) => {
            for line in service::help_for_system_chat() {
                chat.say(line);
            }
            for line in HELP_HERE {
                chat.say(line);
            }
        }
        Some(Command::PasswordAdd(_)) => chat.say(NO_PASSWORD_ADD),
        // Every other command run leaves is one of IRC_ONLY's, answered
        // above; this is for one added there and not here.
        Some(_) => chat.say(&format!(
            "that command is the IRC front end's alone: {}",
            IRC_ONLY.join(", ")
        )),
    }
    if chat.cut {
        chat.lines
            .push(format!("(cut at {MAX_ANSWER_LINES} lines)"));
    }
    chat.lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_user_is_named_by_address_where_that_stands_for_the_uri() {
        assert_eq!(address_of("mimi://a.example/u/bob"), "bob@a.example");
        // An upper-case domain would come back lowercase: the URI stays.
        assert_eq!(
            address_of("mimi://A.example/u/bob"),
            "mimi://A.example/u/bob"
        );
        assert_eq!(
            address_of("mimi://a.example/u/b:b"),
            "mimi://a.example/u/b:b"
        );
        assert_eq!(address_of("not a uri"), "not a uri");
    }
}
