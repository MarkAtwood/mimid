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
//! - The commands of [`IRC_ONLY`] (`dcc`, `xdcc`), which act
//!   on the IRC connection, answer that they are IRC's (decision
//!   mimid-1wgh.220). Every other room command is taken (bead
//!   mimid-1wgh.138.14): a room is named as below, a message by its
//!   `senderMsgId` or its message ID (64 hex digits), and `burn` and
//!   `call` answer with the msgid of what they sent.
//! - `password add` is refused: its answer would carry a secret, and an
//!   answer is a stored notice that every client of the account reads,
//!   a push may carry and IRC replays (decision mimid-1wgh.221).
//!   `AppPassword/set` and the CLI make one and keep no copy.
//! - `media-secret` is refused for the same reason (bead
//!   mimid-1wgh.138.13): it would carry the call's media secret. The
//!   other real-time call verbs (`start-call`, `call-signal`, `rekey`)
//!   are taken, a call named by its room URI.
//! - The operator's `users` commands (bead mimid-9pkw) run here too,
//!   after the one check of the owner's operator flag. `users add` and
//!   `users password` are refused for the same reason as `password add`:
//!   their answer would carry a new password.
//! - The operator's shared hub-admin commands (bead mimid-49fe.4) run
//!   here as `admin <command>` through `[provider] admin`. The shared
//!   service asks [`mimid_admin::Command::allowed_in_system_chat`] before
//!   it runs one, and refuses `token`, `provider-key --private`, a
//!   key-material `dump` and `danger sql` here before execution. The
//!   first three would store a secret answer in this Chat; `danger sql`
//!   is refused because arbitrary SQL can change or destroy the hub's
//!   database with no undo, not because its answer is secret (decision
//!   mimid-1wgh.386).
//! - The owner's request stays in the Chat as their Message, above its
//!   answer (decision mimid-1wgh.222).
//! - The room catalogue's commands (docs/design/room-catalogue.md §6.2;
//!   decision mimid-1wgh.344): a `<room>` is a room URI, the id of its
//!   Chat, or the number the last `catalogue` listing here printed; an
//!   answer names a room by URI and what it is called; `create` takes a
//!   name of free text. The numbers and whether the look-up warning was
//!   said are kept per system Chat for the agent's run
//!   ([`CatalogueMemory`]), for every client of the account, since the
//!   listing is one notice that each of them reads.
//!
//! # Limitations
//!
//! - An answer is at most [`MAX_ANSWER_LINES`] lines; past that it is
//!   cut, and says so.
//! - Each line is data on one line ([`one_line_data`]): a control
//!   character a user name or a peer's text brought into it is a space.
//! - The catalogue's numbers and the look-up warning are kept in memory:
//!   after the agent restarts there are no numbers until the next
//!   `catalogue`, and the warning is said again before the next look-up.

use std::sync::{Arc, Mutex, PoisonError};

use mimid_agent_store::Store;
use mimid_agent_store::catalogue::scan;
use mimid_agent_store::credentials::Credentials;
use mimid_agent_store::push::PushSubscriptions;
use mimid_agent_store::record::Key;
use mimid_agent_store::service::{
    self, Caller, Command, Dialect, IRC_ONLY, RoomName, one_line_data, parse_user_address,
    parse_user_uri,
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
    room: ROOM_FORMS,
    room_name: RoomName::Text,
};

/// What a `<room>` is here (decision mimid-1wgh.344 item 1).
const ROOM_FORMS: &str = "a room URI (mimi://<domain>/r/<id>), the id of its Chat, or the number \
     the last catalogue listing printed";

/// The lines that close `help` here, in place of IRC's prose.
const HELP_HERE: &[&str] = &[
    "Write a command as a message in this Chat; the answer comes back here, and neither \
     leaves this agent.",
    "A <user> is a user URI (mimi://domain/u/name) or name@domain, which stands for \
     mimi://domain/u/name.",
    "A <room> is a room URI (mimi://domain/r/id), the id of its Chat, or the number the last \
     catalogue listing here printed.",
    "A <msgid> is a message's senderMsgId, as your client shows it, or its message ID (64 hex \
     digits).",
    "dcc and xdcc are IRC's: they act on an IRC connection.",
    "password add is not taken here: make an app password with AppPassword/set or \
     `mimid-agent <config> app-password add`.",
    "users add and users password make an app password, so they are not taken here \
     either: run them from IRC's *mimid service or the CLI.",
    "admin runs the hub's admin commands except the commands refused before they run: token, provider-key \
     --private, a key-material dump, whose answers are secret, and danger sql, whose arbitrary SQL \
     has no undo. Run those from IRC's *mimid service or the CLI.",
    "media-secret is not taken here: its answer would carry the call's media secret, and an \
     answer is a stored notice every client of this account reads. Run it from IRC's *mimid \
     service.",
];

/// The answer to `password add` (decision mimid-1wgh.221).
const NO_PASSWORD_ADD: &str = "password add is not taken here: its answer would carry the \
     password, and an answer is a stored notice, read by every client of your account and \
     shown again on IRC. Make an app password with your client's AppPassword/set, or \
     `mimid-agent <config> app-password add`, or /msg *mimid password add from IRC; each \
     shows it once and keeps no copy.";

/// What the system Chat keeps between requests for the catalogue's
/// commands (decision mimid-1wgh.344 items 4 and 5): the room URIs the
/// last `catalogue` listing numbered, and whether the look-up warning was
/// said, both for the system Chat they were answered in.
#[derive(Debug, Default)]
pub(crate) struct CatalogueMemory {
    /// The system Chat the rest is for; another one starts afresh.
    chat: Option<Key>,
    /// The last listing's rooms, the first numbered 1.
    numbers: Vec<String>,
    /// Whether the look-up warning was said in that Chat.
    warned: bool,
}

/// The system Chat as the commands' [`Caller`]: it collects the answer.
struct SystemChat {
    store: Arc<Store>,
    credentials: Option<Arc<Credentials>>,
    /// The user's push subscriptions, every front end's, for `push` and
    /// `push drop` (beads mimid-hehk.254, mimid-hehk.326).
    push: Option<Arc<PushSubscriptions>>,
    memory: Arc<Mutex<CatalogueMemory>>,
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

    fn operator(&mut self) -> Option<Arc<dyn mimid_agent_store::operator::Operator>> {
        self.store.operator()
    }

    fn push_subscriptions(&self) -> Option<Arc<PushSubscriptions>> {
        self.push.clone()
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

    /// The id of a room's Chat, which is the room record's key
    /// (decision mimid-1wgh.344 item 1).
    fn room_named(&mut self, name: &str) -> Option<String> {
        self.store
            .state()
            .rooms()
            .get(name)
            .and_then(|room| scan::room_uri(&room.uri))
    }

    /// The room record's name, which its Chat shows, for a room the user
    /// has a Chat for; else the catalogue's best name for it.
    fn room_title(&mut self, uri: &str) -> Option<String> {
        let from_room = self
            .store
            .state()
            .rooms()
            .values()
            .find(|room| scan::room_uri(&room.uri).as_deref() == Some(uri))
            .and_then(|room| room.name.clone())
            .filter(|name| !name.is_empty());
        from_room.or_else(|| {
            self.store
                .catalogue_room(uri)
                .as_ref()
                .and_then(service::catalogue::best_name)
                .map(str::to_owned)
        })
    }

    fn room_forms(&self) -> &'static str {
        ROOM_FORMS
    }

    fn keep_numbers(&mut self, uris: Vec<String>) {
        self.memory
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .numbers = uris;
    }

    fn numbered(&self, n: usize) -> Option<String> {
        let memory = self.memory.lock().unwrap_or_else(PoisonError::into_inner);
        n.checked_sub(1)
            .and_then(|i| memory.numbers.get(i))
            .cloned()
    }

    fn warn_before_lookup(&mut self) -> bool {
        let mut memory = self.memory.lock().unwrap_or_else(PoisonError::into_inner);
        !std::mem::replace(&mut memory.warned, true)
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

/// Runs `text`, a request the owner wrote in the system Chat `chat`, and
/// returns the lines of its answer. `memory` is what that Chat kept from
/// earlier requests; kept for another Chat, it is cleared first. `push`
/// is the user's push subscriptions, if the daemon enabled push.
pub(crate) async fn answer(
    store: Arc<Store>,
    credentials: Option<Arc<Credentials>>,
    push: Option<Arc<PushSubscriptions>>,
    memory: Arc<Mutex<CatalogueMemory>>,
    chat: &str,
    text: &str,
) -> Vec<String> {
    {
        let mut kept = memory.lock().unwrap_or_else(PoisonError::into_inner);
        if kept.chat.as_deref() != Some(chat) {
            *kept = CatalogueMemory {
                chat: Some(chat.to_owned()),
                ..CatalogueMemory::default()
            };
        }
    }
    let mut chat = SystemChat {
        store,
        credentials,
        push,
        memory,
        lines: Vec::new(),
        cut: false,
    };
    if let Some(word) = service::irc_only(text) {
        chat.say(&format!(
            "{word} is a command of the IRC front end: it acts on the IRC connection \
             or a DCC transfer to it. /msg *mimid {word} from IRC."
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
