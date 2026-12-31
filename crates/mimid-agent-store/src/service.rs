//! The `*mimid` service commands (INVENTED, NOT FROM SPEC;
//! docs/design/agent-frontends.md §4, §7.5): what the user asks of the
//! agent itself rather than says in a room. Two front ends take them:
//!
//! - IRC, from text sent to the `*mimid` service nick, with the `MIMID`
//!   verb, or as a CTCP query to the nick, answered in NOTICEs from
//!   `*mimid!mimid@<server>`, framed as CTCP replies for a CTCP query
//!   (mimid-agent-irc's `service` module; decision mimid-1wgh.357);
//! - JMAP Chat, from a Message the owner creates in the system Chat
//!   ([`crate::record::SystemChat`]), answered by one notice in that Chat
//!   (bead mimid-7n7n.31). draft-atwood-jmap-chat-00 §The System Chat
//!   lets the server do this: it "MAY treat such a Message as a request
//!   to the server; it MUST NOT forward it". Neither the request nor the
//!   answer reaches the agent: both are local records
//!   ([`Store::record_system_request`], [`Store::answer_in_system_chat`]).
//!
//! What they share is here: the parser ([`parse`]), its command words
//! ([`VERBS`]), the help text ([`HELP`]), and the handlers of every command that means the same in
//! both ([`run`]). A handler answers in lines through a [`Caller`], which
//! is the front end: it says how a user is named there, what it calls a
//! user in a line to type back, and where a line goes. A command [`run`]
//! does not handle comes back to the front end, which answers it itself
//! or, on JMAP, says it is not available there ([`irc_only`]; decision
//! mimid-1wgh.220).
//!
//! Which commands are IRC's alone was decided verb by verb (bead
//! mimid-1wgh.138.14, after Mark 2026-12-06: "the mimid is allowed to be
//! powerful"): a command stays IRC's only if it means nothing outside an
//! IRC connection.
//!
//! - `dcc` and `xdcc`: IRC's. Both offer a transfer over a DCC connection
//!   to the IRC client that asked, and `xdcc`'s numbers are kept on that
//!   connection.
//! - `invites` and `rooms`: shared ([`rooms`]), naming rooms by URI and
//!   name; IRC answers both itself, by the channel names only it holds.
//! - `expire`, `burn`, `call`, `report`, `remove`, `kick`, `link` and
//!   `edit`: shared ([`rooms`]), a room named by URI, catalogue number or the
//!   front end's own name for it, a message by msgid or message ID.
//! - `start-call`, `call-signal`, `rekey` and `media-secret`: shared
//!   ([`calls`]) except `media-secret`, whose answer would carry the call's
//!   media secret into the system Chat's stored notice (decision
//!   mimid-1wgh.221).
//!
//! | Command | Does | System Chat |
//! |---|---|---|
//! | `help` | lists these commands | yes, the ones it takes |
//! | `allow <nick, user URI or user@domain> [<room URI>]` | consents to the user, for that room only when one is named and otherwise at every scope where they have an outstanding request, or for any room when there is none: their invites are joined from the next sync (`Store::allow`, `Store::allow_in_room`) | yes |
//! | `deny <nick, user URI or user@domain> [<room URI>]` | refuses the user, for that room only when one is named and otherwise at every scope where they have an outstanding request, or for any room when there is none: they may no longer fetch the user's KeyPackages to invite them, and their invites are not joined (`Store::deny`, `Store::deny_in_room`) | yes |
//! | `invites` | lists the pending invites; on IRC each accepted by JOIN of the channel name it is shown under (§7.13) or of `&invite-<number>` ([`rooms`]) | yes, by number, inviter and room |
//! | `expire <room> [<duration> or off]` | shows or sets the room's local expiry policy: messages older than the duration are deleted here (`Store::set_message_expiry`, §7.21; [`rooms`]) | yes |
//! | `burn <room> <text>` | sends `text` to be deleted by each mimid recipient once read; the user's own copy stays (`Store::send_with`, §7.22) | yes |
//! | `call <room> <url> [<description>]` | sends a call to join: `url`, which must be `https` or `wss`, as mimi-content-10 §5.10 has it (`Store::send_call`, §7.24) | yes |
//! | `start-call <room> [<user>[,<user>...]]` | starts a real-time call in its own room under `room`, among the users named or everyone in the room (`Store::start_call_with`); its answer names the call room URI the other call commands take | yes |
//! | `call-signal <call> <offer\|answer\|candidate> <sdp>` | sends one SDP signal in the call's own room (`Store::send_call_signal`), named by its URI | yes |
//! | `rekey <call>` | moves the call's room to a new epoch, so every member derives a fresh media secret (`Store::rekey`) | yes |
//! | `media-secret <call>` | shows the call room's media secret for the current epoch, standard base64 (`Store::media_secret`) | no: the answer would be stored (decision mimid-1wgh.221) |
//! | `devices [<user>]` | lists the user's devices, the clients the server has bound to the account (`Store::devices`; docs/design/binary-live-stream.md §10.1), each with its fingerprint; or a contact's, with fingerprint, credential and trust ([`identity`]) | yes |
//! | `forget-device <id>` | forgets another device, such as a lost one: the server unbinds it and its leaves leave every room this device shares with it (`Store::forget_device`) | yes |
//! | `identity <user>` | what is known of a user's identity: their did:webvh DID and when it last changed, the comparison code to read with them (or their half alone, or that there is nothing per-user to verify), and each device with its fingerprint and trust ([`identity`]) | yes |
//! | `verify <user> code <check>` | verifies the person, `<check>` being the digits `identity` printed in the line to type, so only a code the user was shown can be confirmed ([`identity`], "Verifying what was shown") | yes |
//! | `verify <user> <digits>` | verifies the device whose fingerprint starts with `<digits>`, at least five; an ambiguous prefix is refused | yes |
//! | `unverify <user> [<digits>]` | the reverse of either | yes |
//! | `accept <user> <scid>` | accepts the did:webvh identity the contact presents in place of the pinned one (`Store::accept_identity`) | yes |
//! | `accept <user> basic [confirm]` | warns; with `confirm`, accepts the contact without a did:webvh identity (decision mimid-1wgh.210) | yes |
//! | `rooms` | the user's rooms with their state: in, leaving, or left; on IRC by the channel name this client knows them under ([`rooms`]) | yes, by URI and name |
//! | `version` | this front end's version | yes |
//! | `whoami` | which agent this is: the user, where its state lives, the binding, this front end | yes |
//! | `sync` | syncs now, and says what the sync did | yes |
//! | `catalogue [<text>]` | lists the room catalogue, newest first, numbered, from what is stored ([`catalogue`]; docs/design/room-catalogue.md §6.1) | yes |
//! | `lookup <room> [again]` | asks the room's hub about one room (`Store::lookup_room`, §5) | yes |
//! | `join <room>` | joins a room by external Commit (`Store::join_catalogue_room`), or brings this device back into one the user was kicked from, never by itself (room-policy-04 §2.1; decision mimid-1wgh.364) | yes |
//! | `forget-room <room>` | deletes a room from the catalogue (`Store::forget_catalogue_room`) | yes |
//! | `create <#name> [discoverable] [open] [public]` | hosts a room with that access (`Store::create_room_with`, §7.1) | yes, its name free text ([`RoomName::Text`]; decision mimid-1wgh.344) |
//! | `access <room> [discoverable or private] [open or invite] [public]` | shows or changes a room's access (`Store::set_room_access`, §7.2) | yes |
//! | `passwords` | lists the credentials: names, kinds, when made and last used; never a secret (docs/design/frontend-auth.md §3.6) | yes |
//! | `password add <name>` | makes an app password and shows it once, with a warning that the client may log the line (decision A5) | refused (decision mimid-1wgh.221) |
//! | `password revoke <name>` | revokes an app password; its connections close, this one included if it used it | yes |
//! | `users list`, `users add <name>`, ... | the operator's user management (bead mimid-9pkw; [`operator`]): the CLI's `users` commands through the daemon's roster, after one check of the user's operator flag | yes, except `users add` and `users password`, whose new password may not be stored in a system Chat notice (decision mimid-1wgh.221) |
//! | `admin <command> ...` | the hub's loopback admin commands (bead mimid-49fe.4): [`mimid_admin::Command`]'s parser and handler through `[provider] admin`, after the same one check of the operator flag | yes, except `token`, `provider-key --private`, a key-material `dump`, whose answers are secret and may be shown only once, to the operator, and `danger sql`, whose arbitrary SQL can change or destroy the hub's database with no undo; both are refused here before execution |
//! | `push` | lists the user's Web Push subscriptions, oldest first, each with its short stable id: front end, the credential that registered it, when made, and the push service's host only, never the endpoint's path or keys ([`push`]; beads mimid-hehk.254, mimid-hehk.326) | yes |
//! | `push drop <id>` | drops the subscription whose full id starts with `id`, naming it (`PushSubscriptions::unregister`); an id that names none or more than one is refused, never guessed | yes |
//! | `remove <room> <user>[,<user>...] [<reason>]` | as IRC's `KICK`: takes the user off the room's participant list and all their devices out, in one Commit (room-policy-04 §8.1.2 `canRemoveParticipant`; decision mimid-1wgh.182; [`rooms`]) | yes |
//! | `kick <room> <user>[,<user>...] [<reason>]` | the MIMI kick: the user's devices leave and they stay a participant (`Store::kick`, room-policy-04 §8.1.2 `canKick`) | yes |
//! | `report <room> <msgid>... [<reason>]` | reports messages to the room's hub as abusive (`Store::report`) | yes |
//! | `leave <room>` | leaves the room: off its participant list, with every device (`Store::leave`); refused in a fixed-membership room, citing room-policy-04 §5 and naming `unplug` ([`leave`]; bead mimid-1wgh.138.2) | yes |
//! | `unplug <room>` | takes every device of the user out of the room's group and leaves the user a participant (`Store::remove_own_clients`, room-policy-04 §5, §8.1.2 `canRemoveOwnClient`): the one way out of a one-to-one room ([`leave`]) | yes |
//! | `plug <room>` | undoes `unplug` from the device that ran it: this device rejoins by external Commit, the user still a participant (`Store::rejoin_unplugged`, room-policy-04 §8.1.1 `canAddOwnClient`); refused on a device that did not unplug the room, so a kicked user is not let back by it ([`leave`]; bead mimid-1wgh.138.17) | yes |
//! | `msgid <msgid or message ID>` | the message a client's msgid (a ULID) or a trace's message ID (64 hex digits) names: its message ID and msgid, room, sender and the time the hub accepted it, from the records only ([`msgid`]; bead mimid-1wgh.138.3) | yes |
//! | `status` | what waits in the agent's outbox, room by room (each kind of entry, how often the oldest was sent again, how long a `retryAfter` holds the room), and which groups this device holds out of sync or behind a gap; read without the agent's lock ([`status`]; bead mimid-1wgh.138.6) | yes |
//! | `ban <room> <user> [<expiry>] [<reason>]` | bans the user: the room's "banned" role and every device removed, in one Commit (`Store::ban`, room-policy-04 §8.1.3 `canBan`); the reason and the expiry are kept here only, the expiry a duration as `expire` takes it, with its unit; a user banned already gets the terms given, with nothing sent (`Store::set_ban_terms`) ([`moderation`]; bead mimid-1wgh.138.9) | yes |
//! | `unban <room> <user>` | the room's "member" role again, no device added (`Store::unban`, §8.1.3 `canUnban`) | yes |
//! | `role <room> [<user> [<role>]]` | lists the room's roles with who holds each, says a user's, or gives a user any role the room defines but 0 and 1, by number or name (`Store::change_role`, §8.1.3 `canChangeUserRole`) | yes |
//! | `decline <invite>` | declines a pending invite, named by its number, `&invite-<number>`, the channel its INVITE named or its room URI: you leave the room the invite added you to, or in a fixed-membership room unplug it, which the other members see (`Store::decline_invite`; decision mimid-1wgh.358) ([`housekeeping`]; bead mimid-1wgh.138.8) | yes |
//! | `delete-local <room>` | deletes the room's record here with its messages, bans and read positions; nothing is sent, the user does not leave, and a room the user is still in gets a new record at the next sync (`Store::forget_room`); not `forget-room`, the catalogue's ([`housekeeping`]) | yes |
//! | `forget-read <room>` | deletes the room's read positions here; nothing is sent, messages read stay read (`Store::forget_read_position`) ([`housekeeping`]) | yes |
//! | `consents`, `consent list` | the account's Consent records as the provider holds them, listed again now (`Store::consents_now`) ([`contacts`]; bead mimid-1wgh.138.10) | yes |
//! | `consent request <user>` | asks the user for consent to fetch their KeyPackages, which inviting them needs; the provider sends protocol-07 §5.7 requestConsent to theirs (`Store::request_consent`) | yes |
//! | `consent cancel <user>` | withdraws that request, §5.7 `cancel` (`Store::cancel_consent`) | yes |
//! | `consent policy` | shows the account's keyMaterial consent policy: `explicit` or `implicit` (`Store::consent_policy`) | yes |
//! | `consent policy explicit\|implicit` | sets it for the authenticated account only (`Store::set_consent_policy`); the live operation names no user | yes |
//! | `contacts`, `contact list` | the contacts kept here, with their names and blocks | yes |
//! | `contact add <user> [<name>]` | adds a contact here (`Store::add_person`); nothing is sent, consent unchanged | yes |
//! | `contact rename <user> [<name>]` | sets or clears the user's name for a contact (`Store::rename_person`); local | yes |
//! | `contact block <user>`, `contact unblock <user>` | the local mute: what the user sends is dropped here (`Store::block_person`); nothing reaches the provider, unlike `deny` | yes |
//! | `contact forget <user>` | forgets the contact, their name, verifications and devices' records (`Store::forget_person`); a block stays (decision mimid-1wgh.251) | yes |
//! | `key-packages` | lists the account's KeyPackages at the provider now and says how many of this device's are still there (`Store::count_key_packages`) ([`repair`]; bead mimid-1wgh.138.11) | yes |
//! | `key-packages publish <n>` | publishes `n` more KeyPackages at once, 1 to [`repair::MAX_PUBLISH_KEY_PACKAGES`] (`Store::publish_key_packages`) | yes |
//! | `did-webvh refresh` | reads the configured did:webvh log file now and takes it, as the watch of the file does (`Store::refresh_did_webvh`) | yes |
//! | `epoch <room>` | the room's MLS epoch at this device and its epoch authenticator (RFC 9420 §8.7), to compare with another member out of band (`Store::epoch`) | yes |
//! | `resync <room>` | rejoins by external Commit a room whose group this device holds out of sync or that is behind a gap (`Store::resync`; decision mimid-1wgh.4.60) | yes |
//! | `link <room> <msgid> [<n>]` | a link to an attachment of a message, served by the agent's HTTP listener, which expires ([`rooms::LINK_LIFETIME`]) | yes |
//! | `edit <room> <msgid> <text>` | sends a new version of the user's own message, whose `replaces` names the first (`Store::edit`, mimi-content-10 §5.5); a message another user sent is refused here (§9.3) ([`rooms`]; bead mimid-1wgh.138.12) | yes |
//! | `dcc`, `xdcc` | offer an attachment to an IRC client over DCC | no |
//!
//! `user@domain` stands for the user URI `mimi://domain/u/user` (§7.15),
//! on both front ends; a nick only on IRC.
//!
//! # Hostile text
//!
//! The text is the user's, but it arrives over a socket and is treated as
//! untrusted: longer than [`MAX_COMMAND_BYTES`] it is refused whole
//! ([`Command::TooLong`]) before it is split, words are split on Unicode
//! whitespace only, the command word is compared in ASCII lowercase, and
//! a word quoted back in an answer is quoted with `{:?}` or as data. No
//! input makes the parser fail: every text is a [`Command`].
//!
//! # Limitations
//!
//! - English only.
//! - The help text ([`HELP`]) is written for IRC: its prose names IRC
//!   verbs. A front end that takes fewer commands shows the entries of
//!   those it takes ([`help_for_system_chat`]) with prose of its own.
//! - The commands that act on the IRC connection are IRC's alone
//!   ([`IRC_ONLY`]): `dcc` and `xdcc`.
//! - `media-secret` is refused in the system Chat, and not listed there,
//!   because its answer would be stored (decision mimid-1wgh.221); it
//!   runs over IRC and the front-end socket, whose answers go only to
//!   the caller.
//! - The operator's `users` commands are the daemon's, and only when the
//!   user's row carries the operator flag (bead mimid-9pkw; decision
//!   mimid-oqje). They answer as service messages only; `users add` and
//!   `users password` are refused where the answer would be stored.
//! - The operator's `admin` commands are the hub's, through
//!   `[provider] admin`, and are refused without the operator flag and
//!   without that configuration (bead mimid-49fe.4). Their answer is the
//!   CLI's JSON, or `written to <path>` for a dump to a file. A command
//!   whose answer is secret is refused where the answer would be stored,
//!   before it runs; elsewhere it is shown once. `danger sql` is refused
//!   there too, although its answer is only counts, because its statement
//!   can change or destroy the hub's database with no undo; on IRC and
//!   over the front-end socket it runs with a warning, and its statement
//!   is not written to a log (decision mimid-1wgh.386).

pub mod calls;
pub mod catalogue;
pub mod contacts;
pub mod housekeeping;
pub mod identity;
pub mod leave;
pub mod moderation;
pub mod msgid;
pub mod push;
pub mod repair;
pub mod rooms;
pub mod status;

pub use calls::NO_STORED_MEDIA_SECRET;
pub use contacts::{ConsentVerb, ContactVerb};
pub use moderation::{BAN_USAGE, ROLE_USAGE, UNBAN_USAGE};
pub use msgid::{MAX_MSGID_MATCHES, MSGID_USAGE};
pub use repair::{DID_WEBVH_USAGE, KEY_PACKAGES_USAGE, KeyPackagesVerb, MAX_PUBLISH_KEY_PACKAGES};
pub use rooms::{LINK_LIFETIME, message_in_room};
pub use status::{MAX_STATUS_ROOMS, status_lines};

use std::sync::Arc;

use sha2::{Digest, Sha256};

use mimid_agent_core::{ConsentMode, SignalKind, with_causes};

use crate::Store;
use crate::action::RoomAccess;
use crate::change::Change;
use crate::convert::MessageRef;
use crate::credentials::Credentials;
use crate::notice::agent_notice;
use crate::operator::{self, UsersCommand};
use crate::record::{Key, Message, NoticeKind, Sender};
use crate::sync::now_ms;

/// The longest command text taken, in bytes; longer is refused whole.
/// INVENTED, NOT FROM SPEC: twice an IRC line (RFC 1459's 512 bytes), so
/// no line IRC can deliver reaches it, and short enough that a JMAP body
/// of [`crate::content`]'s size is not split into words.
pub const MAX_COMMAND_BYTES: usize = 1024;

/// The commands only the IRC front end serves: each acts on the IRC
/// connection or a DCC transfer to it (decision mimid-1wgh.220; bead
/// mimid-1wgh.138.14, which gave every other command the system Chat
/// too). Lowercase command words.
pub const IRC_ONLY: &[&str] = &["dcc", "xdcc"];

/// The usage line of the operator's `users` commands (bead
/// mimid-9pkw). The operator flag itself is set from the CLI only.
pub const USERS_USAGE: &str = "usage: users list | users add <name> | users disable <name> | users \
     enable <name> | users password <name> | users remove <name> [--abandon]";

/// The usage line of the operator's shared hub-admin command (bead
/// mimid-49fe.4). The commands are `mimid_admin::Command`'s, in the
/// CLI's syntax after the word `admin`.
pub const ADMIN_USAGE: &str = "usage: admin <hub admin command> [argument ...], as `mimid admin \
     <config.toml>` takes it; token, provider-key --private and a key-material dump are refused where \
     an answer is stored";

/// Every command word [`parse`] takes, lowercase and in alphabetical
/// order: the one list of the service's verbs. IRC's CTCP surface reads
/// it, so a CTCP query of any of them reaches [`parse`] and `CLIENTINFO`
/// names each one (decision mimid-1wgh.357). A test holds it to
/// [`parse`] and to the entries of [`HELP`].
pub const VERBS: &[&str] = &[
    "accept",
    "access",
    "admin",
    "allow",
    "ban",
    "burn",
    "call",
    "call-signal",
    "catalogue",
    "consent",
    "consents",
    "contact",
    "contacts",
    "create",
    "dcc",
    "decline",
    "delete-local",
    "deny",
    "devices",
    "did-webvh",
    "edit",
    "epoch",
    "expire",
    "forget-device",
    "forget-read",
    "forget-room",
    "help",
    "identity",
    "invites",
    "join",
    "key-packages",
    "kick",
    "leave",
    "link",
    "lookup",
    "media-secret",
    "msgid",
    "password",
    "passwords",
    "plug",
    "push",
    "rekey",
    "remove",
    "report",
    "resync",
    "role",
    "rooms",
    "start-call",
    "status",
    "sync",
    "unban",
    "unplug",
    "unverify",
    "users",
    "verify",
    "version",
    "whoami",
    "xdcc",
];

/// The help text, one line each. IRC sends it as NOTICEs and as the
/// `HELP` verb's 705s; the system Chat shows the entries of the commands
/// it takes ([`help_for_system_chat`]).
///
/// The indentation carries structure that `HELP <subject>` reads: no
/// indent is a heading or prose, two spaces begin a command and its
/// first word is its name, and deeper is that command's continuation.
pub const HELP: &[&str] = &[
    "mimid service commands:",
    "  allow <user> [room URI]  let this user's invites in at that room, or at each outstanding request's scope (any room when there is none)",
    "  deny <user> [room URI]   refuse this user's invites at that room, or at each outstanding request's scope (any room when there is none)",
    "  invites       list pending invites; JOIN of the invite's channel accepts it",
    "  expire #channel [<duration>|off]  show or set how long messages are kept",
    "                here: 90s, 30m, 12h, 7d or 2w; off keeps them",
    "  burn #channel <text>  send text that each mimid recipient deletes once",
    "                read; your own copy stays; other software keeps it",
    "  call #channel <url> [<description>]  send a call to join; the URL",
    "                must be https:// or wss://",
    "  start-call #channel [<nick>[,<nick>...]]  start a real-time call in",
    "                the room, among the named nicks or everyone in it; the",
    "                answer names the call room URI the other call commands take",
    "  call-signal <call> <offer|answer|candidate> <sdp>  send one SDP signal",
    "                in the call's own room; <call> is the room URI start-call",
    "                answered with, and the SDP is the rest of the line",
    "  rekey <call>  move the call's room to a new epoch, so every member",
    "                derives a fresh media secret; <call> is the room URI",
    "  media-secret <call>  show the call room's media secret for the current",
    "                epoch, standard base64; use /msg *mimid, since IRC clients may",
    "                log the line; it is input keying material, not a media key",
    "  devices [<user>]  list your devices (the clients bound to your account)",
    "                or a contact's, each with its fingerprint",
    "  forget-device <id>  forget a lost device: it is unbound and removed from your rooms",
    "  passwords     list your app passwords and the agent token",
    "  password add <name>  make an app password for a device; shown once",
    "  password revoke <name>  revoke one; its connections close",
    "  users         operator: list the users, their state and what their rows hold",
    "  users add <name>  operator: enrol a user of this provider; its app password",
    "                is shown once, to you only, and never in the system Chat",
    "  users disable <name>  operator: refuse the user's logins and stop it",
    "  users enable <name>  operator: let the user's logins work and start it",
    "  users password <name>  operator: replace the user's enrolment app password,",
    "                shown once, to you only, and never in the system Chat",
    "  users remove <name> [--abandon]  operator: take the user out of its rooms,",
    "                then delete its account and rows; --abandon skips the rooms",
    "  admin <command> [argument ...]  operator: run the hub's admin command,",
    "                as `mimid admin <config.toml>` takes it, through",
    "                [provider] admin; the answer is its JSON, or the file a",
    "                dump wrote; a secret answer is shown once only, and",
    "                danger sql runs with a warning",
    "  push          list your Web Push subscriptions, each with its short",
    "                stable id: the front end, the password that registered",
    "                it, when, and the push service's host",
    "  push drop <id>  stop pushing to the subscription whose id starts with id;",
    "                its password still works",
    "  identity <user>  show what is known of a user's identity: their",
    "                did:webvh DID, the comparison code to read with them in",
    "                person or on a call you trust, and their devices",
    "  verify <user> code <check>  confirm the code matched: identity prints",
    "                the exact line, so only a code you were shown is confirmed",
    "  verify <user> <digits>  confirm a device: the first five or more",
    "                digits of its fingerprint",
    "  unverify <user> [<digits>]  take back a verification",
    "  accept <user> <scid>  accept the new did:webvh identity a contact",
    "                presents; accepting is not verifying",
    "  accept <user> basic  accept a contact without did:webvh: warns first",
    "  rooms         list your rooms and their state, this client's channels",
    "                and the ones you have left included",
    "  version       this agent's version",
    "  whoami        which agent this is: your user, your provider, where its",
    "                state lives, and which binding it speaks",
    "  sync          sync now, and say what the last one did",
    "  catalogue [<text>]  list the rooms you have met, newest first and",
    "                numbered: links in messages, invites declined or lapsed,",
    "                discoverable rooms you are in, rooms you looked up",
    "  lookup <room> [again]  ask the room's hub what the room is now; the hub",
    "                learns that you asked; again asks a room that was closed",
    "  join <room>   join a room from outside at once, if it is open, or come",
    "                back to one you were kicked from",
    "  forget-room <room>  delete a room from the catalogue",
    "  create #name [discoverable] [open] [public]  host a room that anyone may",
    "                find, join, or both (public)",
    "  access <room> [discoverable|private] [open|invite] [public]  show or",
    "                change whether a room you are in can be found and joined",
    "  remove #channel <nick> [<reason>]  take someone out of the room, as",
    "                KICK does: only a new invite brings them back",
    "  kick #channel <nick> [<reason>]  take someone's devices out of the room;",
    "                they stay a participant, and may come back with join",
    "  report #channel <msgid>... [<reason>]  report messages to the room's hub",
    "                as abusive; <reason> is a number 0-255, then free text",
    "  xdcc list [#channel]  number the newest attachments, here or in one",
    "                channel; xdcc info #<n> what one is; xdcc send #<n> takes it",
    "  A DCC SEND to a channel or nick is taken and sent as an attachment;",
    "                the address must be this connection's own or loopback.",
    "  dcc #channel <msgid> [<n>]  offer attachment <n> (default 1) of that",
    "                message to this client over DCC, for a client that takes",
    "                a transfer rather than a link; local to this host",
    "  link #channel <msgid> [<n>]  a link to attachment <n> (default 1) of a",
    "                message, to open in a browser; it expires",
    "  edit #channel <msgid> <text>  replace a message of yours with <text>:",
    "                the others get a new version that replaces it, shown as",
    "                edited; only your own messages can be edited",
    "  leave <room>  stop being a participant: you and every device of yours",
    "                leave, and the others see a Commit that removes you; only a",
    "                new invite brings you back; refused in a one-to-one room",
    "  unplug <room>  take every device of yours out of the room and stay a",
    "                participant; the others see a Commit that removes your",
    "                devices; the one way out of a one-to-one room, named by",
    "                the other user; plug on the same device undoes it",
    "  plug <room>   bring this device back into a room it unplugged, named by",
    "                the URI unplug gave or the other user; the others see a",
    "                Commit that adds it; a new device of yours joins too,",
    "                your other devices unplug took out do not",
    "  msgid <id>    the message a msgid your client shows, or a message ID",
    "                (64 hex digits) from a trace, names: both ids, its room,",
    "                sender and when the hub accepted it; a message expired or",
    "                deleted here is not kept, so only what the msgid holds is said",
    "  status        what waits to be sent, room by room, and which rooms this",
    "                device holds out of sync or behind a gap: the first thing",
    "                to ask when a message has not arrived",
    "  ban <room> <user> [<expiry>] [<reason>]  ban someone: the room's banned",
    "                role and all their devices out, in a Commit the others see;",
    "                the expiry (90s, 30m, 12h, 7d or 2w) and the reason are kept",
    "                here only, and this agent lifts the ban when it expires;",
    "                banning again changes only those terms",
    "  unban <room> <user>  the room's member role again, in a Commit the others",
    "                see; no device of theirs is added",
    "  role <room> [<user> [<role>]]  list the room's roles and who holds each,",
    "                show someone's, or give someone a role by number or name, in",
    "                a Commit the others see; the room's policy decides who may",
    "  decline <invite>  turn down a pending invite, named by the number",
    "                invites printed, its channel or its room URI: you leave the",
    "                room the invite added you to (from a one-to-one room your",
    "                devices leave), and the others see it as a leave",
    "  delete-local <room>  delete the room's messages and record from this",
    "                agent; local only: nothing is sent, you do not leave (a room",
    "                you are in comes back empty at the next sync), and it is not",
    "                forget-room, which is the catalogue's",
    "  forget-read <room>  forget where you read up to in the room; local only:",
    "                nothing is sent, and messages read stay read",
    "  consents      the consent records your provider holds: who asked you,",
    "                whom you asked, and what each decided",
    "  consent request <user>  ask someone for consent to invite them; sent",
    "                through your provider to theirs, and they allow or deny",
    "  consent cancel <user>  withdraw that request; sent as well",
    "  consent policy [explicit|implicit]  show or set whether your",
    "                KeyPackages need consent: explicit: only people you allow;",
    "                implicit: unless you deny; with no mode, shows the policy;",
    "                the policy is your account's, at your provider; no consent",
    "                record is changed",
    "  contacts      the contacts kept here, with your names for them",
    "  contact add <user> [<name>]  add a contact here; local, nothing is sent",
    "  contact rename <user> [<name>]  your name for a contact; local; no name",
    "                clears it",
    "  contact block <user>  drop here what they send: a local mute, not deny;",
    "                they can still invite you, and nobody is told",
    "  contact unblock <user>  take the block back",
    "  contact forget <user>  forget a contact here; a block stays",
    "  key-packages  count your KeyPackages at the provider now: each invite",
    "                of this device takes one, and status shows the last count",
    "  key-packages publish <n>  publish n more KeyPackages now (1 to 64)",
    "  did-webvh refresh  read the configured did:webvh log file now and take",
    "                it, as a change to the file does: a newer log is committed",
    "                to every room you are in",
    "  epoch <room>  the room's MLS epoch here and its epoch authenticator, to",
    "                read to another member out of band: at the same epoch they",
    "                match only if your devices hold the same group",
    "  resync <room>  rejoin a room this device holds out of sync or behind a",
    "                gap, by an external Commit the others see; what was sent",
    "                while it was stuck is not read",
    "A <user> is a nick, a user URI (mimi://domain/u/name) or name@domain,",
    "which stands for mimi://domain/u/name.",
    "A <room> is a #channel, a room URI (mimi://domain/r/id) or the number",
    "catalogue printed.",
    "Rooms: LIST shows your rooms, then the catalogue's; JOIN of a catalogue",
    "room's #channel joins it; MODE #channel -s makes a room discoverable and",
    "-i open, +s and +i the reverse;",
    "JOIN #name hosts a new room; PART leaves a room for good;",
    "INVITE <user> #channel invites someone; KICK #channel <nick> removes",
    "someone from the room; TOPIC #channel :text sets the",
    "room's subject, if your role may. No private messages.",
];

/// The [`HELP`] entries the system Chat shows: the heading, and each
/// command entry, with its continuation lines, of a command it takes.
/// Not the IRC prose at the end, nor `password add` (decision
/// mimid-1wgh.221). `create` shows [`SYSTEM_CHAT_CREATE_HELP`] in place
/// of IRC's entry, whose name is a `#channel` (decision mimid-1wgh.344),
/// and each room command its entry of [`SYSTEM_CHAT_ROOM_HELP`].
#[must_use]
pub fn help_for_system_chat() -> Vec<&'static str> {
    const TAKEN: &[&str] = &[
        "allow",
        "deny",
        "devices",
        "forget-device",
        "passwords",
        "password revoke",
        "users",
        "admin",
        "push",
        "identity",
        "verify",
        "unverify",
        "accept",
        "version",
        "whoami",
        "sync",
        "catalogue",
        "lookup",
        "join",
        "forget-room",
        "access",
        "leave",
        "unplug",
        "plug",
        "msgid",
        "status",
        "ban",
        "unban",
        "role",
        "decline",
        "delete-local",
        "forget-read",
        "consents",
        "consent",
        "contacts",
        "contact",
        "key-packages",
        "did-webvh",
        "epoch",
        "resync",
        "start-call",
        "call-signal",
        "rekey",
    ];
    let mut lines = Vec::new();
    let mut keep = false;
    for (n, line) in HELP.iter().enumerate() {
        let indent = line.len() - line.trim_start().len();
        if n == 0 {
            lines.push(*line);
        } else if indent == 2 {
            let entry = line.trim_start();
            let names = |word: &str| {
                entry
                    .strip_prefix(word)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
            };
            if names("create") {
                lines.extend_from_slice(SYSTEM_CHAT_CREATE_HELP);
                keep = false;
                continue;
            }
            if let Some((_, entry)) = SYSTEM_CHAT_ROOM_HELP.iter().find(|(word, _)| names(word)) {
                lines.extend_from_slice(entry);
                keep = false;
                continue;
            }
            keep = TAKEN.iter().any(|taken| names(taken));
            if keep {
                lines.push(line);
            }
        } else if indent > 2 {
            if keep {
                lines.push(line);
            }
        } else {
            keep = false;
        }
    }
    lines
}

/// The system Chat's help entries for the room commands (bead
/// mimid-1wgh.138.14), in place of IRC's, which name a `#channel`, a
/// nick and IRC verbs: each command word with its lines.
pub const SYSTEM_CHAT_ROOM_HELP: &[(&str, &[&str])] = &[
    (
        "invites",
        &["  invites       list pending invites, numbered; decline <n> turns one down"],
    ),
    (
        "expire",
        &[
            "  expire <room> [<duration>|off]  show or set how long messages are kept",
            "                here: 90s, 30m, 12h, 7d or 2w; off keeps them",
        ],
    ),
    (
        "burn",
        &[
            "  burn <room> <text>  send text that each mimid recipient deletes once",
            "                read; your own copy stays; other software keeps it",
        ],
    ),
    (
        "call",
        &[
            "  call <room> <url> [<description>]  send a call to join: a link to a call",
            "                hosted elsewhere, which must be https:// or wss://",
        ],
    ),
    (
        "start-call",
        &[
            "  start-call <room> [<user>[,<user>...]]  start a real-time call in the room,",
            "                among the named users or everyone in it; the answer names the",
            "                call room URI the other call commands take",
        ],
    ),
    (
        "call-signal",
        &[
            "  call-signal <call> <offer|answer|candidate> <sdp>  send one SDP signal",
            "                in the call's own room; <call> is the room URI start-call",
            "                answered with, and the SDP is the rest of the line",
        ],
    ),
    (
        "rekey",
        &[
            "  rekey <call>  move the call's room to a new epoch, so every member",
            "                derives a fresh media secret; <call> is the room URI",
        ],
    ),
    (
        "rooms",
        &["  rooms         list your rooms and their state, the ones you have left included"],
    ),
    (
        "remove",
        &[
            "  remove <room> <user> [<reason>]  take someone off the room's participant",
            "                list with all their devices: only a new invite brings them",
            "                back; the reason is not sent",
        ],
    ),
    (
        "kick",
        &[
            "  kick <room> <user> [<reason>]  take someone's devices out of the room;",
            "                they stay a participant, and may come back with join",
        ],
    ),
    (
        "report",
        &[
            "  report <room> <msgid>... [<reason>]  report messages to the room's hub",
            "                as abusive; <reason> is a number 0-255, then free text",
        ],
    ),
    (
        "link",
        &[
            "  link <room> <msgid> [<n>]  a link to attachment <n> (default 1) of a",
            "                message, to open in a browser; it expires",
        ],
    ),
    (
        "edit",
        &[
            "  edit <room> <msgid> <text>  replace a message of yours with <text>:",
            "                the others get a new version that replaces it, shown as",
            "                edited; only your own messages can be edited",
        ],
    ),
];

/// The system Chat's help entry for `create`, whose name is free text
/// there ([`RoomName::Text`]; decision mimid-1wgh.344).
pub const SYSTEM_CHAT_CREATE_HELP: &[&str] = &[
    "  create <name> [discoverable] [open] [public]  host a room that anyone",
    "                may find, join, or both (public); its name is every word",
    "                before those, as typed",
];

/// The answer to `call` without a URL: a URL is REQUIRED because this
/// command sends the link kind of call to a call hosted elsewhere
/// (mimi-content-10 §5.10). To start a call whose media is keyed by a
/// room of this chat's, use `start-call` (bead mimid-1wgh.138.13); the
/// two are separate so that a bare `call` is never read as one.
pub const CALL_USAGE: &str = "usage: call #channel <url> [<description>] \u{2014} a URL is required:      call sends a link to a call hosted elsewhere; start-call starts one here";

/// [`CALL_USAGE`] where a `<room>` is not a `#channel` ([`RoomName::Text`],
/// the system Chat): a URL is required for the same reason, said without
/// IRC's words.
pub const CALL_USAGE_ROOM: &str = "usage: call <room> <url> [<description>] \u{2014} a URL is \
     required: this sends a link to a call hosted elsewhere, https:// or wss://; start-call \
     starts one here";

/// The usage of `start-call` on a front end that speaks `dialect`.
#[must_use]
pub fn start_call_usage(dialect: &Dialect) -> String {
    match dialect.room_name {
        RoomName::Channel => {
            "usage: start-call #channel [<nick>[,<nick>...]]; no nick calls everyone in the \
             room"
                .to_owned()
        }
        RoomName::Text => {
            "usage: start-call <room> [<user>[,<user>...]]; no user calls everyone in the room"
                .to_owned()
        }
    }
}

/// The usage of `call-signal`, `rekey` or `media-secret` (`command`):
/// the call is named by the room URI `start-call` answered with.
#[must_use]
pub fn call_command_usage(command: &str) -> String {
    match command {
        "call-signal" => "usage: call-signal <call room URI> <offer|answer|candidate> <sdp>",
        "rekey" => "usage: rekey <call room URI>",
        _ => "usage: media-secret <call room URI>",
    }
    .to_owned()
}

/// How a front end names a user and a room in the usage lines of the
/// commands that take one, and how its `create` reads a room's name.
#[derive(Debug, Clone, Copy)]
pub struct Dialect {
    /// What a command taking a user takes, in full: on IRC `nick, user URI
    /// or name@domain`.
    pub user: &'static str,
    /// The placeholder for a user in a longer usage line: on IRC `nick`.
    pub short: &'static str,
    /// What a command taking a `<room>` takes, in full: on IRC
    /// [`IRC_ROOM`].
    pub room: &'static str,
    /// How `create` reads the new room's name.
    pub room_name: RoomName,
}

/// What a `<room>` is on IRC, in a usage line: a channel, a room URI or a
/// number (decisions mimid-1wgh.319, mimid-1wgh.343).
pub const IRC_ROOM: &str = "#channel, a room URI (mimi://<domain>/r/<id>) or the number \
     catalogue printed";

/// How `create` reads the new room's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RoomName {
    /// One word, a leading `#` dropped, as IRC names a channel (decision
    /// mimid-1wgh.343 item 8).
    Channel,
    /// Free text: every word before the trailing flag words, as typed,
    /// with at least one word (decision mimid-1wgh.344 item 3).
    Text,
}

/// One command, as [`parse`] read it. The words are slices of the text.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Command<'a> {
    /// `help`, or no command at all.
    Help,
    /// `allow <user> [<room URI>]`: that room only, or without one, every
    /// outstanding request at its own scope, or any room when there is
    /// none.
    Allow {
        /// The user as typed.
        user: &'a str,
        /// The room as typed, for a room-scoped grant.
        room: Option<&'a str>,
    },
    /// `deny <user> [<room URI>]`: that room only, or without one, every
    /// outstanding request at its own scope, or any room when there is
    /// none.
    Deny {
        /// The user as typed.
        user: &'a str,
        /// The room as typed, for a room-scoped refusal.
        room: Option<&'a str>,
    },
    /// `identity <user>`.
    Identity(&'a str),
    /// `verify <user> ...`, with the words after the user.
    Verify(&'a str, Vec<&'a str>),
    /// `unverify <user> ...`.
    Unverify(&'a str, Vec<&'a str>),
    /// `accept <user> ...`.
    Accept(&'a str, Vec<&'a str>),
    /// `rooms`.
    Rooms,
    /// `version`.
    Version,
    /// `whoami`.
    Whoami,
    /// `sync`.
    Sync,
    /// `invites`.
    Invites,
    /// `expire <room> [<duration>]` ([`rooms`]).
    Expire {
        /// The room as typed.
        room: &'a str,
        /// The duration, if one was given.
        duration: Option<&'a str>,
    },
    /// `burn <room> <text>`: the text is the rest of the line as sent,
    /// spaces kept; never empty.
    Burn {
        /// The room as typed.
        room: &'a str,
        /// The text.
        text: &'a str,
    },
    /// `call <room> <url> [<description>]`.
    Call {
        /// The room as typed.
        room: &'a str,
        /// The URL as typed.
        url: &'a str,
        /// The rest of the line, spaces kept, trailing space cut.
        description: &'a str,
    },
    /// `start-call <room> [<user>[,<user>...]]` (bead
    /// mimid-1wgh.138.13): starts a real-time call in a room of its own
    /// under the named parent.
    StartCall {
        /// The parent room as typed.
        room: &'a str,
        /// The comma-separated users to call, or `None` for everyone in
        /// the parent.
        among: Option<&'a str>,
    },
    /// `call-signal <call> <offer|answer|candidate> <sdp>` (bead
    /// mimid-1wgh.138.13).
    CallSignal {
        /// The call's room as typed: its URI.
        room: &'a str,
        /// Which signal.
        kind: SignalKind,
        /// The session description or candidate, the rest of the line.
        sdp: &'a str,
    },
    /// `rekey <call>` (bead mimid-1wgh.138.13). The call's room as typed.
    Rekey(&'a str),
    /// `media-secret <call>` (bead mimid-1wgh.138.13). The call's room as
    /// typed.
    MediaSecret(&'a str),
    /// `report <room> <words>...`.
    Report {
        /// The room as typed.
        room: &'a str,
        /// The message ids, then the reason and note.
        rest: Vec<&'a str>,
    },
    /// `remove <room> <user>`, or `kick` with [`Command::Kick`].
    Remove {
        /// The room as typed.
        room: &'a str,
        /// The nick or nicks as typed.
        nicks: &'a str,
    },
    /// `kick <room> <user>`.
    Kick {
        /// The room as typed.
        room: &'a str,
        /// The nick or nicks as typed.
        nicks: &'a str,
    },
    /// `link <room> <msgid> [<n>]`.
    Link {
        /// The room as typed.
        room: &'a str,
        /// The message id as typed.
        msgid: &'a str,
        /// The attachment's number, if one parsed.
        index: Option<usize>,
    },
    /// `edit <room> <msgid> <text>` (bead mimid-1wgh.138.12): the text is
    /// the rest of the line, inner spaces kept, trailing ones cut; never
    /// empty.
    Edit {
        /// The room as typed.
        room: &'a str,
        /// The message id as typed.
        msgid: &'a str,
        /// The new text.
        text: &'a str,
    },
    /// `dcc #channel <msgid> [<n>]`.
    Dcc {
        /// The channel as typed.
        channel: &'a str,
        /// The message id as typed.
        msgid: &'a str,
        /// The attachment's number, if one parsed.
        index: Option<usize>,
    },
    /// `xdcc list [#channel]`.
    XdccList(Option<&'a str>),
    /// `xdcc send #<n>` or `xdcc get #<n>`.
    XdccSend(usize),
    /// `xdcc info #<n>`.
    XdccInfo(usize),
    /// `devices [<user>]`.
    Devices(Option<&'a str>),
    /// `forget-device <id>`.
    ForgetDevice(&'a str),
    /// `passwords` or `password list`.
    Passwords,
    /// `password add <name>`.
    PasswordAdd(&'a str),
    /// `password revoke <name>`.
    PasswordRevoke(&'a str),
    /// `users ...`: the operator's user-management commands (bead
    /// mimid-9pkw; [`operator`]).
    Users(UsersCommand<'a>),
    /// `admin <command> ...`: one of the hub's shared admin commands
    /// (bead mimid-49fe.4), parsed by [`mimid_admin::Command::parse`].
    Admin(mimid_admin::Command),
    /// `push`: the user's push subscriptions, each with its short stable
    /// id ([`push`]; beads mimid-hehk.254, mimid-hehk.326).
    Push,
    /// `push drop <id>`: the id as parsed, 8 to 64 ASCII hex digits; one
    /// that names no subscription or more than one is the handler's to
    /// refuse.
    PushDrop(&'a str),
    /// `catalogue [<text>]`: the text, if any, filters the listing
    /// (docs/design/room-catalogue.md §6.1).
    Catalogue(Option<&'a str>),
    /// `lookup <room> [again]` (§5).
    Lookup {
        /// The room as typed: a front end's name for it, a room URI or a
        /// number `catalogue` printed.
        room: &'a str,
        /// Whether `again` was given (§5.1 rule 3).
        again: bool,
    },
    /// `join <room>` (§6.1 JOIN).
    Join(&'a str),
    /// `forget-room <room>` (§4.4).
    ForgetRoom(&'a str),
    /// `create <#name> [discoverable] [open] [public]` (§7.1).
    Create {
        /// The room's name, a leading `#` dropped.
        name: &'a str,
        /// The access asked for.
        access: RoomAccess,
    },
    /// `access <room> [discoverable or private] [open or invite]
    /// [public]` (§7.2; decision mimid-1wgh.328): with neither flag, a
    /// question.
    Access {
        /// The room as typed.
        room: &'a str,
        /// `discoverable` true, `private` false.
        discoverable: Option<bool>,
        /// `open` true, `invite` false.
        open_join: Option<bool>,
    },
    /// `leave <room>`: off the participant list ([`leave`]; bead
    /// mimid-1wgh.138.2). The room as typed.
    Leave(&'a str),
    /// `unplug <room>`: every device out, still a participant ([`leave`];
    /// room-policy-04 §5). The room as typed.
    Unplug(&'a str),
    /// `plug <room>`: this device back into a room it unplugged
    /// ([`leave`]; bead mimid-1wgh.138.17). The room as typed.
    Plug(&'a str),
    /// `msgid <id>`: the message a msgid or a message ID names ([`msgid`];
    /// bead mimid-1wgh.138.3). The id as typed.
    Msgid(&'a str),
    /// `ban <room> <user> [<expiry>] [<reason>]` (bead mimid-1wgh.138.9).
    Ban {
        /// The room as typed.
        room: &'a str,
        /// The user as typed.
        user: &'a str,
        /// The expiry, in seconds from now, if one was given.
        expiry: Option<u64>,
        /// The rest of the line, spaces kept, trailing space cut; may be
        /// empty.
        reason: &'a str,
    },
    /// `unban <room> <user>`.
    Unban {
        /// The room as typed.
        room: &'a str,
        /// The user as typed.
        user: &'a str,
    },
    /// `role <room> [<user> [<role>]]`.
    Role {
        /// The room as typed.
        room: &'a str,
        /// The user as typed, if one was given.
        user: Option<&'a str>,
        /// The role, the rest of the line trimmed; empty if none.
        role: &'a str,
    },
    /// `status`: the outbox and the groups out of sync ([`status`]; bead
    /// mimid-1wgh.138.6).
    Status,
    /// `decline <invite>`: a pending invite declined ([`housekeeping`];
    /// bead mimid-1wgh.138.8). The invite as typed.
    Decline(&'a str),
    /// `delete-local <room>`: the room's data deleted here
    /// ([`housekeeping`]). The room as typed.
    DeleteLocal(&'a str),
    /// `forget-read <room>`: the room's read positions deleted here
    /// ([`housekeeping`]). The room as typed.
    ForgetRead(&'a str),
    /// `consents` or `consent list`: the account's Consent records
    /// ([`contacts`]; bead mimid-1wgh.138.10).
    Consents,
    /// `consent request <user>` or `consent cancel <user>`.
    Consent {
        /// Which.
        verb: ConsentVerb,
        /// The user as typed.
        user: &'a str,
    },
    /// `consent policy` (show), or `consent policy explicit|implicit`
    /// (set) the account's keyMaterial consent policy (decision
    /// mimid-1wgh.369).
    ConsentPolicy {
        /// The mode to set, or `None` to show the current one.
        mode: Option<ConsentMode>,
    },
    /// `contacts` or `contact list`: the contacts kept here.
    Contacts,
    /// `contact <verb> <user> [<name>]`.
    Contact {
        /// Which.
        verb: ContactVerb,
        /// The user as typed.
        user: &'a str,
        /// For `add` and `rename`, the rest of the line, trimmed; empty
        /// for none, and for the other verbs.
        name: &'a str,
    },
    /// `key-packages [publish <n>]` ([`repair`]; bead
    /// mimid-1wgh.138.11).
    KeyPackages(KeyPackagesVerb),
    /// `did-webvh refresh` ([`repair`]).
    DidWebvhRefresh,
    /// `epoch <room>` ([`repair`]). The room as typed.
    Epoch(&'a str),
    /// `resync <room>` ([`repair`]). The room as typed.
    Resync(&'a str),
    /// A known command without what it needs: the usage line to answer.
    Usage(String),
    /// An unknown command word, in ASCII lowercase.
    Unknown(String),
    /// Text longer than [`MAX_COMMAND_BYTES`].
    TooLong,
}

/// `text` as a command, its usage lines naming a user as `dialect` does.
/// Never fails: see the module documentation, "Hostile text".
#[must_use]
pub fn parse<'a>(text: &'a str, dialect: &Dialect) -> Command<'a> {
    if text.len() > MAX_COMMAND_BYTES {
        return Command::TooLong;
    }
    let user = dialect.user;
    let short = dialect.short;
    let mut words = text.split_whitespace();
    let command = words.next().unwrap_or_default().to_ascii_lowercase();
    let argument = words.next();
    match (command.as_str(), argument) {
        ("help", _) | ("", _) => Command::Help,
        ("allow", Some(name)) => {
            let room = words.next();
            if words.next().is_some() {
                Command::Usage(format!("usage: allow <{user}> [<room URI>]"))
            } else {
                Command::Allow { user: name, room }
            }
        }
        ("deny", Some(name)) => {
            let room = words.next();
            if words.next().is_some() {
                Command::Usage(format!("usage: deny <{user}> [<room URI>]"))
            } else {
                Command::Deny { user: name, room }
            }
        }
        ("allow" | "deny", None) => {
            Command::Usage(format!("usage: {command} <{user}> [<room URI>]"))
        }
        ("identity", Some(name)) => Command::Identity(name),
        ("identity", None) => Command::Usage(format!("usage: identity <{user}>")),
        ("verify", Some(name)) => Command::Verify(name, words.collect()),
        ("unverify", Some(name)) => Command::Unverify(name, words.collect()),
        ("accept", Some(name)) => Command::Accept(name, words.collect()),
        ("verify", None) => Command::Usage(format!(
            "usage: verify <{short}> code <check>, or verify <{short}> <fingerprint digits>; \
             identity <{short}> shows the line to type"
        )),
        ("unverify", None) => {
            Command::Usage(format!("usage: unverify <{short}> [<fingerprint digits>]"))
        }
        ("accept", None) => Command::Usage(format!(
            "usage: accept <{short}> <scid>, or accept <{short}> basic"
        )),
        ("rooms", _) => Command::Rooms,
        ("version", _) => Command::Version,
        ("whoami", _) => Command::Whoami,
        ("sync", _) => Command::Sync,
        ("invites", _) => Command::Invites,
        // The room commands (bead mimid-1wgh.138.14): a `<room>` is a
        // `#channel` in IRC's usage lines.
        ("expire", Some(room)) => Command::Expire {
            room,
            duration: words.next(),
        },
        ("burn", Some(room)) if !after_words(text, 2).is_empty() => Command::Burn {
            room,
            text: after_words(text, 2),
        },
        ("call", Some(room)) => match words.next() {
            Some(url) => Command::Call {
                room,
                url,
                description: after_words(text, 3).trim_end(),
            },
            None => Command::Usage(call_usage(dialect)),
        },
        ("call", None) => Command::Usage(call_usage(dialect)),
        // Bead mimid-1wgh.138.13: the real-time call verbs. `call` stays
        // the link kind, so starting a keyed call is `start-call`.
        ("start-call", Some(room)) => {
            let among = after_words(text, 2).trim();
            Command::StartCall {
                room,
                among: (!among.is_empty()).then_some(among),
            }
        }
        ("start-call", None) => Command::Usage(start_call_usage(dialect)),
        ("call-signal", Some(room)) => {
            let kind = words
                .next()
                .and_then(|word| SignalKind::from_token(&word.to_ascii_lowercase()));
            let sdp = after_words(text, 3).trim_end();
            match kind {
                Some(kind) if !sdp.is_empty() => Command::CallSignal { room, kind, sdp },
                _ => Command::Usage(call_command_usage("call-signal")),
            }
        }
        ("call-signal", None) => Command::Usage(call_command_usage("call-signal")),
        ("rekey", Some(room)) if words.next().is_none() => Command::Rekey(room),
        ("rekey", _) => Command::Usage(call_command_usage("rekey")),
        ("media-secret", Some(room)) if words.next().is_none() => Command::MediaSecret(room),
        ("media-secret", _) => Command::Usage(call_command_usage("media-secret")),
        ("expire", None) => Command::Usage(format!(
            "usage: expire {} [<duration> or off]",
            room_word(dialect)
        )),
        ("burn", _) => Command::Usage(format!("usage: burn {} <text>", room_word(dialect))),
        ("report", Some(room)) => Command::Report {
            room,
            rest: words.collect(),
        },
        ("report", None) => Command::Usage(format!(
            "usage: report {} <msgid>... [<reason 0-255>] [<note>]",
            room_word(dialect)
        )),
        ("remove" | "kick", Some(room)) => match words.next() {
            Some(nicks) if command == "kick" => Command::Kick { room, nicks },
            Some(nicks) => Command::Remove { room, nicks },
            None => Command::Usage(take_out_usage(&command, dialect)),
        },
        ("remove" | "kick", None) => Command::Usage(take_out_usage(&command, dialect)),
        ("link" | "dcc", Some(room)) => {
            let msgid = words.next();
            let index = words.next().and_then(|n| n.parse::<usize>().ok());
            match msgid {
                Some(msgid) if command == "link" => Command::Link { room, msgid, index },
                Some(msgid) => Command::Dcc {
                    channel: room,
                    msgid,
                    index,
                },
                None => Command::Usage(attachment_usage(&command, dialect)),
            }
        }
        ("link" | "dcc", None) => Command::Usage(attachment_usage(&command, dialect)),
        ("edit", Some(room)) => match (words.next(), after_words(text, 3).trim_end()) {
            (Some(msgid), new) if !new.is_empty() => Command::Edit {
                room,
                msgid,
                text: new,
            },
            _ => Command::Usage(edit_usage(dialect)),
        },
        ("edit", None) => Command::Usage(edit_usage(dialect)),
        ("xdcc", sub) => {
            let what = sub.unwrap_or("").to_ascii_lowercase();
            let arg = words.next();
            match what.as_str() {
                "list" => Command::XdccList(arg),
                "send" | "get" => match arg.and_then(pack_number) {
                    Some(n) => Command::XdccSend(n),
                    None => Command::Usage("usage: xdcc send #<n>".to_owned()),
                },
                "info" => match arg.and_then(pack_number) {
                    Some(n) => Command::XdccInfo(n),
                    None => Command::Usage("usage: xdcc info #<n>".to_owned()),
                },
                _ => Command::Usage(
                    "usage: xdcc list [#channel] | xdcc send #<n> | xdcc info #<n>".to_owned(),
                ),
            }
        }
        ("devices", name) => Command::Devices(name),
        ("forget-device", Some(id)) => Command::ForgetDevice(id),
        ("forget-device", None) => {
            Command::Usage("usage: forget-device <id>, from devices".to_owned())
        }
        ("passwords", _) | ("password", Some("list")) => Command::Passwords,
        ("password", Some("add")) => match words.next() {
            Some(name) => Command::PasswordAdd(name),
            None => {
                Command::Usage("usage: password add <name>, e.g. password add phone".to_owned())
            }
        },
        ("password", Some("revoke")) => match words.next() {
            Some(name) => Command::PasswordRevoke(name),
            None => Command::Usage("usage: password revoke <name>".to_owned()),
        },
        ("password", _) => Command::Usage(
            "usage: passwords, password add <name>, password revoke <name>".to_owned(),
        ),
        // Bead mimid-9pkw: the operator's users commands. The operator
        // flag itself is set from the CLI, never here.
        ("users", sub) => {
            let sub = sub.unwrap_or_default().to_ascii_lowercase();
            match sub.as_str() {
                "list" if words.next().is_none() => Command::Users(UsersCommand::List),
                "add" => match (words.next(), words.next()) {
                    (Some(name), None) => Command::Users(UsersCommand::Add(name)),
                    _ => Command::Usage(USERS_USAGE.to_owned()),
                },
                "disable" => match (words.next(), words.next()) {
                    (Some(name), None) => Command::Users(UsersCommand::Disable(name)),
                    _ => Command::Usage(USERS_USAGE.to_owned()),
                },
                "enable" => match (words.next(), words.next()) {
                    (Some(name), None) => Command::Users(UsersCommand::Enable(name)),
                    _ => Command::Usage(USERS_USAGE.to_owned()),
                },
                "password" => match (words.next(), words.next()) {
                    (Some(name), None) => Command::Users(UsersCommand::Password(name)),
                    _ => Command::Usage(USERS_USAGE.to_owned()),
                },
                "remove" => match words.collect::<Vec<_>>().as_slice() {
                    [name] => Command::Users(UsersCommand::Remove {
                        name,
                        abandon: false,
                    }),
                    [name, flag] | [flag, name] if flag.eq_ignore_ascii_case("--abandon") => {
                        Command::Users(UsersCommand::Remove {
                            name,
                            abandon: true,
                        })
                    }
                    _ => Command::Usage(USERS_USAGE.to_owned()),
                },
                "operator" => Command::Usage(
                    "the operator flag is set from the CLI only: mimid-agent <config> users \
                     operator <name> [on|off]"
                        .to_owned(),
                ),
                _ => Command::Usage(USERS_USAGE.to_owned()),
            }
        }
        // Bead mimid-49fe.4: the hub's shared admin commands, in the
        // CLI's syntax after `admin`. They are not top-level service
        // words: `rooms`, `users`, `remove`, `ban` and `consent` already
        // mean something local here.
        ("admin", Some(sub)) => parse_admin(std::iter::once(sub).chain(words)),
        ("admin", None) => Command::Usage(ADMIN_USAGE.to_owned()),
        // Bead mimid-hehk.254, amended by mimid-hehk.326: `id` is 8 to
        // 64 ASCII hex digits, either case; a sign, a shorter or longer
        // word, or a second word is the usage line.
        ("push", None) => Command::Push,
        ("push", Some(sub)) if sub.eq_ignore_ascii_case("list") && words.next().is_none() => {
            Command::Push
        }
        ("push", Some(sub)) if sub.eq_ignore_ascii_case("drop") => {
            match (words.next(), words.next()) {
                (Some(id), None)
                    if (push::SHORT_ID_HEX..=push::FULL_ID_HEX).contains(&id.len())
                        && id.bytes().all(|b| b.is_ascii_hexdigit()) =>
                {
                    Command::PushDrop(id)
                }
                _ => Command::Usage(push::PUSH_USAGE.to_owned()),
            }
        }
        ("push", _) => Command::Usage(push::PUSH_USAGE.to_owned()),
        // docs/design/room-catalogue.md §6.1; decisions mimid-1wgh.319,
        // mimid-1wgh.328.
        ("catalogue", _) => {
            let filter = after_words(text, 1).trim();
            Command::Catalogue((!filter.is_empty()).then_some(filter))
        }
        ("lookup", Some(room)) => {
            let rest: Vec<&str> = words.collect();
            match rest.as_slice() {
                [] => Command::Lookup { room, again: false },
                [again] if again.eq_ignore_ascii_case("again") => {
                    Command::Lookup { room, again: true }
                }
                _ => Command::Usage(lookup_usage(dialect)),
            }
        }
        ("lookup", None) => Command::Usage(lookup_usage(dialect)),
        ("join", Some(room)) if words.next().is_none() => Command::Join(room),
        ("join", _) => Command::Usage(join_usage(dialect)),
        ("forget-room", Some(room)) if words.next().is_none() => Command::ForgetRoom(room),
        ("forget-room", _) => Command::Usage(forget_room_usage(dialect)),
        ("create", Some(name)) => {
            let (name, flags) = match dialect.room_name {
                RoomName::Text => name_and_flags(after_words(text, 1)),
                RoomName::Channel => (name.strip_prefix('#').unwrap_or(name), words.collect()),
            };
            match access_words(flags.into_iter()) {
                Some((discoverable, open_join)) if !name.is_empty() => Command::Create {
                    name,
                    access: RoomAccess {
                        discoverable: discoverable.unwrap_or(false),
                        open_join: open_join.unwrap_or(false),
                    },
                },
                _ => Command::Usage(create_usage(dialect)),
            }
        }
        ("create", None) => Command::Usage(create_usage(dialect)),
        ("access", Some(room)) => match access_words(words) {
            Some((discoverable, open_join)) => Command::Access {
                room,
                discoverable,
                open_join,
            },
            None => Command::Usage(ACCESS_USAGE.to_owned()),
        },
        ("access", None) => Command::Usage(ACCESS_USAGE.to_owned()),
        // Bead mimid-1wgh.138.2.
        ("leave", Some(room)) if words.next().is_none() => Command::Leave(room),
        ("unplug", Some(room)) if words.next().is_none() => Command::Unplug(room),
        // Bead mimid-1wgh.138.17.
        ("plug", Some(room)) if words.next().is_none() => Command::Plug(room),
        ("leave" | "unplug" | "plug", _) => {
            Command::Usage(leave::usage(&command, dialect.room, dialect.user))
        }
        // Bead mimid-1wgh.138.8.
        ("decline", Some(invite)) if words.next().is_none() => Command::Decline(invite),
        ("decline", _) => Command::Usage(housekeeping::decline_usage(dialect)),
        ("delete-local", Some(room)) if words.next().is_none() => Command::DeleteLocal(room),
        ("forget-read", Some(room)) if words.next().is_none() => Command::ForgetRead(room),
        ("delete-local" | "forget-read", _) => {
            Command::Usage(leave::usage(&command, dialect.room, dialect.user))
        }
        // Bead mimid-1wgh.138.10.
        ("consents", _) => Command::Consents,
        ("consent", Some(sub)) => contacts::parse_consent(sub, words, short),
        ("consent", None) => Command::Usage(contacts::consent_usage(short)),
        ("contacts", _) => Command::Contacts,
        ("contact", Some(sub)) => {
            contacts::parse_contact(sub, words, after_words(text, 3).trim(), short)
        }
        ("contact", None) => Command::Usage(contacts::contact_usage(short)),
        // Bead mimid-1wgh.138.11.
        ("key-packages", _) => {
            match repair::parse_key_packages(argument.into_iter().chain(words.by_ref())) {
                Some(verb) => Command::KeyPackages(verb),
                None => Command::Usage(KEY_PACKAGES_USAGE.to_owned()),
            }
        }
        ("did-webvh", Some(sub))
            if sub.eq_ignore_ascii_case("refresh") && words.next().is_none() =>
        {
            Command::DidWebvhRefresh
        }
        ("did-webvh", _) => Command::Usage(DID_WEBVH_USAGE.to_owned()),
        ("epoch", Some(room)) if words.next().is_none() => Command::Epoch(room),
        ("resync", Some(room)) if words.next().is_none() => Command::Resync(room),
        ("epoch" | "resync", _) => {
            Command::Usage(leave::usage(&command, dialect.room, dialect.user))
        }
        ("msgid", Some(id)) => Command::Msgid(id),
        ("msgid", None) => Command::Usage(MSGID_USAGE.to_owned()),
        ("status", _) => Command::Status,
        // Bead mimid-1wgh.138.9.
        ("ban", Some(room)) => match words.next() {
            Some(user) => match words.next().map(moderation::ban_word) {
                None | Some(moderation::BanWord::Reason) => Command::Ban {
                    room,
                    user,
                    expiry: None,
                    reason: after_words(text, 3).trim_end(),
                },
                Some(moderation::BanWord::Expiry(seconds)) => Command::Ban {
                    room,
                    user,
                    expiry: Some(seconds),
                    reason: after_words(text, 4).trim_end(),
                },
                Some(moderation::BanWord::BadExpiry) => Command::Usage(BAN_USAGE.to_owned()),
            },
            None => Command::Usage(BAN_USAGE.to_owned()),
        },
        ("ban", None) => Command::Usage(BAN_USAGE.to_owned()),
        ("unban", Some(room)) => match (words.next(), words.next()) {
            (Some(user), None) => Command::Unban { room, user },
            _ => Command::Usage(UNBAN_USAGE.to_owned()),
        },
        ("unban", None) => Command::Usage(UNBAN_USAGE.to_owned()),
        ("role", Some(room)) => Command::Role {
            room,
            user: words.next(),
            role: after_words(text, 3).trim(),
        },
        ("role", None) => Command::Usage(ROLE_USAGE.to_owned()),
        _ => Command::Unknown(command),
    }
}

/// `admin` and the words after it as [`mimid_admin::Command`], or the
/// service's usage line. The shared parser owns the command's syntax.
fn parse_admin<'a>(words: impl Iterator<Item = &'a str>) -> Command<'a> {
    let args: Vec<String> = words.map(str::to_owned).collect();
    match mimid_admin::Command::parse(&args) {
        Ok(command) => Command::Admin(command),
        Err(_) => Command::Usage(ADMIN_USAGE.to_owned()),
    }
}

/// How a usage line of a room command names the room: `#channel` where
/// `create` takes a channel's name, else `<room>`.
fn room_word(dialect: &Dialect) -> &'static str {
    match dialect.room_name {
        RoomName::Channel => "#channel",
        RoomName::Text => "<room>",
    }
}

/// The usage of `edit` on a front end that speaks `dialect`.
fn edit_usage(dialect: &Dialect) -> String {
    format!("usage: edit {} <msgid> <text>", room_word(dialect))
}

/// The usage of `call` on a front end that speaks `dialect`.
fn call_usage(dialect: &Dialect) -> String {
    match dialect.room_name {
        RoomName::Channel => CALL_USAGE.to_owned(),
        RoomName::Text => CALL_USAGE_ROOM.to_owned(),
    }
}

/// The usage of `remove` or `kick` (`command`).
fn take_out_usage(command: &str, dialect: &Dialect) -> String {
    format!(
        "usage: {command} {} <{}> [<reason>]",
        room_word(dialect),
        dialect.short
    )
}

/// The usage of `link` or `dcc` (`command`).
fn attachment_usage(command: &str, dialect: &Dialect) -> String {
    format!("usage: {command} {} <msgid> [<n>]", room_word(dialect))
}

/// The usage of `lookup` on a front end that speaks `dialect`.
#[must_use]
pub fn lookup_usage(dialect: &Dialect) -> String {
    format!("usage: lookup <room> [again]; a room is {}", dialect.room)
}

/// The usage of `join` on a front end that speaks `dialect`.
#[must_use]
pub fn join_usage(dialect: &Dialect) -> String {
    format!("usage: join <room>; a room is {}", dialect.room)
}

/// The usage of `forget-room` on a front end that speaks `dialect`.
#[must_use]
pub fn forget_room_usage(dialect: &Dialect) -> String {
    format!("usage: forget-room <room>; a room is {}", dialect.room)
}

/// The usage of `create` on a front end that speaks `dialect`.
#[must_use]
pub fn create_usage(dialect: &Dialect) -> String {
    match dialect.room_name {
        RoomName::Text => "usage: create <name> [discoverable] [open] [public]; the name is \
                           every word before those; public is both"
            .to_owned(),
        RoomName::Channel => {
            "usage: create #name [discoverable] [open] [public]; public is both".to_owned()
        }
    }
}

/// `rest`, the text after `create`, as a free-text name and the flag
/// words after it (decision mimid-1wgh.344 item 3): the trailing words
/// that are flags, in ASCII case, are taken off the end while a word is
/// left, and the name is what remains, its inner spacing as typed.
fn name_and_flags(rest: &str) -> (&str, Vec<&str>) {
    const FLAGS: &[&str] = &["discoverable", "private", "open", "invite", "public"];
    let mut name = rest.trim();
    let mut flags = Vec::new();
    while let Some((head, last)) = name.rsplit_once(char::is_whitespace) {
        if !FLAGS.iter().any(|flag| last.eq_ignore_ascii_case(flag)) {
            break;
        }
        flags.push(last);
        name = head.trim_end();
    }
    flags.reverse();
    (name, flags)
}

/// The usage of `access`.
pub const ACCESS_USAGE: &str = "usage: access <room> [discoverable or private] [open or invite] \
     [public]; public is discoverable and open; with neither, the room's access is shown";

/// The flags `words` ask for: `discoverable` or `private`, `open` or
/// `invite`, and `public` for discoverable and open, in any order and
/// ASCII case (decisions mimid-1wgh.319, mimid-1wgh.328). `None` for any
/// other word, or for two words that contradict each other; a word given
/// twice is taken once.
fn access_words<'a>(words: impl Iterator<Item = &'a str>) -> Option<(Option<bool>, Option<bool>)> {
    fn set(flag: &mut Option<bool>, to: bool) -> bool {
        match flag {
            Some(was) if *was != to => false,
            _ => {
                *flag = Some(to);
                true
            }
        }
    }
    let mut discoverable = None;
    let mut open_join = None;
    for word in words {
        let taken = match word.to_ascii_lowercase().as_str() {
            "discoverable" => set(&mut discoverable, true),
            "private" => set(&mut discoverable, false),
            "open" => set(&mut open_join, true),
            "invite" => set(&mut open_join, false),
            "public" => set(&mut discoverable, true) && set(&mut open_join, true),
            _ => false,
        };
        if !taken {
            return None;
        }
    }
    Some((discoverable, open_join))
}

/// The largest duration `expire` and a ban's expiry take: a year, as mimi-content-10 §9.1
/// bounds an expiry. INVENTED, NOT FROM SPEC: applying that bound to a
/// local policy.
pub const MAX_DURATION_SECS: u64 = crate::expiry::ONE_YEAR_SECS;

/// `off` or `0` as `None`; `<n>[s|m|h|d|w]` (seconds without a unit) as
/// seconds, up to [`MAX_DURATION_SECS`]; `None` inside for off, outer
/// `None` for anything else.
#[must_use]
pub fn parse_duration(text: &str) -> Option<Option<u64>> {
    let text = text.to_ascii_lowercase();
    if text == "off" || text == "0" {
        return Some(None);
    }
    let (digits, unit) = match text.find(|c: char| !c.is_ascii_digit()) {
        Some(i) => text.split_at(i),
        None => (text.as_str(), "s"),
    };
    let unit = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        "w" => 604_800,
        _ => return None,
    };
    let seconds = digits.parse::<u64>().ok()?.checked_mul(unit)?;
    match seconds {
        0 => Some(None),
        s if s <= MAX_DURATION_SECS => Some(Some(s)),
        _ => None,
    }
}

/// `seconds` in the largest unit that divides it.
#[must_use]
pub fn show_duration(seconds: u64) -> String {
    for (unit, name) in [(604_800, "w"), (86_400, "d"), (3600, "h"), (60, "m")] {
        if seconds.is_multiple_of(unit) {
            return format!("{}{name}", seconds / unit);
        }
    }
    format!("{seconds}s")
}

/// Whether `text` is a command only the IRC front end
/// [`IRC_ONLY`] (decision mimid-1wgh.220).
#[must_use]
pub fn irc_only(text: &str) -> Option<String> {
    if text.len() > MAX_COMMAND_BYTES {
        return None;
    }
    let word = text.split_whitespace().next()?.to_ascii_lowercase();
    IRC_ONLY.contains(&word.as_str()).then_some(word)
}

/// The pack number in `word`, written `#3` or `3`, from 1.
fn pack_number(word: &str) -> Option<usize> {
    let n: usize = word.trim_start_matches('#').parse().ok()?;
    (n > 0).then_some(n)
}

/// `text` after its first `n` words, the space after them left out.
#[must_use]
pub fn after_words(text: &str, n: usize) -> &str {
    let mut rest = text.trim_start();
    for _ in 0..n {
        rest = rest
            .split_once(char::is_whitespace)
            .map_or("", |(_, tail)| tail)
            .trim_start();
    }
    rest
}

/// The user URI's domain and local part, if `uri` is
/// `mimi://<domain>/u/<user>` with neither empty and no `/` in the user.
#[must_use]
pub fn parse_user_uri(uri: &str) -> Option<(&str, &str)> {
    let rest = uri.strip_prefix("mimi://")?;
    let (domain, path) = rest.split_once('/')?;
    let local = path.strip_prefix("u/")?;
    (!domain.is_empty() && !local.is_empty() && !local.contains('/')).then_some((domain, local))
}

/// The user URI `mimi://<domain>/u/<user>` that `<user>@<domain>` stands
/// for (docs/design/agent-frontends.md §7.15), the domain in lowercase:
/// `None` unless `text` is one `@` between a non-empty user part without
/// `/`, `:`, `!`, `*`, `?` or whitespace and a domain of DNS letters,
/// digits, `-` and `.` that neither starts nor ends with `.`.
#[must_use]
pub fn parse_user_address(text: &str) -> Option<String> {
    let (user, domain) = text.split_once('@')?;
    let user_ok = !user.is_empty()
        && !user
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "/:@!*?".contains(c));
    let domain_ok = !domain.is_empty()
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
    (user_ok && domain_ok).then(|| format!("mimi://{}/u/{user}", domain.to_ascii_lowercase()))
}

/// Peer text as data on one line: NUL as U+2400, `\x01` as U+2401, every
/// other control character, CR and LF among them, as a space.
#[must_use]
pub fn one_line_data(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\0' => '\u{2400}',
            '\x01' => '\u{2401}',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect()
}

/// `ms` as an RFC 3339 UTC date with milliseconds, as the answers show a
/// time.
#[must_use]
pub fn shown_time(ms: u64) -> String {
    let date = crate::convert::utc_date(ms);
    if date.contains('.') {
        date
    } else {
        date.replace('Z', ".000Z")
    }
}

/// The front end a command came through: what [`run`] and the
/// [`identity`] handlers ask of it.
pub trait Caller {
    /// The store the commands act on.
    fn store(&self) -> Arc<Store>;
    /// The credential table, if this front end was given one.
    fn credentials(&self) -> Option<Arc<Credentials>>;
    /// The operator commands of the user's store, if the daemon installed
    /// them (bead mimid-9pkw). `None` by default, for an embedder's store.
    fn operator(&mut self) -> Option<Arc<dyn operator::Operator>> {
        None
    }
    /// Whether a line said through [`Caller::say`] reaches only the user
    /// who asked and is kept nowhere: IRC's service notices, or an answer
    /// over the front-end socket. False by default, and for JMAP's system
    /// Chat, whose answer is a stored notice for every client of the
    /// account (decision mimid-1wgh.221). A command that makes a password
    /// or shows a media secret is run only where this is true.
    fn secrets_shown_once(&self) -> bool {
        false
    }
    /// The user's push subscriptions, if this front end was given them
    /// (`push`, `push drop`); `None` by default, which those commands
    /// answer with [`push::NO_PUSH`].
    fn push_subscriptions(&self) -> Option<Arc<crate::push::PushSubscriptions>> {
        None
    }
    /// Answers one line.
    fn say(&mut self, line: &str);
    /// The user URI that `name` names here; `None` after saying why it
    /// names nobody.
    fn user(&mut self, name: &str) -> Option<String>;
    /// What a line the user may type back calls `user`: a nick on IRC.
    fn handle(&self, user: &str) -> String;
    /// This front end's name and version.
    fn version(&self) -> &str;
    /// Who a credential made or revoked from here was changed by, for
    /// the credential table.
    fn credential_label(&self) -> String;
    /// The room URI that `name`, this front end's own name of a room (an
    /// IRC channel), stands for, a room the user is in or a catalogue
    /// room; `None` if it names none here, the default for a front end
    /// that names rooms only by URI (docs/design/room-catalogue.md §6.1).
    fn room_named(&mut self, name: &str) -> Option<String> {
        let _ = name;
        None
    }
    /// What a line the user may type back calls room `uri` here (an IRC
    /// channel), if this front end has a name for it; `None` by default.
    fn room_handle(&mut self, uri: &str) -> Option<String> {
        let _ = uri;
        None
    }
    /// What room `uri` is called, for a line to read beside its URI where
    /// this front end has no [`Caller::room_handle`] for it: peer text,
    /// which the answer quotes. `None` by default.
    fn room_title(&mut self, uri: &str) -> Option<String> {
        let _ = uri;
        None
    }
    /// What a `<room>` may be here, for the line answering a word that
    /// names none (decision mimid-1wgh.344 item 1).
    fn room_forms(&self) -> &'static str {
        "a room URI (mimi://<domain>/r/<id>) or the number catalogue printed"
    }
    /// Keeps the room URIs the last `catalogue` listing numbered, the
    /// first numbered 1, so that a later command's `n` names one
    /// (decision mimid-1wgh.343 item 1). The default keeps nothing.
    fn keep_numbers(&mut self, uris: Vec<String>) {
        let _ = uris;
    }
    /// The room URI the last `catalogue` listing kept here numbered `n`;
    /// `None` by default, for a front end that keeps no listing.
    fn numbered(&self, n: usize) -> Option<String> {
        let _ = n;
        None
    }
    /// Tells the user of `message`, which a command sent from them to the
    /// room shown as `room` (`burn`, `call`). The default says what was
    /// sent, or that it waits to be; a front end that shows the user's
    /// own line, as IRC does, says only the second.
    fn command_sent(&mut self, room: &str, message: &Message) {
        if message.delivery.is_delivered() {
            self.say(&format!("sent to {room}: msgid {}", message.sender_msg_id));
        } else {
            self.say(&format!(
                "not sent yet: your message to {room} is queued and is sent when your provider \
                 can be reached"
            ));
        }
    }
    /// Whether to tell the user what a look-up reveals before this one
    /// (docs/design/room-catalogue.md §5.1 rule 5): once per connection
    /// where there is one, so the default, for a front end without
    /// connections, is every time.
    fn warn_before_lookup(&mut self) -> bool {
        true
    }
}

/// Runs `command` if it means the same on every front end, answering
/// through `caller`, and returns `None`; returns it unrun otherwise
/// (`help`, `password add` and the [`IRC_ONLY`] commands), for the front
/// end to answer. A front end that answers one of these itself (IRC's
/// `rooms` and `invites`, by its channel names) does so before calling
/// this.
pub async fn run<'a, C: Caller + Send>(
    caller: &mut C,
    command: Command<'a>,
) -> Option<Command<'a>> {
    // One heap-boxed future for every verb. The match below has one
    // branch per service command and its state machine is large; kept
    // inline on a caller's stack it overflows a worker thread (the CTCP
    // `sync` path and the operator commands are both reached here).
    Box::pin(run_inner(caller, command)).await
}

/// [`run`]'s match, as one future [`run`] boxes.
async fn run_inner<'a, C: Caller + Send>(
    caller: &mut C,
    command: Command<'a>,
) -> Option<Command<'a>> {
    match command {
        Command::Allow { user, room } => allow_or_deny(caller, "allow", user, room).await,
        Command::Deny { user, room } => allow_or_deny(caller, "deny", user, room).await,
        // §7.15's forms, the Person record's DID, and what can be
        // verified of them (the `identity` module).
        Command::Identity(name) => identity::identity_command(caller, name).await,
        Command::Verify(name, rest) => identity::verify_command(caller, name, &rest).await,
        Command::Unverify(name, rest) => identity::unverify_command(caller, name, &rest).await,
        Command::Accept(name, rest) => identity::accept_identity(caller, name, &rest).await,
        Command::Devices(name) => identity::devices_command(caller, name).await,
        // There is no build-revision constant to show; the crate version
        // is what IRC's CTCP VERSION reply already carries.
        Command::Version => {
            let version = caller.version().to_owned();
            caller.say(&version);
        }
        // Bead mimid-i0id.10: the first thing to ask when several agents
        // run on one machine. Never the token.
        Command::Whoami => {
            let store = caller.store();
            let user = store.user().to_owned();
            let state = store.database_path().display().to_string();
            let version = caller.version().to_owned();
            caller.say(&format!("you are {user}"));
            // The one protocol to the server (decision mimid-1wgh.177);
            // the line stays for those who read it.
            caller.say("  binding: mimid's live stream");
            caller.say(&format!("  state: {state}"));
            caller.say(&format!("  this front end: {version}"));
        }
        // Bead mimid-i0id.8: a room can sit out of sync with nothing
        // telling the user (AGENTS.md: mark it out of sync and wait), so
        // this is the one place that state is visible.
        Command::Sync => sync(caller).await,
        Command::ForgetDevice(id) => {
            let forgotten = caller.store().forget_device(id).await;
            match forgotten {
                Ok(forgotten) => {
                    caller.say(&format!(
                        "forgot device {id}: removed from {} room(s)",
                        forgotten.removed_from.len()
                    ));
                    for (room, why) in forgotten.failed {
                        caller.say(&format!("not removed from {room}: {why}"));
                    }
                }
                Err(error) => caller.say(&format!(
                    "forget-device {id} failed: {}",
                    with_causes(&error)
                )),
            }
        }
        Command::Passwords => match caller.credentials() {
            Some(credentials) => {
                for info in credentials.list() {
                    caller.say(&crate::credentials::describe(&info));
                }
            }
            None => caller.say(NO_CREDENTIALS),
        },
        Command::PasswordRevoke(name) => {
            let Some(credentials) = caller.credentials() else {
                caller.say(NO_CREDENTIALS);
                return None;
            };
            let by = caller.credential_label();
            match credentials.revoke(name, &by).await {
                Ok(info) => {
                    caller.say(&format!("revoked {}: its connections close now", info.name))
                }
                Err(error) => {
                    caller.say(&format!("password revoke failed: {}", with_causes(&error)))
                }
            }
        }
        Command::Push => push::list(caller),
        Command::PushDrop(id) => push::drop(caller, id).await,
        Command::Users(command) => users_command(caller, command).await,
        Command::Admin(command) => admin_command(caller, command).await,
        // docs/design/room-catalogue.md §6.1 (the `catalogue` module).
        Command::Catalogue(filter) => catalogue::list(caller, filter),
        Command::Lookup { room, again } => catalogue::lookup(caller, room, again).await,
        Command::Join(room) => catalogue::join(caller, room).await,
        Command::ForgetRoom(room) => catalogue::forget(caller, room),
        Command::Create { name, access } => catalogue::create(caller, name, access).await,
        Command::Access {
            room,
            discoverable,
            open_join,
        } => catalogue::access(caller, room, discoverable, open_join).await,
        Command::Leave(room) => leave::leave(caller, room).await,
        Command::Unplug(room) => leave::unplug(caller, room).await,
        Command::Plug(room) => leave::plug(caller, room).await,
        Command::Msgid(id) => msgid::msgid(caller, id),
        Command::Status => status::status(caller),
        Command::Decline(invite) => housekeeping::decline(caller, invite).await,
        Command::DeleteLocal(room) => housekeeping::delete_local(caller, room).await,
        Command::ForgetRead(room) => housekeeping::forget_read(caller, room).await,
        Command::Consents => contacts::consents(caller).await,
        Command::Consent { verb, user } => contacts::consent(caller, verb, user).await,
        Command::ConsentPolicy { mode } => contacts::consent_policy(caller, mode).await,
        Command::Contacts => contacts::contacts(caller),
        Command::KeyPackages(verb) => repair::key_packages(caller, verb).await,
        Command::DidWebvhRefresh => repair::did_webvh_refresh(caller).await,
        Command::Epoch(room) => repair::epoch(caller, room).await,
        Command::Resync(room) => repair::resync(caller, room).await,
        Command::Contact { verb, user, name } => {
            contacts::contact(caller, verb, user, name).await;
        }
        Command::Ban {
            room,
            user,
            expiry,
            reason,
        } => moderation::ban(caller, room, user, expiry, reason).await,
        Command::Unban { room, user } => moderation::unban(caller, room, user).await,
        Command::Role { room, user, role } => moderation::role(caller, room, user, role).await,
        // Bead mimid-1wgh.138.14 (the `rooms` module).
        Command::Rooms => rooms::rooms(caller),
        Command::Invites => rooms::invites(caller),
        Command::Expire { room, duration } => rooms::expire(caller, room, duration).await,
        Command::Burn { room, text } => rooms::burn(caller, room, text).await,
        Command::Call {
            room,
            url,
            description,
        } => rooms::call(caller, room, url, description).await,
        // Bead mimid-1wgh.138.13.
        Command::StartCall { room, among } => calls::start_call(caller, room, among).await,
        Command::CallSignal { room, kind, sdp } => {
            calls::call_signal(caller, room, kind, sdp).await;
        }
        Command::Rekey(room) => calls::rekey(caller, room).await,
        Command::MediaSecret(room) => calls::media_secret(caller, room).await,
        Command::Report { room, rest } => rooms::report(caller, room, &rest).await,
        Command::Remove { room, nicks } => {
            rooms::take_out(caller, rooms::TakeOut::Remove, room, nicks).await
        }
        Command::Kick { room, nicks } => {
            rooms::take_out(caller, rooms::TakeOut::Kick, room, nicks).await
        }
        Command::Link { room, msgid, index } => rooms::link(caller, room, msgid, index),
        Command::Edit { room, msgid, text } => rooms::edit(caller, room, msgid, text).await,
        Command::Usage(line) => caller.say(&line),
        Command::Unknown(command) => caller.say(&format!("unknown command {command:?}; try help")),
        Command::TooLong => caller.say(&format!(
            "that is longer than any command: at most {MAX_COMMAND_BYTES} bytes are read"
        )),
        other => return Some(other),
    }
    None
}

/// The answer to a credential command where no credential table was
/// given.
const NO_CREDENTIALS: &str = "this front end was given no credential table";

/// `users ...` (bead mimid-9pkw): the operator's user management. The
/// authorization is [`authorized_operator`]'s, as for `admin`.
async fn users_command<C: Caller + Send>(caller: &mut C, command: UsersCommand<'_>) {
    let name = command.name();
    let target = one_line_data(command.target().unwrap_or(""));
    let user = caller.store().user().to_owned();
    let audit = operator_audit(&user, name, &target);
    let Some(operator) = authorized_operator(caller, name, &target, &audit) else {
        return;
    };
    // Decision mimid-1wgh.221: an answer stored for every client of the
    // account is no place for a secret.
    if command.makes_password() && !caller.secrets_shown_once() {
        audit("secret-refused");
        caller.say(operator::NO_STORED_SECRET);
        return;
    }
    let outcome = match operator.run(command).await {
        Ok(lines) => {
            for line in lines {
                caller.say(&line);
            }
            "ok"
        }
        Err(error) => {
            caller.say(&error_chain(error.as_ref()));
            "failed"
        }
    };
    audit(outcome);
}

/// One audit event per operator command, naming who and what, never a
/// secret. `command` is `users.list`, `admin.token` or the like; `target`
/// is a user or room name, never a statement, a token or an answer.
fn operator_audit(user: &str, command: &str, target: &str) -> impl Fn(&str) {
    let user = user.to_owned();
    let command = command.to_owned();
    let target = target.to_owned();
    move |outcome: &str| {
        tracing::info!(
            name: "agent_operator_command",
            user = %user,
            command = ?command,
            target = %target,
            outcome,
            "operator command"
        );
    }
}

/// The one authorization boundary for every operator command (`users`
/// and `admin`): the caller's store must carry an operator for its user.
/// A refusal is audited and answered here, so no front end and no
/// command handler decides for itself (AGENTS.md).
fn authorized_operator<C: Caller + Send>(
    caller: &mut C,
    command: &str,
    target: &str,
    audit: &dyn Fn(&str),
) -> Option<std::sync::Arc<dyn operator::Operator>> {
    let user = caller.store().user().to_owned();
    let Some(operator) = caller.operator() else {
        audit("unavailable");
        caller.say(operator::NO_OPERATOR);
        return None;
    };
    if !operator.is_operator() {
        audit("refused");
        tracing::warn!(
            name: "agent_operator_refused",
            user = %user,
            command = command,
            target = target,
            "a user who is not an operator ran an operator command"
        );
        caller.say(operator::NOT_OPERATOR);
        return None;
    }
    Some(operator)
}

/// The answer to a secret shown where only the caller sees it: not a
/// stored notice, but an IRC client may log the line.
const SECRET_SHOWN_ONCE: &str = "this answer is secret and is sent only to the connection that \\
     asked, once; the client may log it, so keep it nowhere else";

/// The operator's warning after `danger sql`: its answer is not secret,
/// but the statement's changes cannot be undone, and the answer goes
/// only to the connection that asked.
const DANGER_SQL_SHOWN_ONCE: &str = "the statement ran with the operator's authority and cannot be undone; \\
     its answer is sent only to the connection that asked, once, and the client may log it";

/// `admin <command> ...` (bead mimid-49fe.4): the hub's shared admin
/// handler, through `[provider] admin`, after the same
/// [`authorized_operator`] check as `users`.
///
/// A command for which [`mimid_admin::Command::allowed_in_system_chat`]
/// is false is refused before it runs where the answer would be stored
/// (JMAP's system Chat): that is every command whose answer is secret
/// and `danger sql`, whose side effects are irreversible even though its
/// answer is only counts (decision mimid-1wgh.386). The handler's
/// [`mimid_admin::CommandOutput::is_secret`] is then the fail-closed
/// check: if a transport ever marks an answer secret that the command
/// did not predict, it is not shown there.
async fn admin_command<C: Caller + Send>(caller: &mut C, command: mimid_admin::Command) {
    let name = command.name();
    let qualified = format!("admin.{name}");
    let user = caller.store().user().to_owned();
    let audit = operator_audit(&user, &qualified, "");
    let Some(operator) = authorized_operator(caller, &qualified, "", &audit) else {
        return;
    };
    // Decision mimid-1wgh.221: an answer stored for every client of the
    // account is no place for a secret; decision mimid-1wgh.386: nor for
    // a command that runs arbitrary SQL with no undo. This check is
    // before execution: the command's side effect (a token issued, a
    // dump written, a statement run) must not happen. The handler's
    // secret flag is checked again afterwards.
    if !caller.secrets_shown_once() && !command.allowed_in_system_chat() {
        audit("secret-refused");
        caller.say(operator::NO_STORED_SECRET);
        return;
    }
    let outcome = match operator.run_admin(&command).await {
        Ok(output) => {
            let secret = output.is_secret();
            if secret && !caller.secrets_shown_once() {
                // Fail closed: the shared handler's answer is the last
                // word, even if the command's own classification missed
                // it. Do not store or show the answer here.
                "secret-refused"
            } else {
                for line in output.into_cli_text().lines() {
                    caller.say(line);
                }
                if secret {
                    caller.say(SECRET_SHOWN_ONCE);
                } else if matches!(&command, mimid_admin::Command::DangerSql(_)) {
                    caller.say(DANGER_SQL_SHOWN_ONCE);
                }
                "ok"
            }
        }
        Err(error) => {
            caller.say(&error_chain(error.as_ref()));
            "failed"
        }
    };
    if outcome == "secret-refused" {
        caller.say(operator::NO_STORED_SECRET);
    }
    audit(outcome);
}

/// `error` and its sources on one line, as the CLI's `users` commands
/// print a failure. No secret is in a `UsersError`.
fn error_chain(error: &(dyn std::error::Error + 'static)) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

/// `allow <name> [room URI]` or `deny <name> [room URI]` (`command`).
async fn allow_or_deny<C: Caller + Send>(
    caller: &mut C,
    command: &str,
    name: &str,
    room: Option<&str>,
) {
    let Some(user) = caller.user(name) else {
        return;
    };
    let store = caller.store();
    let result = match (command, room) {
        ("allow", Some(room)) => store.allow_in_room(&user, room).await,
        ("allow", None) => store.allow(&user).await,
        ("deny", Some(room)) => store.deny_in_room(&user, room).await,
        _ => store.deny(&user).await,
    };
    let scope = room.map_or_else(String::new, |room| format!(" for {room}"));
    match result {
        Ok(()) if command == "allow" => caller.say(&format!(
            "allowed {user}{scope}: their invites are joined from now on"
        )),
        Ok(()) => caller.say(&format!(
            "denied {user}{scope}: they may not fetch your keys to invite you, and their invites are not joined"
        )),
        Err(error) => caller.say(&format!(
            "{command} {user}{scope} failed: {}",
            with_causes(&error)
        )),
    }
}

/// `sync`: syncs now and says what the sync did.
async fn sync<C: Caller + Send>(caller: &mut C) {
    caller.say("syncing now");
    let store = caller.store();
    match store.sync().await {
        Ok(report) => {
            caller.say(&format!(
                "synced: {} message(s), {} room(s) joined, {} edit(s)",
                report.messages,
                report.joined.len(),
                report.edits
            ));
            if !report.pending_invites.is_empty() {
                caller.say(&format!(
                    "  {} invite(s) waiting; see invites",
                    report.pending_invites.len()
                ));
            }
            // The problems are the whole point: a room out of sync says
            // so here and nowhere else.
            for problem in &report.problems {
                caller.say(&format!("  problem: {problem}"));
            }
            for skipped in &report.skipped {
                caller.say(&format!("  not stored: {skipped}"));
            }
        }
        Err(error) => {
            caller.say(&format!("sync failed: {}", with_causes(&error)));
            caller.say("  nothing is lost: what was not acknowledged comes again");
        }
    }
}

/// The most lines [`run_for_socket`] answers; past it the answer ends
/// with a line that says it was cut. INVENTED VALUE, NOT FROM SPEC
/// (decision mimid-1wgh.265, D5): the system Chat's cap in
/// mimid-agent-jmap, so no command's answer is cut on one and not the
/// other.
pub const MAX_SOCKET_ANSWER_LINES: usize = 512;

/// How a front end over the agent's socket names a user in a usage line:
/// it resolves its own handles (an IRC nick) to user URIs before it sends
/// a command (D5), so the agent takes only these.
pub const SOCKET_DIALECT: Dialect = Dialect {
    user: "user URI or name@domain",
    short: "user",
    room: IRC_ROOM,
    room_name: RoomName::Channel,
};

/// The front end of a command that came over the agent's socket
/// (decision mimid-1wgh.265, D5): it collects the answer's lines. A user
/// is named by URI or `name@domain` only, and a line to type back names
/// one by URI: the front end translates its own handles both ways.
struct SocketCaller {
    store: Arc<Store>,
    credentials: Option<Arc<Credentials>>,
    label: String,
    version: String,
    lines: Vec<String>,
    /// Whether lines past [`MAX_SOCKET_ANSWER_LINES`] were dropped.
    cut: bool,
}

impl Caller for SocketCaller {
    fn store(&self) -> Arc<Store> {
        Arc::clone(&self.store)
    }

    fn credentials(&self) -> Option<Arc<Credentials>> {
        self.credentials.clone()
    }

    fn operator(&mut self) -> Option<Arc<dyn crate::operator::Operator>> {
        self.store.operator()
    }

    fn secrets_shown_once(&self) -> bool {
        true
    }

    fn say(&mut self, line: &str) {
        if self.lines.len() < MAX_SOCKET_ANSWER_LINES {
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
            "{name:?} is no user; give the user URI (mimi://<domain>/u/<name>) or <name>@<domain>"
        ));
        None
    }

    fn handle(&self, user: &str) -> String {
        user.to_owned()
    }

    fn version(&self) -> &str {
        &self.version
    }

    fn credential_label(&self) -> String {
        self.label.clone()
    }

    /// The default's lines, the msgid named in both: a front end that
    /// shows the user's own line, as IRC does, reads it back with
    /// [`sent_line`] to know the line as its own send (bead
    /// mimid-1wgh.138.22).
    fn command_sent(&mut self, room: &str, message: &Message) {
        let id = &message.sender_msg_id;
        if message.delivery.is_delivered() {
            self.say(&format!("{SENT_TO}{room}{SENT_MSGID}{id}"));
        } else {
            self.say(&format!("{QUEUED_TO}{room}{QUEUED_MSGID}{id}"));
        }
    }
}

/// How the line a command run over the agent's socket answers for a
/// message it sent (`burn`, `call`) begins, if it was sent, and what
/// comes between the room and the msgid. INVENTED, NOT FROM SPEC.
const SENT_TO: &str = "sent to ";
/// See `SENT_TO`.
const SENT_MSGID: &str = ": msgid ";
/// How that line begins if the message is queued. INVENTED, NOT FROM
/// SPEC.
const QUEUED_TO: &str = "not sent yet: your message to ";
/// See `QUEUED_TO`.
const QUEUED_MSGID: &str = " is queued and is sent when your provider can be reached; msgid ";

/// A line of [`run_for_socket`]'s answer that tells of a message the
/// command sent from the user (`burn`, `call`), read by [`sent_line`].
/// INVENTED, NOT FROM SPEC (bead mimid-1wgh.138.22).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SentLine<'a> {
    /// The message reached the hub.
    Sent {
        /// The room as the answer names it: its URI.
        room: &'a str,
        /// The message's msgid (its `senderMsgId`).
        msgid: &'a str,
    },
    /// The message is queued, sent when the provider can be reached.
    Queued {
        /// The room as the answer names it: its URI.
        room: &'a str,
        /// The message's msgid (its `senderMsgId`).
        msgid: &'a str,
    },
}

/// What `line`, of [`run_for_socket`]'s answer, says of a message the
/// command sent, if it is that line: which room it names and the msgid,
/// so that a front end can know the message as its user's own send when
/// the change feed brings it.
#[must_use]
pub fn sent_line(line: &str) -> Option<SentLine<'_>> {
    if let Some(rest) = line.strip_prefix(SENT_TO) {
        let (room, msgid) = rest.rsplit_once(SENT_MSGID)?;
        return word(room, msgid).map(|(room, msgid)| SentLine::Sent { room, msgid });
    }
    let rest = line.strip_prefix(QUEUED_TO)?;
    let (room, msgid) = rest.rsplit_once(QUEUED_MSGID)?;
    word(room, msgid).map(|(room, msgid)| SentLine::Queued { room, msgid })
}

/// `room` and `msgid` if each is one word, as a room URI and a msgid are.
fn word<'a>(room: &'a str, msgid: &'a str) -> Option<(&'a str, &'a str)> {
    let one = |s: &str| !s.is_empty() && !s.contains(char::is_whitespace);
    (one(room) && one(msgid)).then_some((room, msgid))
}

/// Runs `text`, a `*mimid` command a front end sent over the agent's
/// socket, and returns the lines of its answer (decision
/// mimid-1wgh.265, D5). `label` is who a credential made or revoked from
/// here is recorded as made by (the front end, and its user's
/// credential); `version` is the front end's name and version.
///
/// The front end answers `help` and the [`IRC_ONLY`] commands itself; if
/// one comes anyway, `help` is answered with [`HELP`] and an IRC-only
/// command with a line saying the front end answers it. `password add`
/// is taken: its answer goes back to the one front end that asked and is
/// stored nowhere, unlike the system Chat's (decision mimid-1wgh.221).
pub async fn run_for_socket(
    store: Arc<Store>,
    credentials: Option<Arc<Credentials>>,
    label: &str,
    version: &str,
    text: &str,
) -> Vec<String> {
    let mut caller = SocketCaller {
        store,
        credentials,
        label: label.to_owned(),
        version: version.to_owned(),
        lines: Vec::new(),
        cut: false,
    };
    if let Some(word) = irc_only(text) {
        caller.say(&format!(
            "{word} names an object of the front end's; the front end answers it, not the agent"
        ));
        return caller.lines;
    }
    match run(&mut caller, parse(text, &SOCKET_DIALECT)).await {
        None => {}
        Some(Command::Help) => {
            for line in HELP {
                caller.say(line);
            }
        }
        Some(Command::PasswordAdd(name)) => match caller.credentials() {
            Some(credentials) => {
                let by = caller.credential_label();
                match credentials.add(name, &by).await {
                    Ok((info, password)) => caller.say(&format!(
                        "app password {} made; it is shown once: {}",
                        info.name,
                        password.shown()
                    )),
                    Err(error) => {
                        caller.say(&format!("password add failed: {}", with_causes(&error)))
                    }
                }
            }
            None => caller.say(NO_CREDENTIALS),
        },
        // Every other command run leaves is one of IRC_ONLY's, answered
        // above; this is for one added there and not here.
        Some(_) => caller.say(&format!(
            "that command is the front end's to answer: {}",
            IRC_ONLY.join(", ")
        )),
    }
    if caller.cut {
        caller
            .lines
            .push(format!("(cut at {MAX_SOCKET_ANSWER_LINES} lines)"));
    }
    caller.lines
}

/// The reference octets of a local record of the system Chat that no
/// event made: the first 10 octets of SHA-256 over `label`, a NUL and
/// `key`, which is a fresh store key, so no two collide. INVENTED, NOT
/// FROM SPEC.
fn local_ref(label: &str, key: &str) -> MessageRef {
    let mut digest = Sha256::new();
    digest.update(b"mimid system chat ");
    digest.update(label.as_bytes());
    digest.update([0]);
    digest.update(key.as_bytes());
    let digest = digest.finalize();
    let mut reference = [0u8; 10];
    reference.copy_from_slice(&digest[..10]);
    reference
}

impl Store {
    /// Records `text`, a request the owner wrote in the system Chat, as
    /// the owner's Message there under `key` (decision mimid-1wgh.222),
    /// and returns it; `None` if there is no system Chat now. It is a
    /// local record: delivered, with no MIMI message ID, and nothing is
    /// sent (draft-atwood-jmap-chat-00 §The System Chat: the server "MUST
    /// NOT forward it").
    pub fn record_system_request(&self, key: Key, text: &str) -> Option<Message> {
        let mut state = self.state();
        let room = state.system_chat.as_ref()?.key.clone();
        let at = now_ms();
        let seq = state.take_seq();
        let reference = local_ref("request", &key);
        // A notice's record with the owner as sender and no notice kind:
        // every other field of a local record is the same.
        let mut message = agent_notice(
            key,
            room,
            seq,
            at,
            &reference,
            text.to_owned(),
            NoticeKind::CommandAnswer,
        );
        message.sender = Sender::User(self.user.clone());
        message.notice = None;
        state.insert_message(message.clone());
        drop(state);
        self.record([Change::MessageAdded(message.key.clone())]);
        Some(message)
    }

    /// Stores `lines`, the answer to a request in the system Chat, as one
    /// notice of the agent's there ([`NoticeKind::CommandAnswer`]), and
    /// returns its key; `None` if there is no system Chat now. Nothing is
    /// sent.
    pub fn answer_in_system_chat(&self, lines: &[String]) -> Option<Key> {
        let key = self.mint();
        let mut state = self.state();
        let room = state.system_chat.as_ref()?.key.clone();
        let at = now_ms();
        let seq = state.take_seq();
        let reference = local_ref("answer", &key);
        state.insert_message(agent_notice(
            key.clone(),
            room,
            seq,
            at,
            &reference,
            lines.join("\n"),
            NoticeKind::CommandAnswer,
        ));
        drop(state);
        self.record([Change::MessageAdded(key.clone())]);
        Some(key)
    }
}

#[cfg(test)]
mod tests;
