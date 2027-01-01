//! `consent` and `contact` (INVENTED, NOT FROM SPEC; bead
//! mimid-1wgh.138.10): the account's consent records at the provider,
//! and the contacts this agent keeps, the same on every front end.
//!
//! Two commands with subcommands, as `password` has, because their verbs
//! would collide or mislead alone: a bare `forget` reads as
//! `forget-device` or `forget-room`, a bare `block` as `deny`, and a bare
//! `cancel` or `request` names nothing.
//!
//! - `consents` (or `consent list`) lists the account's Consent records,
//!   as the provider holds them, asked again at each command
//!   ([`Store::consents_now`]).
//! - `consent request <user>` asks the user for consent to fetch their
//!   KeyPackages for any room, which inviting them needs
//!   ([`Store::request_consent`]); the provider sends protocol-07 §5.7
//!   requestConsent to the user's provider. `consent cancel <user>`
//!   withdraws it ([`Store::cancel_consent`]; §5.7 `cancel`). The answer
//!   to a request is the other user's `allow` or `deny`.
//! - `consent policy` shows the account's keyMaterial policy, and
//!   `consent policy explicit|implicit` sets it
//!   ([`Store::consent_policy`], [`Store::set_consent_policy`]). The
//!   live operations are bound to the authenticated account, so a
//!   caller can never name another user's policy. `consents` shows the
//!   mode, the records with their scope, and any automatic reciprocal
//!   grant still owed; a terminal grant failure is an `Event::Problem`
//!   warning.
//! - `contacts` (or `contact list`) lists the contacts here.
//! - `contact add <user> [<name>]`, `contact rename <user> [<name>]`,
//!   `contact block <user>`, `contact unblock <user>` and `contact forget
//!   <user>` are [`Store::add_person`], [`Store::rename_person`],
//!   [`Store::block_person`] and [`Store::forget_person`]. All are local:
//!   the provider, the contact and the rooms see none of them, and with
//!   a self room the user's other devices get the change.
//!
//! A block is not a `deny`, and the answers say so each time: a block
//! drops here what the person sends, and their provider and they are
//! told nothing, so they can still fetch the user's KeyPackages and
//! invite the user; `deny` refuses that at the provider.
//!
//! # Limitations
//!
//! - `consent request` and `consent cancel` ask for consent for any
//!   room; a request for one room has no command. `allow` and `deny`
//!   take an optional room URI, so an answer can name the room the
//!   request was for; with no room they answer each outstanding
//!   request at its own scope. An invite whose target has not consented
//!   makes its own room-scoped request; retry it after the target
//!   answers, since it is not replayed automatically. Incoming
//!   requests, grants and refusals are pull-only, read with `consents`;
//!   there is no incoming-request change-feed event. A reciprocal
//!   grant's terminal failure is an `Event::Problem` warning, and a
//!   still-pending grant appears in `consents` until it is acknowledged
//!   or ends.
//! - A contact's name is one line of text without control characters; a
//!   name the user gave on another device through the self room may
//!   differ, the last one written winning.
//!
//! [`Store::consents_now`]: crate::Store::consents_now
//! [`Store::consent_policy`]: crate::Store::consent_policy
//! [`Store::set_consent_policy`]: crate::Store::set_consent_policy
//! [`Store::request_consent`]: crate::Store::request_consent
//! [`Store::cancel_consent`]: crate::Store::cancel_consent
//! [`Store::add_person`]: crate::Store::add_person
//! [`Store::rename_person`]: crate::Store::rename_person
//! [`Store::block_person`]: crate::Store::block_person
//! [`Store::forget_person`]: crate::Store::forget_person

use mimid_agent_core::uri::normalized_uri;
use mimid_agent_core::{ConsentMode, ReciprocalGrantPhase, with_causes};

use super::{Caller, Command};
use crate::record::{Key, Person};

/// What `consent <verb> <user>` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConsentVerb {
    /// `consent request <user>`.
    Request,
    /// `consent cancel <user>`.
    Cancel,
}

/// What `contact <verb> <user>` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ContactVerb {
    /// `contact add <user> [<name>]`.
    Add,
    /// `contact rename <user> [<name>]`.
    Rename,
    /// `contact block <user>`.
    Block,
    /// `contact unblock <user>`.
    Unblock,
    /// `contact forget <user>`.
    Forget,
}

/// The usage of `consent`, a user named as `short`.
#[must_use]
pub fn consent_usage(short: &str) -> String {
    format!(
        "usage: consents, consent request <{short}>, consent cancel <{short}>, consent \
         policy [explicit|implicit]; to answer a request, allow <{short}> or deny <{short}>"
    )
}

/// The usage of `contact`, a user named as `short`.
#[must_use]
pub fn contact_usage(short: &str) -> String {
    format!(
        "usage: contacts, contact add <{short}> [<name>], contact rename <{short}> [<name>], \
         contact block <{short}>, contact unblock <{short}>, contact forget <{short}>"
    )
}

/// `consent <sub> ...`, `sub` the word after `consent`, `rest` the words
/// after it.
pub(super) fn parse_consent<'a>(
    sub: &str,
    mut rest: impl Iterator<Item = &'a str>,
    short: &str,
) -> Command<'a> {
    let verb = match sub.to_ascii_lowercase().as_str() {
        "list" => return Command::Consents,
        "policy" => {
            let mode = match rest.next() {
                None => None,
                Some(name) => match ConsentMode::parse(&name.to_ascii_lowercase()) {
                    Some(mode) => Some(mode),
                    None => return Command::Usage(consent_usage(short)),
                },
            };
            return match rest.next() {
                None => Command::ConsentPolicy { mode },
                Some(_) => Command::Usage(consent_usage(short)),
            };
        }
        "request" => ConsentVerb::Request,
        "cancel" => ConsentVerb::Cancel,
        _ => return Command::Usage(consent_usage(short)),
    };
    match (rest.next(), rest.next()) {
        (Some(user), None) => Command::Consent { verb, user },
        _ => Command::Usage(consent_usage(short)),
    }
}

/// `contact <sub> ...`, `sub` the word after `contact`, `rest` the words
/// after it, `name` the text after the user, trimmed.
pub(super) fn parse_contact<'a>(
    sub: &str,
    mut rest: impl Iterator<Item = &'a str>,
    name: &'a str,
    short: &str,
) -> Command<'a> {
    let verb = match sub.to_ascii_lowercase().as_str() {
        "list" => return Command::Contacts,
        "add" => ContactVerb::Add,
        "rename" => ContactVerb::Rename,
        "block" => ContactVerb::Block,
        "unblock" => ContactVerb::Unblock,
        "forget" => ContactVerb::Forget,
        _ => return Command::Usage(contact_usage(short)),
    };
    let Some(user) = rest.next() else {
        return Command::Usage(contact_usage(short));
    };
    let named = matches!(verb, ContactVerb::Add | ContactVerb::Rename);
    if !named && rest.next().is_some() {
        return Command::Usage(contact_usage(short));
    }
    Command::Contact {
        verb,
        user,
        name: if named { name } else { "" },
    }
}

/// `user` as a line names them: the front end's handle and the URI, or
/// the URI alone where they are the same.
fn who<C: Caller + Send>(caller: &C, user: &str) -> String {
    let handle = caller.handle(user);
    if handle == user {
        user.to_owned()
    } else {
        format!("{handle} ({user})")
    }
}

/// Whether `a` and `b` are the same user URI in RFC 3986 normal form.
fn same_user(a: &str, b: &str) -> bool {
    normalized_uri(a) == normalized_uri(b)
}

/// `consents`: the account's Consent records, its policy and its
/// pending automatic reciprocal grants, from the provider now.
pub(super) async fn consents<C: Caller + Send>(caller: &mut C) {
    let store = caller.store();
    let me = store.user().to_owned();
    match store.consents_now().await {
        Ok(records) if records.is_empty() => {
            caller.say(
                "no consent records at your provider: nobody has asked you, you have asked \
                 nobody, and you have allowed or denied nobody",
            );
        }
        Ok(records) => {
            caller.say(&format!(
                "{} consent record(s), as your provider holds them:",
                records.len()
            ));
            for record in records {
                let scope = match &record.room {
                    Some(room) => format!(", for room {room} only"),
                    None => String::new(),
                };
                let decision = record.decision.as_deref();
                let line = if same_user(&record.target, &me) {
                    let from = who(caller, &record.requester);
                    let handle = caller.handle(&record.requester);
                    let state = match (decision, record.requested) {
                        (Some("grant"), _) => "you allowed them".to_owned(),
                        (Some("revoke"), _) => "you denied them".to_owned(),
                        (Some(other), _) => format!("your decision is {other:?}"),
                        (None, true) => format!(
                            "asks for your consent to invite you; answer with allow {handle} or \
                             deny {handle}, adding the room URI to answer for one room"
                        ),
                        (None, false) => "asked and withdrew; you decided nothing".to_owned(),
                    };
                    format!("  from {from}: {state}{scope}")
                } else if same_user(&record.requester, &me) {
                    let to = who(caller, &record.target);
                    let handle = caller.handle(&record.target);
                    let state = match (decision, record.requested) {
                        (Some("grant"), _) => "they allowed you".to_owned(),
                        (Some("revoke"), _) => "they denied you".to_owned(),
                        (Some(other), _) => format!("their decision is {other:?}"),
                        (None, true) => {
                            format!(
                                "you asked; no answer yet, and consent cancel {handle} \
                                 withdraws it"
                            )
                        }
                        (None, false) => "you withdrew your request; no answer".to_owned(),
                    };
                    format!("  to {to}: {state}{scope}")
                } else {
                    format!(
                        "  {} to {}: requested {}, decision {:?}{scope}",
                        record.requester, record.target, record.requested, decision
                    )
                };
                caller.say(&line);
            }
        }
        Err(error) => {
            caller.say(&format!("consents failed: {}", with_causes(&error)));
        }
    }
    let pending = store.reciprocal_grants().await;
    if !pending.is_empty() {
        caller.say(&format!(
            "{} automatic reciprocal consent grant(s) pending:",
            pending.len()
        ));
        for grant in pending {
            let to = who(caller, &grant.invitee);
            let phase = grant.phase.as_str();
            let line = match (grant.phase, grant.last_error) {
                (ReciprocalGrantPhase::AwaitingAcceptance, _) => format!(
                    "  to {to}: {phase}: the invite Commit for {} has not been accepted yet",
                    grant.room
                ),
                (ReciprocalGrantPhase::ReadyToGrant, Some(error)) => {
                    format!(
                        "  to {to}: {phase}: warning: grant for {}: {error}",
                        grant.room
                    )
                }
                (ReciprocalGrantPhase::ReadyToGrant, None) => format!(
                    "  to {to}: {phase}: the grant for {} is ready and waiting for the \
                     provider's Ack",
                    grant.room
                ),
                _ => format!(
                    "  to {to}: {phase}: the grant for {} is pending",
                    grant.room
                ),
            };
            caller.say(&line);
        }
    }
    match store.consent_policy().await {
        Ok(mode) => caller.say(&policy_line(mode)),
        Err(error) => caller.say(&format!(
            "consent policy: unavailable ({})",
            with_causes(&error)
        )),
    }
    caller.say(
        "  incoming requests, grants and refusals are pull-only: read them here; an invite \
         waiting for consent is retried by you, not replayed automatically",
    );
    caller.say(
        "  these are your provider's records, not this agent's: allow, deny, consent request \
         and consent cancel change them; contact block does not",
    );
}

/// The service's line for a consent policy (decision mimid-1wgh.369).
fn policy_line(mode: ConsentMode) -> String {
    match mode {
        ConsentMode::Explicit => "consent policy: explicit (only people you allow may fetch \
             your KeyPackages; new accounts start here)"
            .to_owned(),
        ConsentMode::Implicit => "consent policy: implicit (anyone may fetch your \
             KeyPackages unless you deny them)"
            .to_owned(),
        _ => "consent policy: unknown".to_owned(),
    }
}

/// `consent policy [explicit|implicit]`.
pub(super) async fn consent_policy<C: Caller + Send>(caller: &mut C, mode: Option<ConsentMode>) {
    let store = caller.store();
    let Some(mode) = mode else {
        match store.consent_policy().await {
            Ok(mode) => caller.say(&policy_line(mode)),
            Err(error) => caller.say(&format!("consent policy failed: {}", with_causes(&error))),
        }
        return;
    };
    match store.set_consent_policy(mode).await {
        Ok(()) => {
            caller.say(&policy_line(mode));
            caller.say(
                "  this is your provider's policy for your KeyPackages; it is not a grant or \
                 a deny, and it does not change any consent record",
            );
        }
        Err(error) => caller.say(&format!(
            "consent policy {mode} failed: {}",
            with_causes(&error)
        )),
    }
}

/// `consent request <user>` or `consent cancel <user>`.
pub(super) async fn consent<C: Caller + Send>(caller: &mut C, verb: ConsentVerb, name: &str) {
    let Some(user) = caller.user(name) else {
        return;
    };
    let store = caller.store();
    if same_user(&user, store.user()) {
        caller.say("that is you: consent is asked of someone else");
        return;
    }
    let to = who(caller, &user);
    let handle = caller.handle(&user);
    match verb {
        ConsentVerb::Request => match store.request_consent(&user).await {
            Ok(()) => {
                caller.say(&format!(
                    "asked {to} for consent to fetch their KeyPackages, which inviting them \
                     into a room needs"
                ));
                caller.say(&format!(
                    "  sent: your provider records the request and passes it to theirs \
                     (protocol-07 §5.7 requestConsent), which shows it to them; they answer \
                     with allow or deny, and consents shows the answer. consent cancel \
                     {handle} withdraws it"
                ));
            }
            Err(error) => caller.say(&format!(
                "consent request {user} failed: {}",
                with_causes(&error)
            )),
        },
        ConsentVerb::Cancel => match store.cancel_consent(&user).await {
            Ok(()) => {
                caller.say(&format!("withdrew your consent request to {to}"));
                caller.say(
                    "  sent: your provider passes a cancel to theirs (protocol-07 §5.7), so \
                     the request is no longer shown to them; an answer they already gave stays",
                );
            }
            Err(error) => caller.say(&format!(
                "consent cancel {user} failed: {}",
                with_causes(&error)
            )),
        },
    }
}

/// The key of the person whose user URI is `user`, compared in RFC 3986
/// normal form.
fn person_key<C: Caller + Send>(caller: &C, user: &str) -> Option<Key> {
    let store = caller.store();
    let state = store.state();
    if let Some(key) = state.person_of_user(user) {
        return Some(key.clone());
    }
    let user = normalized_uri(user);
    state
        .people()
        .values()
        .find(|p| normalized_uri(&p.user) == user)
        .map(|p| p.key.clone())
}

/// What the user's other devices are told of a contact change.
fn other_devices<C: Caller + Send>(caller: &C) -> &'static str {
    if caller.store().self_room_live() {
        "your other devices get it through your self room"
    } else {
        "with no self room it stays on this device"
    }
}

/// `contacts`: the contacts kept here, by user URI.
pub(super) fn contacts<C: Caller + Send>(caller: &mut C) {
    let store = caller.store();
    let (mut people, forgotten): (Vec<Person>, usize) = {
        let state = store.state();
        (
            state.people().values().cloned().collect(),
            state.forgotten_blocks.len(),
        )
    };
    people.sort_by(|a, b| a.user.cmp(&b.user));
    if people.is_empty() {
        caller.say("no contacts here; contact add <user> [<name>] adds one");
    }
    for person in &people {
        let mut line = format!("  {}", who(caller, &person.user));
        if let Some(name) = &person.display_name {
            line.push_str(&format!(" named {name:?}"));
        }
        if person.blocked {
            line.push_str(", blocked here");
        }
        caller.say(&line);
    }
    if forgotten > 0 {
        caller.say(&format!(
            "  and {forgotten} user(s) blocked and then forgotten: what they send is still \
             dropped, and contact unblock <user> lifts it"
        ));
    }
    if !people.is_empty() || forgotten > 0 {
        caller.say(
            "  local: kept by this agent, not your provider; a block drops here what they send, \
             and deny is what refuses them at your provider",
        );
    }
}

/// `contact <verb> <user> [<name>]`.
pub(super) async fn contact<C: Caller + Send>(
    caller: &mut C,
    verb: ContactVerb,
    name: &str,
    display_name: &str,
) {
    let Some(user) = caller.user(name) else {
        return;
    };
    if display_name.chars().any(char::is_control) {
        caller.say("a contact's name is one line, without control characters");
        return;
    }
    let display_name = (!display_name.is_empty()).then(|| display_name.to_owned());
    let store = caller.store();
    let key = person_key(caller, &user);
    let to = who(caller, &user);
    let handle = caller.handle(&user);
    match verb {
        ContactVerb::Add => {
            // Anyone met in a room is a contact already (`crate::sync`
            // makes the record), so adding one names them.
            if let Some(key) = key {
                match display_name {
                    Some(n) => {
                        store.rename_person(&key, Some(n.clone()));
                        save(caller).await;
                        caller.say(&format!("{to} was a contact already, named {n:?} here now"));
                        let devices = other_devices(caller);
                        caller.say(&format!(
                            "  local: the name is yours; nothing is sent to them or your \
                             provider ({devices})"
                        ));
                    }
                    None => caller.say(&format!(
                        "{to} is a contact already; contact rename {handle} <name> names them"
                    )),
                }
                return;
            }
            let person = store.add_person(store.new_key(), &user, display_name);
            save(caller).await;
            let named = person
                .display_name
                .as_ref()
                .map(|n| format!(" named {n:?}"))
                .unwrap_or_default();
            caller.say(&format!("added {to} as a contact{named}"));
            if person.blocked {
                caller.say(&format!(
                    "  blocked, as you blocked them before you forgot them; contact unblock \
                     {handle} lifts it"
                ));
            }
            let devices = other_devices(caller);
            caller.say(&format!(
                "  local: nothing is sent to them or your provider, and consent is unchanged \
                 ({devices}); allow {handle} lets their invites in"
            ));
        }
        ContactVerb::Rename => {
            let Some(key) = key else {
                caller.say(&format!(
                    "{to} is no contact here; contact add {handle} <name> adds them"
                ));
                return;
            };
            store.rename_person(&key, display_name.clone());
            save(caller).await;
            match &display_name {
                Some(n) => caller.say(&format!("{to} is named {n:?} here")),
                None => caller.say(&format!("{to} has no name of yours now")),
            }
            let devices = other_devices(caller);
            caller.say(&format!(
                "  local: the name is yours; it is not sent to them, the rooms or your provider \
                 ({devices})"
            ));
        }
        ContactVerb::Block | ContactVerb::Unblock => {
            let blocked = verb == ContactVerb::Block;
            let was = store.state().is_blocked(&user);
            if !blocked && !was {
                caller.say(&format!("{to} is not blocked here; nothing changed"));
                return;
            }
            // A person with no record gets one, which a block that
            // outlived a forget is carried into (decision mimid-1wgh.251).
            let key = match key {
                Some(key) => key,
                None => store.add_person(store.new_key(), &user, None).key,
            };
            store.block_person(&key, blocked);
            save(caller).await;
            let devices = other_devices(caller);
            if blocked {
                caller.say(&format!(
                    "blocked {to} here: from now on nothing they send is stored, in any room"
                ));
                caller.say(&format!(
                    "  local mute: they, your provider and the rooms are told nothing ({devices}). \
                     What already arrived stays. It is not deny: they can still fetch your \
                     KeyPackages and invite you; deny {handle} refuses that at your provider"
                ));
            } else {
                caller.say(&format!(
                    "unblocked {to} here: what they send from now on is stored again; what was \
                     dropped while blocked does not come back"
                ));
                caller.say(&format!(
                    "  local: nothing is sent ({devices}), and consent is unchanged; a deny \
                     stays until allow {handle}"
                ));
            }
        }
        ContactVerb::Forget => {
            let Some(key) = key else {
                caller.say(&format!("{to} is no contact here; nothing was forgotten"));
                return;
            };
            let Some(person) = store.forget_person(&key) else {
                caller.say(&format!("{to} is no contact here; nothing was forgotten"));
                return;
            };
            save(caller).await;
            caller.say(&format!(
                "forgot {to} here: their contact record, your name for them, your verifications \
                 of them and their devices' records; they get a new record when next seen"
            ));
            if person.blocked {
                caller.say(&format!(
                    "  they stay blocked: what they send is still dropped; contact unblock \
                     {handle} lifts it"
                ));
            }
            let devices = other_devices(caller);
            caller.say(&format!(
                "  local: nothing is sent to them or your provider, and consent is unchanged \
                 ({devices}); deny {handle} refuses them at your provider"
            ));
        }
    }
}

/// Saves the store, saying so if it fails.
async fn save<C: Caller + Send>(caller: &mut C) {
    if let Err(error) = caller.store().save().await {
        caller.say(&format!("  saving failed: {}", with_causes(&error)));
    }
}
