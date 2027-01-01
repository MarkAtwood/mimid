//! The room catalogue's service commands (docs/design/room-catalogue.md
//! §6.1; decisions mimid-1wgh.319, mimid-1wgh.328, mimid-1wgh.343):
//! `catalogue`, `lookup`, `join`, `forget-room`, `create` and `access`,
//! the same on every front end. A room is named by a room URI, by the
//! number the last `catalogue` listing printed, where the front end keeps
//! one ([`Caller::numbered`]), or by the front end's own name for it
//! ([`Caller::room_named`], an IRC channel).
//!
//! Nothing here asks a room's hub about a room unless the user named that
//! one room in `lookup` or `join` (§5.1 rules 2 and 4; decision
//! mimid-1wgh.314): `catalogue` reads only what is stored.
//!
//! Peer text in an answer (a room's name and subject) is quoted with
//! `{:?}`, so a CR, an LF, a bidi or a zero-width character in it shows as
//! an escape rather than acting on the line.
//!
//! # Limitations
//!
//! - A number names a room only on the front end that printed it, and
//!   only until its next `catalogue` listing.
//! - `catalogue` answers one line per room, two with a subject, so the
//!   whole catalogue ([`crate::catalogue::MAX_CATALOGUE_ROOMS`]) can pass
//!   a front end's cap on an answer's lines; its filter is the way to see
//!   the rest.

use mimid_agent_core::AgentError;
use mimid_agent_core::with_causes;

use super::Caller;
use crate::action::{ActionError, Outcome, RoomAccess};
use crate::catalogue::{CatalogueEntry, scan};
use crate::record::{DetailsRecord, LookupRefusal, RoomStatus, Sighting, SightingKind};

/// What the user is told before a look-up (§5.1 rule 5, §5.2).
pub const LOOKUP_WARNING: &str = "a look-up asks the room's hub about the room: your provider \
     and the hub learn that you asked, and whoever runs the hub can tell the room's owner, or \
     whoever showed you the room, that you looked";

/// What a join that was sent revealed (§5.3), after `joining <room>: `.
/// A participant whose clients were all kicked comes back this way, on
/// request only (room-policy-04 §2.1; decision mimid-1wgh.364; bead
/// mimid-1wgh.138.26), and the others see this device return.
pub const JOIN_SEEN: &str = "its members, its hub and your provider now see that you joined, \
     or, if you are still one of its participants (kicked, say), that this device came back";

/// What a join the room's hub or policy refused means, after the
/// refusal: a kick is undone by asking, a removal or a ban is not
/// (decision mimid-1wgh.364).
pub const JOIN_REFUSED: &str = "only a participant (one kicked, say) or, in an open room, \
     anyone may join; a removed user needs an invite, a banned one an unban";

/// `seconds` since the UNIX epoch as the UTC date `YYYY-MM-DD`.
#[must_use]
pub fn day(seconds: u64) -> String {
    let date = crate::convert::utc_date(seconds.saturating_mul(1000));
    date.get(..10).unwrap_or(&date).to_owned()
}

/// How `sighting` met its room, in the words of decision mimid-1wgh.315
/// (and mimid-1wgh.343 item 3 for a room the user asked about), `name`
/// giving what the front end calls the user who showed it.
pub fn how_met(sighting: &Sighting, name: &mut dyn FnMut(&str) -> String) -> String {
    let by = sighting.by.as_deref().map(&mut *name);
    match (sighting.kind, by) {
        (SightingKind::Message, Some(by)) => format!("link from {by}"),
        (SightingKind::Message, None) => "link".to_owned(),
        (SightingKind::Declined, Some(by)) => format!("invite from {by} declined"),
        (SightingKind::Declined, None) => "invite declined".to_owned(),
        (SightingKind::Lapsed, _) => "invite lapsed".to_owned(),
        (SightingKind::Member, _) => "was in it".to_owned(),
        (SightingKind::Directory, _) => format!("listed by {}", domain_of(&sighting.uri)),
        (SightingKind::Requested, _) => "asked about".to_owned(),
    }
}

/// The domain of room URI `uri`.
fn domain_of(uri: &str) -> &str {
    uri.strip_prefix("mimi://")
        .and_then(|rest| rest.split('/').next())
        .unwrap_or(uri)
}

/// `entries` in the order a listing shows them: newest `last_met` first,
/// then by URI, so two listings of the same catalogue agree.
pub fn listing_order(entries: &mut [CatalogueEntry]) {
    entries.sort_by(|a, b| {
        b.room
            .last_met
            .cmp(&a.room.last_met)
            .then_with(|| a.room.uri.cmp(&b.room.uri))
    });
}

/// The best name known of `entry`'s room (§6.1 "Names"): the details
/// row's `room_name`, else the latest sighting's `name`.
#[must_use]
pub fn best_name(entry: &CatalogueEntry) -> Option<&str> {
    let from_details = match entry.details.as_ref().map(|d| &d.record) {
        Some(DetailsRecord::Room(facts)) => facts.room_name.as_deref(),
        _ => None,
    };
    from_details.or_else(|| entry.sightings.iter().rev().find_map(|s| s.name.as_deref()))
}

/// The protocol-07 §5.6 or live-stream code a refusal was kept as.
fn refusal_code(refusal: &LookupRefusal) -> &'static str {
    match refusal {
        LookupRefusal::NotAuthorized => "notAuthorized",
        LookupRefusal::NoSuchRoom => "noSuchRoom",
        LookupRefusal::TooLarge => "tooLarge",
    }
}

/// What `entry`'s details say, on one line; the subject, if any, on a
/// second.
fn details_lines(entry: &CatalogueEntry) -> (String, Option<String>) {
    let Some(details) = &entry.details else {
        return ("no details".to_owned(), None);
    };
    let date = day(details.fetched_at);
    match &details.record {
        DetailsRecord::Refused { refusal } => (
            format!(
                "closed when looked up on {date} ({})",
                refusal_code(refusal)
            ),
            None,
        ),
        DetailsRecord::Room(facts) => {
            let mut line = String::new();
            if let Some(name) = &facts.room_name {
                line.push_str(&format!("{name:?}, "));
            }
            line.push_str(&format!(
                "{} user(s), {}, {}, as of {date}",
                facts.users,
                if facts.discoverable {
                    "discoverable"
                } else {
                    "private"
                },
                if facts.open_join {
                    "open"
                } else {
                    "invite only"
                },
            ));
            let subject = facts
                .room_subject
                .as_ref()
                .or(facts.description.as_ref())
                .map(|text| format!("    {text:?}"));
            (line, subject)
        }
    }
}

/// The room `name` names: a room URI, a number of the last listing, or
/// the front end's own name; `None` after saying why it names none.
fn room_of<C: Caller + Send>(caller: &mut C, name: &str) -> Option<String> {
    if let Some(uri) = scan::room_uri(name) {
        return Some(uri);
    }
    if !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()) {
        let found = name.parse::<usize>().ok().and_then(|n| caller.numbered(n));
        if found.is_none() {
            caller.say(&format!(
                "{name} is no number of a catalogue listing here; run catalogue, or give the \
                 room URI (mimi://<domain>/r/<id>)"
            ));
        }
        return found;
    }
    if let Some(uri) = caller.room_named(name) {
        return Some(uri);
    }
    let forms = caller.room_forms();
    caller.say(&format!("{name:?} names no room here; give {forms}"));
    None
}

/// How a line names room `uri`: the front end's name and the URI; else
/// the URI and what the room is called, quoted as peer text; else the
/// URI alone.
pub(super) fn label<C: Caller + Send>(caller: &mut C, uri: &str) -> String {
    if let Some(handle) = caller.room_handle(uri) {
        return format!("{handle} {uri}");
    }
    match caller.room_title(uri) {
        Some(title) => format!("{uri} {title:?}"),
        None => uri.to_owned(),
    }
}

/// `catalogue [<text>]`: every room the catalogue holds, newest first,
/// numbered; with `filter`, only those whose URI, name, subject or
/// description holds it, in any case, numbered as in the whole listing
/// (decision mimid-1wgh.343 items 1 and 2). Reads only what is stored.
pub(super) fn list<C: Caller + Send>(caller: &mut C, filter: Option<&str>) {
    let mut entries = caller.store().catalogue();
    listing_order(&mut entries);
    caller.keep_numbers(entries.iter().map(|e| e.room.uri.clone()).collect());
    if entries.is_empty() {
        caller.say(
            "the catalogue is empty: it keeps the rooms you were shown in messages, the invites \
             you declined or that lapsed, the discoverable rooms you are in, and the rooms you \
             looked up",
        );
        return;
    }
    let filter = filter.map(str::to_lowercase);
    let mut shown = 0;
    for (n, entry) in entries.iter().enumerate() {
        if let Some(filter) = &filter
            && !matches(entry, filter)
        {
            continue;
        }
        shown += 1;
        let room = label(caller, &entry.room.uri);
        let how = match entry.sightings.last() {
            Some(last) => {
                let mut name = |user: &str| caller.handle(user);
                format!("{} {}", how_met(last, &mut name), day(last.at))
            }
            None => String::new(),
        };
        let joined = if entry.joined { "joined; " } else { "" };
        let (details, subject) = details_lines(entry);
        caller.say(&format!("{}  {room}  {joined}{how}; {details}", n + 1));
        if let Some(subject) = subject {
            caller.say(&subject);
        }
    }
    if shown == 0 {
        caller.say("no catalogue room matches that");
    }
}

/// Whether `entry`'s URI, a name, its subject or its description holds
/// `filter`, which is in lowercase.
fn matches(entry: &CatalogueEntry, filter: &str) -> bool {
    let holds = |text: &str| text.to_lowercase().contains(filter);
    if holds(&entry.room.uri)
        || entry
            .sightings
            .iter()
            .filter_map(|s| s.name.as_deref())
            .any(holds)
    {
        return true;
    }
    match entry.details.as_ref().map(|d| &d.record) {
        Some(DetailsRecord::Room(facts)) => [
            facts.room_name.as_deref(),
            facts.room_subject.as_deref(),
            facts.description.as_deref(),
        ]
        .into_iter()
        .flatten()
        .any(holds),
        _ => false,
    }
}

/// `lookup <room> [again]`: asks the room's hub about it, on this
/// explicit request (§5), after saying what that reveals.
pub(super) async fn lookup<C: Caller + Send>(caller: &mut C, room: &str, again: bool) {
    let Some(uri) = room_of(caller, room) else {
        return;
    };
    if caller.warn_before_lookup() {
        caller.say(LOOKUP_WARNING);
    }
    let store = caller.store();
    match store.lookup_room(&uri, again).await {
        Ok(entry) => {
            let room = label(caller, &uri);
            let (details, subject) = details_lines(&entry);
            caller.say(&format!("{room}: {details}"));
            if let Some(subject) = subject {
                caller.say(&subject);
            }
        }
        Err(ActionError::ClosedWhenLookedUp(_)) => {
            let room = label(caller, &uri);
            let typed = caller.room_handle(&uri).unwrap_or_else(|| uri.clone());
            caller.say(&format!(
                "{room} was closed when last looked up, so it was not asked again; \
                 lookup {typed} again asks its hub once more"
            ));
        }
        Err(error) => caller.say(&format!("lookup of {uri} failed: {}", with_causes(&error))),
    }
}

/// `join <room>`: joins it by external Commit at once, with no question
/// first (§5.3, §6.1 JOIN; decision mimid-1wgh.317), and says after what
/// that revealed.
pub(super) async fn join<C: Caller + Send>(caller: &mut C, room: &str) {
    let Some(uri) = room_of(caller, room) else {
        return;
    };
    let store = caller.store();
    match store.join_catalogue_room(&uri).await {
        Ok(uri) => caller.say(&format!(
            "joining {uri}: {JOIN_SEEN}; the room follows at the next sync"
        )),
        Err(ActionError::Agent(AgentError::NotPermitted { .. })) => caller.say(&format!(
            "{uri} cannot be joined from outside: its role 0 lacks canOpenJoin; ask a member \
             for an invite"
        )),
        Err(error) if error.refused_by_hub_or_policy() => {
            caller.say(&format!(
                "join of {uri} failed: {}; {JOIN_REFUSED}",
                with_causes(&error)
            ));
        }
        Err(error) => caller.say(&format!("join of {uri} failed: {}", with_causes(&error))),
    }
}

/// `forget-room <room>`: deletes it from the catalogue (§4.4).
pub(super) fn forget<C: Caller + Send>(caller: &mut C, room: &str) {
    let Some(uri) = room_of(caller, room) else {
        return;
    };
    let store = caller.store();
    let joined = store.catalogue_room(&uri).is_some_and(|entry| entry.joined);
    if !store.forget_catalogue_room(&uri) {
        caller.say(&format!("{uri} is not in the catalogue"));
        return;
    }
    caller.say(&format!(
        "forgot {uri}: what the catalogue kept of it is deleted here; it comes back the next \
         time it is shown to you"
    ));
    if joined {
        caller.say("  you are still in it: forgetting is not leaving");
    }
}

/// `discoverable` and `open_join` as the answers say them.
fn access_words(discoverable: bool, open_join: bool) -> String {
    format!(
        "{}, {}",
        if discoverable {
            "discoverable"
        } else {
            "private (not discoverable)"
        },
        if open_join {
            "open (anyone with its URI may join)"
        } else {
            "invite only"
        }
    )
}

/// `create <#name> [discoverable] [open] [public]`: hosts a room with
/// that access (§7.1).
pub(super) async fn create<C: Caller + Send>(caller: &mut C, name: &str, access: RoomAccess) {
    let store = caller.store();
    match store
        .create_room_with(store.new_key(), name, access, &[])
        .await
    {
        Ok(room) => {
            let label = label(caller, &room.uri);
            caller.say(&format!(
                "hosted {name:?} at {label}: {}",
                access_words(access.discoverable, access.open_join)
            ));
        }
        Err(error) => caller.say(&format!("create {name:?} failed: {}", with_causes(&error))),
    }
}

/// `access <room> [discoverable or private] [open or invite] [public]`:
/// with neither flag, says the room's access and who last changed it;
/// else changes it in one Commit (§7.2; decision mimid-1wgh.328).
pub(super) async fn access<C: Caller + Send>(
    caller: &mut C,
    room: &str,
    discoverable: Option<bool>,
    open_join: Option<bool>,
) {
    let Some(uri) = room_of(caller, room) else {
        return;
    };
    let store = caller.store();
    let record = store
        .state()
        .rooms()
        .values()
        .find(|r| r.status == RoomStatus::Active && scan::room_uri(&r.uri).as_ref() == Some(&uri))
        .cloned();
    let Some(record) = record else {
        caller.say(&format!("you are not in {uri}"));
        return;
    };
    let room = label(caller, &uri);
    if discoverable.is_none() && open_join.is_none() {
        let mut line = format!(
            "{room}: {}",
            access_words(record.discoverable, record.open_join)
        );
        match record.access_set.as_ref() {
            Some(set) => {
                let by = set
                    .by
                    .as_deref()
                    .map_or_else(|| "someone".to_owned(), |by| caller.handle(by));
                line.push_str(&format!(
                    "; changed by {by} at {}",
                    super::shown_time(set.at)
                ));
            }
            None => line.push_str("; as it was made"),
        }
        caller.say(&line);
        return;
    }
    match store
        .set_room_access(&record.key, discoverable, open_join)
        .await
    {
        Ok(Outcome::Queued) => caller.say(&format!(
            "not sent yet: the access change of {room} is queued and is sent when your \
             provider can be reached"
        )),
        Ok(_) => caller.say(&format!(
            "{room} is now {}; every member sees it at their next sync",
            access_words(
                discoverable.unwrap_or(record.discoverable),
                open_join.unwrap_or(record.open_join)
            )
        )),
        Err(ref error) if let Some(capability) = error.missing_capability() => {
            caller.say(&format!(
                "your role in {room} may not change its access ({capability}); nothing was sent"
            ))
        }
        Err(error) => caller.say(&format!(
            "the access of {room} was not changed: {}",
            with_causes(&error)
        )),
    }
}
