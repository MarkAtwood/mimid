//! The mirror: the records, typed back from their images (decision
//! mimid-1wgh.261, D1) into a [`State`] like the agent's, kept current by
//! the `Changed` frames, and a change feed of the client's own that its
//! front end follows as it follows [`mimid_agent_store::Store`]'s.
//!
//! Beside the [`State`], the records the agent sent only as stubs, too
//! large for a frame ([`Stubs`]; decision mimid-1wgh.330): a stub is no
//! record the store's types can hold, so it is kept apart, and a record
//! sent whole before its stub is kept in the state as it was.

use std::collections::{HashMap, VecDeque};

use mimid_agent_store::Change as StoreChange;
use mimid_agent_store::State;
use mimid_agent_store::api::TooLarge;
use mimid_agent_store::catalogue::CatalogueRecord;
use mimid_agent_store::feed::{MAX_LOGGED_CHANGES, TooOld};
use mimid_agent_store::record::{
    Ban, Client, Invite, Message, Person, ReadPosition, Room, SystemChat,
};
use mimid_frontend::cbor::Value;
use mimid_frontend::{
    Change, Changed, RecordEntry, RecordImage, RecordStub, RecordType, SignalKind,
};
use serde::de::DeserializeOwned;

use crate::LoadedKeys;

/// The records the agent sent only as stubs, by type and key: each
/// stub's size and room (decision mimid-1wgh.330).
pub(crate) type Stubs = HashMap<(RecordType, String), TooLarge>;

fn note_stub(stubs: &mut Stubs, stub: &RecordStub) {
    stubs.insert(
        (stub.record_type, stub.key.clone()),
        TooLarge::new(stub.size, stub.room.clone()),
    );
}

/// A record image's serde JSON form: CBOR integers as JSON numbers, and
/// nothing an image may not hold (decision mimid-1wgh.261).
fn json_of(value: &Value) -> Option<serde_json::Value> {
    Some(match value {
        Value::Null => serde_json::Value::Null,
        Value::Bool(b) => serde_json::Value::Bool(*b),
        Value::Uint(n) => serde_json::Value::from(*n),
        // Major type 1 holds -1 - n.
        Value::Nint(n) => serde_json::Value::from(-1 - i64::try_from(*n).ok()?),
        Value::Text(t) => serde_json::Value::String(t.clone()),
        Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(json_of).collect::<Option<_>>()?)
        }
        Value::Map(entries) => serde_json::Value::Object(
            entries
                .iter()
                .map(|(k, v)| match k {
                    Value::Text(k) => Some((k.clone(), json_of(v)?)),
                    _ => None,
                })
                .collect::<Option<_>>()?,
        ),
        Value::Bytes(_) => return None,
    })
}

/// Why an image is not the record it should be.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ImageError {
    /// It holds what JSON cannot: a byte string, an integer below
    /// `i64::MIN`, a key that is not text.
    #[error("the image holds no JSON form")]
    NotJson,
    /// The store's type refuses it: a member it does not know, one
    /// missing, or one of the wrong type.
    ///
    /// serde's reason is in the message and is not a source: the one
    /// reader, api.rs, shows the message alone (bead mimid-hehk.160).
    #[error("not this build's {what}: {reason}")]
    Type {
        /// Which record.
        what: &'static str,
        /// serde's reason.
        reason: serde_json::Error,
    },
}

/// `image` as the store's record type `T`, named `what`.
pub(crate) fn typed<T: DeserializeOwned>(
    image: &RecordImage,
    what: &'static str,
) -> Result<T, ImageError> {
    let json = json_of(image.value()).ok_or(ImageError::NotJson)?;
    serde_json::from_value(json).map_err(|reason| ImageError::Type { what, reason })
}

/// One record typed back.
#[derive(Debug)]
pub(crate) enum Typed {
    Room(Room),
    SystemChat(SystemChat),
    Person(Person),
    Client(Client),
    Message(Box<Message>),
    Ban(Ban),
    ReadPosition(ReadPosition),
    Invite(Invite),
    Catalogue(CatalogueRecord),
}

/// Which record each [`RecordType`] is, typed from `image`; `None` for
/// `Account`, which the agent does not send and the store keeps no
/// record of.
pub(crate) fn typed_record(
    record_type: RecordType,
    image: &RecordImage,
) -> Option<Result<Typed, ImageError>> {
    Some(match record_type {
        RecordType::Room => typed(image, "Room").map(Typed::Room),
        RecordType::SystemChat => typed(image, "SystemChat").map(Typed::SystemChat),
        RecordType::Person => typed(image, "Person").map(Typed::Person),
        RecordType::Client => typed(image, "Client").map(Typed::Client),
        RecordType::Message => typed(image, "Message").map(|m| Typed::Message(Box::new(m))),
        RecordType::Ban => typed(image, "Ban").map(Typed::Ban),
        RecordType::ReadPosition => typed(image, "ReadPosition").map(Typed::ReadPosition),
        RecordType::Invite => typed(image, "Invite").map(Typed::Invite),
        RecordType::Catalogue => typed(image, "Catalogue").map(Typed::Catalogue),
        _ => return None,
    })
}

fn put_invite(state: &mut State, invite: Invite) {
    state.invites.retain(|i| i.number != invite.number);
    state.invites.push(invite);
    state.invites.sort_by_key(|i| i.number);
}

/// Puts `record` in `state`, in place of the one of its key.
pub(crate) fn put(state: &mut State, record: Typed) {
    match record {
        Typed::Room(room) => state.insert_room(room),
        Typed::SystemChat(chat) => state.system_chat = Some(chat),
        Typed::Person(person) => state.insert_person(person),
        Typed::Client(client) => {
            state.clients.insert(client.key.clone(), client);
        }
        Typed::Message(message) => state.insert_message(*message),
        Typed::Ban(ban) => {
            state.bans.insert(ban.key.clone(), ban);
        }
        Typed::ReadPosition(position) => {
            state.read_positions.insert(position.key.clone(), position);
        }
        Typed::Invite(invite) => put_invite(state, invite),
        Typed::Catalogue(record) => put_catalogue(state, record),
    }
}

/// Puts a catalogue room's rows in the state's catalogue (decision
/// mimid-1wgh.345 item 2), its front end's extension kept; rows the
/// store's rules refuse are left out and logged, as an image that is not
/// this build's is.
fn put_catalogue(state: &mut State, record: CatalogueRecord) {
    if let Err(why) = state.catalogue.put(record) {
        tracing::warn!(
            name: "frontend_client_catalogue_refused",
            reason = %why,
            "a catalogue room from the agent breaks the catalogue's rules and is left out"
        );
    }
}

/// Puts `record` in `state` if no record of its key is there: what an
/// action's answer carries, so the front end that made it finds it in
/// the mirror at once, as it would in the store. One already there is
/// left for the change feed, which brings it as it is now.
pub(crate) fn adopt(state: &mut State, record: Typed) {
    let there = match &record {
        Typed::Room(r) => state.rooms.contains_key(&r.key),
        Typed::SystemChat(_) => state.system_chat.is_some(),
        Typed::Person(p) => state.people.contains_key(&p.key),
        Typed::Client(c) => state.clients.contains_key(&c.key),
        Typed::Message(m) => state.messages.contains_key(&m.key),
        Typed::Ban(b) => state.bans.contains_key(&b.key),
        Typed::ReadPosition(r) => state.read_positions.contains_key(&r.key),
        Typed::Invite(i) => state.invites.iter().any(|x| x.number == i.number),
        Typed::Catalogue(c) => state.catalogue.record(&c.room.uri).is_some(),
    };
    if !there {
        put(state, record);
    }
}

/// The records of a `Load`, as a [`State`] for `user`: the store's
/// state with only what the agent sends a front end (decision
/// mimid-1wgh.261), and the stubs sent in place of records too large for
/// a frame. A record whose image is not this build's is left out and
/// counted. Beside them, the keys of the people, rooms and catalogue
/// rooms the load sent ([`LoadedKeys`]), whole or as stubs, and whether
/// or not the mirror kept them.
pub(crate) fn load(user: &str, records: &[RecordEntry]) -> (State, Stubs, usize, LoadedKeys) {
    let mut state = State::new(user);
    let mut stubs = Stubs::new();
    let mut unreadable = 0;
    let mut keys = LoadedKeys::default();
    for record in records {
        let record = match record {
            RecordEntry::Record(record) => record,
            RecordEntry::Stub(stub) => {
                keys.note(stub.record_type, &stub.key);
                note_stub(&mut stubs, stub);
                continue;
            }
            _ => continue,
        };
        match typed_record(record.record_type, &record.record) {
            Some(Ok(typed)) => {
                match &typed {
                    Typed::Person(p) => keys.note(RecordType::Person, &p.key),
                    Typed::Room(r) => keys.note(RecordType::Room, &r.key),
                    Typed::Catalogue(c) => keys.note(RecordType::Catalogue, &c.room.uri),
                    _ => {}
                }
                put(&mut state, typed);
            }
            Some(Err(error)) => {
                unreadable += 1;
                if matches!(
                    record.record_type,
                    RecordType::Person | RecordType::Room | RecordType::Catalogue
                ) {
                    keys.unreadable += 1;
                }
                tracing::debug!(
                    error = &error as &dyn std::error::Error,
                    "a loaded record is not this build's"
                );
            }
            None => {}
        }
    }
    state.reindex();
    (state, stubs, unreadable, keys)
}

/// The store's change for the protocol's.
pub(crate) fn store_change(change: &Change) -> Option<StoreChange> {
    use StoreChange as S;
    Some(match change {
        Change::PersonAdded(k) => S::PersonAdded(k.clone()),
        Change::PersonChanged(k) => S::PersonChanged(k.clone()),
        Change::PersonForgotten(k) => S::PersonForgotten(k.clone()),
        Change::ClientAdded(k) => S::ClientAdded(k.clone()),
        Change::ClientChanged(k) => S::ClientChanged(k.clone()),
        Change::ClientForgotten(k) => S::ClientForgotten(k.clone()),
        Change::RoomAdded(k) => S::RoomAdded(k.clone()),
        Change::RoomChanged(k) => S::RoomChanged(k.clone()),
        Change::RoomLeft(k) => S::RoomLeft(k.clone()),
        Change::RoomForgotten {
            key,
            messages,
            bans,
        } => S::RoomForgotten {
            key: key.clone(),
            messages: messages.clone(),
            bans: bans.clone(),
        },
        Change::SystemChatAdded(k) => S::SystemChatAdded(k.clone()),
        Change::SystemChatForgotten {
            key,
            contact,
            messages,
        } => S::SystemChatForgotten {
            key: key.clone(),
            contact: contact.clone(),
            messages: messages.clone(),
        },
        Change::CallSignal {
            room,
            sender,
            kind,
            sdp,
        } => S::CallSignal {
            room: room.clone(),
            sender: sender.clone(),
            kind: match kind {
                SignalKind::Offer => mimid_agent_core::SignalKind::Offer,
                SignalKind::Answer => mimid_agent_core::SignalKind::Answer,
                SignalKind::Candidate => mimid_agent_core::SignalKind::Candidate,
            },
            sdp: sdp.clone(),
        },
        Change::MessageAdded(k) => S::MessageAdded(k.clone()),
        Change::MessageChanged(k) => S::MessageChanged(k.clone()),
        Change::MessageDeleted(k) => S::MessageDeleted(k.clone()),
        Change::MessageExpired(k) => S::MessageExpired(k.clone()),
        Change::BanAdded(k) => S::BanAdded(k.clone()),
        Change::BanChanged(k) => S::BanChanged(k.clone()),
        Change::BanLifted(k) => S::BanLifted(k.clone()),
        Change::InvitePending(n) => S::InvitePending(*n),
        Change::InviteGone(n) => S::InviteGone(*n),
        Change::ReadPositionMoved(k) => S::ReadPositionMoved(k.clone()),
        Change::ReadPositionForgotten(k) => S::ReadPositionForgotten(k.clone()),
        Change::CatalogueChanged(uri) => S::CatalogueChanged(uri.clone()),
        _ => return None,
    })
}

/// Which record a keyed change names, to type its image as.
fn record_type_of(change: &Change) -> Option<RecordType> {
    Some(match change {
        Change::PersonAdded(_) | Change::PersonChanged(_) => RecordType::Person,
        Change::ClientAdded(_) | Change::ClientChanged(_) => RecordType::Client,
        Change::RoomAdded(_) | Change::RoomChanged(_) | Change::RoomLeft(_) => RecordType::Room,
        Change::SystemChatAdded(_) => RecordType::SystemChat,
        Change::MessageAdded(_) | Change::MessageChanged(_) => RecordType::Message,
        Change::BanAdded(_) | Change::BanChanged(_) => RecordType::Ban,
        Change::InvitePending(_) => RecordType::Invite,
        Change::ReadPositionMoved(_) => RecordType::ReadPosition,
        Change::CatalogueChanged(_) => RecordType::Catalogue,
        _ => return None,
    })
}

/// Takes the record `record_type` under `key` out of `state`; whether
/// the indexes need rebuilding for it.
fn remove(state: &mut State, record_type: RecordType, key: &str) -> bool {
    match record_type {
        RecordType::Room => state.rooms.remove(key).is_some(),
        RecordType::SystemChat => {
            if state.system_chat.as_ref().is_some_and(|c| c.key == key) {
                state.system_chat = None;
            }
            false
        }
        RecordType::Person => state.people.remove(key).is_some(),
        RecordType::Client => {
            state.clients.remove(key);
            false
        }
        RecordType::Message => state.messages.remove(key).is_some(),
        RecordType::Ban => {
            state.bans.remove(key);
            false
        }
        RecordType::ReadPosition => {
            state.read_positions.remove(key);
            false
        }
        RecordType::Invite => {
            state.invites.retain(|i| i.number.to_string() != key);
            false
        }
        RecordType::Catalogue => {
            state.catalogue.forget(key);
            false
        }
        _ => false,
    }
}

/// Applies `changed` to `state` and `stubs`. The record it carries is the
/// record as it is now; a stub says it is now too large for a frame, and
/// leaves the state's record as it was (decision mimid-1wgh.330); none
/// of either means it is gone. Returns whether the indexes need
/// rebuilding, which removals do ([`State::reindex`]).
pub(crate) fn apply(state: &mut State, stubs: &mut Stubs, changed: &Changed) -> bool {
    apply_stub(stubs, changed);
    apply_record(state, changed)
}

/// What `changed` does to the stubs: a stub of the record it names is
/// kept; its record whole, or gone, ends the stub.
fn apply_stub(stubs: &mut Stubs, changed: &Changed) {
    let change = &changed.change;
    if let Some(record_type) = record_type_of(change) {
        let Some(key) = keyed(change) else {
            return;
        };
        match &changed.stub {
            Some(stub) if stub.record_type == record_type && stub.key == key => {
                note_stub(stubs, stub);
            }
            Some(_) => tracing::warn!(
                name: "frontend_client_stub_mismatch",
                change = change.name(),
                "a stub names another record than its change does, and is not kept"
            ),
            None => {
                stubs.remove(&(record_type, key));
            }
        }
        return;
    }
    let mut forget = |record_type: RecordType, key: &str| {
        stubs.remove(&(record_type, key.to_owned()));
    };
    match change {
        Change::PersonForgotten(k) => forget(RecordType::Person, k),
        Change::ClientForgotten(k) => forget(RecordType::Client, k),
        Change::MessageDeleted(k) | Change::MessageExpired(k) => forget(RecordType::Message, k),
        Change::BanLifted(k) => forget(RecordType::Ban, k),
        Change::ReadPositionForgotten(k) => forget(RecordType::ReadPosition, k),
        Change::InviteGone(n) => forget(RecordType::Invite, &n.to_string()),
        Change::RoomForgotten { key, .. } | Change::SystemChatForgotten { key, .. } => {
            // The room and every record of it, as the state's are taken.
            forget(RecordType::Room, key);
            forget(RecordType::SystemChat, key);
            stubs.retain(|_, stub| stub.room.as_deref() != Some(key.as_str()));
            if let Change::RoomForgotten { messages, bans, .. } = change {
                for message in messages {
                    stubs.remove(&(RecordType::Message, message.clone()));
                }
                for ban in bans {
                    stubs.remove(&(RecordType::Ban, ban.clone()));
                }
            }
            if let Change::SystemChatForgotten { messages, .. } = change {
                for message in messages {
                    stubs.remove(&(RecordType::Message, message.clone()));
                }
            }
        }
        _ => {}
    }
}

/// The key of the record a change that names one by key names.
fn keyed(change: &Change) -> Option<String> {
    Some(match change {
        Change::InvitePending(n) => n.to_string(),
        Change::PersonAdded(k)
        | Change::PersonChanged(k)
        | Change::ClientAdded(k)
        | Change::ClientChanged(k)
        | Change::RoomAdded(k)
        | Change::RoomChanged(k)
        | Change::RoomLeft(k)
        | Change::SystemChatAdded(k)
        | Change::MessageAdded(k)
        | Change::MessageChanged(k)
        | Change::BanAdded(k)
        | Change::BanChanged(k)
        | Change::ReadPositionMoved(k)
        | Change::CatalogueChanged(k) => k.clone(),
        _ => return None,
    })
}

/// What `changed` does to the state.
fn apply_record(state: &mut State, changed: &Changed) -> bool {
    let change = &changed.change;
    if let Some(record_type) = record_type_of(change) {
        if changed.stub.is_some() {
            // Kept as it was: what it is now did not fit in a frame.
            return false;
        }
        let Some(key) = keyed(change) else {
            return false;
        };
        return match changed
            .record
            .as_ref()
            .and_then(|image| typed_record(record_type, image))
        {
            Some(Ok(record)) => {
                put(state, record);
                false
            }
            Some(Err(error)) => {
                // Kept as it was: what it is now cannot be read.
                tracing::warn!(
                    name: "frontend_client_record_unreadable",
                    change = change.name(),
                    error = &error as &dyn std::error::Error,
                    "a changed record is not this build's and is left as it was"
                );
                false
            }
            None => remove(state, record_type, &key),
        };
    }
    match change {
        Change::PersonForgotten(k) => remove(state, RecordType::Person, k),
        Change::ClientForgotten(k) => remove(state, RecordType::Client, k),
        Change::MessageDeleted(k) | Change::MessageExpired(k) => {
            remove(state, RecordType::Message, k)
        }
        Change::BanLifted(k) => remove(state, RecordType::Ban, k),
        Change::ReadPositionForgotten(k) => remove(state, RecordType::ReadPosition, k),
        Change::InviteGone(n) => remove(state, RecordType::Invite, &n.to_string()),
        Change::RoomForgotten {
            key,
            messages,
            bans,
        } => {
            // As State::remove_room takes them: the room, its messages,
            // its bans and its read positions.
            state.rooms.remove(key);
            for message in messages {
                state.messages.remove(message);
            }
            for ban in bans {
                state.bans.remove(ban);
            }
            state.read_positions.retain(|_, r| &r.room != key);
            true
        }
        Change::SystemChatForgotten { key, messages, .. } => {
            // As State::remove_system_chat takes them.
            remove(state, RecordType::SystemChat, key);
            for message in messages {
                state.messages.remove(message);
            }
            state.read_positions.retain(|_, r| &r.room != key);
            true
        }
        _ => false,
    }
}

/// The client's own change feed: the changes the mirror applied, each
/// under the client's next sequence number, the last
/// [`MAX_LOGGED_CHANGES`] kept, as the store's feed does. A reload of the
/// mirror leaves a gap that every earlier number falls into, so a
/// subscriber that read before it gets [`TooOld`] and reloads what it
/// shows from the mirror.
#[derive(Debug, Default)]
pub(crate) struct LocalFeed {
    log: VecDeque<(u64, StoreChange)>,
    last: u64,
}

impl LocalFeed {
    /// Logs `changes` and returns the last number, or `None` for none.
    pub(crate) fn publish(&mut self, changes: Vec<StoreChange>) -> Option<u64> {
        if changes.is_empty() {
            return None;
        }
        for change in changes {
            self.last += 1;
            self.log.push_back((self.last, change));
        }
        let excess = self.log.len().saturating_sub(MAX_LOGGED_CHANGES);
        self.log.drain(..excess);
        Some(self.last)
    }

    /// The mirror was loaded anew: no change logged before says how it
    /// came to be. Returns the new last number.
    pub(crate) fn gap(&mut self) -> u64 {
        self.log.clear();
        self.last += 1;
        self.last
    }

    /// The number of the last change.
    pub(crate) fn last(&self) -> u64 {
        self.last
    }

    /// Every change after `seq`, in order.
    pub(crate) fn since(&self, seq: u64) -> Result<Vec<(u64, StoreChange)>, TooOld> {
        if seq >= self.last {
            return Ok(Vec::new());
        }
        let oldest = self.log.front().map_or(self.last + 1, |(n, _)| *n);
        if seq + 1 < oldest {
            return Err(TooOld(seq));
        }
        Ok(self.log.iter().filter(|(n, _)| *n > seq).cloned().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(t: &str) -> Value {
        Value::Text(t.to_owned())
    }

    /// Oracle: the store's feed (mimid-agent-store feed.rs), whose
    /// numbering this follows, and the rule of this crate's
    /// documentation: a reload leaves a gap no earlier number crosses.
    #[test]
    fn a_reload_makes_every_earlier_number_too_old() {
        let mut feed = LocalFeed::default();
        let added = |k: &str| StoreChange::MessageAdded(k.to_owned());
        assert_eq!(feed.publish(vec![added("a"), added("b")]), Some(2));
        assert_eq!(feed.since(1), Ok(vec![(2, added("b"))]));
        assert_eq!(feed.gap(), 3);
        assert_eq!(feed.since(2), Err(TooOld(2)));
        assert_eq!(feed.since(0), Err(TooOld(0)));
        assert_eq!(feed.since(3), Ok(Vec::new()));
        assert_eq!(feed.publish(vec![added("c")]), Some(4));
        assert_eq!(feed.since(3), Ok(vec![(4, added("c"))]));
        assert_eq!(feed.since(2), Err(TooOld(2)));
    }

    /// Oracle: decision mimid-1wgh.261 (JSON numbers as CBOR integers,
    /// no byte string): the image the agent writes from a JSON form reads
    /// back to that form, negative numbers included, and a byte string
    /// or a non-text key reads to none.
    #[test]
    fn an_image_reads_back_to_its_json_form() {
        let image = Value::Map(vec![
            (text("n"), Value::Nint(0)),
            (text("big"), Value::Uint(u64::MAX)),
            (
                text("list"),
                Value::Array(vec![Value::Bool(true), Value::Null]),
            ),
        ]);
        assert_eq!(
            json_of(&image),
            Some(serde_json::json!({"n": -1, "big": u64::MAX, "list": [true, null]}))
        );
        assert_eq!(json_of(&Value::Bytes(vec![1])), None);
        assert_eq!(
            json_of(&Value::Map(vec![(Value::Uint(1), Value::Null)])),
            None
        );
        assert_eq!(json_of(&Value::Nint(u64::MAX)), None);
    }

    fn position_image() -> RecordImage {
        RecordImage::new(Value::Map(vec![
            (text("key"), text("RP1")),
            (text("room"), text("R1")),
            (text("at"), Value::Uint(1)),
        ]))
        .unwrap()
    }

    fn stub(record_type: RecordType, key: &str, room: Option<&str>) -> RecordStub {
        RecordStub {
            record_type,
            key: key.to_owned(),
            size: 5_000_000,
            room: room.map(str::to_owned),
            extra: Vec::new(),
        }
    }

    fn changed(change: Change, record: Option<RecordImage>, stub: Option<RecordStub>) -> Changed {
        Changed {
            seq: 1,
            change,
            record,
            stub,
            extra: Vec::new(),
        }
    }

    /// Oracle: decision mimid-1wgh.330 as written there. A stub is kept
    /// apart and the record already held stays as it was; a stub naming
    /// another record is not kept; the record whole again, or its room
    /// forgotten, ends the stub.
    #[test]
    fn a_stub_is_kept_apart_and_the_record_as_it_was() {
        let moved = || Change::ReadPositionMoved("RP1".to_owned());
        let mut state = State::new("mimi://a/u/a");
        let mut stubs = Stubs::new();
        apply(
            &mut state,
            &mut stubs,
            &changed(moved(), Some(position_image()), None),
        );
        assert!(state.read_positions.contains_key("RP1"));

        let too_large = stub(RecordType::ReadPosition, "RP1", Some("R1"));
        assert!(!apply(
            &mut state,
            &mut stubs,
            &changed(moved(), None, Some(too_large))
        ));
        assert!(state.read_positions.contains_key("RP1"), "as it was");
        assert_eq!(
            stubs.get(&(RecordType::ReadPosition, "RP1".to_owned())),
            Some(&TooLarge::new(5_000_000, Some("R1".to_owned())))
        );

        let other = stub(RecordType::ReadPosition, "RP2", None);
        apply(&mut state, &mut stubs, &changed(moved(), None, Some(other)));
        assert!(!stubs.contains_key(&(RecordType::ReadPosition, "RP2".to_owned())));

        apply(
            &mut state,
            &mut stubs,
            &changed(moved(), Some(position_image()), None),
        );
        assert!(stubs.is_empty(), "whole again");

        let again = stub(RecordType::ReadPosition, "RP1", Some("R1"));
        apply(&mut state, &mut stubs, &changed(moved(), None, Some(again)));
        let message = stub(RecordType::Message, "M1", Some("R1"));
        stubs.insert(
            (RecordType::Message, "M1".to_owned()),
            TooLarge::new(message.size, message.room),
        );
        let forgotten = Change::RoomForgotten {
            key: "R1".to_owned(),
            messages: Vec::new(),
            bans: Vec::new(),
        };
        assert!(apply(
            &mut state,
            &mut stubs,
            &changed(forgotten, None, None)
        ));
        assert!(stubs.is_empty(), "every stub of the room: {stubs:?}");
        assert!(state.read_positions.is_empty());
    }

    /// A `Load`'s stubs are kept apart, its records typed into the state.
    #[test]
    fn a_load_keeps_its_stubs_apart() {
        let entries = [
            RecordEntry::Record(mimid_frontend::Record {
                record_type: RecordType::ReadPosition,
                record: position_image(),
                extra: Vec::new(),
            }),
            RecordEntry::Stub(stub(RecordType::Message, "M1", Some("R1"))),
        ];
        let (state, stubs, unreadable, _) = load("mimi://a/u/a", &entries);
        assert_eq!(unreadable, 0);
        assert!(state.read_positions.contains_key("RP1"));
        assert!(state.messages.is_empty());
        assert_eq!(
            stubs.get(&(RecordType::Message, "M1".to_owned())),
            Some(&TooLarge::new(5_000_000, Some("R1".to_owned())))
        );
    }

    /// A load's keys count a person or room sent as a stub, which the
    /// state does not hold, and count, without a key, a Person image
    /// this build cannot read; an unreadable record of another type is
    /// not counted there (bead mimid-wmdj.1.12).
    #[test]
    fn a_loads_keys_count_stubs_and_unreadable_people() {
        let unreadable = |record_type| {
            RecordEntry::Record(mimid_frontend::Record {
                record_type,
                record: RecordImage::new(Value::Map(vec![(text("key"), text("X"))])).unwrap(),
                extra: Vec::new(),
            })
        };
        let entries = [
            RecordEntry::Stub(stub(RecordType::Person, "P1", None)),
            RecordEntry::Stub(stub(RecordType::Room, "R1", None)),
            RecordEntry::Stub(stub(RecordType::Message, "M1", Some("R1"))),
            unreadable(RecordType::Message),
        ];
        let (state, _, unread, keys) = load("mimi://a/u/a", &entries);
        assert!(state.people.is_empty() && state.rooms.is_empty());
        assert_eq!(unread, 1);
        assert_eq!(keys.people, ["P1".to_owned()].into());
        assert_eq!(keys.rooms, ["R1".to_owned()].into());
        assert!(keys.catalogue.is_empty());
        assert!(keys.is_whole(), "{keys:?}");

        let (_, _, unread, keys) = load("mimi://a/u/a", &[unreadable(RecordType::Person)]);
        assert_eq!(unread, 1);
        assert_eq!(keys.unreadable, 1);
        assert!(!keys.is_whole());
    }

    /// The hand-encoded fixture `name` of mimid-frontend's tests, decoded.
    fn fixture(name: &str) -> mimid_frontend::AgentMessage {
        let path = format!(
            "{}/../mimid-frontend/tests/fixtures/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        let text = std::fs::read_to_string(&path).unwrap();
        let digits: String = text
            .lines()
            .map(|line| line.split(';').next().unwrap_or(""))
            .collect::<String>()
            .split_whitespace()
            .collect();
        let bytes: Vec<u8> = (0..digits.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap())
            .collect();
        mimid_frontend::AgentMessage::decode(&bytes).unwrap()
    }

    /// Oracle: mimid-frontend's fixtures records-catalogue.hex,
    /// changed-catalogue.hex and changed-catalogue-gone.hex, written by
    /// hand from record.rs's serde names (their PROVENANCE; decision
    /// mimid-1wgh.345): each types as the store's records and lands in
    /// the state's catalogue, where the IRC front end's LIST reads it; a
    /// change with no record takes the room out. The user is in no room,
    /// so no entry is joined.
    #[test]
    fn catalogue_fixtures_fill_the_mirrors_catalogue() {
        const CLUB: &str = "mimi://b.example/r/club";
        let mimid_frontend::AgentMessage::Records(records) = fixture("records-catalogue.hex")
        else {
            panic!("not Records");
        };
        let (mut state, mut stubs, unreadable, keys) = load("mimi://a/u/a", &records.records);
        assert_eq!(unreadable, 0);
        assert_eq!(keys.catalogue, [CLUB.to_owned()].into());
        assert!(keys.people.is_empty() && keys.rooms.is_empty());
        assert_eq!(keys.unreadable, 0);
        let entry = state.catalogue_entry(CLUB).expect("loaded");
        assert_eq!(entry.sightings.len(), 1);
        assert_eq!(
            entry.sightings[0].kind,
            mimid_agent_store::record::SightingKind::Member
        );
        assert!(entry.details.is_none());
        assert!(!entry.joined);

        let mimid_frontend::AgentMessage::Changed(changed) = fixture("changed-catalogue.hex")
        else {
            panic!("not Changed");
        };
        assert!(!apply(&mut state, &mut stubs, &changed));
        let entries = state.catalogue_entries();
        assert_eq!(entries.len(), 1);
        let entry = &entries[0];
        assert_eq!(
            entry.sightings[0].by.as_deref(),
            Some("mimi://b.example/u/bob")
        );
        assert_eq!(entry.sightings[0].name.as_deref(), Some("Club"));
        let Some(details) = &entry.details else {
            panic!("no details");
        };
        assert_eq!(details.epoch, 7);
        let mimid_agent_store::record::DetailsRecord::Room(facts) = &details.record else {
            panic!("{details:?}");
        };
        assert_eq!(facts.room_name.as_deref(), Some("Club"));
        assert!(facts.discoverable && facts.open_join);
        assert_eq!(
            store_change(&changed.change),
            Some(StoreChange::CatalogueChanged(CLUB.to_owned()))
        );

        let mimid_frontend::AgentMessage::Changed(gone) = fixture("changed-catalogue-gone.hex")
        else {
            panic!("not Changed");
        };
        apply(&mut state, &mut stubs, &gone);
        assert!(state.catalogue.is_empty());
    }

    /// A Catalogue image whose rows break the catalogue's rules is left
    /// out, not half kept: here a first_met that is not its sighting's.
    #[test]
    fn a_catalogue_image_breaking_a_rule_is_left_out() {
        let mimid_frontend::AgentMessage::Changed(mut changed) = fixture("changed-catalogue.hex")
        else {
            panic!("not Changed");
        };
        let Some(image) = &changed.record else {
            panic!("no record");
        };
        let Value::Map(mut members) = image.value().clone() else {
            panic!("not a map");
        };
        for (k, v) in &mut members {
            if *k == text("room")
                && let Value::Map(room) = v
            {
                for (k, v) in room.iter_mut() {
                    if *k == text("firstMet") {
                        *v = Value::Uint(1);
                    }
                }
            }
        }
        changed.record = Some(RecordImage::new(Value::Map(members)).unwrap());
        let mut state = State::new("mimi://a/u/a");
        apply(&mut state, &mut Stubs::new(), &changed);
        assert!(state.catalogue.is_empty());
    }

    /// Oracle: record.rs's `deny_unknown_fields` (decision
    /// mimid-1wgh.261: the Rust client speaks only its own build's
    /// records): an image with a member the store does not know is
    /// refused, not half read.
    #[test]
    fn an_image_with_an_unknown_member_is_not_typed() {
        let image = RecordImage::new(Value::Map(vec![
            (text("key"), text("01K")),
            (text("room"), text("R")),
            (text("atMs"), Value::Uint(1)),
            (text("surprise"), Value::Uint(1)),
        ]))
        .unwrap();
        let error = typed::<ReadPosition>(&image, "ReadPosition").unwrap_err();
        assert!(matches!(error, ImageError::Type { .. }), "{error}");
        // serde's reason is in the message, which api.rs shows, and not
        // also a source (bead mimid-hehk.160).
        assert!(error.to_string().contains("unknown field"), "{error}");
        assert!(std::error::Error::source(&error).is_none(), "{error}");
    }
}
