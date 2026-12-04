//! The mirror: the records, typed back from their images (decision
//! mimid-1wgh.261, D1) into a [`State`] like the agent's, kept current by
//! the `Changed` frames, and a change feed of the client's own that its
//! front end follows as it follows [`mimid_agent_store::Store`]'s.

use std::collections::VecDeque;

use mimid_agent_store::Change as StoreChange;
use mimid_agent_store::State;
use mimid_agent_store::feed::{MAX_LOGGED_CHANGES, TooOld};
use mimid_agent_store::record::{
    Ban, Client, Invite, Message, Person, ReadPosition, Room, SystemChat,
};
use mimid_frontend::cbor::Value;
use mimid_frontend::{Change, Changed, Record, RecordImage, RecordType, SignalKind};
use serde::de::DeserializeOwned;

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
    #[error("not this build's {what}: {source}")]
    Type {
        /// Which record.
        what: &'static str,
        /// serde's reason.
        #[source]
        source: serde_json::Error,
    },
}

/// `image` as the store's record type `T`, named `what`.
pub(crate) fn typed<T: DeserializeOwned>(
    image: &RecordImage,
    what: &'static str,
) -> Result<T, ImageError> {
    let json = json_of(image.value()).ok_or(ImageError::NotJson)?;
    serde_json::from_value(json).map_err(|source| ImageError::Type { what, source })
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
    };
    if !there {
        put(state, record);
    }
}

/// The records of a `Load`, as a [`State`] for `user`: the store's
/// state with only what the agent sends a front end (decision
/// mimid-1wgh.261). A record whose image is not this build's is left out
/// and counted.
pub(crate) fn load(user: &str, records: &[Record]) -> (State, usize) {
    let mut state = State::new(user);
    let mut unreadable = 0;
    for record in records {
        match typed_record(record.record_type, &record.record) {
            Some(Ok(typed)) => put(&mut state, typed),
            Some(Err(error)) => {
                unreadable += 1;
                tracing::debug!(
                    error = &error as &dyn std::error::Error,
                    "a loaded record is not this build's"
                );
            }
            None => {}
        }
    }
    state.reindex();
    (state, unreadable)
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
        _ => false,
    }
}

/// Applies `changed` to `state`. The record it carries is the record as
/// it is now; none means it is gone. Returns whether the indexes need
/// rebuilding, which removals do ([`State::reindex`]).
pub(crate) fn apply(state: &mut State, changed: &Changed) -> bool {
    let change = &changed.change;
    if let Some(record_type) = record_type_of(change) {
        let key = match change {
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
            | Change::ReadPositionMoved(k) => k.clone(),
            _ => return false,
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
        assert!(matches!(
            typed::<ReadPosition>(&image, "ReadPosition"),
            Err(ImageError::Type { .. })
        ));
    }
}
