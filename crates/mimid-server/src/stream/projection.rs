//! The account's view of the follower log (bead mimid-1wgh.11.3; plan of
//! mimid-1wgh.12 §3 "Projection"), as the live stream gives it: the
//! Messages a subscription delivers and the positions between them, and
//! the account's Chats.
//!
//! - **Chat**: one per room the account's user was ever a member of
//!   (`follower_chat`), with a ULID minted at the first join, its room,
//!   whether the account is a member of the room now (findings log F4)
//!   and the account's own `privateMetadata` (`super::ops::chat_set`;
//!   decision mimid-1wgh.63).
//! - **Message**: one per visible follower event (decision
//!   mimid-1wgh.7.7), with a stored ULID id (decision mimid-1wgh.12.31)
//!   and the FanoutMessage as received.
//!
//! State strings (plan of mimid-1wgh.12 §3 "State strings"; s is the
//! highest visible seq, m the highest membership id, both decimal):
//!
//! - Message, a subscription's position: `s.m.g`, g the number of events
//!   ever deleted from the rooms the account was in (expired, or deleted
//!   out of band; decisions mimid-1wgh.82, mimid-1wgh.83). The changes
//!   since one are the Messages visible above s, plus every visible
//!   Message of a membership above m; from a position with another g they
//!   cannot be calculated, since the deleted Messages cannot be listed,
//!   unless the caller passes over deletions
//!   (`Projection::message_changes_since`).
//! - Chat: `m.d.p.u`, where m, as for Messages, moves when a Chat is
//!   created or bound (each is a new membership), d is 16 hex digits of
//!   SHA-256 over the names and descriptions of the account's hosted-room
//!   Chats, so it changes whenever one does, p the latest
//!   `privateMetadata` write of the account's Chats (decision
//!   mimid-1wgh.63), and u the latest leaving of one of the account's
//!   rooms, so that unbinding moves it (findings log F15). It has neither
//!   s nor g: a stored message, or its deletion, changes no field of a
//!   Chat (docs/design/binary-live-stream.md §7, §8.1; beads
//!   mimid-1wgh.177.1.27, mimid-1wgh.177.1.39). A deletion reaches the
//!   client through the message position, whose g it moves. Only compared
//!   for change, by `ListChats` and the `Changed` notice.
//!
//! Messages are never updated. They are destroyed only by deletion from
//! the log (the retention sweep, or an operator).
//!
//! # Limitations
//!
//! - The Chat state reads the name of each of the user's rooms this hub
//!   hosts from the hub, taking each room's lock in turn
//!   ([`Hub::room_texts`]), so it waits behind a write to any of them.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use super::auth::Account;
use crate::hub::{Hub, RoomTexts};
use crate::store::{ChatRow, MessageRow, OnDeletions, ProjectionCursor, Store, StoreError};

/// An internal failure of the projection. Its text carries no user data.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProjectionError {
    /// The store failed.
    #[error("store error")]
    Store(#[from] StoreError),
    /// A stored `privateMetadata` is not a JSON object: a bug.
    #[error("stored privateMetadata does not parse")]
    Serde(#[from] serde_json::Error),
}

/// What [`Projection::message_changes_since`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MessageChangesView {
    /// The Messages created, in log order.
    pub(crate) created: Vec<String>,
    /// The state after them.
    pub(crate) new_state: String,
    /// Whether more changes follow `new_state`.
    pub(crate) has_more: bool,
}

/// One Chat as [`Projection::chat_entries`] gives it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ChatEntryView {
    /// The Chat's id.
    pub(crate) chat_id: String,
    /// Its room.
    pub(crate) room_id: String,
    /// Whether it is bound (findings log F4).
    pub(crate) bound: bool,
    /// Its `privateMetadata`.
    pub(crate) private: Map<String, Value>,
}

/// The read projection over the store and the hub.
#[derive(Debug)]
pub(crate) struct Projection {
    store: Store,
    hub: Arc<Hub>,
}

/// One Chat as projected, with what its state needs.
struct ChatView {
    row: ChatRow,
    /// The Chat's `privateMetadata` (decision mimid-1wgh.63).
    private: Map<String, Value>,
}

/// The highest privateMetadata write of `chats`: the fourth part of the
/// Chat state (decision mimid-1wgh.63 item 4).
fn metadata_seq(chats: &[ChatView]) -> u64 {
    chats
        .iter()
        .map(|chat| chat.row.metadata_modseq)
        .max()
        .unwrap_or(0)
}

/// The latest leaving of `chats`' rooms: the fifth part of the Chat
/// state (findings log F15).
fn left_seq(chats: &[ChatView]) -> u64 {
    chats
        .iter()
        .map(|chat| chat.row.last_left)
        .max()
        .unwrap_or(0)
}

impl Projection {
    pub(crate) fn new(store: Store, hub: Arc<Hub>) -> Self {
        Self { store, hub }
    }

    /// The account's Chats and its Chat state.
    async fn chats(&self, account: &Account) -> Result<(String, Vec<ChatView>), ProjectionError> {
        let (cursor, rows) = self.store.projection_chats(account.user().as_str()).await?;
        let own = self.hub.domain().as_str();
        // ponytail: every Chat state reads the names of the user's hosted
        // rooms from the hub, each under its room's lock, so it waits for
        // the busiest of them. Upgrade path: keep the current room_name in
        // the store when a Commit is accepted and read it here instead.
        let texts = self
            .hub
            .room_texts(
                rows.iter()
                    .filter(|row| row.hub_domain == own && row.bound)
                    .map(|row| row.room_id.as_str()),
            )
            .await;
        let mut digest = Sha256::new();
        let views: Vec<ChatView> = rows
            .into_iter()
            .map(|row| -> Result<ChatView, ProjectionError> {
                if row.hub_domain == own {
                    // Decision mimid-1wgh.11.9: "" while the user has no
                    // current membership, so the digest moves on leaving
                    // and rejoining, and not on a rename the user cannot
                    // see.
                    let room = if row.bound {
                        texts.get(&row.room_id).cloned().unwrap_or_default()
                    } else {
                        RoomTexts::default()
                    };
                    // Rows come by chat id; NUL ends every string.
                    digest.update(row.chat_id.as_bytes());
                    digest.update([0]);
                    digest.update(room.name.as_bytes());
                    digest.update([0]);
                    for (tag, text) in &room.descriptions {
                        digest.update(tag.as_bytes());
                        digest.update([0]);
                        digest.update(text.as_bytes());
                        digest.update([0]);
                    }
                }
                let private = match row.private_metadata.as_deref() {
                    None => Map::new(),
                    Some(stored) => serde_json::from_str(stored)?,
                };
                Ok(ChatView { row, private })
            })
            .collect::<Result<_, _>>()?;
        let state = chat_state(
            cursor,
            &hex(&digest.finalize()[..8]),
            metadata_seq(&views),
            left_seq(&views),
        );
        Ok((state, views))
    }

    /// The account's current Chat state.
    ///
    /// # Errors
    ///
    /// [`ProjectionError`] if the store fails.
    pub(crate) async fn chat_state(&self, account: &Account) -> Result<String, ProjectionError> {
        Ok(self.chats(account).await?.0)
    }

    /// The Messages created since the state `since`, in log order, and
    /// the new state; `None` when the changes cannot be calculated (a
    /// state that does not parse, one ahead of the account's, or one
    /// from before a deletion that `on_deletions` refuses:
    /// [`Store::projection_message_changes`]).
    ///
    /// # Errors
    ///
    /// [`ProjectionError::Store`] if the store fails.
    pub(crate) async fn message_changes_since(
        &self,
        account: &Account,
        since: &str,
        max_changes: Option<u64>,
        on_deletions: OnDeletions,
    ) -> Result<Option<MessageChangesView>, ProjectionError> {
        let Some(since) = parse_message_state(since) else {
            return Ok(None);
        };
        Ok(self
            .store
            .projection_message_changes(account.user().as_str(), since, max_changes, on_deletions)
            .await?
            .map(|changes| MessageChangesView {
                created: changes.created,
                new_state: message_state(changes.new_cursor),
                has_more: changes.has_more,
            }))
    }

    /// The Messages with an id among `ids`: the state and the Messages in
    /// log order.
    ///
    /// # Errors
    ///
    /// [`ProjectionError::Store`] if the store fails.
    pub(crate) async fn messages(
        &self,
        account: &Account,
        ids: &[String],
    ) -> Result<(String, Vec<MessageRow>), ProjectionError> {
        let (cursor, rows) = self
            .store
            .projection_messages(account.user().as_str(), ids)
            .await?;
        Ok((message_state(cursor), rows))
    }

    /// Every visible Message, except in a Chat named in `after` those up
    /// to the id given for it: the state and the Messages in log order
    /// ([`Store::projection_messages_after`]).
    ///
    /// # Errors
    ///
    /// [`ProjectionError::Store`] if the store fails.
    pub(crate) async fn messages_after(
        &self,
        account: &Account,
        after: &BTreeMap<String, String>,
    ) -> Result<(String, Vec<MessageRow>), ProjectionError> {
        let (cursor, rows) = self
            .store
            .projection_messages_after(account.user().as_str(), after)
            .await?;
        Ok((message_state(cursor), rows))
    }

    /// The account's Chats, as `ListChats` gives them: the Chat state
    /// and, per Chat, its id, room, whether it is bound and its
    /// `privateMetadata`.
    ///
    /// # Errors
    ///
    /// [`ProjectionError`] if the store fails.
    pub(crate) async fn chat_entries(
        &self,
        account: &Account,
    ) -> Result<(String, Vec<ChatEntryView>), ProjectionError> {
        let (state, chats) = self.chats(account).await?;
        Ok((
            state,
            chats
                .into_iter()
                .map(|chat| ChatEntryView {
                    chat_id: chat.row.chat_id,
                    room_id: chat.row.room_id,
                    bound: chat.row.bound,
                    private: chat.private,
                })
                .collect(),
        ))
    }
}

/// The Chat state `m.d.p.u` (module docs; decision mimid-1wgh.63
/// item 4; findings log F15). The cursor's seq and deletion count are
/// left out: neither a stored message nor its deletion moves a Chat
/// (beads mimid-1wgh.177.1.27, mimid-1wgh.177.1.39).
fn chat_state(cursor: ProjectionCursor, digest: &str, metadata: u64, left: u64) -> String {
    format!("{}.{digest}.{metadata}.{left}", cursor.member)
}

fn message_state(cursor: ProjectionCursor) -> String {
    format!("{}.{}.{}", cursor.seq, cursor.member, cursor.gone)
}

fn parse_message_state(state: &str) -> Option<ProjectionCursor> {
    let mut parts = state.split('.');
    let cursor = ProjectionCursor {
        seq: parse_counter(parts.next()?)?,
        member: parse_counter(parts.next()?)?,
        gone: parse_counter(parts.next()?)?,
    };
    parts.next().is_none().then_some(cursor)
}

/// A state-string counter: decimal digits only, at most `i64::MAX`.
fn parse_counter(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse::<u64>()
        .ok()
        .filter(|value| i64::try_from(*value).is_ok())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_counters_are_strict() {
        assert_eq!(parse_counter("0"), Some(0));
        assert_eq!(
            parse_counter("9223372036854775807"),
            Some(9_223_372_036_854_775_807)
        );
        for bad in [
            "",
            "-1",
            "+1",
            " 1",
            "1 ",
            "0x1",
            "9223372036854775808",
            "1.0",
            "\u{0661}",
        ] {
            assert_eq!(parse_counter(bad), None, "{bad:?}");
        }
        assert_eq!(
            parse_message_state("3.1.0"),
            Some(ProjectionCursor {
                seq: 3,
                member: 1,
                gone: 0
            })
        );
        for bad in ["3", "3.", ".1", "3.1", "3.1.0.0", "3.1.", "a.b.c"] {
            assert_eq!(parse_message_state(bad), None, "{bad:?}");
        }
    }
}
