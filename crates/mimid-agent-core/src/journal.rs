//! The delivery journal (bead mimid-s4b1): the events [`crate::Agent`]
//! found and its caller has not acknowledged, kept in the `journal` table
//! of the agent's database (`mimid.sqlite`, [`crate::DATABASE_FILE`]).
//!
//! Receiving consumes MLS secrets (RFC 9420 §9.2): a message decrypted once
//! cannot be decrypted again. So an event is written to the journal, with
//! the server position it came from, before [`crate::Agent::receive`]
//! returns it, and leaves the journal only at
//! [`crate::Agent::acknowledge`] or [`crate::Agent::acknowledge_in`], after
//! the caller has stored it. A crash in between delivers it again at the
//! next start.
//!
//! OpenMLS writes the consumed secrets through the same connection as the
//! journal, and [`crate::Agent::receive`] handles each server Message in
//! one transaction (bead mimid-1vul.10): the secrets it consumes, the
//! group state, its events in the journal and that it was handled commit
//! together, or none of them does and the Message is handled again. A
//! caller that keeps its records in the same database removes the
//! events it stored in the transaction that stores them
//! ([`crate::Agent::acknowledge_in`]), so storing and acknowledging
//! commit together too.
//!
//! # Limitations
//!
//! - A Message whose proposals this agent commits as a leave
//!   (`Agent::receive`) is handled in two transactions, since the Commit
//!   goes to the server between them: the first ends with how far into
//!   the Message it got, and the leave Commit's own writes commit as it
//!   is merged. A crash after the merge and before the second
//!   transaction loses the leave's `MembersChanged` event (the
//!   membership the agent reports afterwards still shows it).
//! - A caller that acknowledges with [`crate::Agent::acknowledge`] after
//!   storing elsewhere sees an event again after a crash between the two,
//!   so it must tolerate one it has already stored.

use mimi_content::{MessageId, MimiContent};
use mimi_mls::tls_codec::{Deserialize as _, Serialize as _};
use mimi_protocol::{Frank, ServerFrankingContext};

use serde::{Deserialize, Serialize};

use crate::agent::{Event, ReceivedMessage};
use crate::binding::SenderBinding;
use crate::frank::VerifiedFrank;
use crate::users::tenant::Db;

/// One journaled [`Event`]. Binary fields are hex: a received message's
/// content is its `application_data` as received (mimi-content CBOR), its
/// frank and the frank's context their TLS encodings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub(crate) enum Journaled {
    InviteArrived {
        number: u64,
    },
    Message {
        room: String,
        sender: String,
        message_id: String,
        accepted_at: u64,
        content: String,
        text: Option<String>,
        frank: Option<(String, String)>,
        /// A message this device sent ([`Event::Sent`]); absent for a
        /// received one.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        own: bool,
        /// [`ReceivedMessage::sender_key`], hex. Absent for a sent message
        /// and in entries written before bead mimid-7n7n.10.3, which read
        /// as an unknown key.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        sender_key: String,
        /// [`ReceivedMessage::sender_binding`]. Absent for a sent message
        /// and in entries written before bead mimid-7n7n.10.3, which read
        /// as an unknown binding.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sender_binding: Option<SenderBinding>,
        /// [`ReceivedMessage::withheld`]: the size of a text that was
        /// past the receive limit, whose octets were not journaled
        /// (bead mimid-hehk.308). Absent for a message that keeps its
        /// text, and in entries written before this field existed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        withheld: Option<u64>,
    },
    /// [`Event::Unsent`]; the message ID in hex.
    Unsent {
        room: String,
        message_id: String,
    },
    MembersChanged {
        room: String,
        epoch: u64,
        participants: Vec<String>,
        /// Absent in entries written before bead mimid-cqof, which read
        /// as an unknown committer.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        committer: Option<String>,
    },
    RoomMetadataChanged {
        room: String,
        committer: Option<String>,
        accepted_at: u64,
    },
    /// [`Event::RoomAccessChanged`] (decision mimid-1wgh.328).
    RoomAccessChanged {
        room: String,
        discoverable: bool,
        open_join: bool,
        by: Option<String>,
        accepted_at: u64,
    },
    Proposal {
        room: String,
        sender: Option<String>,
    },
    Left {
        room: String,
    },
    /// [`Event::JoinOpenAccepted`] (bead mimid-7n7n.41.20).
    JoinOpenAccepted {
        room: String,
    },
    IdentityChanged {
        room: String,
        user: String,
        pinned: String,
        presented: Option<String>,
    },
    CertificateUnverified {
        room: String,
        user: String,
        certificate: String,
        expired: bool,
        problem: String,
    },
    RemovedWithoutAppDataUpdate {
        room: String,
        user: String,
        epoch: u64,
    },
    MessagesLost {
        room: String,
        from: Option<u64>,
        to: u64,
    },
    Problem {
        room: Option<String>,
        description: String,
    },
}

impl Journaled {
    /// The journal form of `event`. A message whose content or frank does
    /// not encode becomes a [`Journaled::Problem`]; neither happens for
    /// values that were decoded.
    pub fn of(event: Event) -> Self {
        match event {
            Event::InviteArrived { number } => Self::InviteArrived { number },
            Event::Message(message) => {
                let room = message.room.clone();
                message_of(*message, false).unwrap_or_else(|why| Self::Problem {
                    room: Some(room),
                    description: format!("a received message could not be journaled: {why}"),
                })
            }
            Event::Sent(message) => {
                let room = message.room.clone();
                message_of(*message, true).unwrap_or_else(|why| Self::Problem {
                    room: Some(room),
                    description: format!("a sent message could not be journaled: {why}"),
                })
            }
            Event::Unsent { room, message_id } => Self::Unsent {
                room,
                message_id: hex::encode(message_id.0),
            },
            Event::MembersChanged {
                room,
                epoch,
                participants,
                committer,
            } => Self::MembersChanged {
                room,
                epoch,
                participants,
                committer,
            },
            Event::RoomMetadataChanged {
                room,
                committer,
                accepted_at,
            } => Self::RoomMetadataChanged {
                room,
                committer,
                accepted_at,
            },
            Event::RoomAccessChanged {
                room,
                discoverable,
                open_join,
                by,
                accepted_at,
            } => Self::RoomAccessChanged {
                room,
                discoverable,
                open_join,
                by,
                accepted_at,
            },
            Event::Proposal { room, sender } => Self::Proposal { room, sender },
            Event::Left { room } => Self::Left { room },
            Event::JoinOpenAccepted { room } => Self::JoinOpenAccepted { room },
            Event::IdentityChanged {
                room,
                user,
                pinned,
                presented,
            } => Self::IdentityChanged {
                room,
                user,
                pinned,
                presented,
            },
            Event::CertificateUnverified {
                room,
                user,
                certificate,
                expired,
                problem,
            } => Self::CertificateUnverified {
                room,
                user,
                certificate,
                expired,
                problem,
            },
            Event::RemovedWithoutAppDataUpdate { room, user, epoch } => {
                Self::RemovedWithoutAppDataUpdate { room, user, epoch }
            }
            Event::MessagesLost { room, from, to } => Self::MessagesLost { room, from, to },
            Event::Problem { room, description } => Self::Problem { room, description },
        }
    }

    /// The event back. An entry that no longer decodes (a hand-edited
    /// database) is an [`Event::Problem`].
    pub fn event(&self) -> Event {
        match self.clone() {
            Self::InviteArrived { number } => Event::InviteArrived { number },
            Self::Message { room, own, .. } => match self.message() {
                Ok(message) if own => Event::Sent(Box::new(message)),
                Ok(message) => Event::Message(Box::new(message)),
                Err(why) => Event::Problem {
                    room: Some(room),
                    description: format!("a journaled message does not decode: {why}"),
                },
            },
            Self::Unsent { room, message_id } => {
                let id = unhex(&message_id, "the message ID").and_then(|id| {
                    <[u8; 32]>::try_from(id)
                        .map_err(|_| "the message ID is not 32 octets".to_owned())
                });
                match id {
                    Ok(id) => Event::Unsent {
                        room,
                        message_id: MessageId(id),
                    },
                    Err(why) => Event::Problem {
                        room: Some(room),
                        description: format!("a journaled unsent message does not decode: {why}"),
                    },
                }
            }
            Self::MembersChanged {
                room,
                epoch,
                participants,
                committer,
            } => Event::MembersChanged {
                room,
                epoch,
                participants,
                committer,
            },
            Self::RoomMetadataChanged {
                room,
                committer,
                accepted_at,
            } => Event::RoomMetadataChanged {
                room,
                committer,
                accepted_at,
            },
            Self::RoomAccessChanged {
                room,
                discoverable,
                open_join,
                by,
                accepted_at,
            } => Event::RoomAccessChanged {
                room,
                discoverable,
                open_join,
                by,
                accepted_at,
            },
            Self::Proposal { room, sender } => Event::Proposal { room, sender },
            Self::Left { room } => Event::Left { room },
            Self::JoinOpenAccepted { room } => Event::JoinOpenAccepted { room },
            Self::IdentityChanged {
                room,
                user,
                pinned,
                presented,
            } => Event::IdentityChanged {
                room,
                user,
                pinned,
                presented,
            },
            Self::CertificateUnverified {
                room,
                user,
                certificate,
                expired,
                problem,
            } => Event::CertificateUnverified {
                room,
                user,
                certificate,
                expired,
                problem,
            },
            Self::RemovedWithoutAppDataUpdate { room, user, epoch } => {
                Event::RemovedWithoutAppDataUpdate { room, user, epoch }
            }
            Self::MessagesLost { room, from, to } => Event::MessagesLost { room, from, to },
            Self::Problem { room, description } => Event::Problem { room, description },
        }
    }

    fn message(&self) -> Result<ReceivedMessage, String> {
        let Self::Message {
            room,
            sender,
            message_id,
            accepted_at,
            content,
            text,
            frank,
            sender_key,
            sender_binding,
            withheld,
            ..
        } = self
        else {
            return Err("not a message".to_owned());
        };
        let id: [u8; 32] = unhex(message_id, "the message ID")?
            .try_into()
            .map_err(|_| "the message ID is not 32 octets".to_owned())?;
        let application_data = unhex(content, "the content")?;
        let content =
            MimiContent::decode(&application_data).map_err(|e| format!("the content: {e}"))?;
        let frank = match frank {
            None => None,
            Some((frank, context)) => Some(VerifiedFrank {
                frank: Frank::tls_deserialize_exact(&unhex(frank, "the frank")?[..])
                    .map_err(|e| format!("the frank: {e}"))?,
                context: ServerFrankingContext::tls_deserialize_exact(
                    &unhex(context, "the frank context")?[..],
                )
                .map_err(|e| format!("the frank context: {e}"))?,
            }),
        };
        Ok(ReceivedMessage {
            room: room.clone(),
            sender: sender.clone(),
            message_id: MessageId(id),
            accepted_at: *accepted_at,
            content,
            // A withheld text's entry carries only the content with its
            // text part emptied, not the bytes as received (bead
            // mimid-hehk.308); there is nothing to report exactly.
            application_data: if withheld.is_some() {
                Vec::new()
            } else {
                application_data
            },
            text: text.clone(),
            withheld: *withheld,
            frank,
            sender_key: unhex(sender_key, "the sender key")?,
            sender_binding: sender_binding.clone(),
        })
    }
}

fn message_of(message: ReceivedMessage, own: bool) -> Result<Journaled, String> {
    let frank = match &message.frank {
        None => None,
        Some(verified) => Some((
            hex::encode(
                verified
                    .frank
                    .tls_serialize_detached()
                    .map_err(|e| format!("the frank: {e}"))?,
            ),
            hex::encode(
                verified
                    .context
                    .tls_serialize_detached()
                    .map_err(|e| format!("the frank context: {e}"))?,
            ),
        )),
    };
    Ok(Journaled::Message {
        room: message.room,
        sender: message.sender,
        message_id: hex::encode(message.message_id.0),
        accepted_at: message.accepted_at,
        // A withheld text is not in application_data; the content with
        // its text part emptied is what a replay needs (bead
        // mimid-hehk.308). Otherwise the bytes as received, exactly.
        content: if message.withheld.is_some() {
            hex::encode(
                message
                    .content
                    .encode()
                    .map_err(|e| format!("the content: {e}"))?,
            )
        } else {
            hex::encode(&message.application_data)
        },
        text: message.text,
        withheld: message.withheld,
        frank,
        own,
        sender_key: hex::encode(&message.sender_key),
        sender_binding: message.sender_binding,
    })
}

fn unhex(text: &str, what: &str) -> Result<Vec<u8>, String> {
    hex::decode(text).map_err(|_| format!("{what} is not hex"))
}

/// What [`crate::Agent::receive`] delivered, for
/// [`crate::Agent::acknowledge`] or [`crate::Agent::acknowledge_in`]: the
/// journal entries up to sequence number `through` (0: none).
#[derive(Debug, PartialEq, Eq)]
#[must_use = "events stay in the journal and come again until acknowledged"]
pub struct Receipt {
    pub(crate) through: i64,
}

/// Appends `entries` to `user`'s journal, in order.
pub(crate) fn append(db: Db<'_>, entries: &[Journaled]) -> rusqlite::Result<()> {
    let (connection, user) = (db.connection(), db.user());
    if entries.is_empty() {
        return Ok(());
    }
    let mut insert =
        connection.prepare_cached("INSERT INTO journal (user_id, entry) VALUES (?1, ?2)")?;
    for entry in entries {
        let text = serde_json::to_string(entry)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(e.into()))?;
        insert.execute(rusqlite::params![user, text])?;
    }
    Ok(())
}

/// Every event in `user`'s journal, oldest first, and the receipt for
/// them. An entry that no longer parses (a hand-edited database) is an
/// [`Event::Problem`].
pub(crate) fn read(db: Db<'_>) -> rusqlite::Result<(Vec<Event>, Receipt)> {
    let (connection, user) = (db.connection(), db.user());
    let mut select =
        connection.prepare("SELECT seq, entry FROM journal WHERE user_id = ?1 ORDER BY seq")?;
    let rows = select.query_map([user], |row| {
        Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut events = Vec::new();
    let mut through = 0;
    for row in rows {
        let (seq, entry) = row?;
        through = seq;
        events.push(match serde_json::from_str::<Journaled>(&entry) {
            Ok(journaled) => journaled.event(),
            Err(e) => Event::Problem {
                room: None,
                description: format!("journal entry {seq} does not parse: {e}"),
            },
        });
    }
    Ok((events, Receipt { through }))
}

/// Removes the entries of `user`'s journal that `receipt` names.
pub(crate) fn remove(db: Db<'_>, receipt: &Receipt) -> rusqlite::Result<()> {
    let (connection, user) = (db.connection(), db.user());
    if receipt.through > 0 {
        connection.execute(
            "DELETE FROM journal WHERE user_id = ?1 AND seq <= ?2",
            rusqlite::params![user, receipt.through],
        )?;
    }
    Ok(())
}

/// Whether `user`'s journal holds a message of `room` (a received or
/// sent one, or one reported unsent): the activity that keeps a room
/// still being created from being expired (bead mimid-hehk.269). An
/// entry that does not parse is not a message.
pub(crate) fn has_message(db: Db<'_>, room: &str) -> rusqlite::Result<bool> {
    let (connection, user) = (db.connection(), db.user());
    let mut select =
        connection.prepare("SELECT entry FROM journal WHERE user_id = ?1 ORDER BY seq")?;
    let entries = select.query_map([user], |row| row.get::<_, String>(0))?;
    for entry in entries {
        let entry = entry?;
        let is_message = match serde_json::from_str::<Journaled>(&entry) {
            Ok(Journaled::Message { room: held, .. } | Journaled::Unsent { room: held, .. }) => {
                held == room
            }
            _ => false,
        };
        if is_message {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [`has_message`] sees a message (sent, received or unsent) of the
    /// room, and nothing else, in a journal (bead mimid-hehk.269).
    #[test]
    fn has_message_sees_only_messages_of_the_room() {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        connection.execute_batch(crate::users::SCHEMA).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE journal (seq INTEGER PRIMARY KEY AUTOINCREMENT,
                     user_id INTEGER NOT NULL REFERENCES users(id),
                     entry TEXT NOT NULL);",
            )
            .unwrap();
        let user = crate::users::add(&connection, "mimi://a.example/u/one", "t").unwrap();
        let room = "mimi://a.example/r/one";
        assert!(!has_message(user.on(&connection), room).unwrap());
        append(
            user.on(&connection),
            &[Journaled::Problem {
                room: Some(room.to_owned()),
                description: "not a message".to_owned(),
            }],
        )
        .unwrap();
        assert!(!has_message(user.on(&connection), room).unwrap());
        append(
            user.on(&connection),
            &[Journaled::Unsent {
                room: room.to_owned(),
                message_id: hex::encode([0; 32]),
            }],
        )
        .unwrap();
        assert!(has_message(user.on(&connection), room).unwrap());
        assert!(!has_message(user.on(&connection), "mimi://a.example/r/two").unwrap());
    }

    /// A `membersChanged` entry as the `journal` table holds it, decoded to the
    /// expected event and encoded back to the same bytes: one written
    /// before bead mimid-cqof, without `committer`, reads as an unknown
    /// committer; one with it keeps it. The entries are written by hand,
    /// in the journal's documented form (serde's internal `kind` tag,
    /// camelCase fields).
    #[test]
    fn members_changed_entries_round_trip_with_and_without_a_committer() {
        let cases = [
            (
                r#"{"kind":"membersChanged","room":"mimi://a.example/r/one","epoch":7,"participants":["mimi://a.example/u/alice","mimi://a.example/u/bob"]}"#,
                None,
            ),
            (
                r#"{"kind":"membersChanged","room":"mimi://a.example/r/one","epoch":7,"participants":["mimi://a.example/u/alice","mimi://a.example/u/bob"],"committer":"mimi://a.example/u/bob"}"#,
                Some("mimi://a.example/u/bob".to_owned()),
            ),
        ];
        for (entry, committer) in cases {
            let journaled: Journaled = serde_json::from_str(entry).unwrap();
            let event = journaled.event();
            assert_eq!(
                event,
                Event::MembersChanged {
                    room: "mimi://a.example/r/one".to_owned(),
                    epoch: 7,
                    participants: vec![
                        "mimi://a.example/u/alice".to_owned(),
                        "mimi://a.example/u/bob".to_owned(),
                    ],
                    committer,
                },
                "{entry}"
            );
            assert_eq!(serde_json::to_string(&Journaled::of(event)).unwrap(), entry);
        }
    }

    /// mimi-content-10's delete example, a message's content as received.
    const DELETE: &[u8] = include_bytes!("../../mimi-content/tests/fixtures/wg-10/delete.cbor");

    /// A received message's entry as one written before bead
    /// mimid-7n7n.10.3 holds it, without `senderKey` and `senderBinding`,
    /// in the journal's documented form: it still decodes, to an unknown
    /// sender key and binding, and encodes back to the same bytes.
    #[test]
    fn a_message_entry_from_before_sender_bindings_replays() {
        let id = "11".repeat(32);
        let content = hex::encode(DELETE);
        let entry = format!(
            r#"{{"kind":"message","room":"mimi://a.example/r/one","sender":"mimi://a.example/u/alice","messageId":"{id}","acceptedAt":1700000000000,"content":"{content}","text":null,"frank":null}}"#
        );
        let journaled: Journaled = serde_json::from_str(&entry).unwrap();
        let Event::Message(message) = journaled.event() else {
            panic!("{entry} is not a message");
        };
        assert_eq!(message.sender, "mimi://a.example/u/alice");
        assert_eq!(message.application_data, DELETE);
        assert!(message.sender_key.is_empty());
        assert_eq!(message.sender_binding, None);
        assert_eq!(
            serde_json::to_string(&Journaled::of(Event::Message(message))).unwrap(),
            entry
        );
    }

    /// A received message's entry with its sender's key and binding,
    /// written by hand: both come back, and it encodes to the same bytes.
    #[test]
    fn a_message_entry_keeps_its_sender_key_and_binding() {
        let id = "11".repeat(32);
        let content = hex::encode(DELETE);
        let entry = format!(
            r#"{{"kind":"message","room":"mimi://a.example/r/one","sender":"mimi://a.example/u/alice","messageId":"{id}","acceptedAt":1700000000000,"content":"{content}","text":null,"frank":null,"senderKey":"00ff","senderBinding":{{"kind":"didWebvhChanged","scid":"QmB","pinned":"QmA"}}}}"#
        );
        let journaled: Journaled = serde_json::from_str(&entry).unwrap();
        let Event::Message(message) = journaled.event() else {
            panic!("{entry} is not a message");
        };
        assert_eq!(message.sender_key, [0x00, 0xff]);
        assert_eq!(
            message.sender_binding,
            Some(SenderBinding::DidWebvhChanged {
                scid: Some("QmB".to_owned()),
                pinned: "QmA".to_owned(),
            })
        );
        assert_eq!(
            serde_json::to_string(&Journaled::of(Event::Message(message))).unwrap(),
            entry
        );
    }

    /// A `certificateUnverified` entry (module `crate::x509`), written by
    /// hand in the journal's form, decodes to the event and encodes back to
    /// the same bytes.
    #[test]
    fn certificate_unverified_entries_round_trip() {
        let entry = r#"{"kind":"certificateUnverified","room":"mimi://a.example/r/one","user":"mimi://a.example/u/carol","certificate":"00ff","expired":true,"problem":"certificate 0 of the path has expired"}"#;
        let journaled: Journaled = serde_json::from_str(entry).unwrap();
        let event = journaled.event();
        assert_eq!(
            event,
            Event::CertificateUnverified {
                room: "mimi://a.example/r/one".to_owned(),
                user: "mimi://a.example/u/carol".to_owned(),
                certificate: "00ff".to_owned(),
                expired: true,
                problem: "certificate 0 of the path has expired".to_owned(),
            }
        );
        assert_eq!(serde_json::to_string(&Journaled::of(event)).unwrap(), entry);
    }

    /// A `roomAccessChanged` entry (decision mimid-1wgh.328), written by
    /// hand in the journal's form, with and without its committer.
    #[test]
    fn room_access_changed_entries_round_trip() {
        let entry = concat!(
            r#"{"kind":"roomAccessChanged","room":"mimi://a.example/r/one","#,
            r#""discoverable":true,"openJoin":false,"by":"mimi://a.example/u/alice","#,
            r#""acceptedAt":1700000000000}"#
        );
        let event = serde_json::from_str::<Journaled>(entry).unwrap().event();
        assert_eq!(
            event,
            Event::RoomAccessChanged {
                room: "mimi://a.example/r/one".to_owned(),
                discoverable: true,
                open_join: false,
                by: Some("mimi://a.example/u/alice".to_owned()),
                accepted_at: 1_700_000_000_000,
            }
        );
        assert_eq!(serde_json::to_string(&Journaled::of(event)).unwrap(), entry);

        let unknown = concat!(
            r#"{"kind":"roomAccessChanged","room":"mimi://a.example/r/one","#,
            r#""discoverable":false,"openJoin":true,"by":null,"acceptedAt":5}"#
        );
        let event = serde_json::from_str::<Journaled>(unknown).unwrap().event();
        assert_eq!(
            event,
            Event::RoomAccessChanged {
                room: "mimi://a.example/r/one".to_owned(),
                discoverable: false,
                open_join: true,
                by: None,
                accepted_at: 5,
            }
        );
        assert_eq!(
            serde_json::to_string(&Journaled::of(event)).unwrap(),
            unknown
        );
    }

    /// A `joinOpenAccepted` entry (bead mimid-7n7n.41.20), written by hand
    /// in the journal's form, decodes to the event and encodes back to the
    /// same bytes.
    #[test]
    fn join_open_accepted_entries_round_trip() {
        let entry = r#"{"kind":"joinOpenAccepted","room":"mimi://a.example/r/one"}"#;
        let event = serde_json::from_str::<Journaled>(entry).unwrap().event();
        assert_eq!(
            event,
            Event::JoinOpenAccepted {
                room: "mimi://a.example/r/one".to_owned(),
            }
        );
        assert_eq!(serde_json::to_string(&Journaled::of(event)).unwrap(), entry);
    }

    /// An `unsent` entry (bead mimid-7n7n.19), written by hand in the
    /// journal's form, decodes to the event and encodes back to the same
    /// bytes; one whose message ID is not 32 octets is a Problem.
    #[test]
    fn unsent_entries_round_trip() {
        let entry = concat!(
            r#"{"kind":"unsent","room":"mimi://a.example/r/one","messageId":"#,
            r#""0102030405060708091011121314151617181920212223242526272829303132"}"#
        );
        let journaled: Journaled = serde_json::from_str(entry).unwrap();
        let event = journaled.event();
        let mut octets = [0u8; 32];
        for (i, octet) in octets.iter_mut().enumerate() {
            // 01, 02, ... 09, then 10 to 32 as decimal digits read as hex.
            *octet = u8::try_from((i + 1) / 10 * 16 + (i + 1) % 10).unwrap();
        }
        assert_eq!(
            event,
            Event::Unsent {
                room: "mimi://a.example/r/one".to_owned(),
                message_id: MessageId(octets),
            }
        );
        assert_eq!(serde_json::to_string(&Journaled::of(event)).unwrap(), entry);
        let short: Journaled =
            serde_json::from_str(r#"{"kind":"unsent","room":"r","messageId":"0102"}"#).unwrap();
        assert!(matches!(short.event(), Event::Problem { .. }));
    }
}
