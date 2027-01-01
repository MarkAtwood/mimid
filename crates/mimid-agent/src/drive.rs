//! `mimid-agent <config> do ...`: driving one local person directly
//! (bead mimid-1wgh.176). INVENTED, NOT FROM SPEC.
//!
//! | Command | Does |
//! |---|---|
//! | `do rooms` | the rooms this person is in |
//! | `do messages <room> [n]` | the last `n` messages of one |
//! | `do create <name> [user...]` | hosts a room, inviting those users |
//! | `do dm <user>` | the one-to-one room with that user, making it if needed |
//! | `do send <room> <text...>` | talks |
//! | `do invite <room> <user...>` | invites |
//! | `do kick <room> <user...>` | removes their clients; they stay participants (protocol-07 §7.5), so cannot be invited again |
//! | `do remove <room> <user...>` | removes them from the participant list and their clients (room-policy-04 §8.1.2 `canRemoveParticipant`), so they can be invited again |
//! | `do ban <room> <user>` | bans |
//! | `do leave <room>` | leaves |
//! | `do invites` | the invites waiting for this person |
//! | `do accept <n>` / `do decline <n>` | answers one |
//! | `do attach <room> <file> [text...]` | sends a file, read by the command, with text beside it |
//! | `do fetch <room> <seq> <to>` | writes a message's attachment out, the command writing the file |
//! | `do subject <room> <text...>` | sets the subject |
//! | `do edit <room> <seq> <text...>` | edits one of this person's messages |
//! | `do retract <room> <seq>` | retracts one |
//! | `do react <room> <seq> <reaction>` | reacts to one |
//! | `do unreact <room> <seq> <reaction>` | takes the reaction back |
//! | `do changes [--since <n>]` | what has happened since a change number |
//! | `do consent request <user>` | asks the user for consent to fetch their KeyPackages, which inviting them needs (protocol-07 §5.7 requestConsent) |
//! | `do consent cancel <user>` | withdraws that request |
//! | `do consent allow <user>` / `do consent deny <user>` | answers each of the user's outstanding requests at its own scope, or any room when there is none (Consent/set `grant` or `revoke`) |
//! | `do consents` | the consent records the provider holds for this person |
//! | `do peers` | what each sender's domain was seen doing, with its franking mode and pin (docs/design/peer-posture.md §5.5) |
//! | `do peers forget <domain> [<kind>]` | clears that domain's rows of `kind`, or all of them, a pin included |
//! | `do devices` | the account's devices, and which one this is |
//! | `do forget-device <id>` | destroys another device of this account and removes its leaves from the rooms this device shares with it |
//!
//! A message is named by its room and its sequence number, which is
//! what `do messages` shows: a store key is a ULID nobody wants to
//! retype.
//!
//! Every command is one method the store already has, so this is a
//! vocabulary and not behaviour. It is a POST on the endpoint the agent
//! already serves (decision mimid-1wgh.172.6), so it needs no listener
//! and no authorization of its own, and it reaches a *running* daemon:
//! these are MLS operations and the daemon holds the keys.
//!
//! The endpoint's check lets in any credential of the user, an app
//! password on a phone included, over the TLS listener too, so a
//! command may do only what that user may: nothing here names a path on
//! the daemon's machine (bead mimid-hehk.94). `attach` carries the
//! file's octets, read by `mimid-agent <config> do`, and `fetch`
//! answers with the attachment's octets, which the command writes out.
//! The files are the operator's, opened with the operator's rights where
//! the command runs; the daemon opens none.
//!
//! A room may be named by its URI, its store key or its name, because a
//! driver knows the name it just used. A user is always a URI, which is
//! what MIMI names. `do changes` is how to listen: the change feed
//! numbers every change and serves what came after a number, so polling
//! it is resumable without any streaming.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use mimid_agent_core::with_causes;
use mimid_agent_store::action::MemberChanges;
use mimid_agent_store::blobs::MAX_ATTACHMENT_LEN;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::http::Endpoint;

/// The path this is served at.
pub const DRIVE_PATH: &str = "/mimid/do";

/// How many messages `do messages` gives without being asked.
const MESSAGES: usize = 20;

/// The largest request body this path takes: an `attach` of the largest
/// attachment ([`MAX_ATTACHMENT_LEN`]) in base64, and a mebibyte for the
/// rest of the command, its text included. Other routes keep
/// [`crate::http::MAX_SIZE_REQUEST`].
pub(crate) const MAX_REQUEST: usize = MAX_ATTACHMENT_LEN.div_ceil(3) * 4 + 1024 * 1024;

/// One driving command.
///
/// A field a command does not have is refused, so a request in the form
/// before bead mimid-hehk.94, which named files on the daemon's machine,
/// fails rather than being half done.
#[derive(Debug, Deserialize)]
#[serde(tag = "do", rename_all = "lowercase", deny_unknown_fields)]
pub(crate) enum Command {
    /// The rooms this person is in.
    Rooms,
    /// The last `count` messages of one room.
    Messages {
        /// The room, by URI, key or name.
        room: String,
        /// How many, newest last.
        #[serde(default)]
        count: Option<usize>,
    },
    /// Hosts a room.
    Create {
        /// Its name.
        name: String,
        /// Users to invite.
        #[serde(default)]
        users: Vec<String>,
    },
    /// The one-to-one room with a user.
    Dm {
        /// The other user's URI.
        user: String,
        /// Text to send in it once it is there, since saying something
        /// is why one opens a DM.
        #[serde(default)]
        then: Option<String>,
    },
    /// Sends a message.
    Send {
        /// The room, by URI, key or name.
        room: String,
        /// The text.
        text: String,
    },
    /// Invites users to a room.
    Invite {
        /// The room.
        room: String,
        /// The users.
        users: Vec<String>,
    },
    /// Removes users' clients from a room; they stay participants.
    Kick {
        /// The room.
        room: String,
        /// The users.
        users: Vec<String>,
    },
    /// Removes users from a room's participant list, and their clients.
    Remove {
        /// The room.
        room: String,
        /// The users.
        users: Vec<String>,
    },
    /// Bans a user from a room.
    Ban {
        /// The room.
        room: String,
        /// The user.
        user: String,
    },
    /// Leaves a room.
    Leave {
        /// The room.
        room: String,
    },
    /// The invites waiting.
    Invites,
    /// Accepts one by its number.
    Accept {
        /// The invite's number.
        number: u64,
    },
    /// Declines one by its number.
    Decline {
        /// The invite's number.
        number: u64,
    },
    /// Sends a file, with text beside it.
    Attach {
        /// The room, by URI, key or name.
        room: String,
        /// The file's name, which also gives its media type.
        name: String,
        /// The file's octets, in base64 (RFC 4648 §4, padded).
        content: String,
        /// Text to send with it.
        #[serde(default)]
        text: Option<String>,
    },
    /// A message's attachment: its name and octets.
    Fetch {
        /// The room it is in.
        room: String,
        /// The message's sequence number.
        seq: u64,
    },
    /// Sets a room's subject.
    Subject {
        /// The room, by URI, key or name.
        room: String,
        /// The subject.
        text: String,
    },
    /// Edits one of this person's own messages.
    Edit {
        /// The room it is in.
        room: String,
        /// Its sequence number in that room, as `messages` gives it.
        seq: u64,
        /// The new text.
        text: String,
    },
    /// Retracts one of this person's own messages.
    Retract {
        /// The room it is in.
        room: String,
        /// Its sequence number.
        seq: u64,
    },
    /// Reacts to a message.
    React {
        /// The room it is in.
        room: String,
        /// Its sequence number.
        seq: u64,
        /// The reaction, as the text MIMI carries.
        reaction: String,
    },
    /// Takes a reaction back.
    Unreact {
        /// The room it is in.
        room: String,
        /// Its sequence number.
        seq: u64,
        /// The reaction.
        reaction: String,
    },
    /// What has happened since a change number.
    Changes {
        /// The last number already seen.
        #[serde(default)]
        since: Option<u64>,
    },
    /// Asks, withdraws, grants or refuses consent to fetch KeyPackages.
    Consent {
        /// Which of the four.
        verb: ConsentVerb,
        /// The other user's URI.
        user: String,
    },
    /// The consent records the provider holds for this person.
    Consents,
    /// The account's devices as the server lists them, this one marked.
    Devices,
    /// Destroys another device of this account and removes its leaves.
    #[serde(rename = "forget-device")]
    ForgetDevice {
        /// The Client record's id, as `devices` lists it.
        id: String,
    },
    /// What each sender's domain was seen doing (decision
    /// mimid-1wgh.371).
    Peers,
    /// Clears a domain's rows, a pin included.
    #[serde(rename = "forget-peer")]
    ForgetPeer {
        /// The domain.
        peer: String,
        /// One kind, or every one.
        #[serde(default)]
        kind: Option<String>,
    },
}

/// What `do consent` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum ConsentVerb {
    /// `Store::request_consent`.
    Request,
    /// `Store::cancel_consent`.
    Cancel,
    /// `Store::allow`.
    Allow,
    /// `Store::deny`.
    Deny,
}

/// `POST /mimid/do` (see the module documentation).
pub(crate) async fn post_do(
    State(endpoint): State<Arc<Endpoint>>,
    body: Json<Command>,
) -> Response {
    let Json(command) = body;
    match run(&endpoint, command).await {
        Ok(value) => Json(value).into_response(),
        Err(message) => (
            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({"error": message})),
        )
            .into_response(),
    }
}

/// `command` against `endpoint`'s store, as the JSON to answer with.
async fn run(endpoint: &Endpoint, command: Command) -> Result<Value, String> {
    let store = &endpoint.store;
    match command {
        Command::Rooms => {
            let state = store.state();
            Ok(json!(
                state
                    .rooms()
                    .iter()
                    .map(|(key, room)| json!({
                        "key": key,
                        "uri": room.uri,
                        "name": room.name,
                        "status": room.status,
                        "members": room
                            .participants
                            .iter()
                            .map(|p| p.user.clone())
                            .collect::<Vec<String>>(),
                    }))
                    .collect::<Vec<Value>>()
            ))
        }
        Command::Messages { room, count } => {
            let key = find_room(endpoint, &room)?;
            let state = store.state();
            let mut messages: Vec<&mimid_agent_store::record::Message> = state
                .messages()
                .values()
                .filter(|message| message.room == key)
                .collect();
            messages.sort_by_key(|message| message.seq);
            let wanted = count.unwrap_or(MESSAGES);
            let from = messages.len().saturating_sub(wanted);
            Ok(json!(
                messages[from..]
                    .iter()
                    .map(|message| json!({
                        "seq": message.seq,
                        "from": sender(&message.sender),
                        "text": message.body,
                        "at": message.accepted_at,
                        "deleted": message.deleted.is_some(),
                        "attachments": message
                            .attachments
                            .iter()
                            .map(|file| json!({
                                "name": file.file_name,
                                "type": file.media_type,
                                "bytes": file.size,
                                "blob": file.blob_id,
                            }))
                            .collect::<Vec<Value>>(),
                        "reactions": message
                            .reactions
                            .iter()
                            .map(|reaction| json!({
                                "by": reaction.sender,
                                "is": reaction.reaction,
                            }))
                            .collect::<Vec<Value>>(),
                    }))
                    .collect::<Vec<Value>>()
            ))
        }
        Command::Create { name, users } => {
            let room = store
                .create_room(store.new_key(), &name, &users)
                .await
                .map_err(|error| with_causes(&error))?;
            Ok(json!({"key": room.key, "uri": room.uri, "name": room.name}))
        }
        Command::Dm { user, then } => {
            let (room, made) = store
                .open_direct(store.new_key(), &user)
                .await
                .map_err(|error| with_causes(&error))?;
            let sent = match then {
                Some(text) => Some(
                    store
                        .send(store.new_key(), &room.key, &text, &[])
                        .await
                        .map_err(|error| with_causes(&error))?
                        .seq,
                ),
                None => None,
            };
            Ok(json!({"key": room.key, "uri": room.uri, "made": made, "sent": sent}))
        }
        Command::Send { room, text } => {
            let key = find_room(endpoint, &room)?;
            let message = store
                .send(store.new_key(), &key, &text, &[])
                .await
                .map_err(|error| with_causes(&error))?;
            Ok(json!({"key": message.key, "seq": message.seq}))
        }
        Command::Invite { room, users } => {
            let key = find_room(endpoint, &room)?;
            let mut changes = MemberChanges::new();
            changes.invite = users;
            store
                .change_members(&key, &changes)
                .await
                .map_err(|error| with_causes(&error))?;
            Ok(json!({"invited": true}))
        }
        Command::Kick { room, users } => {
            let key = find_room(endpoint, &room)?;
            store
                .kick(&key, &users)
                .await
                .map_err(|error| with_causes(&error))?;
            Ok(json!({"kicked": true}))
        }
        Command::Remove { room, users } => {
            let key = find_room(endpoint, &room)?;
            let mut changes = MemberChanges::new();
            changes.remove = users;
            store
                .change_members(&key, &changes)
                .await
                .map_err(|error| with_causes(&error))?;
            Ok(json!({"removed": true}))
        }
        Command::Ban { room, user } => {
            let key = find_room(endpoint, &room)?;
            store
                .ban(store.new_key(), &key, &user, None, None)
                .await
                .map_err(|error| with_causes(&error))?;
            Ok(json!({"banned": true}))
        }
        Command::Leave { room } => {
            let key = find_room(endpoint, &room)?;
            store
                .leave(&key)
                .await
                .map_err(|error| with_causes(&error))?;
            Ok(json!({"left": true}))
        }
        Command::Invites => {
            let state = store.state();
            Ok(json!(
                state
                    .invites
                    .iter()
                    .map(|invite| json!({
                        "number": invite.number,
                        "from": invite.inviter,
                        "room": invite.room,
                        "name": invite.room_name,
                    }))
                    .collect::<Vec<Value>>()
            ))
        }
        Command::Accept { number } => {
            let key = store
                .accept_invite(number)
                .await
                .map_err(|error| with_causes(&error))?;
            Ok(json!({"key": key}))
        }
        Command::Decline { number } => {
            store
                .decline_invite(number)
                .await
                .map_err(|error| with_causes(&error))?;
            Ok(json!({"declined": true}))
        }
        Command::Attach {
            room,
            name,
            content,
            text,
        } => {
            let key = find_room(endpoint, &room)?;
            let content = STANDARD
                .decode(content)
                .map_err(|error| format!("the content is not base64: {error}"))?;
            // The blob store is the agent's own: a file goes in it
            // first, as the user's upload, and the message names the
            // blob. `put` refuses content over MAX_ATTACHMENT_LEN.
            let info = store
                .put_blob(&content)
                .map_err(|error| with_causes(&error))?;
            let file = mimid_agent_store::action::OutgoingFile::new(
                info.id.clone(),
                media_type(&name),
                mimid_agent_store::content::safe_filename(&name),
            );
            let message = store
                .send_with(
                    store.new_key(),
                    &key,
                    text.as_deref().unwrap_or_default(),
                    std::slice::from_ref(&file),
                    mimid_agent_store::record::MessageExpiry::default(),
                )
                .await
                .map_err(|error| with_causes(&error))?;
            Ok(json!({
                "seq": message.seq,
                "blob": info.id,
                "name": file.file_name,
                "type": file.media_type,
                "bytes": content.len(),
            }))
        }
        Command::Fetch { room, seq } => {
            let message_key = find_message(endpoint, &room, seq)?;
            let (blob_id, name) = {
                let state = store.state();
                let message = state
                    .messages()
                    .get(&message_key)
                    .ok_or_else(|| format!("no message {seq} any more"))?;
                let attachment = message
                    .attachments
                    .first()
                    .ok_or_else(|| format!("message {seq} carries no attachment"))?;
                (attachment.blob_id.clone(), attachment.file_name.clone())
            };
            let blobs = store
                .blobs()
                .ok_or_else(|| "this agent has no blob store".to_owned())?;
            // None where the agent has not fetched it yet: an
            // attachment arrives as a reference and the content follows.
            let content = blobs
                .get(&blob_id)
                .map_err(|error| with_causes(&error))?
                .ok_or_else(|| format!("{blob_id} is not here yet"))?;
            Ok(json!({
                "name": name,
                "bytes": content.len(),
                "content": STANDARD.encode(&content),
            }))
        }
        Command::Subject { room, text } => {
            let key = find_room(endpoint, &room)?;
            store
                .set_subject(&key, &text)
                .await
                .map_err(|error| with_causes(&error))?;
            Ok(json!({"subject": text}))
        }
        Command::Edit { room, seq, text } => {
            let message = find_message(endpoint, &room, seq)?;
            let (edited, _) = store
                .edit(&message, &text, mimid_agent_store::content::BodyType::Plain)
                .await
                .map_err(|error| with_causes(&error))?;
            Ok(json!({"seq": edited.seq, "text": edited.body}))
        }
        Command::Retract { room, seq } => {
            let message = find_message(endpoint, &room, seq)?;
            let (gone, _) = store
                .retract(&message)
                .await
                .map_err(|error| with_causes(&error))?;
            Ok(json!({"seq": gone.seq, "retracted": true}))
        }
        Command::React {
            room,
            seq,
            reaction,
        } => {
            let message = find_message(endpoint, &room, seq)?;
            // No version: a driver reacts to the message as it stands,
            // which is what a client does unless it is showing an edit.
            let key = store.new_key();
            store
                .react(key.clone(), &message, None, &reaction)
                .await
                .map_err(|error| with_causes(&error))?;
            Ok(json!({"reacted": reaction, "key": key}))
        }
        Command::Unreact {
            room,
            seq,
            reaction,
        } => {
            let message = find_message(endpoint, &room, seq)?;
            // `Store::unreact` takes the reaction's key and not its
            // text, so this finds the one this person sent with that
            // text. A driver says "take back my thumbs up", which is
            // the text; the key is the one `react` minted.
            let key = {
                let state = store.state();
                let record = state
                    .messages()
                    .get(&message)
                    .ok_or_else(|| format!("no message {seq} any more"))?;
                record
                    .reactions
                    .iter()
                    .find(|r| r.reaction == reaction && r.sender == state.user)
                    .map(|r| r.key.clone())
                    .ok_or_else(|| format!("this person did not react {reaction}"))?
            };
            store
                .unreact(&message, &key)
                .await
                .map_err(|error| with_causes(&error))?;
            Ok(json!({"unreacted": reaction}))
        }
        Command::Changes { since } => {
            // The feed numbers every change and serves what came after a
            // number, so a driver polls this and keeps the last `at`.
            // `tooOld` means the log has moved past what was asked for
            // and the driver should read the records again.
            match store.changes_since(since.unwrap_or_default()) {
                Ok(changes) => Ok(json!({
                    "at": changes.last().map_or_else(|| store.last_seq(), |(seq, _)| *seq),
                    "changes": changes
                        .iter()
                        .map(|(seq, change)| json!({
                            "at": seq,
                            "change": format!("{change:?}"),
                        }))
                        .collect::<Vec<Value>>(),
                })),
                Err(_) => Ok(json!({
                    "at": store.last_seq(),
                    "tooOld": true,
                    "changes": Vec::<Value>::new(),
                })),
            }
        }
        Command::Consent { verb, user } => {
            let done = match verb {
                ConsentVerb::Request => store.request_consent(&user).await,
                ConsentVerb::Cancel => store.cancel_consent(&user).await,
                ConsentVerb::Allow => store.allow(&user).await,
                ConsentVerb::Deny => store.deny(&user).await,
            };
            done.map_err(|error| with_causes(&error))?;
            Ok(json!({"consent": verb_name(verb), "user": user}))
        }
        Command::Consents => {
            let records = store
                .consents_now()
                .await
                .map_err(|error| with_causes(&error))?;
            Ok(json!(
                records
                    .iter()
                    .map(|record| json!({
                        "requester": record.requester,
                        "target": record.target,
                        "room": record.room,
                        "decision": record.decision,
                        "requested": record.requested,
                    }))
                    .collect::<Vec<Value>>()
            ))
        }
        Command::Devices => {
            let devices = store.devices().await.map_err(|error| with_causes(&error))?;
            Ok(json!(
                devices
                    .iter()
                    .map(|device| json!({
                        "id": device.id,
                        "signatureKey": hex::encode(&device.signature_key),
                        "thisDevice": device.this_device,
                    }))
                    .collect::<Vec<Value>>()
            ))
        }
        Command::ForgetDevice { id } => {
            let forgotten = store
                .forget_device(&id)
                .await
                .map_err(|error| with_causes(&error))?;
            Ok(json!({
                "id": id,
                "removedFrom": forgotten.removed_from,
                "failed": forgotten
                    .failed
                    .iter()
                    .map(|(room, reason)| json!({"room": room, "reason": reason}))
                    .collect::<Vec<Value>>(),
            }))
        }
        Command::Peers => {
            let views = store.peers().await.map_err(|error| with_causes(&error))?;
            Ok(json!(
                views
                    .iter()
                    .map(|view| json!({
                        "peer": view.peer,
                        "franking": view.mode.as_str(),
                        "pinned": view.pinned,
                        "observations": view
                            .rows
                            .iter()
                            .map(|row| json!({
                                "kind": row.kind,
                                "class": row.class,
                                "firstSeen": row.first_seen_ms,
                                "lastSeen": row.last_seen_ms,
                                "count": row.count,
                            }))
                            .collect::<Vec<Value>>(),
                    }))
                    .collect::<Vec<Value>>()
            ))
        }
        Command::ForgetPeer { peer, kind } => {
            let removed = store
                .forget_peer(&peer, kind.as_deref())
                .await
                .map_err(|error| with_causes(&error))?;
            Ok(json!({"peer": peer, "removed": removed}))
        }
    }
}

/// The word a driver typed for `verb`, to answer with.
fn verb_name(verb: ConsentVerb) -> &'static str {
    match verb {
        ConsentVerb::Request => "request",
        ConsentVerb::Cancel => "cancel",
        ConsentVerb::Allow => "allow",
        ConsentVerb::Deny => "deny",
    }
}

/// A room's key, from a URI, a key or a name.
fn find_room(endpoint: &Endpoint, named: &str) -> Result<String, String> {
    let state = endpoint.store.state();
    if state.rooms().contains_key(named) {
        return Ok(named.to_owned());
    }
    let found = state
        .rooms()
        .iter()
        .find(|(_, room)| room.uri == named || room.name.as_deref() == Some(named));
    match found {
        Some((key, _)) => Ok(key.clone()),
        None => Err(format!("no room called {named}")),
    }
}

/// A media type guessed from a file's name, so that a driver does not
/// have to say one.
///
/// A short list and `application/octet-stream` for everything else: the
/// receiving side shows what the sender said, and a driver sending a
/// file at an interop table is sending one of these.
fn media_type(name: &str) -> &'static str {
    let lower = name.to_lowercase();
    let after = lower.rsplit_once('.').map(|(_, ext)| ext).unwrap_or("");
    match after {
        "txt" | "log" => "text/plain",
        "md" => "text/markdown",
        "json" => "application/json",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "pdf" => "application/pdf",
        _ => "application/octet-stream",
    }
}

/// A message's key, from its room and its sequence number.
///
/// By sequence number because that is what `do messages` shows and what
/// a driver can read back; a store key is a ULID nobody wants to retype.
fn find_message(endpoint: &Endpoint, room: &str, seq: u64) -> Result<String, String> {
    let key = find_room(endpoint, room)?;
    let state = endpoint.store.state();
    state
        .messages()
        .iter()
        .find(|(_, message)| message.room == key && message.seq == seq)
        .map(|(message_key, _)| message_key.clone())
        .ok_or_else(|| format!("no message {seq} in {room}"))
}

/// Who a message is from: the user's URI, or the agent for a notice.
fn sender(sender: &mimid_agent_store::record::Sender) -> String {
    match sender {
        mimid_agent_store::record::Sender::User(user) => user.clone(),
        mimid_agent_store::record::Sender::Agent => "(agent)".to_owned(),
        // The enum is non-exhaustive, so a new arm is a name this
        // driver has not heard of rather than a compile error.
        other => format!("{other:?}"),
    }
}

/// `do <words>` as the JSON body the endpoint takes, or `None` if the
/// words are not a command.
///
/// `attach` and `fetch` come out with the operator's paths as `file` and
/// `to`, which the endpoint refuses: [`crate::dump::drive`] reads the
/// one and writes the other where the command runs, and sends only the
/// octets (bead mimid-hehk.94).
///
/// The words are what an operator types, so they are forgiving: a room
/// by URI, key or name; the text of `send` is everything after the
/// room, unquoted.
pub fn body(words: &[String]) -> Option<Value> {
    let w: Vec<&str> = words.iter().map(String::as_str).collect();
    Some(match w.as_slice() {
        ["rooms"] => json!({"do": "rooms"}),
        ["messages", room] => json!({"do": "messages", "room": room}),
        ["messages", room, count] => {
            json!({"do": "messages", "room": room, "count": count.parse::<usize>().ok()?})
        }
        ["create", name, users @ ..] => {
            json!({"do": "create", "name": name, "users": users})
        }
        ["dm", user] => json!({"do": "dm", "user": user}),
        ["dm", user, text @ ..] if !text.is_empty() => {
            // A DM with text is two steps for the caller otherwise, and
            // saying something is why one opens a DM.
            json!({"do": "dm", "user": user, "then": text.join(" ")})
        }
        ["send", room, text @ ..] if !text.is_empty() => {
            json!({"do": "send", "room": room, "text": text.join(" ")})
        }
        ["invite", room, users @ ..] if !users.is_empty() => {
            json!({"do": "invite", "room": room, "users": users})
        }
        ["kick", room, users @ ..] if !users.is_empty() => {
            json!({"do": "kick", "room": room, "users": users})
        }
        ["remove", room, users @ ..] if !users.is_empty() => {
            json!({"do": "remove", "room": room, "users": users})
        }
        ["ban", room, user] => json!({"do": "ban", "room": room, "user": user}),
        ["leave", room] => json!({"do": "leave", "room": room}),
        ["invites"] => json!({"do": "invites"}),
        ["accept", number] => json!({"do": "accept", "number": number.parse::<u64>().ok()?}),
        ["decline", number] => json!({"do": "decline", "number": number.parse::<u64>().ok()?}),
        ["attach", room, file] => json!({"do": "attach", "room": room, "file": file}),
        ["attach", room, file, text @ ..] if !text.is_empty() => json!({
            "do": "attach",
            "room": room,
            "file": file,
            "text": text.join(" "),
        }),
        ["fetch", room, seq, to] => json!({
            "do": "fetch",
            "room": room,
            "seq": seq.parse::<u64>().ok()?,
            "to": to,
        }),
        ["subject", room, text @ ..] if !text.is_empty() => {
            json!({"do": "subject", "room": room, "text": text.join(" ")})
        }
        ["edit", room, seq, text @ ..] if !text.is_empty() => json!({
            "do": "edit",
            "room": room,
            "seq": seq.parse::<u64>().ok()?,
            "text": text.join(" "),
        }),
        ["retract", room, seq] => {
            json!({"do": "retract", "room": room, "seq": seq.parse::<u64>().ok()?})
        }
        ["react", room, seq, reaction] => json!({
            "do": "react",
            "room": room,
            "seq": seq.parse::<u64>().ok()?,
            "reaction": reaction,
        }),
        ["unreact", room, seq, reaction] => json!({
            "do": "unreact",
            "room": room,
            "seq": seq.parse::<u64>().ok()?,
            "reaction": reaction,
        }),
        ["changes"] => json!({"do": "changes"}),
        ["changes", "--since", since] => {
            json!({"do": "changes", "since": since.parse::<u64>().ok()?})
        }
        // The positional form predates `--since` and stays for a driver
        // that has already learned it.
        ["changes", since] => json!({"do": "changes", "since": since.parse::<u64>().ok()?}),
        [
            "consent",
            verb @ ("request" | "cancel" | "allow" | "deny"),
            user,
        ] => {
            json!({"do": "consent", "verb": verb, "user": user})
        }
        ["consents"] => json!({"do": "consents"}),
        ["devices"] => json!({"do": "devices"}),
        ["forget-device", id] => json!({"do": "forget-device", "id": id}),
        ["peers"] => json!({"do": "peers"}),
        ["peers", "forget", peer] => json!({"do": "forget-peer", "peer": peer}),
        ["peers", "forget", peer, kind] => {
            json!({"do": "forget-peer", "peer": peer, "kind": kind})
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    fn command(line: &str) -> Command {
        let value = body(&words(line)).unwrap_or_else(|| panic!("{line:?} is not a command"));
        serde_json::from_value(value).unwrap_or_else(|e| panic!("{line:?}: {e}"))
    }

    /// `do changes [--since <n>]` (bead mimid-1wgh.176): the flag and the
    /// positional form both answer, and nothing else is a number.
    #[test]
    fn changes_takes_its_place_as_an_option() {
        assert!(matches!(
            command("changes"),
            Command::Changes { since: None }
        ));
        for line in ["changes --since 7", "changes 7"] {
            match command(line) {
                Command::Changes { since: Some(7) } => {}
                other => panic!("{line:?}: {other:?}"),
            }
        }
        for line in [
            "changes --since",
            "changes --since x",
            "changes --since 1 2",
            "changes -1",
        ] {
            assert_eq!(body(&words(line)), None, "{line:?}");
        }
    }

    #[test]
    fn consent_verbs_reach_their_command() {
        let erin = "mimi://mimi.havenmessenger.com/u/erin";
        for (word, verb) in [
            ("request", ConsentVerb::Request),
            ("cancel", ConsentVerb::Cancel),
            ("allow", ConsentVerb::Allow),
            ("deny", ConsentVerb::Deny),
        ] {
            match command(&format!("consent {word} {erin}")) {
                Command::Consent { verb: got, user } => {
                    assert_eq!(got, verb);
                    assert_eq!(user, erin);
                    assert_eq!(verb_name(got), word);
                }
                other => panic!("consent {word}: {other:?}"),
            }
        }
        assert!(matches!(command("consents"), Command::Consents));
    }

    /// `do peers` and `do peers forget <domain> [<kind>]` (decision
    /// mimid-1wgh.371); other shapes are not commands.
    #[test]
    fn peers_reach_their_command() {
        assert!(matches!(command("peers"), Command::Peers));
        match command("peers forget b.example") {
            Command::ForgetPeer { peer, kind } => {
                assert_eq!(peer, "b.example");
                assert_eq!(kind, None);
            }
            other => panic!("{other:?}"),
        }
        match command("peers forget b.example franks") {
            Command::ForgetPeer { peer, kind } => {
                assert_eq!(peer, "b.example");
                assert_eq!(kind.as_deref(), Some("franks"));
            }
            other => panic!("{other:?}"),
        }
        for line in ["peers forget", "peers b.example", "peers forget a b c"] {
            assert_eq!(body(&words(line)), None, "{line:?}");
        }
    }

    /// `do remove <room> <user...>` and not `do kick` (bead mimid-8ln4);
    /// a user is needed.
    #[test]
    fn remove_reaches_its_command() {
        match command("remove table mimi://a.example/u/x mimi://a.example/u/y") {
            Command::Remove { room, users } => {
                assert_eq!(room, "table");
                assert_eq!(users, ["mimi://a.example/u/x", "mimi://a.example/u/y"]);
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            command("kick table mimi://a.example/u/x"),
            Command::Kick { .. }
        ));
        for line in ["remove", "remove table"] {
            assert_eq!(body(&words(line)), None, "{line:?}");
        }
    }

    #[test]
    fn consent_refuses_other_shapes() {
        for line in [
            "consent",
            "consent request",
            "consent grant mimi://a.example/u/x",
            "consent request mimi://a.example/u/x mimi://a.example/u/y",
            "consents now",
        ] {
            assert_eq!(body(&words(line)), None, "{line:?}");
        }
        let unknown = json!({"do": "consent", "verb": "grant", "user": "u"});
        assert!(serde_json::from_value::<Command>(unknown).is_err());
    }

    /// `do devices` and `do forget-device <id>` (bead mimid-3e9z): one
    /// Client id, and no extra word on either.
    #[test]
    fn devices_reach_their_commands() {
        assert!(matches!(command("devices"), Command::Devices));
        match command("forget-device 0011aabb") {
            Command::ForgetDevice { id } => assert_eq!(id, "0011aabb"),
            other => panic!("{other:?}"),
        }
        for line in [
            "devices now",
            "forget-device",
            "forget-device 0011aabb extra",
        ] {
            assert_eq!(body(&words(line)), None, "{line:?}");
        }
    }
}
