//! The real-time call verbs (INVENTED, NOT FROM SPEC; bead
//! mimid-1wgh.138.13): `start-call`, `call-signal`, `rekey` and
//! `media-secret`, over the call rooms [`crate::Store::start_call`] hosts and the
//! call operations the JMAP VTC back end and the front-end socket already
//! drive.
//!
//! A call is its own parent-dependent room (room-policy-04 §5), named by
//! the URI `start-call` answers with: a call room has no IRC channel and
//! no JMAP Chat, so a later command names the call by that URI. The
//! commands take and answer only here, in the service: starting, moving
//! an epoch and keying are not messages in the parent chat.
//!
//! `media-secret` is the one command the system Chat cannot take: its
//! answer would carry the call's media secret, and a system Chat answer
//! is a stored notice every client of the account reads (decision
//! mimid-1wgh.221). IRC's service NOTICEs and the front-end socket's
//! answer go only to the caller, so it runs there
//! ([`Caller::secrets_shown_once`]).
//!
//! # Limitations
//!
//! - English only.
//! - The answer's media secret is standard base64, as
//!   `VTCCall/exportMediaSecret` uses, but nothing here derives the media
//!   keys: that is the media layer's job.
//! - `call-signal` sends what it is given; a caller must keep the SDP
//!   within the command length, and the agent enforces
//!   [`mimid_agent_core::call_signal::MAX_SDP_LEN`].

use base64::Engine as _;

use mimid_agent_core::{SignalKind, with_causes};

use super::leave::{Named, active_room};
use super::{Caller, catalogue::label};
use crate::action::CallOptions;

/// The answer to `media-secret` where the answer would be stored
/// (decision mimid-1wgh.221).
pub const NO_STORED_MEDIA_SECRET: &str = "media-secret is not taken here: its answer would carry \
     the call's media secret, and an answer is a stored notice read by every client of your account. Run it from IRC's \
     service (`/msg *mimid media-secret <call room URI>`), where the answer goes only to the connection";

/// How `uri` is named in an answer: as the front end shows it, else by
/// URI and name.
fn shown<C: Caller + Send>(caller: &mut C, uri: &str) -> String {
    match caller.room_handle(uri) {
        Some(handle) => handle,
        None => label(caller, uri),
    }
}

/// Saves the store, saying so if it fails.
async fn save<C: Caller + Send>(caller: &mut C) {
    if let Err(error) = caller.store().save().await {
        caller.say(&format!("  saving failed: {}", with_causes(&error)));
    }
}

/// `start-call <room> [<user>[,<user>...]]`: starts a call in `room`,
/// inviting the named users, or everyone in it when none are named
/// ([`crate::Store::start_call`]).
pub(super) async fn start_call<C: Caller + Send>(caller: &mut C, room: &str, among: Option<&str>) {
    let Some((parent, parent_uri)) = active_room(caller, room, Named::RoomOrOtherUser) else {
        return;
    };
    let among = match among {
        None => None,
        Some(names) => {
            let mut users = Vec::new();
            for part in names.split(',') {
                let part = part.trim();
                if part.is_empty() {
                    caller.say(&format!(
                        "{names:?} names nobody; give users as <user>[,<user>...]"
                    ));
                    return;
                }
                for name in part.split_whitespace() {
                    let Some(user) = caller.user(name) else {
                        return;
                    };
                    users.push(user);
                }
            }
            Some(users)
        }
    };
    let parent_name = shown(caller, &parent_uri);
    let store = caller.store();
    let key = store.new_key();
    match store
        .start_call_with(key, &parent, &CallOptions { among })
        .await
    {
        Ok(call) => {
            caller.say(&format!("{parent_name}: started call {}", call.uri));
            save(caller).await;
        }
        Err(error) => caller.say(&format!(
            "{parent_name}: call not started: {}",
            with_causes(&error)
        )),
    }
}

/// `call-signal <call> <offer|answer|candidate> <sdp>`: sends one SDP
/// signal in the call's room ([`crate::Store::send_call_signal`]).
pub(super) async fn call_signal<C: Caller + Send>(
    caller: &mut C,
    room: &str,
    kind: SignalKind,
    sdp: &str,
) {
    let Some((key, uri)) = active_room(caller, room, Named::RoomOrOtherUser) else {
        return;
    };
    let room = shown(caller, &uri);
    let store = caller.store();
    match store.send_call_signal(&key, kind, sdp).await {
        Ok(()) => {
            caller.say(&format!("{room}: sent {} call signal", kind.as_str()));
            save(caller).await;
        }
        Err(error) => caller.say(&format!(
            "{room}: call signal not sent: {}",
            with_causes(&error)
        )),
    }
}

/// `rekey <call>`: moves the call's room to a new epoch with an empty
/// Commit, so every member derives a fresh media secret
/// ([`crate::Store::rekey`]).
pub(super) async fn rekey<C: Caller + Send>(caller: &mut C, room: &str) {
    let Some((key, uri)) = active_room(caller, room, Named::RoomOrOtherUser) else {
        return;
    };
    let room = shown(caller, &uri);
    let store = caller.store();
    match store.rekey(&key).await {
        Ok(()) => caller.say(&format!(
            "{room}: rekeyed to a new epoch; every member derives a fresh media secret"
        )),
        Err(error) => caller.say(&format!("{room}: not rekeyed: {}", with_causes(&error))),
    }
}

/// `media-secret <call>`: shows the call room's media secret for the
/// current epoch ([`crate::Store::media_secret`]), where the answer is kept
/// nowhere. The secret is standard base64, as
/// `VTCCall/exportMediaSecret` uses.
pub(super) async fn media_secret<C: Caller + Send>(caller: &mut C, room: &str) {
    if !caller.secrets_shown_once() {
        caller.say(NO_STORED_MEDIA_SECRET);
        return;
    }
    let Some((key, uri)) = active_room(caller, room, Named::RoomOrOtherUser) else {
        return;
    };
    let room = shown(caller, &uri);
    let store = caller.store();
    match store.media_secret(&key).await {
        Ok(secret) => {
            let encoded = base64::engine::general_purpose::STANDARD.encode(secret.expose_secret());
            caller.say(&format!(
                "{room}: media secret for epoch {}: {encoded}",
                secret.epoch()
            ));
            caller.say(
                "  input keying material, not a media key; your IRC client may log this line, so \
                 use the service query window (/msg *mimid)",
            );
        }
        Err(error) => caller.say(&format!("{room}: no media secret: {}", with_causes(&error))),
    }
}
