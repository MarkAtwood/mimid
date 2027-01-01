//! [`VtcBackend`] for [`AgentChat`]: the VTC method handlers of
//! crate-jmap's `jmap-vtc-server` served over the agent's store (bead
//! mimid-1wgh.114.2).
//!
//! The handlers own the draft's rules; this owns what is mimid's:
//!
//! - a call is a MIMI room of its own, parent-dependent on the chat it
//!   belongs to, so creating one hosts that room and invites the chat's
//!   people ([`crate::AgentChat`] over `Store::start_call`);
//! - its signalling goes through that room's messages
//!   (`Store::send_call_signal`), which is `VTCCall/signal`;
//! - its media secret comes from that room's MLS group
//!   (`Store::media_secret`), which is `VTCCall/exportMediaSecret`.
//!
//! Everything a VTC server usually does with media, mimid does not do.
//! [`crate::vtc::capability`] advertises room calls and nothing else, so
//! the ring, scheduled, breakout, recording, livestream and lobby paths
//! in the handlers are never reached.
//!
//! # Limitations
//!
//! - The VTC records live in the agent's own object store beside its
//!   Chats and Messages, as a projection does, except a VTCCall, which
//!   is derived from its MIMI room and is never stored. The MIMI room is
//!   the durable thing; a VTCCall is how a client addresses it.
//! - Ending or destroying a call leaves its room, the one change a
//!   derived call can take, so `VTCCall/get` then reports it notFound
//!   rather than `"ended"`: there is no stored ended call to return.
//!   Every other patch is refused whole with `invalidProperties`.
//! - `active_call_count` counts what this account holds, which is what
//!   `maxConcurrentCalls` is about, and mimid advertises no limit.
//! - A call the agent has not joined cannot carry an observed state
//!   (decisions mimid-1wgh.117, mimid-1wgh.118): nothing here invents
//!   one.

use std::sync::Arc;

use jmap_chat_server::ChatStore;
use jmap_server::{
    BackendSetError, GetObject, Id, JmapObject, JmapReads, SetError, SetErrorType, SetObject,
};
use jmap_vtc_server::{CallSignalRequest, EpochMoved, MediaSecret, StatefulObject, VtcBackend};
use jmap_vtc_types::{VtcCall, VtcCapability};
use mimid_agent_core::with_causes;

use jmap_chat_server::memory::MemoryError;
use sha2::{Digest, Sha256};

use crate::backend::AgentChat;

/// The `VTCCall` property naming the call's own MIMI room
/// (draft-atwood-jmap-vtc-00 §Optional Binding Fields `mimiRoomId`).
pub(crate) const MIMI_ROOM_ID: &str = "mimiRoomId";

/// Which VTC types this backend stores.
fn served(type_name: &str) -> bool {
    matches!(type_name, "VTCCall" | "VTCParticipant")
}

fn refuse(kind: SetErrorType, why: impl Into<String>) -> BackendSetError<MemoryError> {
    let mut error = SetError::new(kind);
    error.description = Some(why.into());
    BackendSetError::SetError(Box::new(error))
}

/// The properties of the patch crate-jmap's handler builds to end a call:
/// the requested state and the two server-set fields it fills in.
const END_PATCH_PROPERTIES: &[&str] = &["state", "endedAt", "endReason"];

/// `patch` as the JSON object an RFC 8620 §5.3 patch is, or `invalidPatch`.
fn patch_map<O: SetObject>(
    patch: &O::Patch,
) -> Result<serde_json::Map<String, serde_json::Value>, BackendSetError<MemoryError>> {
    match serde_json::to_value(patch) {
        Ok(serde_json::Value::Object(map)) => Ok(map),
        Ok(_) => Err(refuse(
            SetErrorType::InvalidPatch,
            "a VTCCall patch is not a JSON object",
        )),
        Err(e) => Err(refuse(
            SetErrorType::InvalidPatch,
            format!("a VTCCall patch does not serialize: {e}"),
        )),
    }
}

/// What refuses `patch` as a change to a derived call: `None` when it is
/// the one patch a call here can take, and otherwise the properties to
/// name in the refusal.
///
/// A call is its room ([`Render::new_call`](crate::render::Render::new_call)),
/// so there is no stored object to change. Only `state: "ended"` means
/// anything, and it leaves the room; anything beside it would be
/// silently dropped if it were allowed through.
fn unsupported_call_patch(
    patch: &serde_json::Map<String, serde_json::Value>,
) -> Option<Vec<String>> {
    if patch.get("state").and_then(serde_json::Value::as_str) == Some("ended") {
        let mut extra: Vec<String> = patch
            .keys()
            .filter(|key| !END_PATCH_PROPERTIES.contains(&key.as_str()))
            .cloned()
            .collect();
        extra.sort_unstable();
        return (!extra.is_empty()).then_some(extra);
    }
    let mut properties: Vec<String> = patch.keys().cloned().collect();
    properties.sort_unstable();
    Some(properties)
}

/// `invalidProperties` for a patch a derived call cannot take.
fn unsupported_call_patch_error(properties: Vec<String>) -> BackendSetError<MemoryError> {
    let error = SetError::new(SetErrorType::InvalidProperties)
        .with_properties(properties)
        .with_description(
            "a VTCCall here is derived from its MIMI room, so the only patch \
             it takes is state \"ended\", which leaves that room",
        );
    BackendSetError::SetError(Box::new(error))
}

/// `call` as an `O`, for the state comparison of a conditional update.
fn call_as<O: SetObject>(call: &VtcCall) -> Result<O, MemoryError> {
    serde_json::to_value(call)
        .and_then(serde_json::from_value::<O>)
        .map_err(|e| MemoryError::new(format!("a derived VTCCall: {e}")))
}

impl AgentChat {
    /// The store key of `call`'s own room, or a refusal naming why there
    /// is none: a call this agent is not in the room of.
    ///
    /// The call's id IS the room's store key, because a call is derived
    /// from its room (`Render::new_call`), so this is a lookup and not a
    /// search. `mimiRoomId` is on the object too, for the wire
    /// (draft-atwood-jmap-vtc-00 §Optional Binding Fields), but it is
    /// not what identifies the room here.
    async fn call_room_key(&self, call: &VtcCall) -> Result<String, BackendSetError<MemoryError>> {
        let key = call.id.as_ref().to_owned();
        if self.store().state().rooms().contains_key(&key) {
            return Ok(key);
        }
        Err(refuse(
            SetErrorType::NotFound,
            "this agent is not in the call's room",
        ))
    }

    /// The one change a derived call can take: leave its own MIMI room.
    ///
    /// The call is the room ([`crate::render::Render::new_call`]), so this
    /// is what `state: "ended"` and a destroy both mean. The room record
    /// stays, as it does for every leave, and the derived call disappears
    /// from `/get`. A room that has already gone is `notFound`, as the
    /// object store would answer for an unknown id.
    async fn leave_call(&self, call: &VtcCall) -> Result<(), BackendSetError<MemoryError>> {
        match self.store().leave(call.id.as_ref()).await {
            Ok(_) => {}
            Err(mimid_agent_store::ActionError::NoSuchRoom(_)) => {
                return Err(refuse(SetErrorType::NotFound, "no such call"));
            }
            Err(e) => return Err(refuse(SetErrorType::Forbidden, with_causes(&e))),
        }
        self.store()
            .save()
            .await
            .map_err(|e| refuse(SetErrorType::Forbidden, with_causes(&e)))?;
        Ok(())
    }

    /// The `VTCCall` of the room `room_key`, derived from the room, or
    /// `None` when that room is not a live call of this user's
    /// ([`crate::render::Render::new_call`]).
    pub(crate) fn call_in_room(&self, room_key: &str) -> Option<VtcCall> {
        let state = self.store().state();
        let room = state.rooms().get(room_key)?;
        let render = crate::render::Render {
            state: &state,
            account: &self.account,
            user: &self.user,
        };
        serde_json::from_value(render.new_call(room)?).ok()
    }

    /// The derived calls as a `/get` answers them: those of `ids`, with
    /// the ids that name no live call reported missing, or all of them
    /// when `ids` is `None`.
    ///
    /// The detour through JSON is how a concrete `VtcCall` becomes the
    /// caller's generic `O`; `JmapObject` requires Serialize and
    /// Deserialize, so it cannot fail for an object this built.
    pub(crate) fn derived_calls<O: jmap_server::GetObject + Send + Sync>(
        &self,
        ids: Option<&[Id]>,
    ) -> Result<(Vec<O>, Vec<Id>), MemoryError> {
        let calls = self.calls();
        let (found, missing) = match ids {
            Some(ids) => {
                let mut found = Vec::new();
                let mut missing = Vec::new();
                for id in ids {
                    match calls.iter().find(|call| call.id == *id) {
                        Some(call) => found.push(call.clone()),
                        None => missing.push(id.clone()),
                    }
                }
                (found, missing)
            }
            None => (calls, Vec::new()),
        };
        let as_o = found
            .into_iter()
            .map(|call| {
                serde_json::to_value(call)
                    .and_then(serde_json::from_value::<O>)
                    .map_err(|e| MemoryError::new(format!("a derived VTCCall: {e}")))
            })
            .collect::<Result<Vec<O>, _>>()?;
        Ok((as_o, missing))
    }

    /// A state token over the live calls, so it moves when a call starts
    /// or ends. There is no change log for a derived collection, so this
    /// is what tells a client to re-fetch.
    pub(crate) fn calls_state(&self) -> String {
        let mut ids: Vec<String> = self
            .calls()
            .into_iter()
            .map(|call| call.id.as_ref().to_owned())
            .collect();
        ids.sort_unstable();
        Sha256::digest(ids.join(",").as_bytes())
            .iter()
            .fold(String::new(), |mut out, byte| {
                use std::fmt::Write as _;
                let _ = write!(out, "{byte:02x}");
                out
            })
    }

    /// Every `VTCCall` of this account: one per live call room, derived.
    ///
    /// This is the whole of the call store. There is no stored object to
    /// keep in step with the room, so a restart loses nothing, two
    /// writers cannot make two calls for one room, and a read and a
    /// create cannot disagree (Mark 2026-11-25).
    pub(crate) fn calls(&self) -> Vec<VtcCall> {
        let state = self.store().state();
        let render = crate::render::Render {
            state: &state,
            account: &self.account,
            user: &self.user,
        };
        state
            .rooms()
            .values()
            .filter_map(|room| serde_json::from_value(render.new_call(room)?).ok())
            .collect()
    }

    /// The id of the `VTCCall` of the room `room_key`, or `None` when
    /// that room is not a call's own room.
    ///
    /// A call's id is its room's store key, so this is the identity on a
    /// call room and nothing on anything else. It stays a function
    /// because callers ask the question, not because the answer is hard
    /// (`crate::vtc_stream`'s pump asks it of a signal's room).
    pub(crate) fn call_of_room(&self, room_key: &str) -> Option<Id> {
        let state = self.store().state();
        let room = state.rooms().get(room_key)?;
        crate::render::Render::is_call_room(room).then(|| Id::from(room_key))
    }

    /// The `VTCCall` of `call_id` as this caller may see it, or a
    /// `notFound` refusal: the read path is the access check
    /// ([`VtcBackend`]'s §Per-call access).
    async fn vtc_call(
        &self,
        caller: &Id,
        account_id: &Id,
        call_id: &Id,
    ) -> Result<VtcCall, BackendSetError<MemoryError>> {
        let (calls, _) = self
            .get_objects_unscoped::<VtcCall>(
                caller,
                account_id,
                Some(std::slice::from_ref(call_id)),
            )
            .await
            .map_err(BackendSetError::Other)?;
        calls
            .into_iter()
            .next()
            .ok_or_else(|| refuse(SetErrorType::NotFound, "no such call"))
    }
}

impl VtcBackend for AgentChat {
    async fn vtc_capability(
        &self,
        _caller: &Id,
        _account_id: &Id,
    ) -> Result<VtcCapability, MemoryError> {
        Ok(crate::vtc::capability(self.vtc_options()))
    }

    fn has_capability(&self, _caller: &Id, account_id: &Id, uri: &str) -> bool {
        *account_id == *self.account_id()
            && matches!(
                uri,
                "urn:ietf:params:jmap:chat" | "urn:ietf:params:jmap:vtc"
            )
    }

    /// The agent serves one user, so the caller is that user: their URI,
    /// which is what a `VTCParticipant`'s `userId` carries.
    async fn caller_user_id(&self, _caller: &Id, _account_id: &Id) -> Result<String, MemoryError> {
        Ok(self.store().user().to_owned())
    }

    async fn active_call_count(&self, caller: &Id, account_id: &Id) -> Result<u64, MemoryError> {
        let (calls, _) = self
            .get_objects_unscoped::<VtcCall>(caller, account_id, None)
            .await?;
        Ok(calls
            .iter()
            .filter(|call| *call.state() == jmap_vtc_types::CallState::Active)
            .count() as u64)
    }

    async fn signal_call(
        &self,
        caller: &Id,
        account_id: &Id,
        call_id: &Id,
        signal: &CallSignalRequest,
    ) -> Result<(), BackendSetError<MemoryError>> {
        let call = self.vtc_call(caller, account_id, call_id).await?;
        let room = self.call_room_key(&call).await?;
        let kind = match signal.signal {
            jmap_vtc_types::CallSignalKind::Offer => mimid_agent_core::SignalKind::Offer,
            jmap_vtc_types::CallSignalKind::Answer => mimid_agent_core::SignalKind::Answer,
            jmap_vtc_types::CallSignalKind::Candidate => mimid_agent_core::SignalKind::Candidate,
            ref other => {
                return Err(refuse(
                    SetErrorType::InvalidProperties,
                    format!("this server does not carry the signal {other:?}"),
                ));
            }
        };
        // An offer or answer carries the SDP; a candidate carries the
        // fragment, which the agent sends as the session part's body so
        // that everything on the wire is SDP.
        let sdp = match (&signal.sdp, &signal.candidate) {
            (Some(sdp), _) => sdp.clone(),
            (None, Some(candidate)) => candidate_fragment(candidate),
            (None, None) => {
                return Err(refuse(
                    SetErrorType::InvalidProperties,
                    "the signal carries neither a session description nor a candidate",
                ));
            }
        };
        self.store()
            .send_call_signal(&room, kind, &sdp)
            .await
            .map_err(|e| refuse(SetErrorType::Forbidden, with_causes(&e)))?;
        self.store()
            .save()
            .await
            .map_err(|e| refuse(SetErrorType::Forbidden, with_causes(&e)))?;
        Ok(())
    }

    async fn export_media_secret(
        &self,
        caller: &Id,
        account_id: &Id,
        call_id: &Id,
        epoch: Option<u64>,
    ) -> Result<Result<MediaSecret, EpochMoved>, BackendSetError<MemoryError>> {
        let call = self.vtc_call(caller, account_id, call_id).await?;
        let room = self.call_room_key(&call).await?;
        let secret = match self.store().media_secret(&room).await {
            Ok(secret) => secret,
            // A restart inside the epoch: §4.4's leaf was punctured when
            // this agent read the secret, and the secret itself was only
            // ever in memory. The epoch has not moved, so there is no
            // truthful EpochMoved to send and no way to serve the one
            // the client is asking about -- a state this surface cannot
            // express. Moving the epoch makes it expressible: afterwards
            // the current epoch really has moved on, the ordinary check
            // below says so, and the client re-asks for the new one
            // through code it already has (bead mimid-1wgh.129, decision
            // recorded there).
            //
            // Only this failure. A removed member, a group with no
            // Exporter Tree and a storage failure are all unchanged by a
            // new epoch, so they are refusals as before. And no retry
            // beyond the one: a restart loop must not become a Commit
            // loop.
            Err(mimid_agent_store::action::ActionError::Agent(
                mimid_agent_core::AgentError::SecretConsumed { epoch: lost, .. },
            )) => {
                tracing::info!(
                    name: "agent_call_rekeyed_after_restart",
                    room_id = room,
                    lost_epoch = lost,
                    "this epoch's media secret was already read and is no longer held; \
                     moving the call to a new epoch so every member rekeys"
                );
                self.store()
                    .rekey(&room)
                    .await
                    .map_err(|e| refuse(SetErrorType::Forbidden, with_causes(&e)))?;
                self.store()
                    .media_secret(&room)
                    .await
                    .map_err(|e| refuse(SetErrorType::Forbidden, with_causes(&e)))?
            }
            Err(e) => return Err(refuse(SetErrorType::Forbidden, with_causes(&e))),
        };
        // The client named an epoch that has ended: tell it which one is
        // current rather than hand it a secret nobody else is using.
        // After a rekey above, this is what tells the client the epoch
        // moved.
        if let Some(wanted) = epoch
            && wanted != secret.epoch()
        {
            return Ok(Err(EpochMoved::new(secret.epoch())));
        }
        Ok(Ok(MediaSecret::new(
            secret.epoch(),
            secret.expose_secret().to_vec(),
        )))
    }

    /// The call's own MIMI room is hosted here, and then the VTCCall
    /// records it: `Store::start_call` makes a room-policy-04 §5
    /// parent-dependent room under the chat the call names and invites
    /// that chat's people (decision mimid-1wgh.113).
    ///
    /// `ring_targets` is always empty, because the capability advertises
    /// no ring calls, so none of the ring bookkeeping the trait
    /// describes applies. A call with no `chatId` is refused: mimid has
    /// no media plane to hold a call that is not a MIMI room, so there
    /// would be nothing to join.
    async fn create_call<F>(
        &self,
        _caller: &Id,
        account_id: &Id,
        build: F,
        _ring_targets: &[String],
    ) -> Result<VtcCall, BackendSetError<MemoryError>>
    where
        F: FnOnce(&Id) -> VtcCall + Send,
    {
        // Built but NOT stored: the client's properties are read off it
        // and then it is thrown away, because the call a client reads
        // back is derived from the room. The id handed to `build` is a
        // placeholder for the same reason -- the real one is the room's
        // store key, which does not exist yet.
        let call = build(account_id);
        let Some(chat) = call.chat_id.clone().flatten() else {
            // Nothing to undo: the handler drops a refused create.
            return Err(refuse(
                SetErrorType::InvalidProperties,
                "a call here needs a chatId: its media is keyed by a MIMI \
                 room under that chat's room",
            ));
        };
        // Refused BEFORE the room is hosted, so a refused create leaves
        // no call room behind and announces nothing: an announcement for
        // a call nobody can join is worse than a refusal that says why
        // (decision on bead mimid-1wgh.114.15).
        //
        // The parent chat's participants are what `start_call_with`
        // invites, so they are what the call room would hold. A client
        // cannot name a subset: `participantIds` was removed (Mark
        // 2026-11-25), so calling one person means calling in the direct
        // chat with them.
        let would_hold = {
            let state = self.store().state();
            let Some(parent) = state.rooms().get(chat.as_ref()) else {
                return Err(refuse(
                    SetErrorType::InvalidProperties,
                    "this chat is not a room this agent is in",
                ));
            };
            1 + parent.others(self.store().user()).len() as u64
        };
        if would_hold > crate::vtc::MAX_PARTICIPANTS {
            return Err(refuse(
                SetErrorType::InvalidProperties,
                format!(
                    "a call here is between two people, and this chat has \
                     {would_hold}: mimid carries a call's signalling to \
                     every member of its room with no way to address one \
                     peer, so a call of three or more cannot connect"
                ),
            ));
        }
        // The client's mediaTypes and subject go no further than this
        // object: the call room carries neither, and the announcement
        // that used to carry them is gone (Mark 2026-11-25). So a
        // client that joins a call it did not start learns neither, and
        // the SDP is what says which media the call carries.
        let options = mimid_agent_store::action::CallOptions { among: None };
        // The room is the call, so it is made first and then DERIVED
        // (`Render::new_call`): the object returned here is the object a
        // later `VTCCall/get` computes, which is why nothing is stored
        // and a restart loses nothing (Mark 2026-11-25).
        let room = self
            .store()
            .start_call_with(self.store().new_key(), chat.as_ref(), &options)
            .await
            .map_err(|e| refuse(SetErrorType::Forbidden, with_causes(&e)))?;
        self.store()
            .save()
            .await
            .map_err(|e| refuse(SetErrorType::Forbidden, with_causes(&e)))?;
        let Some(call) = self.call_in_room(&room.key) else {
            // start_call_with made it, so this is unreachable short of a
            // concurrent leave; the refusal is better than a panic.
            return Err(refuse(
                SetErrorType::Forbidden,
                "the call's room went away while it was being made",
            ));
        };
        Ok(call)
    }

    async fn create_object<O, F>(
        &self,
        caller: &Id,
        account_id: &Id,
        create_id: &str,
        build: F,
    ) -> Result<(Id, O), BackendSetError<MemoryError>>
    where
        O: SetObject + Send + Sync,
        F: FnOnce(&Id) -> O + Send,
    {
        self.inner
            .create_object(caller, account_id, create_id, build)
            .await
    }

    /// Update a VTC object.
    ///
    /// A VTCCall is derived from its room, so there is no stored object
    /// to patch. The only update this backend applies to one is the
    /// handler's end patch (`state: "ended"` with the server-set
    /// `endedAt` and `endReason`), which leaves the call's room; the call
    /// is then no longer derived, and `/get` reports it notFound. Every
    /// other patch is refused whole with `invalidProperties`, because
    /// there is nowhere to keep it. Other VTC types are stored and go to
    /// the object store as before.
    async fn update_object<O: SetObject + Send + Sync>(
        &self,
        caller: &Id,
        account_id: &Id,
        id: &Id,
        patch: O::Patch,
    ) -> Result<Option<O>, BackendSetError<MemoryError>> {
        if O::TYPE_NAME != VtcCall::TYPE_NAME {
            return self
                .inner
                .update_object(caller, account_id, id, patch)
                .await;
        }
        let Some(call) = self.call_in_room(id.as_ref()) else {
            return Err(refuse(SetErrorType::NotFound, "no such call"));
        };
        let patch = patch_map::<O>(&patch)?;
        if patch.is_empty() {
            return Ok(None);
        }
        if let Some(properties) = unsupported_call_patch(&patch) {
            return Err(unsupported_call_patch_error(properties));
        }
        self.leave_call(&call).await?;
        Ok(None)
    }

    /// The conditional update of a VTC object.
    ///
    /// For a derived VTCCall the stored state is the one `/get` derives:
    /// `"active"` whenever the call exists. It is compared with `expected`
    /// before the patch is looked at, as `MemoryBackend` compares its
    /// stored state, so an end does not apply over a state that has moved.
    /// `Ok(Err(state))` is the state now, exactly as it is for a stored
    /// object, and a call that has gone is `notFound`.
    ///
    /// Other VTC types keep the old limitation: there is no conditional
    /// write to the Chat object store, and `O` cannot be read as a
    /// [`StatefulObject`] without the [`GetObject`] marker it does not
    /// require, so the condition is not checked for them. Their handlers
    /// read and check the state first.
    async fn update_object_if<O: StatefulObject + Send + Sync>(
        &self,
        caller: &Id,
        account_id: &Id,
        id: &Id,
        expected: &[O::State],
        patch: O::Patch,
    ) -> Result<Result<Option<O>, O::State>, BackendSetError<MemoryError>> {
        if O::TYPE_NAME != VtcCall::TYPE_NAME {
            return VtcBackend::update_object::<O>(self, caller, account_id, id, patch)
                .await
                .map(Ok);
        }
        let Some(call) = self.call_in_room(id.as_ref()) else {
            return Err(refuse(SetErrorType::NotFound, "no such call"));
        };
        let stored = call_as::<O>(&call).map_err(BackendSetError::Other)?;
        if !expected.contains(stored.state()) {
            return Ok(Err(stored.state().clone()));
        }
        let patch = patch_map::<O>(&patch)?;
        if patch.is_empty() {
            return Ok(Ok(None));
        }
        if let Some(properties) = unsupported_call_patch(&patch) {
            return Err(unsupported_call_patch_error(properties));
        }
        self.leave_call(&call).await?;
        Ok(Ok(None))
    }

    /// Destroy a VTC object.
    ///
    /// A VTCCall has no stored object to remove, so destroying it leaves
    /// its room, which is how the call ends. Other VTC types are stored
    /// and go to the object store as before.
    async fn destroy_object<O: SetObject + Send + Sync>(
        &self,
        caller: &Id,
        account_id: &Id,
        id: &Id,
    ) -> Result<(), BackendSetError<MemoryError>> {
        if O::TYPE_NAME != VtcCall::TYPE_NAME {
            return self.inner.destroy_object::<O>(caller, account_id, id).await;
        }
        let Some(call) = self.call_in_room(id.as_ref()) else {
            return Err(refuse(SetErrorType::NotFound, "no such call"));
        };
        self.leave_call(&call).await
    }

    async fn get_objects_unscoped<O: GetObject + Send + Sync>(
        &self,
        caller: &Id,
        account_id: &Id,
        ids: Option<&[Id]>,
    ) -> Result<(Vec<O>, Vec<Id>), MemoryError> {
        // A VTCCall is DERIVED from its room rather than stored, so it
        // is computed here instead of read out of the backend. Every
        // other VTC type is stored as usual.
        //
        // The typed detour through JSON is how a generic `O` is
        // produced from a concrete VtcCall; `JmapObject` requires
        // Serialize and Deserialize, so it always succeeds for the
        // object this built.
        if O::TYPE_NAME == VtcCall::TYPE_NAME {
            return self.derived_calls(ids);
        }
        // The agent serves one user their own records, so there is no
        // call a caller may not see: the ordinary read is the unscoped
        // one (VtcBackend's §Per-call access).
        self.get_objects(caller, account_id, ids, None).await
    }

    /// The agent delivers nothing to a client out of band: a client of
    /// its loopback endpoint reads the records, and the one event that
    /// matters, a call signal, arrives as a message in the call's room
    /// and reaches the client as a `VTCCallSignal` through the WebSocket
    /// transport when mimid serves one. Dropped until then, rather than
    /// queued where nothing drains it.
    async fn deliver_event(
        &self,
        _caller: &Id,
        _account_id: &Id,
        _event: jmap_vtc_types::VtcEvent,
    ) {
    }

    /// mimid advertises no recording, so the handlers never ask.
    async fn deliver_recording_state_event(
        &self,
        _caller: &Id,
        _account_id: &Id,
        _event: jmap_vtc_types::VtcRecordingStateEvent,
    ) {
    }

    fn supports_type<O: JmapObject>(&self, _caller: &Id, account_id: &Id) -> bool {
        *account_id == *self.account_id() && served(O::TYPE_NAME)
    }
}

/// One ICE candidate as the SDP fragment a session part carries
/// (RFC 8840): the `a=mid:` line naming its media description, when the
/// client gave one, and the `a=candidate:` line.
///
/// `sdpMLineIndex` is not carried: the mid names the same media
/// description and WebRTC takes either (`crate::vtc`).
fn candidate_fragment(candidate: &serde_json::Map<String, serde_json::Value>) -> String {
    let field = |name: &str| {
        candidate
            .get(name)
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let mut out = String::new();
    let mid = field("sdpMid");
    if !mid.is_empty() {
        out.push_str(&format!("a=mid:{mid}\r\n"));
    }
    let line = field("candidate");
    let line = line.strip_prefix("candidate:").unwrap_or(&line);
    if !line.is_empty() {
        out.push_str(&format!("a=candidate:{line}\r\n"));
    }
    out
}

/// Registers the VTC methods on `dispatcher` when the surface is on
/// (decision mimid-1wgh.119). When off nothing is registered, so a
/// client is told the method is unknown rather than finding it refuse.
pub(crate) fn register(this: &Arc<AgentChat>, dispatcher: &mut jmap_server::Dispatcher<Id>) {
    if this.vtc_options().enabled {
        jmap_vtc_server::register_vtc_handlers(dispatcher, Arc::clone(this));
    }
}
