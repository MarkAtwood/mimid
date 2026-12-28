//! Abuse reports from a JMAP Chat client (bead mimid-oon0; decisions
//! mimid-1wgh.59, mimid-1wgh.60): `Message/reportAbuse` of
//! draft-atwood-jmap-chat-00 §Message/reportAbuse, bound to MIMI as
//! draft-atwood-jmap-chat-mimi-00 §Reporting Abuse says (bead
//! mimid-1wgh.297).
//!
//! When [`AgentChat::sync`] stores a received message, the store keeps
//! what a report needs with the room, in the message's record
//! ([`mimid_agent_store::report::KeptFrank`]): for a franked
//! message its protocol-07 §5.9 `AbusiveMessage` (its `application_data`
//! as received, the hub's frank and the acceptance time), for an
//! unfranked one its `application_data` as received and the acceptance
//! time (an `UnverifiedAbusiveMessage`, decision mimid-1wgh.60). The
//! plaintext store saves them beside the Messages, so a report works after
//! a restart; what was kept is dropped when its Message is destroyed. The
//! user's own messages keep nothing.
//!
//! crate-jmap's handler decodes the request and refuses, with
//! `invalidArguments`, a call naming no Message, one the account does not
//! have, Messages of more than one Chat or one the owner sent; then
//! [`ChatModeration::report_abuse`](jmap_chat_server::ChatModeration::report_abuse)
//! comes here. The request:
//!
//! - `messageIds`: received Messages of one Chat, sent by one user; at
//!   most [`MAX_REPORTED_MESSAGES`], each named once;
//! - `reason`: `spam`, `abuse` or another value, carried as received in
//!   the AbuseReport's `note`, since protocol-07 §5.9 assigns no
//!   `AbuseType` beyond the reserved 0;
//! - `note` (optional): after the `reason` and a line feed in the
//!   AbuseReport's `note`, which together are at most [`MAX_NOTE_LEN`]
//!   octets;
//! - `reasonCode` (optional, default 0): the binding's own argument, the
//!   §5.9 `AbuseType`, 0 to 255.
//!
//! A Message with nothing kept (the user's own, a notice) is
//! `invalidArguments` naming it, and nothing is sent. Otherwise the agent
//! sends the report through the user's server to the room's hub
//! ([`Agent::report_abuse`](mimid_agent_core::Agent::report_abuse)): the
//! franked messages as `AbusiveMessage`s, the unfranked ones unverified in
//! mimid's `abuse_extensions` component 0xF020. The answer's `status` is
//! `accepted`, `refused:notAllowed` (the hub's room policy refused this
//! user), `refused:unverifiedMessage` (a frank did not verify at the hub),
//! or `refused`, with `hubStatus` the HTTP status of the hub's answer when
//! the server gave it. A server or hub that cannot be reached is
//! `serverUnavailable`.
//!
//! # Limitations
//!
//! - Unfranked messages are the reporter's word: a mimid hub records them
//!   as unverified, and a hub of another implementation does not read the
//!   component, so it sees a report without them. `accepted` does not say
//!   which of the two happened.
//! - Neither can a report without messages or an anonymous one be sent.
//! - Messages stored before this version kept nothing if unfranked, and
//!   their franks only if franked; those without cannot be reported.
//! - `reasonCode` above 255 is refused: the §5.9 `AbuseType` is one octet,
//!   where the binding allows any `UnsignedInt`.

use jmap_chat_mimi_types::{
    HUB_STATUS_ARGUMENT, STATUS_REFUSED_NOT_ALLOWED, STATUS_REFUSED_UNVERIFIED_MESSAGE,
    report_reason_code,
};
use jmap_chat_types::{ReportAbuseRequest, ReportAbuseResponse};
use jmap_server::{Id, JmapError};
use mimid_agent_core::{AbuseType, AgentError, MAX_NOTE_LEN, MAX_REPORTED_MESSAGES, ReportOutcome};
use mimid_agent_store::ActionError;
use serde_json::{Value, json};

use crate::backend::AgentChat;

/// The method's name.
pub const METHOD: &str = "Message/reportAbuse";

fn invalid(why: impl Into<String>) -> JmapError {
    let why = why.into();
    tracing::debug!(method = METHOD, reason = why, "abuse report refused");
    JmapError::invalid_arguments(why)
}

impl AgentChat {
    /// [`ChatModeration::report_abuse`](jmap_chat_server::ChatModeration::report_abuse)
    /// for this account: the request, which crate-jmap has checked
    /// against the core rules, sent as one AbuseReport (module docs).
    pub(crate) async fn report_messages(
        &self,
        request: &ReportAbuseRequest,
    ) -> Result<ReportAbuseResponse, JmapError> {
        let ids = message_ids(&request.message_ids)?;
        let reason = match report_reason_code(&request.extra) {
            Ok(None) => AbuseType::RESERVED,
            Ok(Some(code)) => u8::try_from(code)
                .map(AbuseType)
                .map_err(|_| invalid("reasonCode is an integer from 0 to 255"))?,
            Err(_) => return Err(invalid("reasonCode is an integer from 0 to 255")),
        };
        let note = abuse_report_note(request)?;
        let keys: Vec<String> = ids.iter().map(crate::backend::key).collect();
        let reported = self
            .store
            .report(&keys, reason, &note)
            .await
            .map_err(action_error)?;
        let mut answer = json!({ "accountId": self.account });
        let status = match reported.outcome {
            ReportOutcome::Accepted => "accepted",
            ReportOutcome::NotAllowed => STATUS_REFUSED_NOT_ALLOWED,
            ReportOutcome::UnverifiedMessage => STATUS_REFUSED_UNVERIFIED_MESSAGE,
            ReportOutcome::Refused { status } => {
                // findings log F8: present only when the server gave it.
                if let Some(status) = status {
                    answer[HUB_STATUS_ARGUMENT] = json!(status);
                }
                "refused"
            }
            // ReportOutcome is #[non_exhaustive].
            _ => "refused",
        };
        answer["status"] = json!(status);
        tracing::info!(
            name: "abuse_report_sent",
            room_id = reported.room,
            messages = keys.len(),
            outcome = status,
            "abuse report sent"
        );
        // ReportAbuseResponse is #[non_exhaustive]: built through serde.
        serde_json::from_value(answer).map_err(|e| {
            tracing::error!(
                name: "abuse_report_failed",
                method = METHOD,
                error = &e as &dyn std::error::Error,
                "abuse report answer does not encode"
            );
            JmapError::server_fail("internal error")
        })
    }
}

/// The AbuseReport's `note` (draft-atwood-jmap-chat-mimi-00 §Reporting
/// Abuse): "the `reason`, followed, when the request has a `note`, by a
/// line feed (U+000A) and that `note`", at most [`MAX_NOTE_LEN`] octets.
/// The `reason` is the string as the client sent it, `base:detail`
/// included.
fn abuse_report_note(request: &ReportAbuseRequest) -> Result<String, JmapError> {
    let reason = match serde_json::to_value(&request.reason) {
        Ok(Value::String(reason)) => reason,
        _ => return Err(invalid("reason is a string")),
    };
    let note = match &request.note {
        Some(note) => format!("{reason}\n{note}"),
        None => reason,
    };
    if note.len() > MAX_NOTE_LEN {
        return Err(invalid(format!(
            "reason and note together are over {MAX_NOTE_LEN} octets"
        )));
    }
    Ok(note)
}

/// `messageIds`: at most [`MAX_REPORTED_MESSAGES`] distinct ids.
/// crate-jmap has refused an empty list already; it is checked again so
/// the limit stands on its own.
fn message_ids(ids: &[Id]) -> Result<&[Id], JmapError> {
    if ids.is_empty() || ids.len() > MAX_REPORTED_MESSAGES {
        return Err(invalid(format!(
            "messageIds has 1 to {MAX_REPORTED_MESSAGES} ids"
        )));
    }
    for (at, id) in ids.iter().enumerate() {
        if ids[..at].contains(id) {
            return Err(invalid(format!("Message {id} is named twice")));
        }
    }
    Ok(ids)
}

/// A refusal of [`mimid_agent_store::Store::report`] as a JMAP error: a
/// Message with nothing kept (not found, the user's own) or Messages of
/// several Chats are `invalidArguments`, a kept record that does not
/// decode `serverFail`, and the agent's failures as [`agent_error`].
fn action_error(error: ActionError) -> JmapError {
    match error {
        ActionError::NotReportable(id) => invalid(format!(
            "Message {id} cannot be reported: it is not a received message"
        )),
        ActionError::NotOneRoom => invalid("messageIds are not all in one Chat"),
        ActionError::Agent(error) => agent_error(error),
        ActionError::Unreadable(error) => {
            tracing::error!(
                name: "kept_frank_unreadable",
                method = METHOD,
                error = &error as &dyn std::error::Error,
                "a kept frank does not decode"
            );
            JmapError::server_fail("internal error")
        }
        error => {
            tracing::error!(
                name: "abuse_report_failed",
                method = METHOD,
                error = &error as &dyn std::error::Error,
                "abuse report failed"
            );
            JmapError::server_fail("internal error")
        }
    }
}

/// An agent failure as a JMAP error: the server or hub out of reach is
/// `serverUnavailable`, a report the agent will not assemble is
/// `invalidArguments`, anything else `serverFail`.
fn agent_error(error: AgentError) -> JmapError {
    match error {
        AgentError::Invalid(why) => invalid(why),
        AgentError::NoSuchRoom(_) => invalid("the Chat's room is not known to the agent"),
        AgentError::Stream { .. } => JmapError::server_unavailable(),
        AgentError::Method { ref kind, .. }
            if kind == mimid_agent_core::code::SERVER_UNAVAILABLE =>
        {
            JmapError::server_unavailable()
        }
        error => {
            tracing::error!(
                name: "abuse_report_failed",
                method = METHOD,
                error = &error as &dyn std::error::Error,
                "abuse report failed"
            );
            JmapError::server_fail("internal error")
        }
    }
}
