//! The agent's provider client: the operations the agent asks of its own
//! mimid server, over the live stream ([`crate::stream::Stream`]; CBOR
//! over one WebSocket at `<server_url>/mimid/live`;
//! docs/design/binary-live-stream.md), the only protocol between agent
//! and server (decision mimid-1wgh.177). It turns the stream's answers
//! back into protocol-07 terms (a KeyMaterialResponse, an
//! UpdateRoomResponse), so the engine reasons in those, and recognises
//! among the Messages the server stored for the user the ones this agent
//! sent itself ([`Provider::is_own`]), so they are skipped.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use mimi_mls::tls_codec::{Deserialize, Serialize, VLBytes};
use mimi_mls::wire::ProposalRef;
use mimi_protocol::{
    FanoutEvent, FanoutMessage, KeyMaterialResponse, UpdateRequest, UpdateResult,
    UpdateRoomResponse, Utf8String,
};
use mimid_live::{AckResult, Op, code};

use crate::AgentError;
use crate::agent::ReportOutcome;
use crate::stream::{Stream, method_error};

/// The `privateMetadata` namespace in which a device records that the
/// user accepted a room (decision mimid-1wgh.63 item 5). INVENTED, NOT
/// FROM SPEC.
pub const ACCEPTED_NAMESPACE: &str = "mimid.reviewcommit.com";

/// How many sent-message digests are kept.
pub(crate) const MAX_SENT: usize = 1024;

/// The largest attachment fetched, in stored octets. INVENTED, NOT FROM
/// SPEC; mimid-server stores blobs up to 16 MiB.
pub const MAX_ASSET_LEN: usize = 16 * 1024 * 1024;

/// How often a request answered `rateLimited` is made again before the
/// error is the caller's (draft-atwood-jmap-chat-mimi-00 §capability: "A
/// client that receives `rateLimited` waits before it calls again, at
/// least `retryAfter` seconds when it is present"; bead mimid-e64f.21).
/// INVENTED, NOT FROM SPEC, as the two bounds below.
pub(crate) const RATE_LIMITED_RETRIES: u32 = 3;

/// The wait before calling again after a `rateLimited` without
/// `retryAfter`.
pub(crate) const RATE_LIMITED_DEFAULT_WAIT: Duration = Duration::from_secs(1);

/// The longest wait after a `rateLimited`: a longer `retryAfter` is the
/// caller's error at once, not a wait.
pub(crate) const RATE_LIMITED_MAX_WAIT: Duration = Duration::from_secs(30);

/// How long to wait after the `rateLimited` answer number `attempt`
/// (from 0) with `retry_after`, or `None` to give up.
pub(crate) fn rate_limited_wait(attempt: u32, retry_after: Option<u64>) -> Option<Duration> {
    if attempt >= RATE_LIMITED_RETRIES {
        return None;
    }
    let wait = retry_after.map_or(RATE_LIMITED_DEFAULT_WAIT, Duration::from_secs);
    (wait <= RATE_LIMITED_MAX_WAIT).then_some(wait)
}

/// A deterministic 64-bit digest of an MLSMessage's bytes: SipHash with
/// fixed keys, the same in every run. Enough to recognise one's own
/// messages among a room's.
pub(crate) fn digest(bytes: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    #[allow(deprecated, reason = "SipHasher's fixed keys are what is wanted")]
    let mut hasher = std::hash::SipHasher::new();
    bytes.hash(&mut hasher);
    hasher.finish()
}

/// The hub's ExternalSender (RFC 9420 §12.1.8.1): an Ed25519 key and a
/// BasicCredential identity, the provider URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HubSender {
    pub signature_key: [u8; 32],
    pub identity: String,
}

/// One Chat of the account with a room (draft-atwood-jmap-chat-mimi-00
/// §Chat.roomId), and whether a device of the user recorded the room as
/// accepted (decision mimid-1wgh.63).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OwnChat {
    /// The Chat's id.
    pub id: String,
    /// The room.
    pub room: String,
    /// `{"accepted": true}` in [`ACCEPTED_NAMESPACE`].
    pub accepted: bool,
}

/// One Consent record of the account (draft-atwood-jmap-chat-mimi-00
/// §Consent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentRecord {
    /// The record's id.
    pub id: String,
    /// The user asking to fetch KeyPackages.
    pub requester: String,
    /// The user whose KeyPackages they are.
    pub target: String,
    /// The room the consent is for, or `None` for any room.
    pub room: Option<String>,
    /// `grant`, `revoke`, or `None` before a decision.
    pub decision: Option<String>,
    /// Whether a request is pending.
    pub requested: bool,
}

/// What the provider answered for a message the hub accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Accepted {
    /// The hub's acceptance time, milliseconds.
    pub accepted_at: u64,
    /// The ids of the Messages the server stored for it in the account
    /// (findings log F18); empty when it names none.
    pub message_ids: Vec<String>,
}

/// One stored Message as the agent reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Fetched {
    /// The Message id.
    pub id: String,
    /// The id of its Chat.
    pub chat: String,
    /// The FanoutMessage.
    pub body: Vec<u8>,
}

/// The octets of a TLS-encoded SignaturePublicKey (RFC 9420 §5.1.1), as a
/// Client record carries it.
fn signature_key_octets(what: &str, encoded: &[u8]) -> Result<Vec<u8>, AgentError> {
    VLBytes::tls_deserialize_exact(encoded)
        .map(|key| key.as_slice().to_vec())
        .map_err(|e| AgentError::malformed(what, format!("signatureKey: {e:?}")))
}

/// The hub's ExternalSender from its TLS encoding, as `ProviderHello`
/// carries it.
fn parse_hub_sender_bytes(bytes: &[u8]) -> Result<HubSender, String> {
    let mut reader = bytes;
    let key = VLBytes::tls_deserialize(&mut reader)
        .map_err(|e| format!("hubSender signature key: {e:?}"))?;
    let signature_key = <[u8; 32]>::try_from(key.as_slice())
        .map_err(|_| "hubSender signature key is not 32 octets".to_owned())?;
    let mut reader = reader
        .strip_prefix(&[0x00, 0x01][..])
        .ok_or_else(|| "hubSender credential is not a BasicCredential".to_owned())?;
    let identity =
        VLBytes::tls_deserialize(&mut reader).map_err(|e| format!("hubSender identity: {e:?}"))?;
    Ok(HubSender {
        signature_key,
        identity: String::from_utf8(identity.as_slice().to_vec())
            .map_err(|_| "hubSender identity is not UTF-8".to_owned())?,
    })
}

/// The digests of the MLSMessages this agent sent, so its own come back
/// recognised.
#[derive(Default)]
struct Sent(Mutex<Vec<u64>>);

impl Sent {
    fn remember(&self, message: &impl Serialize) {
        if let Ok(bytes) = message.tls_serialize_detached() {
            let mut sent = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            sent.push(digest(&bytes));
            let excess = sent.len().saturating_sub(MAX_SENT);
            sent.drain(..excess);
        }
    }

    fn digests(&self) -> Vec<u64> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn restore(&self, digests: &[u64]) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = digests.to_vec();
    }

    fn is_own(&self, body: &[u8]) -> bool {
        let Ok(fanouts) = FanoutMessage::decode_all(body) else {
            return false;
        };
        let sent = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        fanouts.iter().any(|fanout| {
            let message = match &fanout.event {
                FanoutEvent::Application { message, .. }
                | FanoutEvent::Commit { message, .. }
                | FanoutEvent::Proposal { message, .. } => message,
                FanoutEvent::Welcome { .. } => return false,
            };
            message
                .tls_serialize_detached()
                .is_ok_and(|bytes| sent.contains(&digest(&bytes)))
        })
    }
}

/// The provider client: the stream and what it keeps beside it.
pub(crate) struct Provider {
    stream: Stream,
    sent: Sent,
    hub_sender: HubSender,
}

/// A malformed answer of `what`.
fn malformed(what: &str, detail: impl Into<String>) -> AgentError {
    AgentError::malformed(what, detail)
}

fn unexpected(what: &str, result: &AckResult) -> AgentError {
    malformed(what, format!("an Ack of another shape: {result:?}"))
}

impl Provider {
    /// Opens the live stream to the server at `server_url` with `token`.
    pub async fn open(server_url: &str, token: &str) -> Result<Self, AgentError> {
        let stream = Stream::open(server_url, token).await?;
        let hub_sender = parse_hub_sender_bytes(&stream.hello.hub_sender)
            .map_err(|detail| malformed("ProviderHello", detail))?;
        Ok(Self {
            stream,
            sent: Sent::default(),
            hub_sender,
        })
    }

    /// The stream's wake-up: notified when the stream has something for
    /// the agent.
    pub fn wake(&self) -> Arc<tokio::sync::Notify> {
        self.stream.wake()
    }

    /// The hub's ExternalSender.
    pub fn hub_sender(&self) -> &HubSender {
        &self.hub_sender
    }

    /// The account owner the provider names: `userUri` of
    /// `ProviderHello`.
    pub fn user_uri(&self) -> &str {
        &self.stream.hello.user_uri
    }

    /// Closes the stream and waits for its tasks ([`Stream::close`]).
    pub async fn close(&self) {
        self.stream.close().await;
    }

    /// `roomIdPrefix`.
    pub fn room_id_prefix(&self) -> &str {
        &self.stream.hello.room_id_prefix
    }

    /// `credentialTypes`: the credential types the provider accepts in a
    /// KeyPackage, or `None` if its hello did not say.
    pub fn credential_types(&self) -> Option<&[u16]> {
        self.stream.hello.credential_types.as_deref()
    }

    /// `assetLifetime`.
    pub fn asset_lifetime(&self) -> Option<u64> {
        self.stream.hello.asset_lifetime
    }

    /// Whether the account can record accepted rooms.
    pub fn chat_metadata(&self) -> bool {
        self.stream.hello.accepted_rooms
    }

    /// The digests of the MLSMessages this agent sent, most recent last,
    /// for the state to keep across restarts.
    pub fn sent_digests(&self) -> Vec<u64> {
        self.sent.digests()
    }

    /// Restores the digests [`Provider::sent_digests`] gave.
    pub fn restore_sent(&self, digests: &[u64]) {
        self.sent.restore(digests);
    }

    /// Remembers `message` as sent by this agent, keeping the last
    /// [`MAX_SENT`].
    pub fn remember_sent(&self, message: &impl Serialize) {
        self.sent.remember(message);
    }

    /// Whether the FanoutMessage `body` carries a message this agent sent.
    pub fn is_own(&self, body: &[u8]) -> bool {
        self.sent.is_own(body)
    }

    /// Uploads `bytes` (`Upload`): the attachment's URL.
    pub async fn upload(&self, bytes: Vec<u8>) -> Result<String, AgentError> {
        if !self.stream.hello.stores_assets {
            return Err(AgentError::Invalid(
                "the server does not store attachments".to_owned(),
            ));
        }
        let op = Op::Upload {
            data: bytes,
            media_type: Some("application/octet-stream".to_owned()),
        };
        match self.stream.ok("upload", op).await? {
            AckResult::Upload { url, .. } => Ok(url),
            other => Err(unexpected("upload", &other)),
        }
    }

    /// Fetches the attachment at `url` of a message of `room`
    /// (`FetchAsset`), through the server.
    pub async fn fetch_asset(&self, room: &str, url: &str) -> Result<Vec<u8>, AgentError> {
        const WHAT: &str = "FetchAsset";
        if !self.stream.hello.fetches_assets {
            return Err(AgentError::Invalid(
                "the server does not fetch attachments".to_owned(),
            ));
        }
        let op = Op::FetchAsset {
            room: room.to_owned(),
            url: url.to_owned(),
        };
        match self.stream.ok(WHAT, op).await? {
            AckResult::FetchAsset { data } if data.len() > MAX_ASSET_LEN => {
                Err(malformed(WHAT, "the attachment is too large"))
            }
            AckResult::FetchAsset { data } => Ok(data),
            other => Err(unexpected(WHAT, &other)),
        }
    }

    /// The account's Consent records.
    pub async fn consents(&self) -> Result<Vec<ConsentRecord>, AgentError> {
        match self.stream.ok("Consent/get", Op::ListConsent).await? {
            AckResult::ListConsent { records, .. } => Ok(records
                .into_iter()
                .map(|r| ConsentRecord {
                    id: r.consent_id,
                    requester: r.requester_uri,
                    target: r.target_uri,
                    room: r.room,
                    decision: r.decision,
                    requested: r.requested,
                })
                .collect()),
            other => Err(unexpected("Consent/get", &other)),
        }
    }

    /// Creates the any-room Consent record from `requester` to `target`,
    /// with `decision` when the user is the target.
    pub async fn create_consent(
        &self,
        requester: &str,
        target: &str,
        decision: Option<&str>,
    ) -> Result<(), AgentError> {
        let op = Op::CreateConsent {
            requester_uri: requester.to_owned(),
            target_uri: target.to_owned(),
            room: None,
            requested: None,
            decision: decision.map(str::to_owned),
        };
        self.stream.ok("Consent/set", op).await.map(drop)
    }

    /// Changes `requested` or `decision` of the Consent record `id`.
    pub async fn update_consent(
        &self,
        id: &str,
        requested: Option<bool>,
        decision: Option<&str>,
    ) -> Result<(), AgentError> {
        let op = Op::UpdateConsent {
            consent_id: id.to_owned(),
            requested,
            decision: decision.map(|d| Some(d.to_owned())),
        };
        self.stream.ok("Consent/set", op).await.map(drop)
    }

    /// Publishes `key_package`: its id, the unpadded base64url of its
    /// KeyPackageRef.
    pub async fn publish_key_package(&self, key_package: &[u8]) -> Result<String, AgentError> {
        let op = Op::PublishKeyPackage {
            key_package: key_package.to_vec(),
            last_resort: None,
        };
        match self.stream.ok("KeyPackage/set", op).await? {
            AckResult::PublishKeyPackage {
                key_package_ref, ..
            } => Ok(URL_SAFE_NO_PAD.encode(key_package_ref)),
            other => Err(unexpected("KeyPackage/set", &other)),
        }
    }

    /// The account's Client records: id and signature key octets.
    pub async fn clients(&self) -> Result<Vec<(String, Vec<u8>)>, AgentError> {
        const WHAT: &str = "Client/get";
        match self.stream.ok(WHAT, Op::ListClients).await? {
            AckResult::ListClients { clients, .. } => clients
                .into_iter()
                .map(|c| Ok((c.client_id, signature_key_octets(WHAT, &c.signature_key)?)))
                .collect(),
            other => Err(unexpected(WHAT, &other)),
        }
    }

    /// Destroys the Client record `id`, unbinding its key.
    pub async fn destroy_client(&self, id: &str) -> Result<(), AgentError> {
        let op = Op::DestroyClient {
            client_id: id.to_owned(),
        };
        self.stream.ok("Client/set", op).await.map(drop)
    }

    /// The KeyPackage state and the ids of the account's KeyPackages.
    pub async fn key_package_ids(&self) -> Result<(String, Vec<String>), AgentError> {
        match self
            .stream
            .ok("KeyPackage/get", Op::ListKeyPackages)
            .await?
        {
            AckResult::ListKeyPackages {
                state,
                key_packages,
            } => Ok((
                state,
                key_packages
                    .iter()
                    .map(|k| URL_SAFE_NO_PAD.encode(&k.key_package_ref))
                    .collect(),
            )),
            other => Err(unexpected("KeyPackage/get", &other)),
        }
    }

    /// Has the server host `room_id` from `group_info` and `tree`: the
    /// room's id.
    pub async fn create_room(
        &self,
        room_id: &str,
        group_info: &[u8],
        tree: &[u8],
    ) -> Result<String, AgentError> {
        let op = Op::CreateRoom {
            room: room_id.to_owned(),
            group_info: group_info.to_vec(),
            ratchet_tree: tree.to_vec(),
        };
        self.stream.ok("Room/create", op).await?;
        Ok(room_id.to_owned())
    }

    /// [`Provider::chats`], one per room, by room: of a room's Chats, one
    /// whose room is recorded as accepted if there is one.
    pub async fn own_chats(&self) -> Result<Vec<OwnChat>, AgentError> {
        let mut chats = self.chats().await?;
        chats.sort_by(|a, b| a.room.cmp(&b.room).then(b.accepted.cmp(&a.accepted)));
        chats.dedup_by(|later, first| later.room == first.room);
        Ok(chats)
    }

    /// The account's Chats.
    pub async fn chats(&self) -> Result<Vec<OwnChat>, AgentError> {
        match self.stream.ok("Chat/get", Op::ListChats).await? {
            AckResult::ListChats { chats, .. } => Ok(chats
                .into_iter()
                .map(|chat| OwnChat {
                    id: chat.chat_id,
                    room: chat.room,
                    accepted: chat.accepted,
                })
                .collect()),
            other => Err(unexpected("Chat/get", &other)),
        }
    }

    /// Unbinds the account's Chat for `room`: the account has left the
    /// room's MLS group (binary-live-stream.md Sections 8.1, 8.7). An
    /// unbound Chat is answered the same way, so this is safe to repeat.
    pub async fn unbind(&self, room: &str) -> Result<(), AgentError> {
        let op = Op::Unbind {
            room: room.to_owned(),
        };
        self.stream.ok("Room/unbind", op).await.map(drop)
    }

    /// Records (or clears) Chat `chat_id`'s room as accepted.
    pub async fn set_accepted(&self, chat_id: &str, accepted: bool) -> Result<(), AgentError> {
        let op = Op::SetChatAccepted {
            chat_id: chat_id.to_owned(),
            accepted,
        };
        self.stream.ok("Chat/set", op).await.map(drop)
    }

    /// Asks `room`'s hub for its GroupInfo with the signed
    /// GroupInfoRequest `request`: the whole GroupInfoResponse.
    pub async fn group_info(&self, room: &str, request: &[u8]) -> Result<Vec<u8>, AgentError> {
        let op = Op::FetchGroupInfo {
            room: room.to_owned(),
            request: request.to_vec(),
        };
        match self.stream.ok("GroupInfo/fetch", op).await? {
            AckResult::FetchGroupInfo { response, .. } => Ok(response),
            other => Err(unexpected("GroupInfo/fetch", &other)),
        }
    }

    /// Asks for key material with the signed KeyMaterialRequest
    /// `request`.
    pub async fn key_material(&self, request: &[u8]) -> Result<KeyMaterialResponse, AgentError> {
        const WHAT: &str = "KeyMaterial/fetch";
        let decoded = mimi_protocol::KeyMaterialRequest::tls_deserialize_exact(request)
            .map_err(|e| AgentError::tls("own KeyMaterialRequest", e))?;
        let op = Op::FetchKeyMaterial {
            room: decoded.tbs().room_id.as_str().to_owned(),
            request: request.to_vec(),
        };
        match self.stream.ok(WHAT, op).await? {
            // The response as the hub sent it (findings log F5).
            AckResult::FetchKeyMaterial { response } => {
                KeyMaterialResponse::tls_deserialize_exact(&response[..])
                    .map_err(|e| malformed(WHAT, format!("{e:?}")))
            }
            other => Err(unexpected(WHAT, &other)),
        }
    }

    /// Waits until every Message the provider stored before this call is
    /// on its way to the next [`Provider::messages_since`]
    /// ([`crate::stream::Stream::barrier`]).
    pub async fn barrier(&self) -> Result<(), AgentError> {
        self.stream.barrier().await
    }

    /// The Messages stored since the state `since` (every one when
    /// `None`, after the per-Chat positions `after`; none when `None` and
    /// `from_now`), and the new state.
    pub async fn messages_since(
        &self,
        since: Option<&str>,
        after: &std::collections::BTreeMap<String, String>,
        from_now: bool,
    ) -> Result<(String, Vec<Fetched>), AgentError> {
        self.stream.messages_since(since, after, from_now).await
    }

    /// Sends the UpdateRequest `request` for `room`: the hub's
    /// UpdateRoomResponse and the ids of the Messages stored for it.
    pub async fn update(
        &self,
        room: &str,
        request: &UpdateRequest,
    ) -> Result<(UpdateRoomResponse, Vec<String>), AgentError> {
        const WHAT: &str = "Room/update";
        let bytes = request
            .tls_serialize_detached()
            .map_err(|e| AgentError::tls("own UpdateRequest", e))?;
        let op = Op::Update {
            room: room.to_owned(),
            request: bytes,
        };
        let description = |text: Option<String>| {
            Utf8String::new(text.unwrap_or_default())
                .map_err(|e| malformed(WHAT, format!("errorDescription: {e:?}")))
        };
        let mut ids = Vec::new();
        let (result, text) = match self.stream.call(WHAT, op).await? {
            Ok(AckResult::Update {
                accepted_at,
                error_description,
                message_ids,
            }) => {
                ids = message_ids.unwrap_or_default();
                (
                    UpdateResult::Success {
                        accepted_timestamp: accepted_at,
                    },
                    error_description,
                )
            }
            Ok(other) => return Err(unexpected(WHAT, &other)),
            Err(error) => {
                let result = match error.code.as_str() {
                    code::WRONG_EPOCH => UpdateResult::WrongEpoch {
                        current_epoch: error.current_epoch.unwrap_or(0),
                    },
                    code::NOT_ALLOWED => UpdateResult::NotAllowed,
                    code::INVALID_PROPOSAL => UpdateResult::InvalidProposal {
                        invalid_proposals: error
                            .invalid_proposals
                            .iter()
                            .flatten()
                            .filter_map(|b| ProposalRef::tls_deserialize_exact(&b[..]).ok())
                            .collect(),
                    },
                    _ => return Err(method_error(WHAT, &error)),
                };
                (result, error.error_description)
            }
        };
        Ok((
            UpdateRoomResponse {
                error_description: description(text)?,
                result,
            },
            ids,
        ))
    }

    /// Sends the AbuseReport `report` of `room` to its hub.
    pub async fn report_abuse(
        &self,
        room: &str,
        report: &[u8],
    ) -> Result<ReportOutcome, AgentError> {
        const WHAT: &str = "Room/reportAbuse";
        let op = Op::ReportAbuse {
            room: room.to_owned(),
            report: report.to_vec(),
        };
        match self.stream.call(WHAT, op).await? {
            Ok(_) => Ok(ReportOutcome::Accepted),
            Err(error) => match error.code.as_str() {
                code::NOT_ALLOWED => Ok(ReportOutcome::NotAllowed),
                code::UNVERIFIED_MESSAGE => Ok(ReportOutcome::UnverifiedMessage),
                // findings log F8: `status` is optional.
                code::REFUSED => Ok(ReportOutcome::Refused {
                    status: error.status.and_then(|status| u16::try_from(status).ok()),
                }),
                _ => Err(method_error(WHAT, &error)),
            },
        }
    }

    /// Sends the PrivateMessage `message` to `room`.
    pub async fn send(
        &self,
        room: &str,
        message: &mimi_mls::wire::MLSMessage,
        silent: bool,
    ) -> Result<Accepted, AgentError> {
        const WHAT: &str = "Room/send";
        let bytes = message
            .tls_serialize_detached()
            .map_err(|e| AgentError::tls("own message", e))?;
        let op = Op::Send {
            room: room.to_owned(),
            message: bytes,
            silent: silent.then_some(true),
        };
        match self.stream.call(WHAT, op).await? {
            Ok(AckResult::Send {
                accepted_at,
                message_ids,
                ..
            }) => Ok(Accepted {
                accepted_at,
                message_ids: message_ids.unwrap_or_default(),
            }),
            Ok(other) => Err(unexpected(WHAT, &other)),
            // The hub's refusal is Refused, named by its responseCode.
            Err(error) if error.code == code::NOT_ALLOWED || error.code == code::EPOCH_TOO_OLD => {
                Err(AgentError::Refused {
                    what: WHAT.to_owned(),
                    reason: error.code,
                })
            }
            Err(error) => Err(method_error(WHAT, &error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bead mimid-e64f.21: `retryAfter` as given, 1 s without it,
    /// bounded in length and in number of retries.
    #[test]
    fn rate_limited_waits_are_bounded() {
        assert_eq!(rate_limited_wait(0, Some(2)), Some(Duration::from_secs(2)));
        assert_eq!(rate_limited_wait(0, None), Some(RATE_LIMITED_DEFAULT_WAIT));
        assert_eq!(
            rate_limited_wait(2, Some(30)),
            Some(Duration::from_secs(30))
        );
        assert_eq!(rate_limited_wait(0, Some(31)), None);
        assert_eq!(rate_limited_wait(RATE_LIMITED_RETRIES, Some(1)), None);
    }

    /// RFC 9420 §12.1.8.1 ExternalSender, encoded by hand: a 32-octet
    /// key, BasicCredential (0x0001), the identity.
    #[test]
    fn the_hub_sender_parses() {
        let mut bytes = vec![0x20];
        bytes.extend([7u8; 32]);
        bytes.extend([0x00, 0x01, 0x10]);
        bytes.extend(b"mimi://a.example");
        let sender = parse_hub_sender_bytes(&bytes).unwrap();
        assert_eq!(sender.signature_key, [7; 32]);
        assert_eq!(sender.identity, "mimi://a.example");
        assert!(parse_hub_sender_bytes(&[0x01]).is_err());
        bytes[33] = 0x02;
        assert!(parse_hub_sender_bytes(&bytes).is_err());
    }
}
