//! The live stream to the user's own mimid server
//! (docs/design/binary-live-stream.md; decision mimid-1wgh.177, bead
//! mimid-1wgh.177.1.10): the client's own provider, reached over one
//! WebSocket at `<server_url>/mimid/live` with a bearer token, instead of
//! the protocol-07 wire lane and mimi-hubd's JSON lane. The hub's
//! external-sender identity and the room ID prefix come from the
//! `ProviderHello`.
//!
//! The messages and their CBOR codec, the keepalive's pacing and the
//! limits are mimid's own (crate `mimid_live`). The connection handling is
//! a smaller copy of mimid-agent-core's `stream.rs`, whose `Stream` and
//! `Provider` are private to that crate.
//!
//! Each call answers what the wire call it replaces answers, so the rest
//! of the client is unchanged: `FetchKeyMaterial` gives the hub's
//! KeyMaterialResponse as is, an `Update` and its `Error` are turned back
//! into an UpdateRoomResponse.
//!
//! Receiving: [`Live::messages_since`] subscribes from the saved position
//! (§6.2) on the first poll of a connection; the `Deliver`s that arrive
//! are kept until the next `Position`, and each poll takes those up to the
//! last position. Each `fanout` is a FanoutMessage, handled as one from
//! the hub. The server also stores the client's own handshakes and
//! messages (§6.1 rule 4); [`Live::is_own`] recognises those this process
//! sent by their octets (§6.7), so they are skipped.
//!
//! # Limitations
//!
//! - One connection at a time, opened again on the next call after it
//!   failed. Requests outstanding when it fails get an error and are not
//!   sent again; a `rateLimited` answer is an error, not waited out.
//! - After `cannotResume` (§6.5) every stored message is replayed: the
//!   client keeps no per-Chat `messageId`s for `after`. Old messages then
//!   fail to decrypt and are reported, as the JMAP lane did after
//!   `cannotCalculateChanges`.
//! - Only the operations the wire and JSON lanes had a use for: no
//!   attachments, Chats, Clients, GroupInfo or abuse reports.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use futures_util::{SinkExt, StreamExt};
use mimi_mls::tls_codec::{Deserialize, Serialize, VLBytes};
use mimi_mls::wire::ProposalRef;
use mimi_protocol::{
    FanoutEvent, FanoutMessage, HandshakeBundle, KeyMaterialRequest, SubmitMessageRequest,
    UpdateRequest, UpdateResult, UpdateRoomResponse, Utf8String,
};
use mimid_live::keepalive::{Outcome, Prober};
use mimid_live::{
    AckResult, ClientHello, ClientMessage, ErrorMessage, Keepalive, MAX_MESSAGE_BYTES, Op, OpKind,
    ProviderHello, ProviderMessage, Request, VERSION, code,
};
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

use crate::hub::HubSender;

/// How many sent-message digests are kept.
const MAX_SENT: usize = 1024;

/// How long one request, or the hello, may take.
const TIMEOUT: Duration = Duration::from_secs(30);

/// Requests queued for the connection task.
const QUEUE: usize = 16;

/// A deterministic 64-bit digest of an MLSMessage's bytes: SipHash with
/// fixed keys, the same in every run. Enough to recognise one's own
/// messages among a room's.
fn digest(bytes: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    #[allow(deprecated, reason = "SipHasher's fixed keys are what is wanted")]
    let mut hasher = std::hash::SipHasher::new();
    bytes.hash(&mut hasher);
    hasher.finish()
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One Consent record (§11.1).
pub struct Consent {
    pub id: String,
    pub requester: String,
    pub target: String,
    pub room: Option<String>,
    pub requested: bool,
    pub decision: Option<String>,
}

type Answer = Result<AckResult, ErrorMessage>;

/// One item of the receive feed.
enum Item {
    Deliver(Vec<u8>),
    Position(String),
}

/// What a connection's task shares with the caller.
#[derive(Default)]
struct Shared {
    feed: Mutex<VecDeque<Item>>,
    /// Set once the task has ended.
    closed: AtomicBool,
}

/// One open connection: its task, and where it stands in the feed.
struct Connection {
    requests: mpsc::Sender<(Op, oneshot::Sender<Answer>)>,
    shared: Arc<Shared>,
    /// Whether a `Subscribe` was answered with an `Ack` on it.
    subscribed: bool,
    /// The position the kept items start after.
    cursor: Option<String>,
}

impl Connection {
    /// Connects, says hello, and starts the task that owns the socket.
    async fn open(url: &str, token: &str) -> anyhow::Result<(Self, ProviderHello)> {
        let mut config = WebSocketConfig::default();
        config.max_message_size = Some(MAX_MESSAGE_BYTES);
        config.max_frame_size = Some(MAX_MESSAGE_BYTES);
        let (mut socket, _) = tokio::time::timeout(
            TIMEOUT,
            tokio_tungstenite::connect_async_with_config(url, Some(config), false),
        )
        .await
        .map_err(|_| anyhow!("{url}: timed out"))?
        .with_context(|| format!("connecting to {url}"))?;
        let hello = ClientMessage::Hello(ClientHello {
            versions: vec![VERSION],
            token: token.to_owned(),
            // What this client answers as a responder: tungstenite answers
            // each Ping while the task reads (§13.4).
            keepalive: Some(Keepalive::default()),
            extra: Vec::new(),
        });
        socket
            .send(Message::Binary(hello.encode().into()))
            .await
            .context("sending ClientHello")?;
        let answer = tokio::time::timeout(TIMEOUT, async {
            loop {
                match socket.next().await {
                    Some(Ok(Message::Binary(bytes))) => return Ok(bytes),
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                    Some(Ok(_)) | None => bail!("the server closed the stream"),
                    Some(Err(e)) => return Err(e.into()),
                }
            }
        })
        .await
        .map_err(|_| anyhow!("the server's hello timed out"))??;
        let hello = match ProviderMessage::decode(&answer, |_| None) {
            Ok(ProviderMessage::Hello(hello)) if hello.version == VERSION => hello,
            Ok(ProviderMessage::Error(error)) => {
                bail!("the server refused the hello: {}", text(&error))
            }
            Ok(other) => bail!("not a ProviderHello: {other:?}"),
            Err(e) => bail!("the server's hello does not decode: {}", e.error),
        };
        let shared = Arc::new(Shared::default());
        let (requests, queue) = mpsc::channel(QUEUE);
        // A seed the system's randomness refuses costs the jitter only.
        let mut seed = [0u8; 8];
        let _ = getrandom::fill(&mut seed);
        let prober = Prober::new(hello.keepalive, u64::from_le_bytes(seed));
        tokio::spawn(run(socket, queue, Arc::clone(&shared), prober));
        Ok((
            Self {
                requests,
                shared,
                subscribed: false,
                cursor: None,
            },
            hello,
        ))
    }

    fn alive(&self) -> bool {
        !self.shared.closed.load(Ordering::SeqCst)
    }

    /// Sends `op` and waits for its `Ack` or `Error`.
    async fn call(&self, op: Op) -> anyhow::Result<Answer> {
        let what = op.kind().name();
        let (answer, waiting) = oneshot::channel();
        self.requests
            .send((op, answer))
            .await
            .map_err(|_| anyhow!("{what}: the stream is closed"))?;
        match tokio::time::timeout(TIMEOUT, waiting).await {
            Ok(Ok(answer)) => Ok(answer),
            Ok(Err(_)) => bail!("{what}: the stream closed"),
            Err(_) => bail!("{what}: timed out"),
        }
    }
}

/// Sleeps one quiet period, or forever for a prober that must not probe.
async fn quiet(wait: Option<Duration>) {
    match wait {
        Some(wait) => tokio::time::sleep(wait).await,
        None => std::future::pending().await,
    }
}

/// The connection's task: sends the queued requests, reads what the
/// server sends, and probes a quiet connection on the pair the server
/// stated (§13), until either end closes it.
async fn run<S>(
    mut socket: tokio_tungstenite::WebSocketStream<S>,
    mut queue: mpsc::Receiver<(Op, oneshot::Sender<Answer>)>,
    shared: Arc<Shared>,
    mut prober: Prober,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut pending: HashMap<u64, (OpKind, oneshot::Sender<Answer>)> = HashMap::new();
    let mut next_id = 1u64;
    loop {
        tokio::select! {
            request = queue.recv() => {
                let Some((op, answer)) = request else {
                    break;
                };
                let id = next_id;
                next_id += 1;
                pending.insert(id, (op.kind(), answer));
                let frame = ClientMessage::Request(Request {
                    v: VERSION,
                    id,
                    op,
                    extra: Vec::new(),
                })
                .encode();
                if socket.send(Message::Binary(frame.into())).await.is_err() {
                    break;
                }
            }
            frame = socket.next() => {
                // Anything at all answers the probes (§13.3).
                prober.heard();
                match frame {
                    Some(Ok(Message::Binary(bytes))) => {
                        if !read(&shared, &mut pending, &bytes) {
                            break;
                        }
                    }
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                    _ => break,
                }
            }
            () = quiet(prober.wait()) => match prober.quiet() {
                Outcome::Probe => {
                    if socket.send(Message::Ping(Vec::new().into())).await.is_err() {
                        break;
                    }
                }
                Outcome::Dead => {
                    tracing::debug!("the live stream answered no Ping; closing it");
                    break;
                }
                _ => {}
            },
        }
    }
    shared.closed.store(true, Ordering::SeqCst);
    // Dropping the senders fails what is outstanding.
    drop(pending);
    let _ = socket.close(None).await;
}

/// Handles one frame from the server; `false` if the connection ends.
fn read(
    shared: &Shared,
    pending: &mut HashMap<u64, (OpKind, oneshot::Sender<Answer>)>,
    bytes: &[u8],
) -> bool {
    let message = match ProviderMessage::decode(bytes, |id| pending.get(&id).map(|(kind, _)| *kind))
    {
        Ok(message) => message,
        Err(error) => {
            tracing::warn!(
                "the server sent a frame that does not decode: {}",
                error.error
            );
            // An unknown message type from a later version is ignored
            // (§3); anything else ends the connection.
            return matches!(error.error, mimid_live::DecodeError::UnknownType(_));
        }
    };
    match message {
        ProviderMessage::Ack(ack) => {
            if let Some((kind, answer)) = pending.remove(&ack.id) {
                if kind == OpKind::Subscribe
                    && let AckResult::Subscribe { state } = &ack.result
                {
                    lock(&shared.feed).push_back(Item::Position(state.clone()));
                }
                let _ = answer.send(Ok(ack.result));
            }
            true
        }
        ProviderMessage::Error(error) => match error.id {
            Some(id) => {
                if let Some((_, answer)) = pending.remove(&id) {
                    let _ = answer.send(Err(error));
                }
                true
            }
            None => {
                tracing::warn!("the server closed the stream: {}", text(&error));
                false
            }
        },
        ProviderMessage::Deliver(deliver) => {
            lock(&shared.feed).push_back(Item::Deliver(deliver.fanout));
            true
        }
        ProviderMessage::Position(position) => {
            lock(&shared.feed).push_back(Item::Position(position.state));
            true
        }
        // `Changed`, a second hello, or a type added later.
        _ => true,
    }
}

/// An `Error` as one line: its code and detail.
fn text(error: &ErrorMessage) -> String {
    match &error.detail {
        Some(detail) => format!("{} {detail}", error.code),
        None => error.code.clone(),
    }
}

/// The user's own mimid server over the live stream.
pub struct Live {
    url: String,
    token: String,
    pub hub_sender: HubSender,
    pub room_id_prefix: String,
    connection: tokio::sync::Mutex<Connection>,
    /// Digests ([`digest`]) of the MLSMessages this client sent, which the
    /// server also stores (§6.1 rule 4), so polling skips them. Kept in
    /// the state across runs.
    sent: Mutex<Vec<u64>>,
}

impl Live {
    /// Connects to `<server_url>/mimid/live` (an http or https base URL)
    /// and says hello.
    pub async fn open(server_url: &str, token: &str) -> anyhow::Result<Self> {
        let base = server_url.trim_end_matches('/');
        let url = match base.split_once("://") {
            Some(("https", rest)) => format!("wss://{rest}{}", mimid_live::PATH),
            Some(("http", rest)) => format!("ws://{rest}{}", mimid_live::PATH),
            _ => bail!("--server-url {server_url}: not an http or https URL"),
        };
        let (connection, hello) = Connection::open(&url, token).await?;
        let hub_sender = parse_hub_sender(&hello.hub_sender)?;
        Ok(Self {
            url,
            token: token.to_owned(),
            hub_sender,
            room_id_prefix: hello.room_id_prefix,
            connection: tokio::sync::Mutex::new(connection),
            sent: Mutex::default(),
        })
    }

    /// The current connection, opened again if it failed.
    async fn connection(&self) -> anyhow::Result<tokio::sync::MutexGuard<'_, Connection>> {
        let mut current = self.connection.lock().await;
        if !current.alive() {
            *current = Connection::open(&self.url, &self.token).await?.0;
        }
        Ok(current)
    }

    /// `op`, answered: the `Ack`'s result, or the `Error`.
    async fn call(&self, op: Op) -> anyhow::Result<Answer> {
        self.connection().await?.call(op).await
    }

    /// `op`, whose `Error` is an error.
    async fn ok(&self, op: Op) -> anyhow::Result<AckResult> {
        let what = op.kind().name();
        self.call(op)
            .await?
            .map_err(|error| anyhow!("{what}: {}", text(&error)))
    }

    /// The account's Consent records (§11.2).
    pub async fn consents(&self) -> anyhow::Result<Vec<Consent>> {
        match self.ok(Op::ListConsent).await? {
            AckResult::ListConsent { records, .. } => Ok(records
                .into_iter()
                .map(|r| Consent {
                    id: r.consent_id,
                    requester: r.requester_uri,
                    target: r.target_uri,
                    room: r.room,
                    requested: r.requested,
                    decision: r.decision,
                })
                .collect()),
            other => bail!("ListConsent: an Ack of another shape: {other:?}"),
        }
    }

    /// `CreateConsent` (§11.3) for any room: a request when the user is
    /// the requester (`decision` none), a decision when the target.
    pub async fn create_consent(
        &self,
        requester: &str,
        target: &str,
        decision: Option<&str>,
    ) -> anyhow::Result<()> {
        let op = Op::CreateConsent {
            requester_uri: requester.to_owned(),
            target_uri: target.to_owned(),
            room: None,
            requested: None,
            decision: decision.map(str::to_owned),
        };
        self.ok(op).await.map(drop)
    }

    /// `UpdateConsent` (§11.4) of the record `id`.
    pub async fn update_consent(
        &self,
        id: &str,
        requested: Option<bool>,
        decision: Option<&str>,
    ) -> anyhow::Result<()> {
        let op = Op::UpdateConsent {
            consent_id: id.to_owned(),
            requested,
            decision: decision.map(|d| Some(d.to_owned())),
        };
        self.ok(op).await.map(drop)
    }

    /// `PublishKeyPackage` (§9.1).
    pub async fn publish_key_package(&self, key_package: &[u8]) -> anyhow::Result<()> {
        let op = Op::PublishKeyPackage {
            key_package: key_package.to_vec(),
            last_resort: None,
        };
        self.ok(op).await.map(drop)
    }

    /// `CreateRoom` (§8.4) for the room `room_id`.
    pub async fn create_room(
        &self,
        room_id: &str,
        group_info: &[u8],
        tree: &[u8],
    ) -> anyhow::Result<()> {
        let op = Op::CreateRoom {
            room: room_id.to_owned(),
            group_info: group_info.to_vec(),
            ratchet_tree: tree.to_vec(),
        };
        self.ok(op).await.map(drop)
    }

    /// `FetchKeyMaterial` (§9.5) for the KeyMaterialRequest `request`: the
    /// hub's KeyMaterialResponse as it sent it.
    pub async fn key_material(&self, request: &[u8]) -> anyhow::Result<Vec<u8>> {
        let decoded = KeyMaterialRequest::tls_deserialize_exact(request)
            .map_err(|e| anyhow!("own KeyMaterialRequest: {e:?}"))?;
        let op = Op::FetchKeyMaterial {
            room: decoded.tbs().room_id.as_str().to_owned(),
            request: request.to_vec(),
        };
        match self.ok(op).await? {
            AckResult::FetchKeyMaterial { response } => Ok(response),
            other => bail!("FetchKeyMaterial: an Ack of another shape: {other:?}"),
        }
    }

    fn remember_sent(&self, message: &impl Serialize) {
        if let Ok(bytes) = message.tls_serialize_detached() {
            let mut sent = lock(&self.sent);
            sent.push(digest(&bytes));
            let excess = sent.len().saturating_sub(MAX_SENT);
            sent.drain(..excess);
        }
    }

    /// The digests of the messages sent, oldest first, for the state.
    pub fn sent_digests(&self) -> Vec<u64> {
        lock(&self.sent).clone()
    }

    /// Restores the digests of messages sent in earlier runs.
    pub fn restore_sent(&self, digests: &[u64]) {
        *lock(&self.sent) = digests.to_vec();
    }

    /// Whether the FanoutMessage `body` carries an MLSMessage this client
    /// sent.
    pub fn is_own(&self, body: &[u8]) -> bool {
        let Ok(fanouts) = FanoutMessage::decode_all(body) else {
            return false;
        };
        let sent = lock(&self.sent);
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

    /// The messages stored since the position `since` (every one when
    /// `None`, or when the server cannot resume from it), each a
    /// FanoutMessage, and the new position. Nothing new is the same
    /// position and no messages.
    pub async fn messages_since(
        &self,
        since: Option<&str>,
    ) -> anyhow::Result<(Option<String>, Vec<Vec<u8>>)> {
        let mut connection = self.connection().await?;
        if !connection.subscribed || connection.cursor.as_deref() != since {
            if connection.subscribed {
                // A position other than this connection's (§6.2 allows
                // one Subscribe per connection).
                *connection = Connection::open(&self.url, &self.token).await?.0;
            }
            match subscribe(&mut connection, since).await? {
                Ok(()) => {}
                Err(error) if error.code == code::CANNOT_RESUME && since.is_some() => {
                    // §6.5: from the start, on a new connection.
                    *connection = Connection::open(&self.url, &self.token).await?.0;
                    subscribe(&mut connection, None)
                        .await?
                        .map_err(|error| anyhow!("Subscribe: {}", text(&error)))?;
                }
                Err(error) => bail!("Subscribe: {}", text(&error)),
            }
        }
        let mut feed = lock(&connection.shared.feed);
        let Some(last) = feed
            .iter()
            .rposition(|item| matches!(item, Item::Position(_)))
        else {
            return Ok((connection.cursor.clone(), Vec::new()));
        };
        let mut messages = Vec::new();
        let mut state = None;
        for item in feed.drain(..=last) {
            match item {
                Item::Deliver(fanout) => messages.push(fanout),
                Item::Position(position) => state = Some(position),
            }
        }
        drop(feed);
        connection.cursor.clone_from(&state);
        Ok((state, messages))
    }

    /// `Update` (§8.5), answered as the UpdateRoomResponse the hub gave.
    pub async fn update(&self, room: &str, request: Vec<u8>) -> anyhow::Result<UpdateRoomResponse> {
        if let Ok(decoded) = UpdateRequest::tls_deserialize_exact(&request[..]) {
            match &decoded.bundle {
                HandshakeBundle::Commit {
                    proposal_or_commit, ..
                } => self.remember_sent(proposal_or_commit),
                HandshakeBundle::Proposal {
                    proposal_or_commit,
                    more_proposals,
                } => {
                    self.remember_sent(proposal_or_commit);
                    for proposal in more_proposals {
                        self.remember_sent(proposal);
                    }
                }
            }
        }
        let op = Op::Update {
            room: room.to_owned(),
            request,
        };
        let (result, description) = match self.call(op).await? {
            Ok(AckResult::Update {
                accepted_at,
                error_description,
                ..
            }) => (
                UpdateResult::Success {
                    accepted_timestamp: accepted_at,
                },
                error_description,
            ),
            Ok(other) => bail!("Update: an Ack of another shape: {other:?}"),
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
                    _ => bail!("Update: {}", text(&error)),
                };
                (result, error.error_description)
            }
        };
        Ok(UpdateRoomResponse {
            error_description: Utf8String::new(description.unwrap_or_default())
                .map_err(|e| anyhow!("errorDescription: {e:?}"))?,
            result,
        })
    }

    /// `Send` (§8.6) of the SubmitMessageRequest `request`'s message;
    /// returns the hub's accepted timestamp, or the refusal as an error.
    pub async fn submit(&self, room: &str, request: &[u8]) -> anyhow::Result<u64> {
        let request = SubmitMessageRequest::tls_deserialize_exact(request)
            .map_err(|e| anyhow!("own SubmitMessageRequest: {e:?}"))?;
        let message = request
            .app_message
            .tls_serialize_detached()
            .map_err(|e| anyhow!("own message: {e:?}"))?;
        self.remember_sent(&request.app_message);
        let op = Op::Send {
            room: room.to_owned(),
            message,
            silent: None,
        };
        match self.call(op).await? {
            Ok(AckResult::Send { accepted_at, .. }) => Ok(accepted_at),
            Ok(other) => bail!("Send: an Ack of another shape: {other:?}"),
            Err(error) => bail!("the hub refused the message: {}", text(&error)),
        }
    }
}

/// Sends `Subscribe` from `since` on `connection` and waits for its `Ack`,
/// after which the replay is in the feed.
async fn subscribe(
    connection: &mut Connection,
    since: Option<&str>,
) -> anyhow::Result<Result<(), ErrorMessage>> {
    lock(&connection.shared.feed).clear();
    connection.cursor = since.map(str::to_owned);
    let answer = connection
        .call(Op::Subscribe {
            since: since.map(str::to_owned),
            after: None,
            from_now: None,
        })
        .await?;
    // The server keeps no subscription after an Error (§6.2).
    connection.subscribed = answer.is_ok();
    Ok(answer.map(drop))
}

/// The hub's ExternalSender (RFC 9420 §12.1.8.1) from its TLS encoding,
/// as `ProviderHello` carries it: `SignaturePublicKey` then a
/// BasicCredential.
fn parse_hub_sender(bytes: &[u8]) -> anyhow::Result<HubSender> {
    let mut reader = bytes;
    let key = VLBytes::tls_deserialize(&mut reader)
        .map_err(|e| anyhow!("hubSender signature key: {e:?}"))?;
    let signature_key = <[u8; 32]>::try_from(key.as_slice())
        .map_err(|_| anyhow!("hubSender signature key is not 32 octets"))?;
    let mut reader = reader
        .strip_prefix(&[0x00, 0x01][..])
        .ok_or_else(|| anyhow!("hubSender credential is not a BasicCredential"))?;
    let identity =
        VLBytes::tls_deserialize(&mut reader).map_err(|e| anyhow!("hubSender identity: {e:?}"))?;
    Ok(HubSender {
        signature_key,
        identity: String::from_utf8(identity.as_slice().to_vec())
            .map_err(|_| anyhow!("hubSender identity is not UTF-8"))?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 9420 §12.1.8.1 ExternalSender, encoded by hand: a 32-octet
    /// key, BasicCredential (0x0001), the identity.
    #[test]
    fn the_hub_sender_parses() {
        let mut bytes = vec![0x20];
        bytes.extend([7u8; 32]);
        bytes.extend([0x00, 0x01, 0x10]);
        bytes.extend(b"mimi://a.example");
        let sender = parse_hub_sender(&bytes).unwrap();
        assert_eq!(sender.signature_key, [7; 32]);
        assert_eq!(sender.identity, "mimi://a.example");
        assert!(parse_hub_sender(&[0x01]).is_err());
        bytes[33] = 0x02;
        assert!(parse_hub_sender(&bytes).is_err());
    }
}
