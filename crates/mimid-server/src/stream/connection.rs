//! The live stream: `GET /mimid/live`, a WebSocket carrying the messages
//! of crate `mimid_live` (docs/design/binary-live-stream.md; epic
//! mimid-e64f), the only protocol between a provider and its users'
//! agents (decision mimid-1wgh.177). Each request is decoded here and
//! run by its operation's function in `super::ops`.
//!
//! A connection:
//!
//! 1. The client sends `ClientHello` within [`HELLO_TIMEOUT`]. Its token
//!    is checked by [`Authenticator::authenticate_token`](super::auth::Authenticator::authenticate_token)
//!    (decision mimid-1wgh.73). The provider
//!    answers `ProviderHello`, or `Error` (`unsupportedVersion`,
//!    `unauthorized`, `badKeepalive`) and closes.
//! 2. Each hello states the keepalive pair its end answers as a
//!    responder: the shortest probe interval and the longest idle
//!    (draft-atwood-mimi-keepalive-00 §4.1, §4.3; decision
//!    mimid-1wgh.137). The provider probes a quiet connection on the pair
//!    that connection stated, or on the pair the provider stated itself
//!    for a client that stated neither, and closes it once two probes
//!    have gone unanswered for its idle tolerance. A write the client
//!    has not taken within that idle tolerance closes it too: a client
//!    that stops reading parks the provider's writes, not its probes
//!    (docs/design/binary-live-stream.md §13.3; bead mimid-hehk.27). A pair that leaves a
//!    prober no base period it may legally pace itself by is `Error`
//!    `badKeepalive`.
//! 3. Each request runs in its own task, so a slow hub holds up nothing
//!    else; its `Ack` or `Error` goes out when it ends (decision
//!    mimid-1wgh.74). At most [`MAX_OUTSTANDING`] are outstanding at once:
//!    a request stays outstanding until its answer is queued to the
//!    connection's writer, so a client that does not read is stopped at
//!    the limit (bead mimid-hehk.54).
//! 4. `Subscribe` is handled in the connection's own loop: `Deliver`s of
//!    the Messages created since `since` ([`super::projection`]), then the
//!    `Ack`; afterwards, on each change-bus event that concerns the
//!    account (its user, a room it has a Chat in, or a lag), the
//!    `Deliver`s of the
//!    new Messages and a `Position` (decision mimid-1wgh.75), and a
//!    `Changed` when the Chat, KeyPackage, Client or Consent state moved.
//!    `Barrier` is handled there too: the same pass, then its `Ack`
//!    (decision mimid-1wgh.183). Neither counts toward
//!    [`MAX_OUTSTANDING`].
//! 5. The token is checked again before each request and each run of
//!    `Deliver`s; once it fails the provider sends `Error` `unauthorized`
//!    without `id` and closes. A revocation of the token
//!    ([`Store::revoke_token_id`](crate::store::Store::revoke_token_id))
//!    does the same at once, without waiting for the next request (bead
//!    mimid-v9co).
//! 6. The account holds at most
//!    [`account_connection_cap`](crate::admission::account_connection_cap)
//!    connections, computed at each hello from the clients bound to its
//!    user. A hello past it is answered, and the account's oldest
//!    connection is sent `Error` `rateLimited` without `id`, with
//!    `retryAfter`, and closed (docs/design/binary-live-stream.md §4.6;
//!    bead mimid-hehk.299).
//!
//! A text frame, a frame over the limits ([`MAX_MESSAGE_BYTES`],
//! [`MAX_REQUEST_BYTES`], and [`MAX_HELLO_BYTES`](mimid_live::MAX_HELLO_BYTES) for the hello, checked
//! before it is decoded, the hello's before its payload is read), a frame that does not decode before the hello
//! ends, or a second hello, ends the connection after an `Error`. A
//! request that does not decode gets `Error` `badMessage`, with its `id`
//! only when the frame passed the strict CBOR rules and has a uint `id`
//! (docs/design/binary-live-stream.md §5.1; bead mimid-1wgh.177.1.25).
//!
//! # Limitations
//!
//! - Every change on the bus, for any account, costs every subscribed
//!   connection a look at it, and one that names a room costs it an
//!   indexed lookup of whether its user has a Chat there. Only a change
//!   that concerns the account runs the delivery step, but that step
//!   recomputes every state the `Changed` notice watches, not only the
//!   one the change could have moved.
//! - After the hello, a frame up to a little over [`MAX_MESSAGE_BYTES`]
//!   is read whole before its size is checked. Before it, a header
//!   taking the first message past [`MAX_HELLO_BYTES`](mimid_live::MAX_HELLO_BYTES) is refused as it
//!   arrives ([`super::upgrade`]; bead mimid-hehk.300).
//! - A request's task is not cancelled when the connection closes; its
//!   answer is dropped. Its outstanding place is held until the writer
//!   takes the answer or is gone, and released on either, so neither a
//!   disconnect nor a cancelled task leaks the count (bead
//!   mimid-hehk.54).
//! - A write's deadline, the idle tolerance, covers one whole frame, not
//!   the progress made on it: a client whose link carries less than a
//!   frame of up to [`MAX_MESSAGE_BYTES`] in that time is closed although
//!   it is reading (about 140 kB/s at the deployed 120 seconds). A
//!   deadline on bytes taken by the socket, through an I/O wrapper like
//!   `HelloGuard`, would lift that.
//! - A client that stops reading is not closed until a write has waited
//!   out its idle tolerance; until then, its queued frames (up to
//!   `OUT_BUFFER`), the answers of up to [`MAX_OUTSTANDING`] requests
//!   waiting to be queued, and the rows of a replay being sent stay in
//!   memory (bead mimid-hehk.54).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::extract::Request;
use axum::extract::State;
use axum::response::Response;
use futures_util::{SinkExt, StreamExt};
use mimi_mls::tls_codec::{Deserialize, Serialize};
use mimi_protocol::{GroupInfoCode, KeyMaterialResponse, SubmitResult, UpdateResult};
use mimid_live::keepalive::{Outcome, Prober};
use mimid_live::{
    AckResult, ChatEntry, ClientEntry, ClientMessage, ConsentEntry, DecodeError, Deliver,
    ErrorMessage, Keepalive, KeyPackageEntry, MAX_MESSAGE_BYTES, MAX_OUTSTANDING,
    MAX_REQUEST_BYTES, Op, Position, ProviderHello, ProviderMessage, VERSION, code,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::broadcast::{
    self,
    error::{RecvError, TryRecvError},
};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};

use super::auth::{Account, AuthRejection};
use super::bus::Change;
use super::ops::{
    chat_set, client, consent, group_info, key_material, key_package, room_create,
    room_report_abuse, room_send, room_unbind, room_update,
};
use super::upgrade::{self, HelloGuard};
use super::{
    ASSET_URL_TEMPLATE, CIPHER_SUITES, MAX_KEY_PACKAGE_LIFETIME, OpError, Refusal, StreamState,
};
use crate::store::{ConsentDecision, OnDeletions};

/// How long the client has to send its `ClientHello`. INVENTED, NOT FROM
/// SPEC (decision mimid-1wgh.73).
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(10);

/// How far past [`MAX_MESSAGE_BYTES`] the WebSocket layer reads a frame,
/// so that one just over the limit is answered `tooLarge` rather than
/// cut off.
const READ_SLACK: usize = 1024;

/// Frames queued for a slow client before senders wait. A sender that
/// waits is a request still counted in [`MAX_OUTSTANDING`], so a client
/// that does not read is stopped at the limit (bead mimid-hehk.54).
const OUT_BUFFER: usize = 64;

/// The connection after the upgrade, its reads through the hello limit.
type WebSocket<S> = WebSocketStream<HelloGuard<S>>;

/// `GET /mimid/live`.
pub(super) async fn get_live(State(state): State<StreamState>, mut request: Request) -> Response {
    let Some(accept) = upgrade::accept(&request) else {
        return upgrade::refusal();
    };
    let on_upgrade = hyper::upgrade::on(&mut request);
    tokio::spawn(async move {
        let upgraded = match on_upgrade.await {
            Ok(upgraded) => upgraded,
            Err(error) => {
                tracing::debug!(
                    error = &error as &dyn std::error::Error,
                    "live stream: the upgrade failed"
                );
                return;
            }
        };
        serve(state, hyper_util::rt::TokioIo::new(upgraded)).await;
    });
    upgrade::switching(accept)
}

/// Serves one live stream over `io`, an upgraded connection, until it
/// ends.
async fn serve<S>(state: StreamState, io: S)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut config = WebSocketConfig::default();
    config.max_message_size = Some(MAX_MESSAGE_BYTES + READ_SLACK);
    config.max_frame_size = Some(MAX_MESSAGE_BYTES + READ_SLACK);
    let socket =
        WebSocketStream::from_raw_socket(HelloGuard::new(io), Role::Server, Some(config)).await;
    connection(state, socket).await;
}

/// What the writer task sends.
enum Out {
    Frame(Vec<u8>),
    /// A WebSocket Ping, so an idle connection is probed and a middlebox
    /// that reaps idle carriers has something to see (decision
    /// mimid-1wgh.133).
    Ping,
    Close,
}

/// The sending side of a connection, shared with the request tasks.
#[derive(Clone)]
struct Sender(mpsc::Sender<Out>);

impl Sender {
    /// Sends `message`; `false` once the client is gone.
    async fn send(&self, message: &ProviderMessage) -> bool {
        self.0.send(Out::Frame(message.encode())).await.is_ok()
    }

    async fn error(&self, error: ErrorMessage) -> bool {
        self.send(&ProviderMessage::Error(error)).await
    }

    /// Queues a Ping, or `false` once the client is gone.
    ///
    /// `try_send`, not `send`: a full queue means the client is not
    /// reading what it already has, so a probe would tell us nothing and
    /// waiting for room would park the connection's own loop. The socket
    /// stops accepting writes soon enough.
    fn ping(&self) -> bool {
        !matches!(
            self.0.try_send(Out::Ping),
            Err(mpsc::error::TrySendError::Closed(_))
        )
    }

    /// Queues `out` without waiting; `false` only if the queue is full,
    /// so that a client not reading what it has is not waited for.
    fn queue(&self, out: Out) -> bool {
        !matches!(
            self.0.try_send(out),
            Err(mpsc::error::TrySendError::Full(_))
        )
    }

    /// Sends a connection-level `Error` with `code`, then closes.
    async fn fail(&self, code: &str) {
        self.error(ErrorMessage::new(None, code)).await;
        let _ = self.0.send(Out::Close).await;
    }
}

/// Hands a request's answer to the writer, holding `outstanding` until
/// the writer's queue has it: a client that does not read must not let
/// the connection start more work while finished answers wait (bead
/// mimid-hehk.54).
///
/// Tests see the request reach the send (`sending`) and, after its
/// outstanding place is released, the queue accept the answer (`queued`).
async fn send_answer(
    _state: &StreamState,
    sender: &Sender,
    outstanding: OutstandingGuard,
    message: &ProviderMessage,
) -> bool {
    #[cfg(test)]
    _state
        .0
        .requests
        .send_modify(|progress| progress.sending += 1);
    let sent = sender.send(message).await;
    // The queue has the answer (or the writer is gone); the request no
    // longer counts against MAX_OUTSTANDING.
    drop(outstanding);
    #[cfg(test)]
    if sent {
        _state
            .0
            .requests
            .send_modify(|progress| progress.queued += 1);
    }
    sent
}

async fn connection<S>(state: StreamState, socket: WebSocket<S>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sink, mut source) = socket.split();
    let (out, mut queue) = mpsc::channel::<Out>(OUT_BUFFER);
    // How long one write may wait for the client to read: the idle
    // tolerance of the pair the connection is probed on, the provider's
    // own until the hello names the client's. A client that reads
    // nothing for as long as it undertook to stay unheard is treated as
    // the keepalive treats one that answers nothing
    // (draft-atwood-mimi-keepalive-00 §4.4; bead mimid-hehk.27). The
    // writer then ends, the queue closes, and every send waiting on it,
    // the connection's loop's among them, returns `false`.
    let (write_within, writes) = watch::channel(state.0.live_keepalive.max_idle());
    let mut writer = tokio::spawn(async move {
        while let Some(out) = queue.recv().await {
            let (message, last) = match out {
                Out::Frame(bytes) => (Message::Binary(bytes.into()), false),
                Out::Ping => (Message::Ping(Vec::new().into()), false),
                Out::Close => (Message::Close(None), true),
            };
            let within = *writes.borrow();
            match tokio::time::timeout(within, sink.send(message)).await {
                Ok(Ok(())) if !last => {}
                Ok(_) => break,
                Err(_) => {
                    tracing::debug!(
                        "live stream closed: the client read nothing for its idle tolerance"
                    );
                    return;
                }
            }
        }
        let within = *writes.borrow();
        let _ = tokio::time::timeout(within, sink.close()).await;
    });
    let sender = Sender(out);
    let mut flush = true;
    if let Some(Opened {
        account,
        token,
        keepalive,
        mut live,
    }) = hello(&state, &sender, &mut source).await
    {
        write_within.send_replace(keepalive.max_idle());
        let connection = Connection {
            state,
            sender: sender.clone(),
            account,
            token,
            outstanding: Outstanding::new(),
            keepalive,
        };
        // The ends that must not wait behind a send to a client that is
        // not reading are raced against the whole loop, not polled in
        // it: the loop may be parked in a send (bead mimid-hehk.27).
        let end = tokio::select! {
            end = connection.run(&mut source) => end,
            end = connection.ended(&mut live) => end,
        };
        flush = match end {
            End::Done => true,
            End::Dead => false,
            End::Error(error) => sender.queue(Out::Frame(ProviderMessage::Error(*error).encode())),
        };
    }
    // The last frames go out only to a client that is keeping up: one
    // whose queue is full, or that the keepalive found dead, which §4.4
    // says to stop sending to, loses its writer at once, and the rest
    // get one idle tolerance to take what is queued.
    flush = flush && sender.queue(Out::Close);
    drop(sender);
    let within = *write_within.borrow();
    if !flush || tokio::time::timeout(within, &mut writer).await.is_err() {
        writer.abort();
    }
}

/// How a connection's loop ended.
enum End {
    /// Done with: the client closed or failed, or the loop already queued
    /// its last words, or the provider is stopping.
    Done,
    /// The keepalive declared the carrier dead
    /// (draft-atwood-mimi-keepalive-00 §4.4): nothing more is sent.
    Dead,
    /// To close after this connection-level `Error`.
    Error(Box<ErrorMessage>),
}

type Source<S> = futures_util::stream::SplitStream<WebSocket<S>>;

/// What one read gave.
enum Frame {
    /// A binary frame, the only kind that carries a message.
    Binary(Vec<u8>),
    /// A Ping or a Pong: nothing to handle. The WebSocket layer has
    /// already answered a Ping, and a Pong answers ours; either way the
    /// client's read loop is turning, which is what the keepalive asks.
    Alive,
    /// The client closed, or the socket ended.
    Closed,
    /// The connection is to end after a connection-level `Error` with
    /// this code. Returned rather than sent here, so that a read whose
    /// future loses a `select!` cannot drop the refusal half sent (bead
    /// mimid-hehk.27).
    Fail(&'static str),
}

/// The next frame. Cancel-safe: nothing is sent.
async fn next_frame<S: AsyncRead + AsyncWrite + Unpin>(source: &mut Source<S>) -> Frame {
    match source.next().await {
        None | Some(Ok(Message::Close(_))) => Frame::Closed,
        Some(Ok(Message::Binary(bytes))) => Frame::Binary(bytes.to_vec()),
        // A raw frame is only ever written, never read.
        Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => Frame::Alive,
        Some(Ok(Message::Text(_))) => {
            tracing::debug!("live stream: text frame, closing");
            Frame::Fail(code::BAD_MESSAGE)
        }
        Some(Err(error)) => {
            tracing::debug!(
                error = &error as &dyn std::error::Error,
                "live stream: read failed"
            );
            // Most likely a frame past the WebSocket layer's limit, or,
            // before the hello, past `MAX_HELLO_BYTES` (`HelloGuard`).
            Frame::Fail(code::TOO_LARGE)
        }
    }
}

/// What the hello exchange settled.
struct Opened {
    account: Account,
    token: String,
    /// The pair this connection is probed on: what its `ClientHello`
    /// stated, or the pair the provider stated itself for a client that
    /// stated neither (draft-atwood-mimi-keepalive-00 §4.3; decision
    /// mimid-1wgh.137).
    keepalive: Keepalive,
    /// The connection counted in its account's cap.
    live: crate::admission::LiveConnection,
}

/// The hello exchange: what it settled, or `None` after the refusal was
/// sent.
async fn hello<S: AsyncRead + AsyncWrite + Unpin>(
    state: &StreamState,
    sender: &Sender,
    source: &mut Source<S>,
) -> Option<Opened> {
    // One deadline for the whole exchange, not one per read: a client
    // that sent nothing but Pings would otherwise hold the connection
    // open for as long as it liked.
    let by = tokio::time::Instant::now() + HELLO_TIMEOUT;
    let frame = loop {
        let Ok(frame) = tokio::time::timeout_at(by, next_frame(source)).await else {
            tracing::debug!("live stream: no ClientHello in time");
            sender.fail(code::BAD_MESSAGE).await;
            return None;
        };
        match frame {
            Frame::Binary(frame) => break frame,
            Frame::Alive => {}
            Frame::Closed => return None,
            Frame::Fail(code) => {
                sender.fail(code).await;
                return None;
            }
        }
    };
    // `HelloGuard` has held the frame to `MAX_HELLO_BYTES` before it was
    // read, so before anything is decoded (beads mimid-hehk.11,
    // mimid-hehk.300).
    let hello = match ClientMessage::decode(&frame) {
        Ok(ClientMessage::Hello(hello)) => hello,
        // A pair that leaves a prober no legal base period has its own
        // code: the client's hello was well formed and its numbers were
        // not (draft-atwood-mimi-keepalive-00 §4.1; bead mimid-mm42).
        Err(error) if matches!(error.error, DecodeError::Keepalive(_)) => {
            tracing::debug!(
                error = &error as &dyn std::error::Error,
                "live stream: the ClientHello's keepalive is not usable"
            );
            sender.fail(code::BAD_KEEPALIVE).await;
            return None;
        }
        Ok(ClientMessage::Request(_)) | Err(_) => {
            tracing::debug!("live stream: the first frame is not a ClientHello");
            sender.fail(code::BAD_MESSAGE).await;
            return None;
        }
    };
    if !hello.versions.contains(&VERSION) {
        sender.fail(code::UNSUPPORTED_VERSION).await;
        return None;
    }
    let account = match state.0.authenticator.authenticate_token(&hello.token).await {
        Ok(account) => account,
        Err(rejection) => {
            sender.fail(rejection_code(rejection)).await;
            return None;
        }
    };
    // The account's connection cap, from the clients bound now (bead
    // mimid-hehk.299).
    let bound_clients = match state.0.store.client_count(account.user().as_str()).await {
        Ok(count) => count,
        Err(error) => {
            tracing::error!(
                name: "live_stream_client_count_failed",
                account_id = account.account_id(),
                user = %account.user().as_str(),
                error = &error as &dyn std::error::Error,
                "live stream: counting the account's clients failed"
            );
            sender.fail(code::SERVER_FAIL).await;
            return None;
        }
    };
    let (live, superseded) = state
        .0
        .admission
        .open_connection(account.account_id(), bound_clients);
    if superseded > 0 {
        crate::metrics::instruments().admission_refusals.add(
            superseded as u64,
            &[opentelemetry::KeyValue::new("queue", "account_connections")],
        );
        tracing::debug!(
            account_id = account.account_id(),
            bound_clients,
            superseded,
            "live stream: past the account's connection cap; closing its oldest"
        );
    }
    let welcome = ProviderMessage::Hello(ProviderHello {
        version: VERSION,
        user_uri: account.user().as_str().to_owned(),
        room_id_prefix: format!("mimi://{}/r/", state.0.hub.domain()),
        hub_sender: state.0.hub_sender.clone(),
        cipher_suites: CIPHER_SUITES.iter().map(|s| u64::from(*s)).collect(),
        // What the upload check accepts; a server without KeyPackages
        // accepts none and says nothing (bead mimid-1wgh.177.1.6).
        credential_types: state
            .0
            .key_packages
            .as_deref()
            .map(crate::follower::key_packages::KeyPackages::credential_types),
        max_key_packages: state.0.max_key_packages,
        max_key_package_lifetime: Some(MAX_KEY_PACKAGE_LIFETIME),
        max_message_bytes: MAX_MESSAGE_BYTES as u64,
        max_request_bytes: MAX_REQUEST_BYTES as u64,
        max_mls_object_size: Some(super::MAX_MLS_OBJECT_SIZE as u64),
        stores_assets: true,
        asset_lifetime: state.0.asset_lifetime,
        message_retention: state.0.message_retention,
        max_clients: state
            .0
            .key_packages
            .as_deref()
            .and_then(crate::follower::key_packages::KeyPackages::max_clients),
        fetches_assets: true,
        accepted_rooms: true,
        keepalive: Some(state.0.live_keepalive),
        extra: Vec::new(),
    });
    if !sender.send(&welcome).await {
        return None;
    }
    tracing::debug!(account_id = account.account_id(), "live stream opened");
    Some(Opened {
        account,
        token: hello.token,
        // A client that stated neither value is probed on the pair the
        // provider just stated: a number that client has been told, not a
        // default invented here (decision mimid-1wgh.137).
        keepalive: hello.keepalive.unwrap_or(state.0.live_keepalive),
        live,
    })
}

/// When the quiet period `prober` is waiting out ends, counted from now,
/// or `None` for a prober that must not probe
/// (draft-atwood-mimi-keepalive-00 §4.3).
fn quiet_until(prober: &Prober) -> Option<Instant> {
    prober.wait().map(|wait| Instant::now() + wait)
}

/// Sleeps until `due`, or forever without one.
async fn quiet(due: Option<Instant>) {
    match due {
        Some(due) => tokio::time::sleep_until(due).await,
        None => std::future::pending().await,
    }
}

fn rejection_code(rejection: AuthRejection) -> &'static str {
    match rejection {
        AuthRejection::Unauthorized => code::UNAUTHORIZED,
        _ => code::SERVER_FAIL,
    }
}

/// The requests of one connection that are running or whose answers
/// have not yet been queued to its writer: what [`MAX_OUTSTANDING`]
/// bounds (bead mimid-hehk.54).
struct Outstanding(Arc<AtomicUsize>);

impl Outstanding {
    fn new() -> Self {
        Self(Arc::new(AtomicUsize::new(0)))
    }

    /// Claims a place for one request, or `None` when
    /// [`MAX_OUTSTANDING`] are already outstanding. The caller holds the
    /// guard until the request's answer is queued to the writer.
    fn claim(&self) -> Option<OutstandingGuard> {
        if self.0.fetch_add(1, Ordering::SeqCst) >= MAX_OUTSTANDING {
            self.0.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(OutstandingGuard(Arc::clone(&self.0)))
    }
}

/// One request's place in [`MAX_OUTSTANDING`]. Dropping it releases the
/// place, including when the task is cancelled or the writer is gone.
#[must_use = "the outstanding place is released when this guard is dropped"]
struct OutstandingGuard(Arc<AtomicUsize>);

impl Drop for OutstandingGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

struct Connection {
    state: StreamState,
    sender: Sender,
    account: Account,
    token: String,
    outstanding: Outstanding,
    /// The pair this connection is probed on: what its `ClientHello`
    /// stated (draft-atwood-mimi-keepalive-00 §4.3).
    keepalive: Keepalive,
}

/// Where a `Subscribe` starts (docs/design/binary-live-stream.md §6.2).
enum Start {
    /// `since`: the Messages that became visible after that position.
    Since(String),
    /// Neither `since` nor `fromNow`: every Message, after the one named
    /// in `after` in each Chat it names.
    Replay(Option<BTreeMap<String, String>>),
    /// `fromNow`: none (bead mimid-1wgh.177.1.38).
    Now,
}

/// The subscription of a connection: the last Message state sent and the
/// last notice states.
struct Subscription {
    position: String,
    notices: BTreeMap<&'static str, String>,
}

impl Connection {
    /// What ends a connection from outside its loop: the provider
    /// stopping, a newer connection of the account past its cap (bead
    /// mimid-hehk.299), or the token's revocation (bead mimid-v9co).
    /// Awaited beside [`Connection::run`] rather than in it, so a loop
    /// parked in a send to a client that is not reading does not keep
    /// them waiting (docs/design/binary-live-stream.md §4.4; bead
    /// mimid-hehk.27).
    async fn ended(&self, live: &mut crate::admission::LiveConnection) -> End {
        let stopping = async {
            match self.state.0.stop.clone() {
                Some(mut stop) => {
                    if stop.wait_for(|stopping| *stopping).await.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = stopping => End::Done,
            () = live.superseded() => {
                tracing::debug!(
                    account_id = self.account.account_id(),
                    "live stream closed: superseded past the account's connection cap"
                );
                let retry_after =
                    crate::admission::retry_after(self.state.0.admission.limits().retry_after_s);
                End::Error(Box::new(ErrorMessage {
                    detail: Some(
                        "the account's connection cap: closed for a newer connection".to_owned(),
                    ),
                    retry_after: Some(retry_after),
                    ..ErrorMessage::new(None, code::RATE_LIMITED)
                }))
            }
            () = self.account.revoked(&self.state.0.store) => {
                tracing::debug!(
                    account_id = self.account.account_id(),
                    "live stream closed: token revoked"
                );
                End::Error(Box::new(ErrorMessage::new(None, code::UNAUTHORIZED)))
            }
        }
    }

    /// The connection's loop: the client's frames, the keepalive and the
    /// subscription's change-bus events, until one of them ends it.
    async fn run<S: AsyncRead + AsyncWrite + Unpin>(&self, source: &mut Source<S>) -> End {
        // Subscribed before any Subscribe, so no change falls between a
        // replay and the first wake-up.
        let mut changes = self.state.0.bus.subscribe();
        let mut subscription: Option<Subscription> = None;
        // The probe pacing of the pair this client stated: the intervals
        // of draft-atwood-mimi-keepalive-00 §4.3, jittered from a seed of
        // this connection's own, and its §4.4 failure rule. A seed the
        // system's randomness refuses costs the desynchronization and
        // nothing else, so it is not worth failing the connection for.
        let seed = mimi_mls::label::random_array::<8>()
            .map(u64::from_le_bytes)
            .unwrap_or_default();
        let mut prober = Prober::new(Some(self.keepalive), seed);
        // Kept across the turns of the loop, and moved only by what the
        // client sends and by the period running out: a turn that only
        // sends says nothing about the client, whose carrier may be gone
        // with frames still going into the kernel's buffers (§4.4
        // counts the idle tolerance from when the far end was last
        // heard; bead mimid-1wgh.177.1.35).
        let mut due = quiet_until(&prober);
        loop {
            tokio::select! {
                // A quiet connection is probed, and one that has answered
                // neither of two probes within the idle tolerance it
                // stated is dead: a reaped carrier and a crashed agent
                // look the same from here, and both end the same way
                // (decision mimid-1wgh.133,
                // draft-atwood-mimi-keepalive-00 §4.4). Only a frame
                // from the client starts the period again, so a client
                // that is sent Messages and answers nothing is closed on
                // the same schedule as one that is sent nothing. A
                // client that stops reading parks this loop in a send
                // instead, and the writer's deadline ends it on the same
                // tolerance (bead mimid-hehk.27).
                () = quiet(due) => {
                    let outcome = prober.quiet();
                    due = quiet_until(&prober);
                    if outcome == Outcome::Dead {
                        tracing::debug!(
                            account_id = self.account.account_id(),
                            "live stream closed: no answer to the Pings"
                        );
                        return End::Dead;
                    }
                    // Anything but a probe is a prober with no pair,
                    // which this one has: its wait would be None, and
                    // this arm would wait forever.
                    if outcome == Outcome::Probe && !self.sender.ping() {
                        return End::Done;
                    }
                }
                frame = next_frame(source) => {
                    let frame = match frame {
                        Frame::Binary(frame) => Some(frame),
                        Frame::Alive => None,
                        Frame::Closed => return End::Done,
                        Frame::Fail(code) => return End::Error(Box::new(ErrorMessage::new(None, code))),
                    };
                    prober.heard();
                    due = quiet_until(&prober);
                    if let Some(frame) = frame
                        && !self.frame(&frame, &mut subscription).await
                    {
                        return End::Done;
                    }
                }
                received = changes.recv(), if subscription.is_some() => {
                    let Some(concerned) = self.drain(received, &mut changes).await else {
                        return End::Done;
                    };
                    #[cfg(test)]
                    self.state.0.woken.send_modify(|woken| woken.push(concerned));
                    if concerned
                        && let Some(subscription) = subscription.as_mut()
                        && !self.follow(subscription).await
                    {
                        return End::Done;
                    }
                }
            }
        }
    }

    /// Takes `first` and every change already queued behind it, and says
    /// whether any of them concerns this account, so that the delivery
    /// step runs only then (bead mimid-hehk.3); `None` once the bus is
    /// gone. A change concerns the account if it names its user, names a
    /// room the user has a Chat in (one indexed lookup per distinct room;
    /// a membership of the user's leaves a Chat behind, so the rooms of
    /// its Messages and Chats are all among them), or is a lag of either
    /// side. A lookup that fails counts as concerning: a pass too many
    /// costs a few queries, a pass too few a Message.
    async fn drain(
        &self,
        first: Result<Change, RecvError>,
        changes: &mut broadcast::Receiver<Change>,
    ) -> Option<bool> {
        let user = self.account.user().as_str();
        let mut concerned = false;
        let mut rooms = BTreeSet::new();
        let mut next = first;
        loop {
            match next {
                Err(RecvError::Closed) => return None,
                Err(RecvError::Lagged(_)) | Ok(Change::Lagged) => concerned = true,
                Ok(
                    Change::KeyPackages { user_uri }
                    | Change::Consent { user_uri }
                    | Change::ChatMetadata { user_uri },
                ) => concerned |= user_uri == user,
                Ok(Change::Membership { room_id, user_uri }) => {
                    concerned |= user_uri == user;
                    rooms.insert(room_id);
                }
                Ok(Change::RoomEvent { room_id, .. }) => {
                    rooms.insert(room_id);
                }
            }
            next = match changes.try_recv() {
                Ok(change) => Ok(change),
                Err(TryRecvError::Lagged(missed)) => Err(RecvError::Lagged(missed)),
                // A closed bus ends the connection at the next recv.
                Err(TryRecvError::Empty | TryRecvError::Closed) => break,
            };
        }
        if concerned {
            return Some(true);
        }
        for room_id in rooms {
            match self.state.0.store.has_chat(user, &room_id).await {
                Ok(false) => {}
                Ok(true) => return Some(true),
                Err(error) => {
                    tracing::warn!(
                        name: "live_stream_chat_lookup_failed",
                        account_id = self.account.account_id(),
                        user = %self.account.user().as_str(),
                        room_id = %room_id,
                        error = &error as &dyn std::error::Error,
                        "live stream: a changed room could not be looked up; following anyway"
                    );
                    return Some(true);
                }
            }
        }
        Some(false)
    }

    /// Checks the token again; `false` (after the refusal) if it fails.
    async fn still_authorized(&self) -> bool {
        match self
            .state
            .0
            .authenticator
            .authenticate_token(&self.token)
            .await
        {
            Ok(account) if account == self.account => true,
            Ok(_) => {
                self.sender.fail(code::UNAUTHORIZED).await;
                false
            }
            Err(rejection) => {
                tracing::debug!("live stream: the token no longer authenticates");
                self.sender.fail(rejection_code(rejection)).await;
                false
            }
        }
    }

    /// Handles one frame; `false` if the connection should end.
    async fn frame(&self, frame: &[u8], subscription: &mut Option<Subscription>) -> bool {
        if frame.len() > MAX_MESSAGE_BYTES {
            self.sender.fail(code::TOO_LARGE).await;
            return false;
        }
        let request = match ClientMessage::decode(frame) {
            Ok(ClientMessage::Request(request)) => request,
            Ok(ClientMessage::Hello(_)) => {
                self.sender.fail(code::BAD_MESSAGE).await;
                return false;
            }
            Err(error) => {
                tracing::debug!(
                    error = &error.error as &dyn std::error::Error,
                    "live stream: a frame does not decode"
                );
                let mut answer = ErrorMessage::new(error.id, code::BAD_MESSAGE);
                answer.detail = Some(error.error.to_string());
                return self.sender.error(answer).await;
            }
        };
        if !request.op.kind().is_upload() && frame.len() > MAX_REQUEST_BYTES {
            self.sender.fail(code::TOO_LARGE).await;
            return false;
        }
        if !self.still_authorized().await {
            return false;
        }
        let id = request.id;
        if let Op::Subscribe {
            since,
            after,
            from_now,
        } = request.op
        {
            let from_now = from_now.unwrap_or(false);
            let refusal = if subscription.is_some() {
                Some("one Subscribe per connection")
            } else if since.is_some() && after.is_some() {
                Some("since and after together")
            } else if from_now && (since.is_some() || after.is_some()) {
                // §6.2 (bead mimid-1wgh.177.1.38).
                Some("fromNow with since or after")
            } else {
                None
            };
            if let Some(refusal) = refusal {
                let mut answer = ErrorMessage::new(Some(id), code::BAD_MESSAGE);
                answer.detail = Some(refusal.to_owned());
                return self.sender.error(answer).await;
            }
            let start = if from_now {
                Start::Now
            } else {
                match since {
                    Some(since) => Start::Since(since),
                    None => Start::Replay(after),
                }
            };
            return match self.subscribe(id, start).await {
                Ok(Some(started)) => {
                    *subscription = Some(started);
                    true
                }
                Ok(None) => true,
                Err(()) => false,
            };
        }
        // §6.8 (decision mimid-1wgh.183): run the delivery step here, in
        // the connection's own loop, so every Deliver and the Position it
        // sends go out before the Ack, and nothing stored before this
        // frame arrived is left for a later pass.
        if request.op == Op::Barrier {
            let Some(subscription) = subscription.as_mut() else {
                let mut answer = ErrorMessage::new(Some(id), code::INVALID_ARGUMENTS);
                answer.detail = Some("no Subscribe on this connection".to_owned());
                return self.sender.error(answer).await;
            };
            if !self.follow(subscription).await {
                return false;
            }
            return self
                .sender
                .send(&ProviderMessage::Ack(mimid_live::Ack {
                    v: VERSION,
                    id,
                    result: AckResult::Done,
                    extra: Vec::new(),
                }))
                .await;
        }
        #[cfg(test)]
        self.state
            .0
            .requests
            .send_modify(|progress| progress.read += 1);
        // A place is held until the answer is queued to the writer, not
        // just until the operation is done: a client that does not read
        // must not be able to pile up finished answers outside the limit
        // (bead mimid-hehk.54).
        let Some(outstanding) = self.outstanding.claim() else {
            #[cfg(test)]
            self.state
                .0
                .requests
                .send_modify(|progress| progress.refused += 1);
            return self
                .sender
                .error(ErrorMessage::new(Some(id), code::RATE_LIMITED))
                .await;
        };
        let (state, account, sender) = (
            self.state.clone(),
            self.account.clone(),
            self.sender.clone(),
        );
        tokio::spawn(async move {
            // The account's queue (bead mimid-1wgh.6.95). An upload has its
            // own limit (`MAX_CONCURRENT_UPLOAD`) and may take long; it
            // does not hold one of the account's places.
            let place = if request.op.kind().is_upload() {
                None
            } else {
                match state
                    .0
                    .admission
                    .enter(account.account_id(), account.user().as_str())
                    .await
                {
                    Ok(place) => Some(place),
                    Err(refused) => {
                        account_refused(refused);
                        send_answer(
                            &state,
                            &sender,
                            outstanding,
                            &ProviderMessage::Error(ErrorMessage {
                                retry_after: Some(refused.retry_after_s),
                                ..ErrorMessage::new(Some(id), code::RATE_LIMITED)
                            }),
                        )
                        .await;
                        return;
                    }
                }
            };
            let answer = match run(&state, &account, request.op).await {
                Ok(result) => ProviderMessage::Ack(mimid_live::Ack {
                    v: VERSION,
                    id,
                    result,
                    extra: Vec::new(),
                }),
                Err(mut error) => {
                    error.id = Some(id);
                    ProviderMessage::Error(error)
                }
            };
            // The account's admission place ends with the operation; the
            // connection's outstanding place ends when the writer's
            // queue has the answer.
            drop(place);
            send_answer(&state, &sender, outstanding, &answer).await;
        });
        true
    }

    /// The replay of a `Subscribe` and its answer: the subscription, or
    /// `Ok(None)` after an `Error` answer, or `Err(())` if the client is
    /// gone. Without `since`, every Message, except in a Chat named in
    /// `after` the Messages up to the id given for it (findings log F12:
    /// ids sort in the order the Messages were stored, F2), the bound
    /// applied in the query (bead mimid-hehk.4). With
    /// `fromNow`, none: the position is the account's current one, read
    /// in the same transaction as an empty list of Messages (§6.2; bead
    /// mimid-1wgh.177.1.38).
    async fn subscribe(&self, id: u64, start: Start) -> Result<Option<Subscription>, ()> {
        let projection = &self.state.0.projection;
        let fail = |e: &(dyn std::error::Error + 'static)| {
            tracing::error!(
                name: "live_stream_replay_failed",
                account_id = self.account.account_id(),
                user = %self.account.user().as_str(),
                error = e,
                "live stream: the replay could not be read"
            );
            ErrorMessage::new(Some(id), code::SERVER_FAIL)
        };
        let replay = match start {
            Start::Now => projection.messages(&self.account, &[]).await,
            Start::Replay(after) => {
                projection
                    .messages_after(&self.account, &after.unwrap_or_default())
                    .await
            }
            Start::Since(since) => match projection
                .message_changes_since(&self.account, &since, None, OnDeletions::Refuse)
                .await
            {
                Ok(Some(changes)) => projection
                    .messages(&self.account, &changes.created)
                    .await
                    .map(|(_, rows)| (changes.new_state, rows)),
                Ok(None) => {
                    return if self
                        .sender
                        .error(ErrorMessage::new(Some(id), code::CANNOT_RESUME))
                        .await
                    {
                        Ok(None)
                    } else {
                        Err(())
                    };
                }
                Err(error) => Err(error),
            },
        };
        let (position, rows) = match replay {
            Ok(replay) => replay,
            Err(error) => {
                let sent = self.sender.error(fail(&error)).await;
                return if sent { Ok(None) } else { Err(()) };
            }
        };
        for row in rows {
            if !self.sender.send(&deliver(row)).await {
                return Err(());
            }
        }
        let notices = self.notices().await.unwrap_or_default();
        let ack = ProviderMessage::Ack(mimid_live::Ack {
            v: VERSION,
            id,
            result: AckResult::Subscribe {
                state: position.clone(),
            },
            extra: Vec::new(),
        });
        if !self.sender.send(&ack).await {
            return Err(());
        }
        Ok(Some(Subscription { position, notices }))
    }

    /// The states the `Changed` notice watches.
    async fn notices(&self) -> Option<BTreeMap<&'static str, String>> {
        match super::states::notices(
            &self.state.0.projection,
            self.state.0.key_packages.as_deref(),
            &self.state.0.store,
            &self.account,
        )
        .await
        {
            Ok(states) => Some(states),
            Err(error) => {
                tracing::error!(
                    name: "live_stream_state_failed",
                    account_id = self.account.account_id(),
                    user = %self.account.user().as_str(),
                    error = &error as &dyn std::error::Error,
                    "live stream: the account's states could not be read"
                );
                None
            }
        }
    }

    /// Sends what moved since `subscription`; `false` if the connection
    /// should end.
    async fn follow(&self, subscription: &mut Subscription) -> bool {
        if !self.still_authorized().await {
            return false;
        }
        let projection = &self.state.0.projection;
        let changes = match projection
            .message_changes_since(
                &self.account,
                &subscription.position,
                None,
                OnDeletions::ListTheNewOnes,
            )
            .await
        {
            Ok(Some(changes)) => changes,
            Ok(None) => {
                // A state this provider gave cannot be ahead of the
                // account's, and deletions since it are passed over (the
                // client has every Message up to it); the store went back.
                self.sender.fail(code::CANNOT_RESUME).await;
                return false;
            }
            Err(error) => {
                tracing::error!(
                    name: "live_stream_changes_failed",
                    account_id = self.account.account_id(),
                    user = %self.account.user().as_str(),
                    error = &error as &dyn std::error::Error,
                    "live stream: the Message changes could not be read"
                );
                self.sender.fail(code::SERVER_FAIL).await;
                return false;
            }
        };
        if !changes.created.is_empty() {
            let rows = match projection.messages(&self.account, &changes.created).await {
                Ok((_, rows)) => rows,
                Err(error) => {
                    tracing::error!(
                        name: "live_stream_changes_failed",
                        account_id = self.account.account_id(),
                        user = %self.account.user().as_str(),
                        error = &error as &dyn std::error::Error,
                        "live stream: the new Messages could not be read"
                    );
                    self.sender.fail(code::SERVER_FAIL).await;
                    return false;
                }
            };
            for row in rows {
                if !self.sender.send(&deliver(row)).await {
                    return false;
                }
            }
        }
        if changes.new_state != subscription.position {
            let position = ProviderMessage::Position(Position {
                v: VERSION,
                state: changes.new_state.clone(),
                extra: Vec::new(),
            });
            if !self.sender.send(&position).await {
                return false;
            }
            subscription.position = changes.new_state;
        }
        if let Some(now) = self.notices().await {
            let types: Vec<String> = now
                .iter()
                .filter(|(kind, state)| subscription.notices.get(*kind) != Some(*state))
                .map(|(kind, _)| (*kind).to_owned())
                .collect();
            if !types.is_empty() {
                let changed = ProviderMessage::Changed(mimid_live::Changed {
                    v: VERSION,
                    types,
                    extra: Vec::new(),
                });
                if !self.sender.send(&changed).await {
                    return false;
                }
            }
            subscription.notices = now;
        }
        true
    }
}

fn deliver(row: crate::store::MessageRow) -> ProviderMessage {
    ProviderMessage::Deliver(Deliver {
        v: VERSION,
        message_id: row.message_id,
        chat_id: row.chat_id,
        fanout: row.bytes,
        extra: Vec::new(),
    })
}

/// Counts and logs a refusal by the account's queue, at DEBUG: the
/// server working as designed (bead mimid-1wgh.6.95).
fn account_refused(refused: crate::admission::Refused) {
    crate::metrics::instruments()
        .admission_refusals
        .add(1, &[opentelemetry::KeyValue::new("queue", "account")]);
    tracing::debug!(
        retry_after_s = refused.retry_after_s,
        "request refused: the account's queue is over its target"
    );
}

/// An operation error as an `Error` (decision mimid-1wgh.79).
fn op_error(error: OpError) -> ErrorMessage {
    ErrorMessage {
        detail: error.description,
        // rateLimited (jmap-chat-spec 43ee02c; bead mimid-e64f.21).
        retry_after: error.retry_after,
        ..ErrorMessage::new(None, error.code)
    }
}

/// A refused record operation as an `Error`.
fn set_error(refusal: Refusal) -> ErrorMessage {
    let mut answer = ErrorMessage::new(None, &refusal.code);
    answer.detail = refusal.description;
    answer.properties = refusal.properties;
    answer.existing_id = refusal.existing_id;
    answer
}

/// `notFound` with `detail` (clean-room finding C5).
fn not_found(detail: &str) -> ErrorMessage {
    ErrorMessage {
        detail: Some(detail.to_owned()),
        ..ErrorMessage::new(None, code::NOT_FOUND)
    }
}

fn server_fail(
    error: &(dyn std::error::Error + 'static),
    account: &Account,
    operation: &'static str,
) -> ErrorMessage {
    tracing::error!(
        name: "live_stream_request_failed",
        account_id = account.account_id(),
        user = %account.user().as_str(),
        operation,
        error,
        "live stream request failed"
    );
    ErrorMessage::new(None, code::SERVER_FAIL)
}

fn decision_name(decision: Option<ConsentDecision>) -> Option<String> {
    match decision {
        Some(ConsentDecision::Grant) => Some("grant".to_owned()),
        Some(ConsentDecision::Revoke) => Some("revoke".to_owned()),
        _ => None,
    }
}

fn consent_entry(record: &crate::store::ConsentRecord) -> ConsentEntry {
    ConsentEntry {
        consent_id: record.id.clone(),
        requester_uri: record.requester_uri.clone(),
        target_uri: record.target_uri.clone(),
        room: record.room_id.clone(),
        requested: record.requested,
        decision: decision_name(record.decision),
        updated: record.updated_ms,
        extra: Vec::new(),
    }
}

/// Runs one request through its operation's function.
#[allow(
    clippy::result_large_err,
    reason = "one per refused request, encoded at once"
)]
async fn run(state: &StreamState, account: &Account, op: Op) -> Result<AckResult, ErrorMessage> {
    let inner = &state.0;
    let (store, follower) = (&inner.store, &*inner.follower);
    let operation = op.kind().name();
    Ok(match op {
        Op::Send {
            room,
            message,
            silent,
        } => {
            let sent = room_send::send_core(
                follower,
                store,
                account,
                &room,
                &message,
                silent.unwrap_or(false),
            )
            .await
            .map_err(op_error)?;
            match sent.result {
                SubmitResult::Accepted {
                    accepted_timestamp,
                    frank,
                } => AckResult::Send {
                    accepted_at: accepted_timestamp,
                    frank: frank
                        .map(|f| f.tls_serialize_detached())
                        .transpose()
                        .map_err(|e| server_fail(&e, account, operation))?,
                    message_ids: Some(sent.message_ids),
                },
                SubmitResult::NotAllowed => return Err(ErrorMessage::new(None, code::NOT_ALLOWED)),
                SubmitResult::EpochTooOld { current_epoch } => {
                    return Err(ErrorMessage {
                        current_epoch: Some(current_epoch),
                        ..ErrorMessage::new(None, code::EPOCH_TOO_OLD)
                    });
                }
            }
        }
        Op::Update { room, request } => {
            let (response, message_ids) =
                room_update::update_core(follower, store, account, &room, &request)
                    .await
                    .map_err(op_error)?;
            let description = response.error_description.as_str().to_owned();
            let refused = |code: &str| ErrorMessage {
                error_description: Some(description.clone()).filter(|d| !d.is_empty()),
                ..ErrorMessage::new(None, code)
            };
            match response.result {
                UpdateResult::Success { accepted_timestamp } => AckResult::Update {
                    accepted_at: accepted_timestamp,
                    error_description: Some(description.clone()).filter(|d| !d.is_empty()),
                    message_ids: Some(message_ids),
                },
                UpdateResult::WrongEpoch { current_epoch } => {
                    return Err(ErrorMessage {
                        current_epoch: Some(current_epoch),
                        ..refused(code::WRONG_EPOCH)
                    });
                }
                UpdateResult::NotAllowed => return Err(refused(code::NOT_ALLOWED)),
                UpdateResult::InvalidProposal { invalid_proposals } => {
                    let refs = invalid_proposals
                        .iter()
                        .map(Serialize::tls_serialize_detached)
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(|e| server_fail(&e, account, operation))?;
                    return Err(ErrorMessage {
                        invalid_proposals: Some(refs),
                        ..refused(code::INVALID_PROPOSAL)
                    });
                }
            }
        }
        Op::CreateRoom {
            room,
            group_info,
            ratchet_tree,
        } => AckResult::CreateRoom {
            chat_id: room_create::create_core(
                &inner.hub,
                store,
                &inner.bus,
                account,
                room,
                &group_info,
                &ratchet_tree,
            )
            .await
            .map_err(op_error)?,
        },
        Op::Unbind { room } => {
            room_unbind::unbind_core(follower, store, account, &room)
                .await
                .map_err(op_error)?;
            AckResult::Done
        }
        Op::ReportAbuse { room, report } => {
            use room_report_abuse::Refusal;
            match room_report_abuse::report_core(follower, store, account, &room, &report)
                .await
                .map_err(op_error)?
            {
                None => AckResult::Done,
                Some(Refusal::NotAllowed) => {
                    return Err(ErrorMessage::new(None, code::NOT_ALLOWED));
                }
                Some(Refusal::Unverified) => {
                    return Err(ErrorMessage::new(None, code::UNVERIFIED_MESSAGE));
                }
                Some(Refusal::Other(status)) => {
                    return Err(ErrorMessage {
                        status: Some(u64::from(status)),
                        ..ErrorMessage::new(None, code::REFUSED)
                    });
                }
            }
        }
        Op::FetchGroupInfo { room, request } => {
            let (status, response) = group_info::fetch_core(follower, account, &room, &request)
                .await
                .map_err(op_error)?;
            AckResult::FetchGroupInfo {
                status: match status {
                    GroupInfoCode::Success => "success",
                    GroupInfoCode::NotAuthorized => "notAuthorized",
                    GroupInfoCode::NoSuchRoom => "noSuchRoom",
                }
                .to_owned(),
                response,
            }
        }
        Op::FetchKeyMaterial { room, request } => {
            let response = key_material::fetch_core(
                follower,
                store,
                inner.key_material_limiter.as_ref(),
                account,
                &room,
                &request,
            )
            .await
            .map_err(op_error)?;
            // A response that does not decode is the server's failure.
            KeyMaterialResponse::tls_deserialize_exact(&response[..])
                .map_err(|e| server_fail(&e, account, operation))?;
            AckResult::FetchKeyMaterial { response }
        }
        Op::PublishKeyPackage {
            key_package,
            last_resort,
        } => {
            let key_packages = key_packages(state)?;
            match key_package::create_one(
                key_packages,
                account,
                &key_package,
                last_resort,
                inner.max_key_packages,
            )
            .await
            .map_err(op_error)?
            {
                Ok(entry) => AckResult::PublishKeyPackage {
                    key_package_ref: entry.reference,
                    last_resort: entry.last_resort,
                },
                Err(error) => return Err(set_error(error)),
            }
        }
        Op::ListKeyPackages => {
            let (state_text, entries) = key_package::list(key_packages(state)?, store, account)
                .await
                .map_err(op_error)?;
            AckResult::ListKeyPackages {
                state: state_text,
                key_packages: entries
                    .into_iter()
                    .map(|(entry, bytes)| KeyPackageEntry {
                        key_package_ref: entry.reference,
                        key_package: bytes,
                        last_resort: entry.last_resort,
                        extra: Vec::new(),
                    })
                    .collect(),
            }
        }
        Op::DestroyKeyPackage { key_package_ref } => {
            if key_package::destroy_one(key_packages(state)?, account, &key_package_ref)
                .await
                .map_err(op_error)?
            {
                AckResult::Done
            } else {
                return Err(not_found("no KeyPackage of this account has this ref"));
            }
        }
        Op::ListClients => {
            let (state_text, entries) = client::list(key_packages(state)?, store, account)
                .await
                .map_err(op_error)?;
            AckResult::ListClients {
                state: state_text,
                clients: entries
                    .into_iter()
                    .map(|entry| ClientEntry {
                        client_id: entry.id,
                        signature_key: entry.signature_key,
                        extra: Vec::new(),
                    })
                    .collect(),
            }
        }
        Op::DestroyClient { client_id } => {
            if client::destroy_one(key_packages(state)?, account, &client_id)
                .await
                .map_err(op_error)?
            {
                AckResult::Done
            } else {
                return Err(not_found("no Client record of this account has this id"));
            }
        }
        Op::ListConsent => {
            let consents = consent::Cx::new(store, follower, &inner.bus, account);
            AckResult::ListConsent {
                state: consents.state().await.map_err(op_error)?,
                records: consents
                    .records()
                    .await
                    .map_err(op_error)?
                    .iter()
                    .map(consent_entry)
                    .collect(),
            }
        }
        Op::GetConsentPolicy => {
            let consents = consent::Cx::new(store, follower, &inner.bus, account);
            AckResult::GetConsentPolicy {
                consent_mode: consents
                    .policy()
                    .await
                    .map_err(op_error)?
                    .as_str()
                    .to_owned(),
            }
        }
        Op::SetConsentPolicy { consent_mode } => {
            let consents = consent::Cx::new(store, follower, &inner.bus, account);
            let Some(mode) = crate::store::ConsentMode::parse(&consent_mode) else {
                return Err(set_error(
                    Refusal::new("invalidProperties").with_properties(&["consentMode"]),
                ));
            };
            consents.set_policy(mode).await.map_err(op_error)?;
            AckResult::Done
        }
        Op::CreateConsent {
            requester_uri,
            target_uri,
            room,
            requested,
            decision,
        } => {
            let consents = consent::Cx::new(store, follower, &inner.bus, account);
            let create = consent::NewConsent {
                requester_uri,
                target_uri,
                room,
                requested,
                decision,
            };
            let record = match consents.create_one(&create).await.map_err(op_error)? {
                Ok(record) => record,
                Err(error) => return Err(set_error(error)),
            };
            AckResult::CreateConsent {
                record: consent_entry(&record),
            }
        }
        Op::UpdateConsent {
            consent_id,
            requested,
            decision,
        } => {
            let consents = consent::Cx::new(store, follower, &inner.bus, account);
            match consents
                .update_one(
                    &consent_id,
                    requested,
                    decision.as_ref().map(Option::as_deref),
                )
                .await
                .map_err(op_error)?
            {
                Ok(_) => AckResult::Done,
                Err(error) => return Err(set_error(error)),
            }
        }
        Op::DestroyConsent { consent_id } => {
            let consents = consent::Cx::new(store, follower, &inner.bus, account);
            match consents.destroy_one(&consent_id).await.map_err(op_error)? {
                Ok(()) => AckResult::Done,
                Err(error) => return Err(set_error(error)),
            }
        }
        Op::ListChats => {
            let (state_text, chats) = inner
                .projection
                .chat_entries(account)
                .await
                .map_err(|e| server_fail(&e, account, operation))?;
            AckResult::ListChats {
                state: state_text,
                chats: chats
                    .into_iter()
                    .map(|chat| ChatEntry {
                        accepted: chat_set::is_accepted(&chat.private),
                        chat_id: chat.chat_id,
                        room: chat.room_id,
                        bound: chat.bound,
                        extra: Vec::new(),
                    })
                    .collect(),
            }
        }
        Op::SetChatAccepted { chat_id, accepted } => {
            match chat_set::set_accepted(store, &inner.bus, account, &chat_id, accepted)
                .await
                .map_err(op_error)?
            {
                Ok(()) => AckResult::Done,
                Err(error) => return Err(set_error(error)),
            }
        }
        Op::Upload { data, media_type } => {
            let Some(_admitted) = inner.uploads.admit(account.account_id()) else {
                return Err(uploads_in_flight());
            };
            let media_type = media_type.unwrap_or_else(|| "application/octet-stream".to_owned());
            let size = data.len() as u64;
            match super::blobs::upload_core(state, account, &media_type, &data).await {
                Ok(blob_id) => AckResult::Upload {
                    url: format!(
                        "{}{}",
                        inner.base_url,
                        ASSET_URL_TEMPLATE.replace("{blobId}", &blob_id)
                    ),
                    blob_id,
                    size,
                },
                Err(refused) => {
                    return Err(ErrorMessage {
                        detail: refused.detail,
                        ..ErrorMessage::new(None, refused.code)
                    });
                }
            }
        }
        Op::FetchAsset { room, url } => {
            match super::blobs::fetch_asset_core(state, account, &room, &url).await {
                Ok(data) => AckResult::FetchAsset { data },
                Err(refused) => {
                    return Err(ErrorMessage {
                        detail: refused.detail,
                        ..ErrorMessage::new(None, refused.code)
                    });
                }
            }
        }
        Op::Subscribe { .. } => {
            return Err(ErrorMessage::new(None, code::BAD_MESSAGE));
        }
        _ => return Err(ErrorMessage::new(None, code::BAD_MESSAGE)),
    })
}

/// The KeyPackage store, which a server without one (no follower
/// KeyPackages) lacks: then the KeyPackage requests are `serverFail`, as
/// the KeyPackage operations need the store.
#[allow(
    clippy::result_large_err,
    reason = "one per refused request, encoded at once"
)]
fn key_packages(
    state: &StreamState,
) -> Result<&crate::follower::key_packages::KeyPackages, ErrorMessage> {
    state
        .0
        .key_packages
        .as_deref()
        .ok_or_else(|| ErrorMessage::new(None, code::SERVER_FAIL))
}

/// The refusal of an `Upload` while the account has
/// [`super::MAX_CONCURRENT_UPLOAD`] in flight: `rateLimited` with
/// `retryAfter`, as docs/design/binary-live-stream.md §5.6 says an
/// account limit's SHOULD carry, and a `detail` that tells it from the
/// outstanding-request limit of §5.1 (bead mimid-1wgh.177.1.27).
fn uploads_in_flight() -> ErrorMessage {
    ErrorMessage {
        detail: Some(format!(
            "the account already has {} uploads in flight",
            super::MAX_CONCURRENT_UPLOAD
        )),
        retry_after: Some(super::UPLOAD_RETRY_AFTER),
        ..ErrorMessage::new(None, code::RATE_LIMITED)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use futures_util::{SinkExt, StreamExt};
    use mimid_live::{ClientHello, Keepalive, OpKind, Request};
    use sha2::{Digest, Sha256};
    use tokio_tungstenite::tungstenite::Message as WsMessage;

    use crate::config::{BaseUrl, Domain};
    use crate::follower::Follower;
    use crate::follower::key_packages::KeyPackages;
    use crate::hub::{Clock, Hub, SystemClock};
    use crate::store::{BlobQuota, ConsentKey, FanoutKind, NewFanout, Store};
    use crate::stream::StreamOptions;

    const ALICE: &str = "mimi://a.example/u/alice";
    const BOB: &str = "mimi://a.example/u/bob";
    /// A room of c.example that Alice is in.
    const DEN: &str = "mimi://c.example/r/den";
    /// A room of c.example that only Bob is in.
    const OTHER: &str = "mimi://c.example/r/other";

    type Socket = tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >;

    /// a.example's stream over its own state, so that a test can publish
    /// on its bus and read its `woken` record; Alice's token.
    struct Stack {
        _dir: tempfile::TempDir,
        /// The HTTP base, for asset URLs.
        base: String,
        url: String,
        store: Store,
        state: StreamState,
        /// Alice's account id, for blobs she uploaded.
        account_id: String,
        token: String,
        bearer: crate::store::BearerToken,
    }

    impl Stack {
        async fn start() -> Self {
            Self::start_with(StreamOptions::default()).await
        }

        async fn start_with(options: StreamOptions) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let domain = Domain::try_from("a.example".to_owned()).unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base_text = format!("http://{}", listener.local_addr().unwrap());
            let base = BaseUrl::try_from(base_text.clone()).unwrap();
            let store = Store::open_without_fsync(&dir.path().join("mimid.sqlite"), &domain)
                .await
                .unwrap();
            let clock: Arc<dyn Clock> = Arc::new(SystemClock);
            let key_packages = Arc::new(KeyPackages::new(
                store.clone(),
                domain.clone(),
                Arc::clone(&clock),
            ));
            let follower = Arc::new(
                Follower::new(domain.clone(), store.clone(), Arc::clone(&clock))
                    .with_key_packages(key_packages),
            );
            let hub = Arc::new(
                Hub::open(store.clone(), domain.clone(), Arc::clone(&clock))
                    .await
                    .unwrap(),
            );
            let account = store.create_account(&domain, ALICE, 1).await.unwrap();
            let token = store.issue_token(&account, 2).await.unwrap();
            store.create_account(&domain, BOB, 3).await.unwrap();
            let state = super::super::state(&base, store.clone(), hub, follower, options).unwrap();
            let app = super::super::routes(state.clone());
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let url = format!(
                "{}{}",
                base_text.replacen("http", "ws", 1),
                mimid_live::PATH
            );
            Self {
                _dir: dir,
                base: base_text,
                url,
                store,
                state,
                account_id: account,
                token: token.expose_secret().to_string(),
                bearer: token,
            }
        }

        /// Alice's connection, subscribed from now on.
        async fn subscribe(&self) -> Socket {
            let mut socket = tokio_tungstenite::connect_async(&self.url).await.unwrap().0;
            let hello = ClientMessage::Hello(ClientHello {
                versions: vec![VERSION],
                token: self.token.clone(),
                keepalive: None,
                extra: Vec::new(),
            });
            send(&mut socket, &hello).await;
            assert!(matches!(
                receive(&mut socket, None).await,
                Some(ProviderMessage::Hello(_))
            ));
            send(
                &mut socket,
                &request(
                    1,
                    Op::Subscribe {
                        since: None,
                        after: None,
                        from_now: Some(true),
                    },
                ),
            )
            .await;
            assert!(matches!(
                receive(&mut socket, Some(OpKind::Subscribe)).await,
                Some(ProviderMessage::Ack(_))
            ));
            socket
        }

        /// Stores one FanoutMessage `bytes` in `room` without announcing it,
        /// so only a delivery step run for another reason finds it.
        async fn store_quietly(&self, room: &str, bytes: &[u8]) {
            let c = Domain::try_from("c.example".to_owned()).unwrap();
            let hash: [u8; 32] = Sha256::digest(bytes).into();
            let mut sender_msg_id = [0; 16];
            sender_msg_id[6..].copy_from_slice(&hash[..10]);
            self.store
                .append_fanout(
                    room,
                    &c,
                    2,
                    &[NewFanout {
                        bytes,
                        hash,
                        message_hash: Sha256::digest([b"inner ", bytes].concat()).into(),
                        sender_msg_id,
                        hub_timestamp: 2,
                        kind: FanoutKind::Application,
                        group_id: None,
                        welcome_refs: Vec::new(),
                    }],
                )
                .await
                .unwrap();
        }

        /// Publishes `change` and waits for the connection's wake-up on it:
        /// whether that ran the delivery step. The `woken` record is the
        /// event; one change at a time, so each is a wake-up of its own.
        async fn wake(
            &self,
            woken: &mut tokio::sync::watch::Receiver<Vec<bool>>,
            change: Change,
        ) -> bool {
            let before = woken.borrow().len();
            self.state.0.bus.publish(change);
            let after = woken.wait_for(|w| w.len() > before).await.unwrap();
            assert_eq!(after.len(), before + 1, "one wake-up per change");
            after[before]
        }
    }

    fn request(id: u64, op: Op) -> ClientMessage {
        ClientMessage::Request(Request {
            v: VERSION,
            id,
            op,
            extra: Vec::new(),
        })
    }

    async fn send<S: AsyncRead + AsyncWrite + Unpin>(
        socket: &mut tokio_tungstenite::WebSocketStream<S>,
        message: &ClientMessage,
    ) {
        socket
            .send(WsMessage::Binary(message.encode().into()))
            .await
            .unwrap();
    }

    /// The next message; the socket is the event.
    async fn receive<S: AsyncRead + AsyncWrite + Unpin>(
        socket: &mut tokio_tungstenite::WebSocketStream<S>,
        kind: Option<OpKind>,
    ) -> Option<ProviderMessage> {
        loop {
            match socket.next().await {
                None | Some(Ok(WsMessage::Close(_)) | Err(_)) => return None,
                Some(Ok(WsMessage::Binary(bytes))) => {
                    return Some(ProviderMessage::decode(&bytes, |_| kind).unwrap());
                }
                Some(Ok(_)) => {}
            }
        }
    }

    /// Bead mimid-hehk.203: a failed request names the account and the
    /// operation at the default level, and not the bearer token.
    #[test]
    fn a_request_failure_names_its_account_and_operation() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (account, token) = runtime.block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let domain = Domain::try_from("a.example".to_owned()).unwrap();
            let store = Store::open_without_fsync(&dir.path().join("mimid.sqlite"), &domain)
                .await
                .unwrap();
            let account_id = store.create_account(&domain, ALICE, 1).await.unwrap();
            let token = store.issue_token(&account_id, 2).await.unwrap();
            let account = crate::stream::auth::Authenticator::new(store, domain)
                .authenticate_token(&token.expose_secret())
                .await
                .unwrap();
            (account, token.expose_secret().to_owned())
        });
        let error = std::io::Error::other("the request could not be stored");
        let captured = mimid_telemetry::logging::testing::lines(|| {
            server_fail(&error, &account, "Send");
        });
        assert_eq!(captured.len(), 1, "{captured:?}");
        let line = &captured[0];
        assert_eq!(line["event"], "live_stream_request_failed");
        assert_eq!(line["fields"]["account_id"], account.account_id());
        assert_eq!(line["fields"]["user"], ALICE);
        assert_eq!(line["fields"]["operation"], "Send");
        let rendered = serde_json::to_string(&captured).unwrap();
        assert!(!rendered.contains(&token), "{rendered}");
    }

    /// Bead mimid-hehk.3: a change that concerns another account, a
    /// message in a room Alice is not in or another user's KeyPackage,
    /// Consent, Chat metadata or membership, does not wake Alice's
    /// delivery step; one in her room, about her, or `Lagged` does, and
    /// delivers what it should. Oracle: the `woken` record, and the
    /// Messages and notices docs/design/binary-live-stream.md §6 and §7
    /// say each wake-up sends.
    #[tokio::test]
    async fn only_a_change_that_concerns_the_account_runs_its_delivery_step() {
        let t = Stack::start().await;
        let c = Domain::try_from("c.example".to_owned()).unwrap();
        assert!(
            t.store
                .add_follower_member(DEN, &c, ALICE, 1, 1)
                .await
                .unwrap()
        );
        assert!(
            t.store
                .add_follower_member(OTHER, &c, BOB, 1, 1)
                .await
                .unwrap()
        );
        let mut socket = t.subscribe().await;
        let mut woken = t.state.0.woken.subscribe();
        // Found by any delivery step that runs.
        t.store_quietly(DEN, b"m0").await;

        let room = |room: &str| Change::RoomEvent {
            room_id: room.to_owned(),
            seq: 1,
        };
        let user = |user: &str| user.to_owned();
        for unrelated in [
            room(OTHER),
            Change::Membership {
                room_id: OTHER.to_owned(),
                user_uri: user(BOB),
            },
            Change::KeyPackages {
                user_uri: user(BOB),
            },
            Change::Consent {
                user_uri: user(BOB),
            },
            Change::ChatMetadata {
                user_uri: user(BOB),
            },
        ] {
            assert!(
                !t.wake(&mut woken, unrelated.clone()).await,
                "{unrelated:?}"
            );
        }

        // A message in Alice's room delivers m0, and nothing before it.
        assert!(t.wake(&mut woken, room(DEN)).await);
        match receive(&mut socket, None).await {
            Some(ProviderMessage::Deliver(deliver)) => assert_eq!(deliver.fanout, b"m0"),
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            receive(&mut socket, None).await,
            Some(ProviderMessage::Position(_))
        ));

        // A Consent write of Alice's is noticed.
        let key = ConsentKey {
            requester_uri: ALICE,
            target_uri: BOB,
            room_id: None,
        };
        t.store
            .create_consent_record(ALICE, &key, true, None, 0)
            .await
            .unwrap()
            .unwrap();
        assert!(
            t.wake(
                &mut woken,
                Change::Consent {
                    user_uri: user(ALICE)
                }
            )
            .await
        );
        match receive(&mut socket, None).await {
            Some(ProviderMessage::Changed(changed)) => assert_eq!(changed.types, ["Consent"]),
            other => panic!("{other:?}"),
        }

        // Changes about Alice, by user or by her room, all wake it.
        for related in [
            Change::KeyPackages {
                user_uri: user(ALICE),
            },
            Change::ChatMetadata {
                user_uri: user(ALICE),
            },
            Change::Membership {
                room_id: OTHER.to_owned(),
                user_uri: user(ALICE),
            },
            Change::Membership {
                room_id: DEN.to_owned(),
                user_uri: user(BOB),
            },
        ] {
            assert!(t.wake(&mut woken, related.clone()).await, "{related:?}");
        }

        // Lagged: anything may have moved.
        t.store_quietly(DEN, b"m1").await;
        assert!(t.wake(&mut woken, Change::Lagged).await);
        match receive(&mut socket, None).await {
            Some(ProviderMessage::Deliver(deliver)) => assert_eq!(deliver.fanout, b"m1"),
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            receive(&mut socket, None).await,
            Some(ProviderMessage::Position(_))
        ));

        // Nothing else was sent: a Barrier is answered alone.
        send(&mut socket, &request(2, Op::Barrier)).await;
        match receive(&mut socket, Some(OpKind::Barrier)).await {
            Some(ProviderMessage::Ack(ack)) => assert_eq!(ack.id, 2),
            other => panic!("{other:?}"),
        }
    }

    /// The bytes of the pipe between a [`stalled`] client and the
    /// provider: small, so that a client that stops reading fills it with
    /// the first frame or two.
    const PIPE_BYTES: usize = 1024;

    /// Alice's connection over an in-memory pipe, run by [`serve`]
    /// itself, so that its end is an event the test can wait on: the
    /// client states `pair`, subscribes to a replay of more than the
    /// pipe, the queue and the WebSocket layer's write buffer hold, reads
    /// the first `Deliver`, which shows the replay is under way, and then
    /// reads nothing. Returns the connection's task and the client end,
    /// which the caller keeps open and never reads again.
    async fn stalled(
        t: &Stack,
        pair: Keepalive,
    ) -> (
        tokio::task::JoinHandle<()>,
        tokio_tungstenite::WebSocketStream<tokio::io::DuplexStream>,
    ) {
        let c = Domain::try_from("c.example".to_owned()).unwrap();
        assert!(
            t.store
                .add_follower_member(DEN, &c, ALICE, 1, 1)
                .await
                .unwrap()
        );
        // 16 KiB a row, so that 160 of them are 2.5 MiB: past the 128
        // KiB WebSocket write buffer, the OUT_BUFFER queue and the pipe
        // many times over.
        for n in 0..160_u64 {
            let mut bytes = vec![0; 16 * 1024];
            bytes[..8].copy_from_slice(&n.to_be_bytes());
            t.store_quietly(DEN, &bytes).await;
        }
        let (client, provider) = tokio::io::duplex(PIPE_BYTES);
        let served = tokio::spawn(serve(t.state.clone(), provider));
        let mut socket =
            tokio_tungstenite::WebSocketStream::from_raw_socket(client, Role::Client, None).await;
        let hello = ClientMessage::Hello(ClientHello {
            versions: vec![VERSION],
            token: t.token.clone(),
            keepalive: Some(pair),
            extra: Vec::new(),
        });
        send(&mut socket, &hello).await;
        assert!(matches!(
            receive(&mut socket, None).await,
            Some(ProviderMessage::Hello(_))
        ));
        send(
            &mut socket,
            &request(
                1,
                Op::Subscribe {
                    since: None,
                    after: None,
                    from_now: None,
                },
            ),
        )
        .await;
        assert!(matches!(
            receive(&mut socket, None).await,
            Some(ProviderMessage::Deliver(_))
        ));
        (served, socket)
    }

    /// Bead mimid-hehk.27: a client that stops reading in the middle of
    /// its replay is closed within the keepalive window of the pair it
    /// stated, rather than holding the connection, its place and the rows
    /// being sent for as long as it likes. Oracle:
    /// draft-atwood-mimi-keepalive-00 §4.4 and
    /// docs/design/binary-live-stream.md §13.3, which close a far end
    /// unheard for its idle tolerance, and §13.4's bound on when: before
    /// `maxIdleSeconds` plus the longest interval, 1.2 P, here with three
    /// seconds' slack for a loaded machine. The connection's own end is
    /// the event; the deadline is the assertion, and only a provider that
    /// gives up on the client within the window meets it.
    #[tokio::test]
    async fn a_client_that_stops_reading_is_closed_within_the_keepalive_window() {
        let t = Stack::start().await;
        let pair = Keepalive::new(1, 4).expect("15 x 1 < 4 x 4");
        let (served, _socket) = stalled(&t, pair).await;
        let window = pair.max_idle() + pair.period() * 6 / 5 + Duration::from_secs(3);
        tokio::time::timeout(window, served)
            .await
            .expect("the connection outlived the keepalive window")
            .unwrap();
    }

    /// Bead mimid-hehk.27: revoking the token closes a connection whose
    /// client stopped reading at once (docs/design/binary-live-stream.md
    /// §4.4), not after whatever the client keeps it waiting for. The
    /// client states the deployed pair, so neither the keepalive nor a
    /// write that waits out its idle tolerance, two minutes, can end the
    /// connection inside the deadline, a quarter of that: only the
    /// revocation can.
    #[tokio::test]
    async fn a_revocation_closes_a_connection_whose_client_stopped_reading() {
        let t = Stack::start().await;
        let pair = Keepalive::default();
        let (served, _socket) = stalled(&t, pair).await;
        assert!(t.store.revoke_token(&t.bearer, 3).await.unwrap());
        tokio::time::timeout(pair.max_idle() / 4, served)
            .await
            .expect("the revocation left the connection open")
            .unwrap();
    }

    /// Bead mimid-hehk.54: a client that stops reading must not be able to
    /// keep the connection reading requests and leave their finished answers
    /// waiting outside the outstanding limit. The writer's queue holds 64
    /// frames and the writer holds one, all too large for the pipe. Once 16
    /// more answers wait for room in the queue, the next request is refused
    /// `rateLimited`; no further request is read, let alone run, until the
    /// client takes the answers. The oracle is the connection's own progress
    /// counters, not a clock.
    #[tokio::test]
    async fn answers_waiting_for_a_client_that_does_not_read_stay_outstanding() {
        let t = Stack::start().await;
        let c = Domain::try_from("c.example".to_owned()).unwrap();
        assert!(
            t.store
                .add_follower_member(DEN, &c, ALICE, 1, 1)
                .await
                .unwrap()
        );
        // Larger than the pipe, so the writer cannot finish one while the
        // client reads nothing.
        let data = vec![0x5a; 16 * 1024];
        let blob_id = t
            .store
            .insert_blob(
                &t.account_id,
                "application/octet-stream",
                &data,
                1,
                BlobQuota::default(),
            )
            .await
            .unwrap();
        let url = format!("{}/assets/{blob_id}", t.base);
        let (client, provider) = tokio::io::duplex(PIPE_BYTES);
        let served = tokio::spawn(serve(t.state.clone(), provider));
        let mut socket =
            tokio_tungstenite::WebSocketStream::from_raw_socket(client, Role::Client, None).await;
        let hello = ClientMessage::Hello(ClientHello {
            versions: vec![VERSION],
            token: t.token.clone(),
            keepalive: None,
            extra: Vec::new(),
        });
        send(&mut socket, &hello).await;
        assert!(matches!(
            receive(&mut socket, None).await,
            Some(ProviderMessage::Hello(_))
        ));
        let fetch = |id| {
            request(
                id,
                Op::FetchAsset {
                    room: DEN.to_owned(),
                    url: url.clone(),
                },
            )
        };
        let mut progress = t.state.0.requests.subscribe();

        // One answer in the writer and 64 in its queue: the queue is full.
        for id in 1..=65_u64 {
            send(&mut socket, &fetch(id)).await;
            progress
                .wait_for(|p| p.queued >= id as usize)
                .await
                .unwrap();
        }
        // Sixteen more, each of which the connection must keep outstanding
        // while its answer waits for room.
        for id in 66..=81_u64 {
            send(&mut socket, &fetch(id)).await;
            progress
                .wait_for(|p| p.sending >= id as usize)
                .await
                .unwrap();
        }
        assert_eq!(progress.borrow().sending, 81);

        // Five requests sent while the client still reads nothing. One is
        // read and refused; the rest must not even be read.
        for id in 82..=86_u64 {
            send(&mut socket, &fetch(id)).await;
        }
        let mut refused = progress.clone();
        let mut ran = progress.clone();
        let refused = async move {
            refused.wait_for(|p| p.refused >= 1).await.unwrap();
        };
        let ran = async move {
            ran.wait_for(|p| p.sending >= 82).await.unwrap();
        };
        tokio::pin!(refused, ran);
        tokio::select! {
            _ = &mut ran => {
                panic!("request 82 ran while 16 answers wait for a client that reads nothing")
            }
            _ = &mut refused => {}
        }
        {
            let now = progress.borrow();
            assert_eq!(
                now.read, 82,
                "the connection stopped reading at the refusal"
            );
            assert_eq!(now.sending, 81, "no request past the limit ran");
            assert_eq!(now.queued, 65, "no answer reached the full queue");
        }

        // The client reads again: every request is answered, the refusal
        // among them. Ids 83..=86 are answered once the connection reads
        // them, `rateLimited` if the 16 places are still all taken.
        let mut answered = BTreeMap::new();
        while answered.len() < 86 {
            match receive(&mut socket, Some(OpKind::FetchAsset)).await {
                Some(ProviderMessage::Ack(ack)) => {
                    match ack.result {
                        AckResult::FetchAsset { data: got } => assert_eq!(got.len(), data.len()),
                        other => panic!("{other:?}"),
                    }
                    assert!(
                        answered.insert(ack.id, true).is_none(),
                        "duplicate answer to {}",
                        ack.id
                    );
                }
                Some(ProviderMessage::Error(error)) => {
                    let id = error.id.expect("a request's Error");
                    assert!(
                        id == 82 || (83..=86).contains(&id),
                        "unexpected refusal of {id}"
                    );
                    assert_eq!(error.code, code::RATE_LIMITED);
                    if id == 82 {
                        // The outstanding-request limit's refusal has no
                        // retryAfter (docs/design/binary-live-stream.md §5.1).
                        assert_eq!(error.retry_after, None);
                    }
                    assert!(
                        answered.insert(id, false).is_none(),
                        "duplicate answer to {id}"
                    );
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        for id in 1..=81 {
            assert_eq!(answered.get(&id), Some(&true), "request {id}");
        }
        assert_eq!(answered.get(&82), Some(&false));

        // And the connection still serves requests afterwards.
        send(&mut socket, &request(87, Op::ListChats)).await;
        match receive(&mut socket, Some(OpKind::ListChats)).await {
            Some(ProviderMessage::Ack(ack)) => assert_eq!(ack.id, 87),
            other => panic!("unexpected {other:?}"),
        }
        drop(socket);
        served.await.unwrap();
    }

    /// Bead mimid-hehk.54: the outstanding count is held by an RAII guard,
    /// so a task that ends, is cancelled or finds the writer gone releases
    /// its place exactly once.
    #[test]
    fn outstanding_places_are_released_when_their_guard_drops() {
        let outstanding = Outstanding::new();
        let mut guards = Vec::new();
        for _ in 0..MAX_OUTSTANDING {
            guards.push(outstanding.claim().expect("within the limit"));
        }
        assert!(outstanding.claim().is_none(), "the limit is reached");
        drop(guards);
        assert!(
            outstanding.claim().is_some(),
            "the dropped guards released their places"
        );
    }

    /// Bead mimid-1wgh.177.1.27 (clean-room finding S15): the upload
    /// limit's `rateLimited` carries `retryAfter`, which
    /// docs/design/binary-live-stream.md §5.6 says an account limit's
    /// SHOULD, and a `detail` naming the limit, so that a client can tell
    /// it from the outstanding-request limit of §5.1, which has neither.
    #[test]
    fn the_upload_limit_says_when_to_retry_and_which_limit() {
        let error = uploads_in_flight();
        assert_eq!(error.code, code::RATE_LIMITED);
        assert_eq!(error.retry_after, Some(1));
        assert!(
            error
                .detail
                .as_deref()
                .is_some_and(|detail| detail.contains("uploads")),
            "{error:?}"
        );
    }

    /// Bead mimid-hehk.236: a refusal at the outstanding limit must not
    /// leave a place taken. The 17th request is refused, the 16 places it
    /// did not take are still free once their guards drop, and the
    /// connection can do it again.
    #[test]
    fn outstanding_refusals_do_not_accumulate() {
        let outstanding = Outstanding::new();
        for _ in 0..2 * MAX_OUTSTANDING {
            let mut guards = Vec::new();
            for _ in 0..MAX_OUTSTANDING {
                guards.push(outstanding.claim().expect("within the limit"));
            }
            assert!(outstanding.claim().is_none(), "the limit is reached");
            drop(guards);
        }
        assert!(
            outstanding.claim().is_some(),
            "no place leaked from a refusal"
        );
    }

    /// Bead mimid-hehk.236: a request refused by the account's admission
    /// queue goes out through `send_answer`, whose guard must release the
    /// outstanding place too. With a queue that refuses everything, 20
    /// refusals in a row still each carry the account queue's `retryAfter`;
    /// a leaked place would turn them into the outstanding limit's
    /// `rateLimited`, which has none, after 16.
    #[tokio::test]
    async fn account_queue_refusals_do_not_leak_outstanding_places() {
        let admission = Arc::new(crate::admission::Accounts::new(
            crate::admission::AdmissionLimits {
                account_waiting: Some(0),
                ..Default::default()
            },
        ));
        let t = Stack::start_with(StreamOptions {
            admission,
            ..Default::default()
        })
        .await;
        let mut socket = t.subscribe().await;
        for id in 1..=20 {
            send(&mut socket, &request(id, Op::ListChats)).await;
            match receive(&mut socket, Some(OpKind::ListChats)).await {
                Some(ProviderMessage::Error(error)) => {
                    assert_eq!(error.id, Some(id));
                    assert_eq!(error.code, code::RATE_LIMITED);
                    assert!(
                        error.retry_after.is_some(),
                        "refusal {id} came from the outstanding limit, not the account queue"
                    );
                }
                other => panic!("request {id}: unexpected {other:?}"),
            }
        }
        // The connection still serves a request the account queue does not
        // govern: Barrier is handled in the connection's own loop.
        send(&mut socket, &request(21, Op::Barrier)).await;
        match receive(&mut socket, Some(OpKind::Barrier)).await {
            Some(ProviderMessage::Ack(ack)) => assert_eq!(ack.id, 21),
            other => panic!("unexpected {other:?}"),
        }
    }

    /// Bead mimid-hehk.236: an Upload that fails after admission drops its
    /// `MAX_CONCURRENT_UPLOAD` guard on the way out, so it does not hold a
    /// place until the process restarts. A successful upload releases its
    /// place too.
    #[tokio::test]
    async fn a_failed_upload_releases_its_concurrent_upload_place() {
        let t = Stack::start().await;
        let mut socket = t.subscribe().await;
        let too_long = "a".repeat(crate::store::MAX_MEDIA_TYPE_LEN + 1);
        send(
            &mut socket,
            &request(
                2,
                Op::Upload {
                    data: vec![0; 8],
                    media_type: Some(too_long),
                },
            ),
        )
        .await;
        match receive(&mut socket, Some(OpKind::Upload)).await {
            Some(ProviderMessage::Error(error)) => {
                assert_eq!(error.id, Some(2));
                assert_eq!(error.code, code::INVALID_ARGUMENTS);
            }
            other => panic!("unexpected {other:?}"),
        }

        let mut places = Vec::new();
        for _ in 0..super::super::MAX_CONCURRENT_UPLOAD {
            places.push(
                t.state
                    .0
                    .uploads
                    .admit(&t.account_id)
                    .expect("the failed upload left a place taken"),
            );
        }
        assert!(t.state.0.uploads.admit(&t.account_id).is_none());
        drop(places);

        send(
            &mut socket,
            &request(
                3,
                Op::Upload {
                    data: b"hello".to_vec(),
                    media_type: Some("text/plain".to_owned()),
                },
            ),
        )
        .await;
        match receive(&mut socket, Some(OpKind::Upload)).await {
            Some(ProviderMessage::Ack(ack)) => assert_eq!(ack.id, 3),
            other => panic!("unexpected {other:?}"),
        }
        let mut places = Vec::new();
        for _ in 0..super::super::MAX_CONCURRENT_UPLOAD {
            places.push(
                t.state
                    .0
                    .uploads
                    .admit(&t.account_id)
                    .expect("the finished upload left a place taken"),
            );
        }
        assert!(t.state.0.uploads.admit(&t.account_id).is_none());
    }

    /// The next Pong, the answer to a Ping.
    async fn pong<S: AsyncRead + AsyncWrite + Unpin>(
        socket: &mut tokio_tungstenite::WebSocketStream<S>,
    ) {
        loop {
            match socket.next().await {
                Some(Ok(WsMessage::Pong(_))) => return,
                Some(Ok(WsMessage::Ping(_) | WsMessage::Frame(_))) => {}
                other => panic!("expected a Pong, got {other:?}"),
            }
        }
    }

    /// Bead mimid-hehk.236: `HELLO_TIMEOUT` is one deadline for the whole
    /// hello, not one per read. A client that answers the provider's
    /// reads with Pings is still closed at it, and the close is at the
    /// original deadline even when a Ping came just before.
    #[tokio::test(start_paused = true)]
    async fn a_client_that_sends_only_pings_is_closed_at_the_whole_hello_deadline() {
        tokio::time::resume();
        let t = Stack::start().await;
        tokio::time::pause();
        let started = Instant::now();
        let (client, provider) = tokio::io::duplex(4096);
        let served = tokio::spawn(serve(t.state.clone(), provider));
        let mut socket =
            tokio_tungstenite::WebSocketStream::from_raw_socket(client, Role::Client, None).await;
        socket
            .send(WsMessage::Ping(Vec::new().into()))
            .await
            .unwrap();
        pong(&mut socket).await;

        // clock is the event: put a Ping one second before the one
        // whole-hello deadline.
        tokio::time::advance(HELLO_TIMEOUT - Duration::from_secs(1)).await;
        socket
            .send(WsMessage::Ping(Vec::new().into()))
            .await
            .unwrap();
        pong(&mut socket).await;

        // clock is the event: at the one whole-hello deadline the
        // provider closes a client that sent only Pings.
        let error = loop {
            match socket.next().await {
                Some(Ok(WsMessage::Binary(bytes))) => {
                    break ProviderMessage::decode(&bytes, |_| None).unwrap();
                }
                Some(Ok(_)) => {}
                other => panic!("no Error before the close: {other:?}"),
            }
        };
        match error {
            ProviderMessage::Error(error) => {
                assert_eq!(error.id, None);
                assert_eq!(error.code, code::BAD_MESSAGE);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(matches!(
            socket.next().await,
            Some(Ok(WsMessage::Close(_))) | None
        ));
        served.await.unwrap();
        let elapsed = started.elapsed();
        assert!(
            (HELLO_TIMEOUT..HELLO_TIMEOUT + Duration::from_secs(1)).contains(&elapsed),
            "a Ping moved the deadline: {elapsed:?}"
        );
    }

    /// Bead mimid-hehk.236: the one deadline leaves room for a complete
    /// hello that arrives just before it.
    #[tokio::test(start_paused = true)]
    async fn a_complete_hello_just_before_the_deadline_is_accepted() {
        tokio::time::resume();
        let t = Stack::start().await;
        tokio::time::pause();
        let (client, provider) = tokio::io::duplex(4096);
        let served = tokio::spawn(serve(t.state.clone(), provider));
        let mut socket =
            tokio_tungstenite::WebSocketStream::from_raw_socket(client, Role::Client, None).await;
        // The server is in its hello loop, with the one deadline set from
        // the paused clock, before the clock moves.
        socket
            .send(WsMessage::Ping(Vec::new().into()))
            .await
            .unwrap();
        pong(&mut socket).await;

        // clock is the event: put the complete hello one second before
        // the one whole-hello deadline, then let the store's queries run
        // in real time so the paused clock does not auto-advance their
        // pool timeouts.
        tokio::time::advance(HELLO_TIMEOUT - Duration::from_secs(1)).await;
        tokio::time::resume();
        send(
            &mut socket,
            &ClientMessage::Hello(ClientHello {
                versions: vec![VERSION],
                token: t.token.clone(),
                keepalive: None,
                extra: Vec::new(),
            }),
        )
        .await;
        let answer = receive(&mut socket, None).await;
        assert!(
            matches!(answer, Some(ProviderMessage::Hello(_))),
            "{answer:?}"
        );
        drop(socket);
        served.await.unwrap();
    }
}
