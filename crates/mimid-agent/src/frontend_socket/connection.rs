//! One connection to the front end, over any transport: [`admit`] is the
//! one place this boundary authorizes (the module documentation lists
//! its steps), and then the request loop.
//!
//! A transport is an [`Input`] of frame bodies and an [`Output`] they go
//! out on: a byte stream framed by mimid-frontend's `frame` (the Unix
//! socket, TCP, TLS), or a WebSocket whose binary messages are the
//! bodies themselves (decision mimid-1wgh.334 item 6).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use futures_util::{Sink, SinkExt, Stream, StreamExt};
use mimid_agent_store::Store;
use mimid_agent_store::connections::ConnectionGuard;
use mimid_agent_store::credentials::limits::Unauthenticated;
use mimid_agent_store::credentials::{Credentials, Login};
use mimid_agent_store::runner::log_task_panic;
use mimid_frontend::frame::{self, FrameError};
use mimid_frontend::{
    AgentHello, AgentMessage, DecodeError, ErrorCode, ErrorMessage, FrontEndMessage, MAX_FRAME_LEN,
    OLDEST_VERSION, Request, VERSION, flow,
};
use mimid_telemetry::refusals::Refusal;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{OwnedSemaphorePermit, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio_tungstenite::tungstenite::Message;

use super::request::{self, Ctx};
use super::{OutMessage, SOCKET_SOURCE, Shared, out_message};
use crate::http::stopped;

/// Frames waiting for the writer, per connection: a front end that does
/// not read holds up its own connection's senders and nothing else.
/// INVENTED, NOT FROM SPEC.
pub(super) const OUT_QUEUE: usize = 64;

/// The most octets read from a byte stream at once.
const READ_CHUNK: usize = 64 * 1024;

/// The octets of a frame's length, which a WebSocket message does not
/// carry (decision mimid-1wgh.334 item 6).
const LENGTH_PREFIX: usize = 4;

/// How a connection came, and who from: what [`admit`] checks first, and
/// what the limiter counts a failed hello against.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Peer {
    /// The Unix socket: the peer's uid as the kernel gave it, and the
    /// agent's. Counted as [`SOCKET_SOURCE`] (decision mimid-1wgh.274).
    Unix {
        /// The peer's uid, if the kernel gave one.
        uid: Option<u32>,
        /// The agent's uid.
        agent_uid: u32,
    },
    /// Plain TCP on loopback.
    Tcp(SocketAddr),
    /// TLS, past its handshake.
    Tls(SocketAddr),
    /// A WebSocket upgrade, on its own listener or on `[jmap]
    /// listen_tls`, past the Host and Origin checks.
    WebSocket(SocketAddr),
}

impl Peer {
    /// The limiter's source: the peer's address, or [`SOCKET_SOURCE`] for
    /// the Unix socket (decision mimid-1wgh.334 item 3).
    pub(crate) fn source(self) -> IpAddr {
        match self {
            Self::Unix { .. } => SOCKET_SOURCE,
            Self::Tcp(addr) | Self::Tls(addr) | Self::WebSocket(addr) => addr.ip(),
        }
    }

    /// The transport's name in the log and in the limiter's events.
    pub(crate) fn transport(self) -> &'static str {
        match self {
            Self::Unix { .. } => "frontend-socket",
            Self::Tcp(_) => "frontend-tcp",
            Self::Tls(_) => "frontend-tls",
            Self::WebSocket(_) => "frontend-websocket",
        }
    }
}

/// The frame bodies read from a connection.
pub(crate) enum Input {
    /// A byte stream, framed.
    Stream {
        read: Box<dyn AsyncRead + Send + Unpin>,
        reader: frame::Reader,
        buffer: Vec<u8>,
    },
    /// A WebSocket: one body to a binary message.
    WebSocket(Box<dyn Stream<Item = Result<Message, axum::Error>> + Send + Unpin>),
}

/// Why no more frames can be read.
#[derive(Debug, thiserror::Error)]
enum InputError {
    #[error(transparent)]
    Frame(#[from] FrameError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    WebSocket(#[from] axum::Error),
    /// A WebSocket message that is no frame body (decision
    /// mimid-1wgh.334 item 6).
    #[error("{0}")]
    Message(&'static str),
}

impl Input {
    /// A byte stream's frames.
    pub(crate) fn stream(read: impl AsyncRead + Send + Unpin + 'static) -> Self {
        Self::Stream {
            read: Box::new(read),
            reader: frame::Reader::new(),
            buffer: vec![0; READ_CHUNK],
        }
    }

    /// The next frame body; `None` at the end of the stream. Cancel-safe:
    /// what was read is kept in the reader, and a WebSocket message is
    /// taken whole or not at all.
    async fn next(&mut self) -> Result<Option<Vec<u8>>, InputError> {
        match self {
            Self::Stream {
                read,
                reader,
                buffer,
            } => loop {
                if let Some(body) = reader.next_frame()? {
                    return Ok(Some(body));
                }
                let want = reader.wanted().min(buffer.len());
                let n = read.read(&mut buffer[..want]).await?;
                if n == 0 {
                    return Ok(None);
                }
                reader.push(&buffer[..n]);
            },
            Self::WebSocket(socket) => loop {
                match socket.next().await {
                    None | Some(Ok(Message::Close(_))) => return Ok(None),
                    Some(Err(error)) => return Err(error.into()),
                    // Answered by the library.
                    Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => {}
                    Some(Ok(Message::Text(_))) => {
                        return Err(InputError::Message("a text message is no frame"));
                    }
                    Some(Ok(Message::Binary(body))) => {
                        if body.is_empty() {
                            return Err(InputError::Message("an empty message is no frame"));
                        }
                        if body.len() > MAX_FRAME_LEN {
                            return Err(InputError::Message(
                                "a message is longer than a frame may be",
                            ));
                        }
                        return Ok(Some(body.to_vec()));
                    }
                }
            },
        }
    }
}

/// Where a connection's frames go.
pub(crate) enum Output {
    /// A byte stream: each frame with its length.
    Stream(Box<dyn AsyncWrite + Send + Unpin>),
    /// A WebSocket: each body as one binary message.
    WebSocket(Box<dyn Sink<Message, Error = axum::Error> + Send + Unpin>),
}

impl Output {
    /// A byte stream's writer.
    pub(crate) fn stream(write: impl AsyncWrite + Send + Unpin + 'static) -> Self {
        Self::Stream(Box::new(write))
    }

    /// Writes `frame`, a length and a body; `false` once the peer is
    /// gone.
    async fn write(&mut self, frame: Vec<u8>) -> bool {
        match self {
            Self::Stream(write) => write.write_all(&frame).await.is_ok(),
            Self::WebSocket(sink) => {
                let body = frame.get(LENGTH_PREFIX..).unwrap_or_default().to_vec();
                sink.send(Message::Binary(body.into())).await.is_ok()
            }
        }
    }

    /// Closes the writing side.
    async fn close(&mut self) {
        match self {
            Self::Stream(write) => {
                let _ = write.shutdown().await;
            }
            Self::WebSocket(sink) => {
                let _ = sink.close().await;
            }
        }
    }
}

/// An `instance` held by a connection past its hello (decision
/// mimid-1wgh.266); dropping it frees the name.
struct Instance {
    shared: Arc<Shared>,
    name: String,
}

impl Drop for Instance {
    fn drop(&mut self) {
        self.shared
            .instances
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.name);
    }
}

/// A connection past its hello.
struct Session {
    login: Login,
    /// The version the hello said, which the connection speaks.
    version: u64,
    front_end: String,
    instance: Instance,
    /// The one user's store and credentials, the connection's for its
    /// life.
    user: (Arc<Store>, Arc<Credentials>),
    /// A hold on that store, dropped once the connection's requests have
    /// ended: a daemon stopping the user closes the connection through it
    /// and waits for it (bead mimid-vc8m.7.2).
    place: ConnectionGuard,
    /// The connection's place in its transport's pool ([`Shared::slots`]),
    /// taken once the hello's credential passed.
    slot: OwnedSemaphorePermit,
}

fn error(id: Option<u64>, code: ErrorCode, text: impl Into<String>) -> AgentMessage {
    AgentMessage::Error(ErrorMessage {
        text: Some(text.into()),
        ..ErrorMessage::new(id, code)
    })
}

async fn send(tx: &mpsc::Sender<OutMessage>, message: AgentMessage) {
    // A closed channel means the writer is gone with the connection.
    let _ = tx.send(out_message(message)).await;
}

/// `stop` raised, or never while there is no signal to wait on.
async fn stop_or_never(stop: &mut Option<watch::Receiver<bool>>) {
    match stop {
        Some(stop) => stopped(stop).await,
        None => std::future::pending().await,
    }
}

/// Writes one message; `false` once the peer is gone. A `test-flow`
/// build can hold the writer before it (bead mimid-hehk.108).
async fn write_frame(output: &mut Output, message: AgentMessage) -> bool {
    #[cfg(feature = "test-flow")]
    super::testing::before_write().await;

    match message.to_frame() {
        Ok(frame) => output.write(frame).await,
        Err(error) => {
            tracing::warn!(
                name: "frontend_frame_too_large",
                error = &error as &dyn std::error::Error,
                "a frame for the front end was not sent"
            );
            true
        }
    }
}

/// Writes every frame sent on `rx` until all senders are gone, then
/// hands back the output so the caller closes it when it chooses.
///
/// `done` is raised when the connection's request loop has ended. What
/// was queued then is written and no more: a store action that runs on
/// past the connection still holds a sender, and must not keep the
/// writer, and with it the connection's slot, alive for as long as it
/// runs.
async fn write_frames(
    mut output: Output,
    mut rx: mpsc::Receiver<OutMessage>,
    done: oneshot::Receiver<()>,
) -> Output {
    let mut done = done;
    loop {
        tokio::select! {
            biased;
            message = rx.recv() => match message {
                Some(message) => {
                    #[cfg(feature = "test-flow")]
                    let (message, _charge) = message.into_parts();
                    if !write_frame(&mut output, message).await {
                        break;
                    }
                }
                None => break,
            },
            _ = &mut done => {
                // A snapshot: a sender racing the end of the connection
                // cannot make this wait for it.
                for _ in 0..rx.len() {
                    match rx.try_recv() {
                        Ok(message) => {
                            #[cfg(feature = "test-flow")]
                            let (message, _charge) = message.into_parts();
                            if !write_frame(&mut output, message).await {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                break;
            }
        }
    }
    output
}

/// A request's task: the id the front end gave it, and the operation's
/// name for the log.
#[derive(Clone, Copy)]
struct RequestTask {
    request: u64,
    name: &'static str,
}

/// One reaped request task. `task` is `None` only if a task was spawned
/// without its id recorded, which is a bug; the join error is still
/// logged.
struct Joined {
    task: Option<RequestTask>,
    result: Result<(), tokio::task::JoinError>,
}

impl Joined {
    fn name(&self) -> &'static str {
        self.task.map_or("front-end request", |task| task.name)
    }
}

/// The requests of one connection, in the two lifetimes they have.
///
/// `local` requests mean nothing once the connection ends: `Load`,
/// `Subscribe`, and every request that is no store action. `actions`
/// were handed to the store, so they run to their end even after the
/// connection is gone (the module's `# Limitations`). `ids` says which
/// request each task runs, which a `JoinError` does not: it names only
/// the task.
#[derive(Default)]
struct RequestTasks {
    local: JoinSet<()>,
    actions: JoinSet<()>,
    ids: HashMap<tokio::task::Id, RequestTask>,
}

impl RequestTasks {
    fn is_empty(&self) -> bool {
        self.local.is_empty() && self.actions.is_empty()
    }

    /// How many request tasks are alive: `local` and `actions` both
    /// count toward the connection's input bound, and an action that
    /// outlives its connection keeps its `MAX_ACTIONS` place (bead
    /// mimid-hehk.115).
    fn len(&self) -> usize {
        self.local.len() + self.actions.len()
    }

    /// The bound's count, for a `test-flow` build's test.
    fn note(&self) {
        #[cfg(feature = "test-flow")]
        super::testing::set_request_tasks(self.len());
    }

    /// Starts request `id`'s `task`, for a request that is a store
    /// action or not.
    fn spawn(
        &mut self,
        store_action: bool,
        id: u64,
        name: &'static str,
        task: impl Future<Output = ()> + Send + 'static,
    ) {
        let task_id = if store_action {
            self.actions.spawn(task).id()
        } else {
            self.local.spawn(task).id()
        };
        self.ids.insert(task_id, RequestTask { request: id, name });
        self.note();
    }

    /// Records the request of the task `joined`.
    fn record(
        ids: &mut HashMap<tokio::task::Id, RequestTask>,
        joined: Result<(tokio::task::Id, ()), tokio::task::JoinError>,
    ) -> Joined {
        match joined {
            Ok((task, ())) => Joined {
                task: ids.remove(&task),
                result: Ok(()),
            },
            Err(error) => Joined {
                task: ids.remove(&error.id()),
                result: Err(error),
            },
        }
    }

    /// Reaps one finished request of either lifetime, waiting for one if
    /// none has finished. `None` once there is none.
    async fn join_next(&mut self) -> Option<Joined> {
        let local = !self.local.is_empty();
        let actions = !self.actions.is_empty();
        if !local && !actions {
            return None;
        }
        let joined = {
            let local_tasks = &mut self.local;
            let action_tasks = &mut self.actions;
            tokio::select! {
                joined = local_tasks.join_next_with_id(), if local => joined,
                joined = action_tasks.join_next_with_id(), if actions => joined,
            }
        };
        let joined = joined.map(|joined| Self::record(&mut self.ids, joined));
        self.note();
        joined
    }

    /// The connection is over: aborts and reaps its `local` requests,
    /// and gives back its store actions, which run to their end.
    async fn close(mut self) -> JoinSet<()> {
        self.local.abort_all();
        mimid_agent_store::runner::reap_tasks(&mut self.local, "front-end request").await;
        let actions = self.actions;
        // The connection's input bound no longer counts the actions it
        // leaves running; their `MAX_ACTIONS` places still do.
        #[cfg(feature = "test-flow")]
        super::testing::set_request_tasks(0);
        actions
    }
}

fn refused(peer: Peer, reason: &'static str) {
    // One line per window: on a TLS listener anyone who can reach it
    // can open connections and time out or fail a hello (bead
    // mimid-hehk.199).
    if let Some(suppressed) = Refusal::FrontendSocketRefused.count() {
        tracing::info!(
            name: "frontend_socket_refused",
            transport = peer.transport(),
            remote = %peer.source(),
            reason,
            suppressed,
            "a front-end connection was refused"
        );
    }
}

/// Admits a connection that came as `peer`, and serves it until it
/// closes or `stop` is raised. The order of the checks is the module
/// documentation's; this is the one place they are made, for every
/// transport (a WebSocket's Host and Origin are checked before the
/// upgrade, by the `websocket` module).
pub(crate) async fn admit(
    input: Input,
    output: Output,
    peer: Peer,
    shared: Arc<Shared>,
    mut stop: watch::Receiver<bool>,
) {
    if let Peer::Unix { uid, agent_uid } = peer
        && !super::peer_allowed(uid, agent_uid)
    {
        if let Some(suppressed) = Refusal::FrontendSocketRefused.count() {
            tracing::info!(
                name: "frontend_socket_refused",
                transport = peer.transport(),
                reason = "peer-uid",
                peer_uid = ?uid,
                suppressed,
                "a front-end connection was refused"
            );
        }
        return;
    }
    let (tx, rx) = mpsc::channel(OUT_QUEUE);
    let (done, done_rx) = oneshot::channel();
    let writer = tokio::spawn(write_frames(output, rx, done_rx));
    // Before its hello a network connection is a stranger's, counted by
    // the limiter's unauthenticated caps like an IRC connection before
    // its login; it takes a front-end slot only once its credential has
    // passed (decision mimid-1wgh.275 as amended by bead mimid-hehk.295).
    // The Unix socket's peer is the agent's own uid: it is bounded by
    // its own pool after the hello, and by `HELLO_TIMEOUT` before it.
    let unauthenticated = match peer {
        Peer::Unix { .. } => Some(None),
        Peer::Tcp(_) | Peer::Tls(_) | Peer::WebSocket(_) => {
            shared.logins.limiter().admit(peer.source()).map(Some)
        }
    };
    let mut held = None;
    // Set once the hello has passed: the writer is ended at the user's
    // stop as well as the daemon's, so a front end that does not read
    // does not keep its instance and connection place after
    // `users disable` (bead mimid-hehk.108).
    let mut user_stopped_for_writer = None;
    match unauthenticated {
        None => {
            refused(peer, "too-many-unauthenticated");
            send(
                &tx,
                error(
                    None,
                    ErrorCode::RateLimited,
                    "too many connections from this address have not sent their hello",
                ),
            )
            .await;
        }
        Some(unauthenticated) => {
            let mut input = input;
            // A daemon that stops does not wait out a hello, nor the
            // limiter's delay after a wrong one.
            let session = tokio::select! {
                session = hello(&mut input, &tx, &shared, peer, unauthenticated) => session,
                () = stopped(&mut stop) => None,
            };
            if let Some(session) = session {
                let Session {
                    login,
                    version,
                    front_end,
                    instance,
                    user,
                    place,
                    slot,
                } = session;
                admitted(&shared, peer, &login, &front_end, &instance.name);
                // Raised once the request loop ends, so an action that
                // runs on past the connection does not wait to write to
                // a front end that is gone.
                let (closed, closed_rx) = watch::channel(false);
                let user_stopped = place.closing();
                user_stopped_for_writer = Some(user_stopped.clone());
                serve(
                    input,
                    Arc::new(Ctx::new(
                        Arc::clone(&shared),
                        user,
                        tx.clone(),
                        login,
                        front_end,
                        instance.name.clone(),
                        peer.source(),
                        version,
                        closed_rx,
                        stop.clone(),
                        user_stopped.clone(),
                    )),
                    stop.clone(),
                    user_stopped,
                )
                .await;
                let _ = closed.send(true);
                // The connection's requests have ended and nothing of the
                // user's is left in it; a front end that does not read
                // must not hold up a daemon stopping the user.
                drop(place);
                held = Some((instance, slot));
            }
        }
    }
    // Every frame queued is written, then the instance and the
    // connection's place are given back before the connection closes: a
    // front end that sees the close may connect again at once. Store
    // actions still running hold a sender of their own, so `done` is what
    // ends the writer, not the channel closing.
    let _ = done.send(());
    drop(tx);
    // Unless the daemon or the user is stopping: a front end that no
    // longer reads would hold its writer, and the daemon's shutdown or
    // the connection's cleanup, for ever.
    let mut writer = writer;
    let output = tokio::select! {
        written = &mut writer => written.ok(),
        () = stopped(&mut stop) => {
            writer.abort();
            None
        }
        () = stop_or_never(&mut user_stopped_for_writer) => {
            writer.abort();
            None
        }
    };
    drop(held);
    if let Some(mut output) = output {
        output.close().await;
    }
}

/// Logs an accepted hello (docs/design/frontend-auth.md §7.2): at INFO
/// over TLS and the WebSocket; over the Unix socket and plain TCP, which
/// is loopback only, at INFO for the credential's first login this run
/// and DEBUG after ([`Logins::first_use`]), so that a front end that
/// reconnects often does not fill the log.
///
/// [`Logins::first_use`]: mimid_agent_store::credentials::Logins::first_use
fn admitted(shared: &Shared, peer: Peer, login: &Login, front_end: &str, instance: &str) {
    let first = shared.logins.first_use(login.id);
    let local = matches!(peer, Peer::Unix { .. } | Peer::Tcp(_));
    if local && !first {
        tracing::debug!(
            transport = peer.transport(),
            front_end = %front_end,
            instance = %instance,
            remote = %peer.source(),
            credential = %login.name,
            "front-end connection admitted"
        );
    } else {
        tracing::info!(
            name: "agent_login",
            transport = peer.transport(),
            remote = %peer.source(),
            mechanism = "hello",
            credential = %login.name,
            front_end = %front_end,
            instance = %instance,
            "front-end connection admitted"
        );
    }
}

/// Counts a failed hello credential against `peer`'s source and waits
/// its delay (docs/design/frontend-auth.md §7.1; decisions
/// mimid-1wgh.274, mimid-1wgh.334 item 3).
async fn hello_failed(shared: &Shared, peer: Peer, reason: &'static str, name: Option<&str>) {
    let source = peer.source();
    let failure = shared.logins.limiter().failed(source, name);
    if failure.slowing_starts {
        tracing::warn!(
            name: "agent_login_slowed",
            transport = peer.transport(),
            remote = %source,
            failures = failure.failures,
            "failed logins from this source are now answered slowly"
        );
    }
    if failure.first {
        tracing::info!(
            name: "agent_login_failed",
            transport = peer.transport(),
            remote = %source,
            mechanism = "hello",
            reason,
            "a front end's hello credential failed"
        );
    } else {
        tracing::debug!(
            transport = peer.transport(),
            remote = %source,
            reason,
            "a front end's hello credential failed"
        );
    }
    if !failure.delay.is_zero() {
        tokio::time::sleep(failure.delay).await;
    }
}

/// Whether `error` is about the hello's `credential` member: missing,
/// empty, too long or not a byte string (decision mimid-1wgh.274).
fn is_credential_error(error: &DecodeError) -> bool {
    matches!(
        error,
        DecodeError::MissingMember("credential")
            | DecodeError::WrongType("credential")
            | DecodeError::BadLength {
                member: "credential",
                ..
            }
    )
}

/// Reads and checks the hello, and answers it: the session, or `None`
/// once the refusal is queued. `unauthenticated`, the limiter's count of
/// a network connection, is given back once the credential has passed.
async fn hello(
    input: &mut Input,
    tx: &mpsc::Sender<OutMessage>,
    shared: &Arc<Shared>,
    peer: Peer,
    unauthenticated: Option<Unauthenticated>,
) -> Option<Session> {
    let body = match tokio::time::timeout(flow::HELLO_TIMEOUT, input.next()).await {
        Err(_) => {
            refused(peer, "hello-timeout");
            return None;
        }
        Ok(Ok(Some(body))) => body,
        Ok(Ok(None)) => return None,
        Ok(Err(e)) => {
            refused(peer, "bad-message");
            send(tx, error(None, ErrorCode::BadMessage, e.to_string())).await;
            return None;
        }
    };
    // Before anything is decoded: off the socket the sender is not yet
    // authenticated (bead mimid-hehk.11).
    if body.len() > flow::MAX_HELLO_LEN {
        refused(peer, "too-large");
        send(
            tx,
            error(
                None,
                ErrorCode::TooLarge,
                "the hello is longer than a hello may be",
            ),
        )
        .await;
        return None;
    }
    let hello = match FrontEndMessage::decode(&body) {
        Ok(FrontEndMessage::Hello(hello)) => hello,
        Ok(FrontEndMessage::Request(Request { id, .. })) => {
            refused(peer, "bad-message");
            send(
                tx,
                error(
                    Some(id),
                    ErrorCode::BadMessage,
                    "the first frame must be FrontEndHello",
                ),
            )
            .await;
            return None;
        }
        Err(e) if matches!(e.error, DecodeError::UnknownVersion(_)) => {
            refused(peer, "unsupported-version");
            send(
                tx,
                error(
                    None,
                    ErrorCode::UnsupportedVersion,
                    format!("this agent speaks versions {OLDEST_VERSION} to {VERSION}"),
                ),
            )
            .await;
            return None;
        }
        Err(e) if is_credential_error(&e.error) => {
            hello_failed(shared, peer, "no-credential", None).await;
            send(tx, error(None, ErrorCode::Unauthorized, "no credential")).await;
            return None;
        }
        Err(e) => {
            refused(peer, "bad-message");
            send(tx, error(e.id, ErrorCode::BadMessage, e.error.to_string())).await;
            return None;
        }
    };
    // docs/design/multi-user-agent.md §5: the front-end protocol serves
    // an agent of one user until it has sessions (bead mimid-g7qi). An
    // agent of several is refused before any credential is looked at,
    // the same answer for every hello, so it says nothing of whose a
    // credential is.
    let (store, credentials) = match shared.only_user() {
        Ok(user) => user,
        Err(users) => {
            refused(peer, "several-users");
            send(
                tx,
                error(
                    None,
                    ErrorCode::Refused,
                    format!(
                        "this agent runs {users} users; the front-end protocol serves an \
                         agent of one user only, until front-end sessions (bead mimid-g7qi)"
                    ),
                ),
            )
            .await;
            return None;
        }
    };
    // The one credential check of this boundary (AGENTS.md security
    // table): the table every other listener checks, on the blocking
    // pool since a miss derives a key. The agent token admits the front
    // end as the operator's, no user's; an app password as its user's,
    // who must be this socket's store's until front-end sessions serve
    // several (docs/design/multi-user-agent.md §4, §5; bead mimid-g7qi).
    let logins = Arc::clone(&shared.logins);
    let presented = hello.credential.clone();
    let tenant = store.tenant().clone();
    let check = super::check_credential(
        move || {
            #[cfg(feature = "test-panics")]
            super::test_credential_check(presented.expose());
            logins.check_hello(presented.expose())
        },
        peer.transport(),
        peer.source(),
        "hello",
    )
    .await;
    let (login, failure_reason) = match check {
        Ok(login) => (
            login.filter(|login| login.is_operator() || login.tenant() == Some(&tenant)),
            "no-such-credential",
        ),
        Err(_) => (None, "check-failed"),
    };
    let Some(login) = login else {
        let name = mimid_agent_store::credentials::login_name(hello.credential.expose());
        hello_failed(shared, peer, failure_reason, name).await;
        send(
            tx,
            error(None, ErrorCode::Unauthorized, "no such credential"),
        )
        .await;
        return None;
    };
    shared.logins.limiter().succeeded(peer.source());
    drop(unauthenticated);
    let Some(slot) = shared.slots(peer).try_acquire_owned().ok() else {
        refused(peer, "too-many-connections");
        send(
            tx,
            error(
                None,
                ErrorCode::RateLimited,
                format!(
                    "the agent holds {} front-end connections {} already",
                    flow::MAX_CONNECTIONS,
                    if matches!(peer, Peer::Unix { .. }) {
                        "on its socket"
                    } else {
                        "over the network"
                    }
                ),
            ),
        )
        .await;
        return None;
    };
    shared.logins.note_used(
        login.id,
        &format!(
            "{} {} {}",
            peer.transport(),
            hello.front_end,
            hello.instance
        ),
    );
    let fresh = shared
        .instances
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(hello.instance.clone());
    if !fresh {
        refused(peer, "busy");
        send(
            tx,
            error(
                None,
                ErrorCode::Busy,
                "a connection with this instance is open",
            ),
        )
        .await;
        return None;
    }
    let instance = Instance {
        shared: Arc::clone(shared),
        name: hello.instance,
    };
    // The user stopped since it was read: as if it never ran.
    let Some(place) = store.connections().hold() else {
        refused(peer, "user-stopped");
        send(
            tx,
            error(None, ErrorCode::Refused, "the operator stopped this user"),
        )
        .await;
        return None;
    };
    send(
        tx,
        // The version the front end said, which this agent speaks if the
        // hello decoded (decision mimid-1wgh.382).
        AgentMessage::Hello(AgentHello {
            v: hello.v,
            boot: store.boot(),
            user: store.user().to_owned(),
            extra: Vec::new(),
        }),
    )
    .await;
    Some(Session {
        login,
        version: hello.v,
        front_end: hello.front_end,
        instance,
        user: (store, credentials),
        place,
        slot,
    })
}

/// Serves requests until the front end closes, sends something that is
/// no request, its hello's credential is revoked, or `stop` is raised.
async fn serve(
    mut input: Input,
    ctx: Arc<Ctx>,
    mut stop: watch::Receiver<bool>,
    mut user_stopped: watch::Receiver<bool>,
) {
    let mut revocations = ctx.shared.logins.changes();
    let mut tasks = RequestTasks::default();
    loop {
        // The next upload's idle deadline. An upload task says when it
        // changes through `uploads_changed`, which wakes this loop to
        // recompute it (bead mimid-hehk.288).
        let next_upload = ctx.next_upload_expiry();
        let upload_timer =
            tokio::time::sleep_until(next_upload.unwrap_or_else(tokio::time::Instant::now));
        tokio::pin!(upload_timer);
        tokio::select! {
            () = stopped(&mut stop) => break,
            // Bead mimid-vc8m.7.2: the daemon stopped the user.
            () = stopped(&mut user_stopped) => {
                tracing::info!(
                    name: "agent_session_user_stopped",
                    front_end = %ctx.front_end,
                    instance = %ctx.instance,
                    "a front end's connection closed: the operator stopped its user"
                );
                break;
            }
            Some(joined) = tasks.join_next(), if !tasks.is_empty() => {
                // A request's task ended abnormally: log the panic, and
                // answer the request it left without one, so its id and
                // its outstanding place are freed (bead
                // mimid-hehk.140). The connection stays usable.
                if let Err(error) = &joined.result {
                    log_task_panic(joined.name(), error);
                    if let Some(task) = joined.task {
                        ctx.request_failed(task.request).await;
                    }
                }
            }
            changed = revocations.changed() => {
                if changed.is_err() || !ctx.check_revocations().await {
                    tracing::info!(
                        name: "agent_session_revoked",
                        front_end = %ctx.front_end,
                        instance = %ctx.instance,
                        credential = %ctx.login.name,
                        "a front end's credential was revoked; its connection is closed"
                    );
                    break;
                }
            }
            _ = ctx.uploads_changed().notified() => {
                // The loop's top reads the new earliest deadline.
            }
            () = &mut upload_timer, if next_upload.is_some() => {
                // An open BlobPut sat idle past the time its declared
                // size allows; its bytes go now, not when the
                // connection ends (bead mimid-hehk.288).
                ctx.expire_uploads();
            }
            // Input stops while the request tasks are at their bound
            // (bead mimid-hehk.115). A finished task may have left
            // `outstanding` and still be waiting for the writer, so
            // `MAX_OUTSTANDING` alone does not bound the answers held.
            // The `join_next` arm keeps reaping, and the front end's
            // reading drains the writer, so this resumes.
            frame = input.next(), if tasks.len() < super::MAX_REQUEST_TASKS => {
                let body = match frame {
                    Ok(Some(body)) => body,
                    Ok(None) => break,
                    Err(e) => {
                        ctx.send(error(None, ErrorCode::BadMessage, e.to_string())).await;
                        break;
                    }
                };
                #[cfg(feature = "test-flow")]
                super::testing::frame_read();
                match FrontEndMessage::decode(&body) {
                    Ok(FrontEndMessage::Request(request)) => {
                        if !dispatch(&ctx, &mut tasks, request).await {
                            break;
                        }
                    }
                    Ok(FrontEndMessage::Hello(_)) => {
                        ctx.send(error(None, ErrorCode::BadMessage, "a second FrontEndHello"))
                            .await;
                        break;
                    }
                    Err(e) => {
                        ctx.send(error(e.id, ErrorCode::BadMessage, e.error.to_string()))
                            .await;
                        break;
                    }
                }
            }
        }
    }
    // Load, Subscribe and the other connection-bound requests end with
    // the connection. A store action does not: it runs to its end, on a
    // task of its own, so that a multi-step action is not cut in half.
    let mut actions = tasks.close().await;
    // The local request tasks are gone, so nothing will touch an open
    // upload again. Release what they held even if a store action keeps
    // this Ctx alive (bead mimid-hehk.288).
    ctx.clear_uploads();
    if !actions.is_empty() {
        tokio::spawn(async move {
            mimid_agent_store::runner::reap_tasks(&mut actions, "front-end action").await;
        });
    }
    tracing::debug!(
        front_end = %ctx.front_end,
        instance = %ctx.instance,
        "front-end socket connection closed"
    );
}

/// Starts `request`, or refuses it: `false` if the connection is to close
/// (decision mimid-1wgh.275).
async fn dispatch(ctx: &Arc<Ctx>, tasks: &mut RequestTasks, request: Request) -> bool {
    let Request { id, op, .. } = request;
    // A request of a later version than the hello's is no message of the
    // connection's version (§4.1; decision mimid-1wgh.382).
    if op.since() > ctx.version {
        ctx.send(error(
            Some(id),
            ErrorCode::BadMessage,
            format!(
                "{} is a request of version {}, and this connection speaks version {}",
                op.name(),
                op.since(),
                ctx.version
            ),
        ))
        .await;
        return false;
    }
    let refusal = {
        let mut outstanding = ctx
            .outstanding
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if outstanding.contains(&id) {
            Some((
                ErrorCode::BadMessage,
                "this id is outstanding already",
                false,
            ))
        } else if outstanding.len() >= flow::MAX_OUTSTANDING {
            Some((
                ErrorCode::RateLimited,
                "too many requests outstanding on this connection",
                true,
            ))
        } else {
            outstanding.insert(id);
            None
        }
    };
    if let Some((code, text, keep)) = refusal {
        ctx.send(error(Some(id), code, text)).await;
        return keep;
    }
    let is_action = request::is_store_action(&op);
    // A store action outlives the connection, so it holds a place of its
    // own, and an uncounted guard of the user's: the user's stop waits
    // for it, as it waits for every request in flight (bead
    // mimid-vc8m.7.2). A store already closing takes none, and this
    // connection is ending with it.
    let (place, action_slot) = if is_action {
        let Some(action_slot) = ctx.shared.action_slot() else {
            ctx.outstanding
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&id);
            ctx.send(error(
                Some(id),
                ErrorCode::RateLimited,
                "too many store actions are still running",
            ))
            .await;
            return true;
        };
        let Some(place) = ctx.store.connections().hold() else {
            ctx.outstanding
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&id);
            ctx.send(error(Some(id), ErrorCode::Refused, "the user is stopping"))
                .await;
            return false;
        };
        (Some(place), Some(action_slot))
    } else {
        (None, None)
    };
    let ctx = Arc::clone(ctx);
    let name = op.name();
    tasks.spawn(is_action, id, name, async move {
        let _place = place;
        let _action_slot = action_slot;
        request::run(&ctx, id, op).await;
    });
    true
}

#[cfg(test)]
#[path = "uid_tests.rs"]
mod uid_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use mimid_frontend::Op;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Sets its flag when dropped: the future a request owns.
    struct Dropped(Arc<AtomicBool>);

    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    /// A closed connection aborts its `Load` and `Subscribe`, and every
    /// other request that is no store action; a store action is handed
    /// back and runs to its end (bead mimid-hehk.241).
    #[tokio::test]
    async fn closing_aborts_connection_requests_and_not_store_actions() {
        let mut tasks = RequestTasks::default();
        let mut flags = Vec::new();
        for op in [
            Op::Load,
            Op::Subscribe { from: 0 },
            Op::CreateRoom {
                key: "room".to_owned(),
                name: "room".to_owned(),
                invite: Vec::new(),
                discoverable: None,
                open_join: None,
            },
        ] {
            let flag = Arc::new(AtomicBool::new(false));
            let dropped = Dropped(Arc::clone(&flag));
            tasks.spawn(request::is_store_action(&op), 0, op.name(), async move {
                let _dropped = dropped;
                std::future::pending::<()>().await;
            });
            flags.push(flag);
        }
        // Both lifetimes count toward the connection's input bound,
        // the long-lived Subscribe among them (bead mimid-hehk.115).
        assert_eq!(tasks.len(), 3);
        let mut actions = tasks.close().await;
        assert!(flags[0].load(Ordering::SeqCst), "Load is aborted");
        assert!(flags[1].load(Ordering::SeqCst), "Subscribe is aborted");
        assert!(!flags[2].load(Ordering::SeqCst), "the store action runs on");
        // Let the action end; the JoinSet holds it until then.
        assert_eq!(actions.len(), 1);
        actions.abort_all();
        while actions.join_next().await.is_some() {}
        assert!(flags[2].load(Ordering::SeqCst));
    }

    /// A burst of refused front-end connections writes one line, the
    /// first, and counts every one (bead mimid-hehk.199). The window is
    /// process-global, so this is the only test in this binary that
    /// provokes it, as nextest runs it.
    #[test]
    fn frontend_refusals_are_one_line_per_window() {
        let peer = Peer::Tcp("127.0.0.1:12345".parse().unwrap());
        let before = Refusal::FrontendSocketRefused.total();
        mimid_telemetry::refusals::reset_test_clock();
        let captured = mimid_telemetry::logging::testing::lines(|| {
            for _ in 0..1_000 {
                refused(peer, "test");
            }
            mimid_telemetry::refusals::advance_test_clock(mimid_telemetry::refusals::WINDOW);
            refused(peer, "test");
        });
        mimid_telemetry::refusals::reset_test_clock();
        assert_eq!(Refusal::FrontendSocketRefused.total() - before, 1_001);
        assert_eq!(captured.len(), 2, "{captured:#?}");
        assert_eq!(captured[0]["level"], "INFO");
        assert_eq!(captured[0]["event"], "frontend_socket_refused");
        assert_eq!(captured[0]["fields"]["reason"], "test");
        assert_eq!(captured[0]["fields"]["suppressed"], 0);
        assert_eq!(
            captured[1]["fields"]["suppressed"], 999,
            "the line after the window carries the 999 suppressed"
        );
    }

    /// A panicked request's task is reaped with the id the front end
    /// gave it, so the connection can answer and free it (bead
    /// mimid-hehk.140).
    #[tokio::test]
    async fn a_panicked_request_is_reaped_with_its_id() {
        let mut tasks = RequestTasks::default();
        for (id, op) in [
            (7, Op::Ping),
            (
                9,
                Op::Service {
                    text: "panic".to_owned(),
                },
            ),
        ] {
            tasks.spawn(request::is_store_action(&op), id, op.name(), async move {
                panic!("a test request panicked");
            });
        }
        let mut seen = Vec::new();
        while let Some(joined) = tasks.join_next().await {
            let task = joined.task.expect("the request was recorded");
            assert!(joined.result.unwrap_err().is_panic());
            seen.push((task.request, task.name));
        }
        seen.sort_unstable();
        assert_eq!(seen, [(7, "Ping"), (9, "Service")]);
        assert!(tasks.join_next().await.is_none());
    }

    /// A network front end that sends no hello holds an unauthenticated
    /// place until `HELLO_TIMEOUT`: a millisecond before 10 s it is
    /// still there, and at 10 s the connection is closed unanswered.
    #[test]
    fn a_silent_front_end_is_closed_at_the_hello_timeout() {
        use std::time::Duration;
        use tokio::io::AsyncReadExt;
        use tokio::sync::watch;

        let dir = tempfile::tempdir().unwrap();
        // Opened before the runtime: the write gate wants no async thread
        // without a turn.
        let logins = Arc::new(
            mimid_agent_store::credentials::Logins::open(&dir.path().join("mimid.sqlite")).unwrap(),
        );
        let limiter = Arc::clone(logins.limiter());
        let shared = crate::frontend_socket::Shared::new(logins);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async move {
            let (client, server) = tokio::io::duplex(4096);
            let (server_read, server_write) = tokio::io::split(server);
            let (mut client_read, _client_write) = tokio::io::split(client);
            let (_stop, stopped) = watch::channel(false);
            let peer = Peer::Tcp("192.0.2.1:5000".parse().unwrap());
            let task = tokio::spawn(admit(
                Input::stream(server_read),
                Output::stream(server_write),
                peer,
                Arc::clone(&shared),
                stopped,
            ));
            tokio::task::yield_now().await;
            tokio::time::advance(Duration::from_secs(10) - Duration::from_millis(1)).await;
            tokio::task::yield_now().await;
            assert!(!task.is_finished());
            assert_eq!(limiter.unauthenticated(), 1);
            tokio::time::advance(Duration::from_millis(1)).await;
            tokio::task::yield_now().await;
            let mut received = Vec::new();
            tokio::time::timeout(
                Duration::from_secs(1),
                client_read.read_to_end(&mut received),
            )
            .await
            .expect("the hello timeout did not close the connection")
            .unwrap();
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .expect("the connection did not finish after its timeout")
                .unwrap();
            assert!(received.is_empty(), "an unanswered hello got a reply");
            assert_eq!(limiter.unauthenticated(), 0);
        });
    }

    /// An open `BlobPut` is expired by the connection's own timer while
    /// the connection stays open. A continuation that arrives before the
    /// deadline re-arms it; an upload idle past it is `notFound`, and
    /// its bytes are gone (bead mimid-hehk.288).
    #[tokio::test]
    async fn an_idle_upload_expires_on_the_connection_timer() {
        use crate::Config;
        use crate::frontend_socket::{Shared, request};
        use crate::test_common as common;
        use common::{ALICE, Running, config_toml, server};
        use mimid_frontend::result::{AnswerResult, BlobUpload};
        use mimid_frontend::{FrontEndMessage, Request};
        use std::time::Duration;
        use tokio::io::AsyncWriteExt;
        use tokio::sync::{mpsc, watch};

        async fn send_request(client: &mut tokio::io::DuplexStream, id: u64, op: Op) {
            let message = FrontEndMessage::Request(Request {
                id,
                op,
                extra: Vec::new(),
            });
            client
                .write_all(&message.to_frame().unwrap())
                .await
                .unwrap();
        }

        async fn next_message(rx: &mut mpsc::Receiver<OutMessage>) -> AgentMessage {
            let out = tokio::time::timeout(Duration::from_secs(1), rx.recv())
                .await
                .expect("the connection answers")
                .expect("the connection is open");
            #[cfg(feature = "test-flow")]
            {
                out.into_parts().0
            }
            #[cfg(not(feature = "test-flow"))]
            {
                out
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let server = server(dir.path(), &[ALICE]).await;
        let config = Config::parse(&config_toml(&server, ALICE, dir.path(), "never", "")).unwrap();
        let running = Running::start(&config).await;
        // Pausing first would make the daemon's own database pool time
        // out during startup; its clock is paused only once it runs.
        tokio::time::pause();
        let shared = Shared::new(Arc::clone(running.credentials.logins()));
        shared.add_user(Arc::clone(&running.store), Arc::clone(&running.credentials));
        let login = shared
            .logins
            .check_hello(running.token().as_bytes())
            .unwrap();
        let (tx, mut rx) = mpsc::channel(8);
        let (_closed_tx, closed) = watch::channel(false);
        let (stop_tx, stop) = watch::channel(false);
        let (_user_stopped_tx, user_stopped) = watch::channel(false);
        let ctx = Arc::new(Ctx::new(
            Arc::clone(&shared),
            (Arc::clone(&running.store), Arc::clone(&running.credentials)),
            tx,
            login,
            "test".to_owned(),
            "one".to_owned(),
            "127.0.0.1".parse().unwrap(),
            VERSION,
            closed,
            stop.clone(),
            user_stopped.clone(),
        ));
        let inspect = Arc::clone(&ctx);
        let (mut client, server_io) = tokio::io::duplex(64 * 1024);
        let (server_read, _server_write) = tokio::io::split(server_io);
        let task = tokio::spawn(serve(Input::stream(server_read), ctx, stop, user_stopped));

        let declared = 4 * request::UPLOAD_FLOOR_RATE;
        let lifetime = request::upload_idle_lifetime(Some(declared));
        send_request(
            &mut client,
            1,
            Op::BlobPut {
                upload: None,
                size: Some(declared),
                data: vec![0x5a; 1024],
                last: false,
            },
        )
        .await;
        let payload = match next_message(&mut rx).await {
            AgentMessage::Answer(answer) => answer.result.expect("an upload number"),
            other => panic!("the first chunk was refused: {other:?}"),
        };
        let upload = BlobUpload::from_payload(payload).unwrap().upload;
        assert_eq!(inspect.open_uploads(), (1, 1024));

        // One millisecond before the deadline, a chunk arrives and
        // re-arms the upload. At the old deadline it is still live.
        tokio::time::advance(lifetime - Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        send_request(
            &mut client,
            2,
            Op::BlobPut {
                upload: Some(upload),
                size: None,
                data: vec![0x5a; 1024],
                last: false,
            },
        )
        .await;
        assert!(
            matches!(next_message(&mut rx).await, AgentMessage::Answer(_)),
            "a chunk before the deadline keeps the upload"
        );
        assert_eq!(inspect.open_uploads(), (1, 2048));
        tokio::time::advance(Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        send_request(
            &mut client,
            3,
            Op::BlobPut {
                upload: Some(upload),
                size: None,
                data: Vec::new(),
                last: false,
            },
        )
        .await;
        assert!(
            matches!(next_message(&mut rx).await, AgentMessage::Answer(_)),
            "the upload survived its old deadline after progress"
        );
        assert_eq!(inspect.open_uploads(), (1, 2048));

        // Past the deadline measured from the last non-empty chunk, the
        // connection's timer has dropped it and released its octets.
        let expired = inspect.uploads_expired().notified();
        tokio::pin!(expired);
        tokio::time::advance(lifetime).await;
        tokio::time::timeout(Duration::from_secs(1), &mut expired)
            .await
            .expect("the connection's timer did not expire the idle upload");
        assert_eq!(inspect.open_uploads(), (0, 0));
        send_request(
            &mut client,
            4,
            Op::BlobPut {
                upload: Some(upload),
                size: None,
                data: vec![0x5a],
                last: false,
            },
        )
        .await;
        match next_message(&mut rx).await {
            AgentMessage::Error(error) => assert_eq!(error.code, ErrorCode::NotFound),
            other => panic!("an expired upload was still open: {other:?}"),
        }

        // Closing the connection drops an upload still open, as before,
        // even if a store action keeps its Ctx alive.
        send_request(
            &mut client,
            5,
            Op::BlobPut {
                upload: None,
                size: None,
                data: vec![0x5a],
                last: false,
            },
        )
        .await;
        assert!(
            matches!(next_message(&mut rx).await, AgentMessage::Answer(_)),
            "a new upload starts"
        );
        assert_eq!(inspect.open_uploads(), (1, 1));

        drop(client);
        tokio::time::resume();
        let _ = stop_tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("the connection stops")
            .unwrap();
        assert_eq!(inspect.open_uploads(), (0, 0));
        running.stop().await;
    }
}
