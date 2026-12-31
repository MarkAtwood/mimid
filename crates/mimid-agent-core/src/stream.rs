//! The live stream to the user's mimid server
//! (docs/design/binary-live-stream.md; epic mimid-e64f): the agent's
//! requests and what the server delivers, as CBOR messages over one
//! WebSocket at `<server_url>/mimid/live` (crate `mimid_live`), the only
//! protocol between agent and server (decision mimid-1wgh.177).
//!
//! - One connection for everything but attachments, opened at
//!   [`Stream::open`] and again on the next call after it failed.
//!   Requests share it; each waits for its `Ack` or `Error` (decision
//!   mimid-1wgh.74) for at most [`TIMEOUT`], except an `Upload` or a
//!   `FetchAsset`, which can have a size-aware transfer deadline
//!   ([`request_timeout`]), and a `Subscribe`, which waits for as long
//!   as its replay keeps arriving, until [`TIMEOUT`] passes with no
//!   `Deliver`: the provider answers it only after the whole replay. A
//!   late `Ack` or `Error` of a request that timed out is dropped and
//!   the connection kept, a `Subscribe` `Ack`'s position still going to
//!   the feed after the replay it covers (bead mimid-hehk.138).
//!   [`Stream::offline`] opens none: the agent started
//!   from the hello it saved, its provider out of reach, and the first
//!   call or reconnection delay opens one (bead mimid-7n7n.18; decision
//!   mimid-1wgh.211).
//! - Each connection's `ProviderHello` replaces the one before
//!   ([`Stream::hello`]), unless it names another user: the stream then
//!   closes for good with [`AgentError::WrongUser`]
//!   (docs/design/purple-mimi.md §7.2).
//! - A second connection for attachments ([`Stream::transfer`]:
//!   `Upload` and `FetchAsset`; decision mimid-1wgh.184), so that a
//!   large frame on its way holds up no other answer: opened with the
//!   same token and `ClientHello` at the first transfer, and again at
//!   the next after it failed; never subscribed; closed once no transfer
//!   has used it for [`BULK_IDLE`]. It has its own keepalive. Its loss
//!   wakes nothing and starts no reconnection delay. An open that fails
//!   does: until it runs out, transfers fail without opening; it doubles
//!   with each failed open in a row from [`BULK_REOPEN_MIN`] to
//!   [`BULK_REOPEN_MAX`], with equal jitter ([`crate::backoff`]).
//! - Reconnection: once a connection is lost, a task of the stream
//!   notifies [`Stream::wake`] after a delay that doubles from
//!   [`RETRY_MIN`] to [`RETRY_MAX`], with equal jitter
//!   ([`crate::backoff`]), for as long as no
//!   connection is open, so the caller's sync opens it again; a call in
//!   between still opens one at once, except while a connection-level
//!   `rateLimited`'s `retryAfter` wait runs. That wait is at least
//!   `retryAfter`, capped at [`RETRY_MAX`], and the usual delay when it
//!   is longer; an absent or zero `retryAfter` changes nothing. The delay
//!   goes back to [`RETRY_MIN`] when a connection that the provider
//!   spoke on after its `ProviderHello` is lost, so one the provider
//!   refuses at the upgrade or at the hello (`unauthorized`), or closes
//!   at once, is tried again no faster than once every [`RETRY_MAX`].
//! - Receiving: [`Stream::messages_since`] subscribes from the agent's
//!   saved Message state (decision mimid-1wgh.75). The `Deliver`s that
//!   arrive are kept until the next `Position` (or the `Subscribe` `Ack`);
//!   each call returns those up to the last position and that position,
//!   so the agent saves a position only with what came before it. A call from a
//!   state other than where the kept ones start, as after a crash before
//!   the state was saved, subscribes again on a new connection.
//! - Each `Deliver`, `Position` and `Changed` notifies [`Stream::wake`],
//!   so a caller can sync at once; so does each reconnection delay as it
//!   runs out (above).
//! - Notices (binary-live-stream.md §7): one bit per kind of record
//!   ([`Notice`]), set by each `Changed` that names the kind, by the `Ack`
//!   of every `Subscribe` (whatever moved before it was not announced on
//!   this connection), and when the stream is opened. A caller clears a
//!   bit before it lists the kind and sets it again if the list fails
//!   ([`Stream::take_changed`], [`Stream::mark_changed`]; bead
//!   mimid-1wgh.177.1.40, invariant I4), so a change is never lost
//!   between the two.
//! - A `404` at the upgrade is [`AgentError::StreamOff`]: the provider
//!   does not serve the stream, and trying again does not help.
//! - [`Stream::close`] closes the connection and waits for its reader and
//!   writer tasks to end (docs/design/purple-mimi.md §6.4); later calls
//!   fail instead of connecting again.
//! - A call that finds the connection lost and opens a new one notifies
//!   [`Stream::wake`], so the caller's sync subscribes on it: a call made
//!   outside the sync (through [`crate::ProviderHandle`]) would otherwise
//!   leave the new connection unsubscribed until something else woke the
//!   sync (bead mimid-1wgh.177.1.40.2).
//! - The keepalive: the `ClientHello` states the pair the agent answers
//!   as a responder, and a prober task probes a quiet connection on the
//!   pair the `ProviderHello` stated, giving up once two probes have gone
//!   unanswered for the provider's idle tolerance
//!   (draft-atwood-mimi-keepalive-00 §4.3, §4.4; decisions
//!   mimid-1wgh.133, mimid-1wgh.137). It runs apart from the writer, so a
//!   blocked write does not hold it up. Each write is bounded by that
//!   idle tolerance, or by the idle tolerance the agent offered when the
//!   provider stated none; a write that does not finish in it ends the
//!   connection, and a caller's wait for room in the writer's queue is part
//!   of its own [`TIMEOUT`] (bead mimid-hehk.147).
//!
//! # Limitations
//!
//! - The reader task runs on the caller's Tokio runtime
//!   (`tokio::spawn`).
//! - A provider that states no keepalive pair is not probed; a carrier
//!   it has stopped reading is noticed when a write or a request times
//!   out, not by a probe.
//! - Requests outstanding when the connection fails get an error; they
//!   are not sent again.
//! - A request that timed out is not withdrawn: the provider may still
//!   act on it, and the caller learns only that it timed out. Its ID is
//!   kept until its answer arrives, for the connection's life if none
//!   does. If its frame was never written, the connection ends instead.
//! - A `Subscribe` whose provider keeps sending `Deliver`s is waited for
//!   without limit; only the keepalive and the gap between `Deliver`s
//!   bound it.
//! - An `Upload` is given time for its frame, and a `FetchAsset` for
//!   the largest answer frame, at [`TRANSFER_FLOOR_RATE`], on top of
//!   [`TIMEOUT`]. A slower link still times out. A `FetchAsset` cannot
//!   know its answer's size before it arrives, so every `FetchAsset`
//!   gets the deadline of the largest frame, even one whose answer is
//!   small (bead mimid-hehk.287).
//! - A write is bounded as a whole frame, not by its progress: a
//!   provider whose link takes longer than the idle tolerance to carry
//!   one frame of up to [`MAX_MESSAGE_BYTES`] is treated as gone. At the
//!   default 120 s that is about 140 kB/s for the largest frame (bead
//!   mimid-hehk.147).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use mimid_live::keepalive::{Outcome, Prober};
use mimid_live::{
    AckResult, ClientHello, ClientMessage, ErrorMessage, Keepalive, MAX_MESSAGE_BYTES, Op, OpKind,
    ProviderHello, ProviderMessage, Request, VERSION, code,
};
use mimid_telemetry::refusals::Refusal;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

use crate::AgentError;
use crate::ServerTls;
use crate::backoff::Backoff;
use crate::provider::Fetched;
use crate::uri::normalized_uri;

/// How long one ordinary request, or the hello, may take; for a
/// `Subscribe`, how long its replay may go without a `Deliver` (bead
/// mimid-hehk.138). An `Upload` or `FetchAsset` can have a longer,
/// size-aware deadline ([`request_timeout`]).
const TIMEOUT: Duration = Duration::from_secs(30);

/// The slowest rate, in octets per second, a bulk transfer is given time
/// for: its deadline is [`TIMEOUT`] plus its frame length at this rate.
/// INVENTED, NOT FROM SPEC (bead mimid-hehk.287): slow enough for a large
/// attachment on a slow link, while a stalled transfer still ends.
const TRANSFER_FLOOR_RATE: u64 = 64 * 1024;

/// The longest [`request_timeout`]: time for a frame of
/// [`MAX_MESSAGE_BYTES`] at [`TRANSFER_FLOOR_RATE`], on top of
/// [`TIMEOUT`]. A frame larger than the protocol's limit is not given
/// longer, so the deadline arithmetic cannot overflow.
const MAX_TRANSFER_TIMEOUT: Duration =
    Duration::from_secs(TIMEOUT.as_secs() + MAX_MESSAGE_BYTES as u64 / TRANSFER_FLOOR_RATE);

/// How long a request of `kind` may take when its request frame is
/// `frame_len` octets.
///
/// An `Upload` uses its actual frame's length. A `FetchAsset` uses the
/// largest answer frame, [`MAX_MESSAGE_BYTES`], because the request
/// carries no size for the answer; its deadline is therefore
/// [`MAX_TRANSFER_TIMEOUT`]. Every other request keeps [`TIMEOUT`], and
/// a `Subscribe`'s replay extends that as it arrives (bead
/// mimid-hehk.138).
fn request_timeout(kind: OpKind, frame_len: usize) -> Duration {
    match kind {
        OpKind::Upload => {
            let frame_len = u64::try_from(frame_len.min(MAX_MESSAGE_BYTES)).unwrap_or(u64::MAX);
            TIMEOUT.saturating_add(Duration::from_secs(frame_len / TRANSFER_FLOOR_RATE))
        }
        OpKind::FetchAsset => MAX_TRANSFER_TIMEOUT,
        _ => TIMEOUT,
    }
}

/// Frames queued for the writer.
const OUT_BUFFER: usize = 64;

/// How long [`Stream::close`] lets the writer send its close frame before
/// the tasks are stopped. INVENTED, NOT FROM SPEC.
const CLOSE_GRACE: Duration = Duration::from_secs(1);

/// The first delay before a lost connection is opened again. INVENTED,
/// NOT FROM SPEC (the value the agent's EventSource follower used before
/// decision mimid-1wgh.177; bead mimid-1wgh.177.1.13).
pub const RETRY_MIN: Duration = Duration::from_secs(1);

/// The longest delay before a lost connection is opened again. INVENTED,
/// NOT FROM SPEC (as [`RETRY_MIN`]).
pub const RETRY_MAX: Duration = Duration::from_secs(60);

/// The reconnection schedule, from [`RETRY_MIN`] to [`RETRY_MAX`].
const RECONNECT: Backoff = Backoff::new(RETRY_MIN, RETRY_MAX);

/// The first delay before the connection for attachments is opened again
/// after an open failed. INVENTED, NOT FROM SPEC.
pub const BULK_REOPEN_MIN: Duration = Duration::from_secs(1);

/// The longest delay before the connection for attachments is opened
/// again after opens failed. INVENTED, NOT FROM SPEC.
pub const BULK_REOPEN_MAX: Duration = Duration::from_secs(60);

/// The schedule for opening the connection for attachments again, from
/// [`BULK_REOPEN_MIN`] to [`BULK_REOPEN_MAX`].
const BULK_REOPEN: Backoff = Backoff::new(BULK_REOPEN_MIN, BULK_REOPEN_MAX);

/// How long the connection for attachments stays open after its last
/// transfer ended (decision mimid-1wgh.184, which leaves the value open;
/// docs/design/binary-live-stream.md Appendix B). INVENTED, NOT FROM
/// SPEC: long enough that the attachments of one message, or of one
/// sync, go over one connection.
pub const BULK_IDLE: Duration = Duration::from_secs(30);

/// What the writer task sends.
enum Out {
    /// A binary message, and a flag the writer sets once the socket has
    /// taken it, so a caller whose request times out can tell whether
    /// the connection is stuck rather than the provider slow.
    Frame {
        bytes: Vec<u8>,
        written: Arc<AtomicBool>,
    },
    /// A WebSocket Ping (the keepalive's probe).
    Ping,
    /// A close frame, then the end of the writer.
    Close,
}

/// One item of the receive feed.
#[derive(Debug)]
enum Item {
    Deliver {
        id: String,
        chat: String,
        fanout: Vec<u8>,
    },
    Position(String),
}

/// What the connection received for the agent.
#[derive(Debug, Default)]
struct Feed {
    /// Whether a `Subscribe` was sent on this connection.
    subscribed: bool,
    /// The state the kept items start after; `None` before the first
    /// position of a subscription from the start.
    cursor: Option<String>,
    items: VecDeque<Item>,
    /// When the last `Deliver` arrived, so a `Subscribe` whose replay is
    /// still arriving is not timed out (bead mimid-hehk.138).
    delivered_at: Option<tokio::time::Instant>,
}

type Answer = Result<AckResult, ErrorMessage>;

/// A kind of record whose changes the provider announces with `Changed`
/// (docs/design/binary-live-stream.md §7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Notice {
    /// `Chat` (§8.2).
    Chat,
    /// `KeyPackage` (§9.2).
    KeyPackage,
    /// `Client` (§10.1).
    Client,
    /// `Consent` (§11.2).
    Consent,
}

impl Notice {
    /// Every kind.
    const ALL: [Self; 4] = [Self::Chat, Self::KeyPackage, Self::Client, Self::Consent];

    /// The kind `Changed` names `name`, or `None` for a name this agent
    /// does not know, which it ignores (§7).
    fn named(name: &str) -> Option<Self> {
        match name {
            "Chat" => Some(Self::Chat),
            "KeyPackage" => Some(Self::KeyPackage),
            "Client" => Some(Self::Client),
            "Consent" => Some(Self::Consent),
            _ => None,
        }
    }

    fn bit(self) -> u8 {
        match self {
            Self::Chat => 1,
            Self::KeyPackage => 2,
            Self::Client => 4,
            Self::Consent => 8,
        }
    }
}

/// The kinds whose records may have changed since the caller last
/// listed them: one bit per [`Notice`], all set at first. Shared by the
/// stream and each of its connections.
#[derive(Debug)]
struct Notices(AtomicU8);

impl Notices {
    fn all() -> Self {
        Self(AtomicU8::new(
            Notice::ALL
                .iter()
                .fold(0, |bits, notice| bits | notice.bit()),
        ))
    }

    fn mark(&self, notice: Notice) {
        self.0.fetch_or(notice.bit(), Ordering::SeqCst);
    }

    fn mark_all(&self) {
        for notice in Notice::ALL {
            self.mark(notice);
        }
    }

    fn take(&self, notice: Notice) -> bool {
        self.0.fetch_and(!notice.bit(), Ordering::SeqCst) & notice.bit() != 0
    }
}

/// The state one connection's reader shares.
struct Shared {
    /// When a frame of any kind last arrived, `None` before the first,
    /// so the writer can tell whether anything came back since its last
    /// Ping (decision mimid-1wgh.133) and count its quiet period from
    /// that moment, as §4.4 of draft-atwood-mimi-keepalive-00 counts
    /// the idle tolerance (bead mimid-1wgh.177.1.41).
    last_heard: Mutex<Option<tokio::time::Instant>>,
    /// When a connection-level `rateLimited` asks for this connection
    /// not to be reopened before, if it carried a nonzero `retryAfter`
    /// (capped at [`RETRY_MAX`]).
    reconnect_not_before: Mutex<Option<tokio::time::Instant>>,
    pending: Mutex<HashMap<u64, (OpKind, oneshot::Sender<Answer>)>>,
    /// The requests that timed out, by ID, so their late `Ack` or
    /// `Error` is recognised and dropped rather than ending the
    /// connection (bead mimid-hehk.138). ponytail: an ID stays until its
    /// answer comes, so a provider that never answers grows this by one
    /// entry per timeout for the connection's life; the keepalive ends
    /// such a connection.
    given_up: Mutex<HashMap<u64, OpKind>>,
    feed: Mutex<Feed>,
    alive: AtomicBool,
    /// The stream's notices, which `Changed` and the `Subscribe` `Ack`
    /// set.
    notices: Arc<Notices>,
    /// Notified when the connection ends.
    lost: Arc<Notify>,
    /// Set by the end of the connection, so the reader and the prober
    /// end even while the writer is stuck in a write.
    terminate: Notify,
}

/// One open connection.
struct Connection {
    shared: Arc<Shared>,
    out: mpsc::Sender<Out>,
    next_id: AtomicU64,
    /// The writer's abort handle, so a request that timed out unwritten
    /// can stop the writer at once (bead mimid-hehk.147).
    writer_abort: Option<tokio::task::AbortHandle>,
    /// The writer, reader and prober tasks, until [`Connection::close`]
    /// takes them.
    tasks: Mutex<Option<Tasks>>,
}

/// The writer, reader and prober tasks of one connection.
type Tasks = (
    tokio::task::JoinHandle<()>,
    tokio::task::JoinHandle<()>,
    tokio::task::JoinHandle<()>,
);

/// When the quiet period `prober` is waiting out ends, counted from
/// `from`, or `None` for a prober that must not probe
/// (draft-atwood-mimi-keepalive-00 §4.3).
fn quiet_until(prober: &Prober, from: tokio::time::Instant) -> Option<tokio::time::Instant> {
    prober.wait().map(|wait| from + wait)
}

/// Sleeps until `due`, or forever without one.
async fn quiet(due: Option<tokio::time::Instant>) {
    match due {
        Some(due) => tokio::time::sleep_until(due).await,
        None => std::future::pending().await,
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How long one write may wait for the provider to take it before the
/// connection ends (bead mimid-hehk.147): the idle tolerance of the
/// keepalive pair the provider stated, or, when it stated none, the idle
/// tolerance of the pair this agent offers, the only one there is. A
/// provider that states no pair is not probed
/// (draft-atwood-mimi-keepalive-00 §4.3), but a write must still be
/// bounded, or a dead carrier is noticed only when TCP gives up.
fn write_bound(hello: &ProviderHello) -> Duration {
    hello
        .keepalive
        .map_or_else(|| Keepalive::default().max_idle(), |pair| pair.max_idle())
}

/// Ends the connection: no caller is left waiting, the other tasks are
/// woken, and the stream is told. Idempotent.
fn end(shared: &Shared) {
    shared.alive.store(false, Ordering::SeqCst);
    lock(&shared.pending).clear();
    shared.terminate.notify_waiters();
    shared.lost.notify_one();
}

fn stream_error(what: &str, detail: impl Into<String>) -> AgentError {
    AgentError::Stream {
        what: what.to_owned(),
        detail: detail.into(),
    }
}

/// An `Error` answer as [`AgentError::Method`]: the operation named as
/// the draft method it was, the code as given (decision mimid-1wgh.79).
pub(crate) fn method_error(method: &str, error: &ErrorMessage) -> AgentError {
    AgentError::Method {
        method: method.to_owned(),
        kind: error.code.clone(),
        description: error.detail.clone().unwrap_or_default(),
        retry_after: error.retry_after,
    }
}

/// Opens the WebSocket at `url`, its messages and frames bounded by
/// [`MAX_MESSAGE_BYTES`], its certificate checked against `tls` for a
/// `wss:` URL, with Nagle's algorithm off (`TCP_NODELAY`):
/// requests are small frames, often written back to back, and with it on
/// the second waits for the server's delayed ACK of the first, about
/// 40 ms on Linux (bead mimid-6z9i).
async fn connect(
    url: &str,
    tls: &ServerTls,
) -> Result<
    (
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        tokio_tungstenite::tungstenite::handshake::client::Response,
    ),
    tokio_tungstenite::tungstenite::Error,
> {
    let mut config = WebSocketConfig::default();
    config.max_message_size = Some(MAX_MESSAGE_BYTES);
    config.max_frame_size = Some(MAX_MESSAGE_BYTES);
    tokio_tungstenite::connect_async_tls_with_config(url, Some(config), true, Some(tls.connector()))
        .await
}

impl Connection {
    /// Connects and says hello. The reader notifies `wake` for what the
    /// agent receives; the reader, the writer and the prober each notify
    /// `lost` when they end.
    async fn open(
        url: &str,
        tls: &ServerTls,
        token: &str,
        wake: &Arc<Notify>,
        lost: &Arc<Notify>,
        notices: &Arc<Notices>,
    ) -> Result<(Self, ProviderHello), AgentError> {
        // A seed the system's randomness refuses costs the
        // desynchronization and nothing else.
        let seed = mimi_mls::label::random_array::<8>()
            .map(u64::from_le_bytes)
            .unwrap_or_default();
        Self::open_seeded(url, tls, token, wake, lost, notices, seed).await
    }

    /// [`Connection::open`], jittering the keepalive probes from `seed`.
    async fn open_seeded(
        url: &str,
        tls: &ServerTls,
        token: &str,
        wake: &Arc<Notify>,
        lost: &Arc<Notify>,
        notices: &Arc<Notices>,
        seed: u64,
    ) -> Result<(Self, ProviderHello), AgentError> {
        const WHAT: &str = "live stream hello";
        let (mut socket, _) = tokio::time::timeout(TIMEOUT, connect(url, tls))
            .await
            .map_err(|_| stream_error(WHAT, "timed out"))?
            .map_err(|e| match e {
                // A server without the stream has no such route.
                tokio_tungstenite::tungstenite::Error::Http(response)
                    if response.status()
                        == tokio_tungstenite::tungstenite::http::StatusCode::NOT_FOUND =>
                {
                    AgentError::StreamOff {
                        url: url.to_owned(),
                    }
                }
                e => stream_error(WHAT, e.to_string()),
            })?;
        let hello = ClientMessage::Hello(ClientHello {
            versions: vec![VERSION],
            token: token.to_owned(),
            // What the agent answers as a responder, which is what the
            // provider probes it on (draft-atwood-mimi-keepalive-00
            // §4.1, §4.3; decision mimid-1wgh.137).
            keepalive: Some(Keepalive::default()),
            extra: Vec::new(),
        });
        socket
            .send(Message::Binary(hello.encode().into()))
            .await
            .map_err(|e| stream_error(WHAT, e.to_string()))?;
        let answer = tokio::time::timeout(TIMEOUT, async {
            loop {
                match socket.next().await {
                    Some(Ok(Message::Binary(bytes))) => return Ok(bytes),
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                    Some(Ok(_)) | None => return Err("the server closed".to_owned()),
                    Some(Err(e)) => return Err(e.to_string()),
                }
            }
        })
        .await
        .map_err(|_| stream_error(WHAT, "timed out"))?
        .map_err(|detail| stream_error(WHAT, detail))?;
        let hello = match ProviderMessage::decode(&answer, |_| None) {
            Ok(ProviderMessage::Hello(hello)) if hello.version == VERSION => hello,
            Ok(ProviderMessage::Error(error)) => {
                return Err(method_error("live stream hello", &error));
            }
            Ok(other) => {
                return Err(stream_error(
                    WHAT,
                    format!("not a ProviderHello: {other:?}"),
                ));
            }
            Err(e) => return Err(stream_error(WHAT, e.error.to_string())),
        };
        let connection = Self::attach(socket, &hello, wake, lost, notices, seed);
        Ok((connection, hello))
    }

    /// Takes over `socket` after its hello: starts the writer, the reader
    /// and the keepalive's prober as separate tasks, so a write blocked on
    /// the socket does not stop the probe (bead mimid-hehk.147).
    fn attach<S>(
        socket: tokio_tungstenite::WebSocketStream<S>,
        hello: &ProviderHello,
        wake: &Arc<Notify>,
        lost: &Arc<Notify>,
        notices: &Arc<Notices>,
        seed: u64,
    ) -> Self
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (sink, source) = socket.split();
        let shared = Arc::new(Shared {
            last_heard: Mutex::new(None),
            reconnect_not_before: Mutex::new(None),
            pending: Mutex::default(),
            given_up: Mutex::default(),
            feed: Mutex::default(),
            alive: AtomicBool::new(true),
            notices: Arc::clone(notices),
            lost: Arc::clone(lost),
            terminate: Notify::new(),
        });
        let (out, queue) = mpsc::channel::<Out>(OUT_BUFFER);
        let writer = tokio::spawn(write_frames(
            sink,
            queue,
            Arc::clone(&shared),
            write_bound(hello),
        ));
        let writer_abort = writer.abort_handle();
        let prober = tokio::spawn(probe(
            Prober::new(hello.keepalive, seed),
            out.clone(),
            Arc::clone(&shared),
            writer_abort.clone(),
        ));
        let reader = tokio::spawn(read_frames(
            source,
            Arc::clone(&shared),
            Arc::clone(wake),
            writer_abort.clone(),
        ));
        Self {
            shared,
            out,
            next_id: AtomicU64::new(1),
            writer_abort: Some(writer_abort),
            tasks: Mutex::new(Some((writer, reader, prober))),
        }
    }

    /// Ends the connection at once: callers fail, the reader and the
    /// prober are woken, and the writer is aborted (bead mimid-hehk.147).
    fn terminate(&self) {
        end(&self.shared);
        if let Some(writer) = &self.writer_abort {
            writer.abort();
        }
    }

    /// A connection that is not open and never was: the current one of
    /// a stream opened offline ([`Stream::offline`]) until the first is
    /// opened. Its reader, writer and prober never ran, so it notifies no
    /// `lost`; the reconnection task sees it is not alive at once.
    fn dead(lost: &Arc<Notify>, notices: &Arc<Notices>) -> Self {
        let (out, _) = mpsc::channel(1);
        Self {
            shared: Arc::new(Shared {
                last_heard: Mutex::new(None),
                reconnect_not_before: Mutex::new(None),
                pending: Mutex::default(),
                given_up: Mutex::default(),
                feed: Mutex::default(),
                alive: AtomicBool::new(false),
                notices: Arc::clone(notices),
                lost: Arc::clone(lost),
                terminate: Notify::new(),
            }),
            out,
            next_id: AtomicU64::new(1),
            writer_abort: None,
            tasks: Mutex::new(None),
        }
    }

    fn alive(&self) -> bool {
        self.shared.alive.load(Ordering::SeqCst)
    }

    /// Whether the provider sent anything after its `ProviderHello`.
    fn heard(&self) -> bool {
        lock(&self.shared.last_heard).is_some()
    }

    /// When a connection-level `rateLimited` asks for this connection
    /// not to be reopened before, if it carried a nonzero `retryAfter`.
    fn reconnect_not_before(&self) -> Option<tokio::time::Instant> {
        *lock(&self.shared.reconnect_not_before)
    }

    /// Sends a close frame, gives the writer [`CLOSE_GRACE`] to send it,
    /// then stops all three tasks and waits for them to end. Outstanding
    /// requests fail. A second call does nothing.
    async fn close(&self) {
        let Some((writer, reader, prober)) = lock(&self.tasks).take() else {
            return;
        };
        let _ = self.out.try_send(Out::Close);
        let writer_abort = writer.abort_handle();
        if tokio::time::timeout(CLOSE_GRACE, writer).await.is_err() {
            writer_abort.abort();
        }
        end(&self.shared);
        prober.abort();
        reader.abort();
        let _ = prober.await;
        let _ = reader.await;
    }

    /// Sends `op` and waits for its answer, for at most [`TIMEOUT`], or
    /// for an `Upload` or `FetchAsset` for its size-aware
    /// [`request_timeout`]; a `Subscribe` waits on while its replay
    /// arrives, until [`TIMEOUT`] passes with no `Deliver`, the provider
    /// sending nothing else before the replay's `Ack` (bead
    /// mimid-hehk.138). A request that times out is remembered, so its
    /// late answer is dropped. Waiting for room in the writer's queue is
    /// part of that timeout; a request whose frame was not written by
    /// then ends the connection, while one that was written keeps it
    /// (bead mimid-hehk.147).
    async fn call(&self, what: &str, op: Op) -> Result<Answer, AgentError> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let kind = op.kind();
        let (answer, mut waiting) = oneshot::channel();
        lock(&self.shared.pending).insert(id, (kind, answer));
        // The task that ends the connection marks it dead before it
        // fails what is outstanding, so a request entered after that is
        // seen here and not left for nothing to answer until the timeout
        // (bead mimid-67e0.6).
        if !self.alive() {
            lock(&self.shared.pending).remove(&id);
            return Err(stream_error(what, "the connection is closed"));
        }
        let frame = ClientMessage::Request(Request {
            v: VERSION,
            id,
            op,
            extra: Vec::new(),
        })
        .encode();
        let mut deadline = tokio::time::Instant::now() + request_timeout(kind, frame.len());
        let written = Arc::new(AtomicBool::new(false));
        let queued = tokio::time::timeout_at(
            deadline,
            self.out.send(Out::Frame {
                bytes: frame,
                written: Arc::clone(&written),
            }),
        )
        .await;
        match queued {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                lock(&self.shared.pending).remove(&id);
                return Err(stream_error(what, "the connection is closed"));
            }
            Err(_) => {
                lock(&self.shared.pending).remove(&id);
                // Not even queued within the request's timeout: the
                // writer is stuck, so the connection goes with it.
                self.terminate();
                return Err(stream_error(what, "timed out"));
            }
        }
        loop {
            if let Ok(answer) = tokio::time::timeout_at(deadline, &mut waiting).await {
                return answer.map_err(|_| stream_error(what, "the connection closed"));
            }
            let replaying = (kind == OpKind::Subscribe)
                .then(|| lock(&self.shared.feed).delivered_at)
                .flatten()
                .map(|at| at + TIMEOUT)
                .filter(|silence| *silence > deadline);
            if let Some(silence) = replaying {
                deadline = silence;
                continue;
            }
            let Some((kind, _)) = lock(&self.shared.pending).remove(&id) else {
                // Answered, or failed with the connection, as the clock
                // ran out: that outcome is already in `waiting`.
                return waiting
                    .await
                    .map_err(|_| stream_error(what, "the connection closed"));
            };
            lock(&self.shared.given_up).insert(id, kind);
            if !written.load(Ordering::SeqCst) {
                // The writer never got this request onto the socket, so
                // the connection is stuck rather than the provider slow.
                // End it instead of failing one request per TIMEOUT
                // until the write's own deadline (bead mimid-hehk.147).
                self.terminate();
            }
            return Err(stream_error(what, "timed out"));
        }
    }
}

/// Writes what the queue holds, each frame within `write_within`
/// (bead mimid-hehk.147). A write that does not finish in that time ends
/// the connection: the writer stops, the queue closes, and the reader
/// and the prober are woken. The prober is a task of its own, so a write
/// blocked here does not hold up the keepalive.
async fn write_frames<S>(
    mut sink: futures_util::stream::SplitSink<tokio_tungstenite::WebSocketStream<S>, Message>,
    mut queue: mpsc::Receiver<Out>,
    shared: Arc<Shared>,
    write_within: Duration,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let mut graceful = false;
    loop {
        let next = {
            let terminated = shared.terminate.notified();
            tokio::pin!(terminated);
            terminated.as_mut().enable();
            if !shared.alive.load(Ordering::SeqCst) {
                break;
            }
            tokio::select! {
                _ = &mut terminated => None,
                out = queue.recv() => Some(out),
            }
        };
        let Some(Some(out)) = next else {
            break;
        };
        let (message, written) = match out {
            Out::Frame { bytes, written } => (Message::Binary(bytes.into()), Some(written)),
            Out::Ping => (Message::Ping(Vec::new().into()), None),
            Out::Close => {
                graceful = true;
                break;
            }
        };
        match tokio::time::timeout(write_within, sink.send(message)).await {
            Ok(Ok(())) => {
                if let Some(written) = written {
                    written.store(true, Ordering::SeqCst);
                }
            }
            Ok(Err(_)) => break,
            Err(_) => {
                tracing::debug!(
                    "the live stream's write made no progress within its bound; closing it"
                );
                break;
            }
        }
    }
    end(&shared);
    if graceful {
        // Sends the close frame.
        let _ = tokio::time::timeout(write_within, sink.close()).await;
    }
}

/// The keepalive's prober (draft-atwood-mimi-keepalive-00 §4.3, §4.4):
/// a quiet connection is probed on the pair the provider stated, and
/// one that has answered neither of two probes within the provider's
/// idle tolerance is dead (decisions mimid-1wgh.133, mimid-1wgh.137).
/// It runs apart from the writer so a blocked write does not stop it
/// (bead mimid-hehk.147).
async fn probe(
    mut prober: Prober,
    out: mpsc::Sender<Out>,
    shared: Arc<Shared>,
    writer: tokio::task::AbortHandle,
) {
    // When the provider was last heard as of this prober's last look,
    // so it can tell whether anything arrived meanwhile. A stream with
    // nothing to say is probed on the provider's interval; one that has
    // answered neither of two probes within the provider's idle
    // tolerance is gone, whether the agent's carrier was reaped by a
    // middlebox or the provider died (decision mimid-1wgh.133). The quiet
    // period is kept across the turns of this loop: sending a frame does
    // not start it again, since a carrier that is gone still takes frames
    // into the kernel's buffers, and §4.4 counts the idle tolerance from
    // when the provider was last heard (bead mimid-1wgh.177.1.35). A frame
    // heard moves the end of the period to its own arrival plus a fresh
    // interval, and each quiet period runs on from the end of the one
    // before, so the provider is given up at most maxIdleSeconds plus one
    // interval after it was last heard, as the server gives up on the
    // agent (bead mimid-1wgh.177.1.41). The prober learns of a frame only
    // when a period ends; that costs nothing, since a frame only ever
    // moves the end later.
    let mut probed = *lock(&shared.last_heard);
    let mut due = quiet_until(&prober, tokio::time::Instant::now());
    loop {
        let terminated = shared.terminate.notified();
        tokio::pin!(terminated);
        terminated.as_mut().enable();
        if !shared.alive.load(Ordering::SeqCst) {
            break;
        }
        tokio::select! {
            _ = &mut terminated => break,
            () = quiet(due) => {
                let heard = *lock(&shared.last_heard);
                if let Some(at) = heard
                    && heard != probed
                {
                    probed = heard;
                    prober.heard();
                    due = quiet_until(&prober, at);
                    continue;
                }
                let outcome = prober.quiet();
                due = due.and_then(|ended| quiet_until(&prober, ended));
                match outcome {
                    Outcome::Dead => {
                        tracing::debug!(
                            "the live stream answered no Ping; closing it"
                        );
                        end(&shared);
                        writer.abort();
                        break;
                    }
                    Outcome::Probe => {
                        // A full queue means the writer is not keeping
                        // up; a probe would tell nothing more than that.
                        if let Err(mpsc::error::TrySendError::Closed(_)) =
                            out.try_send(Out::Ping)
                        {
                            break;
                        }
                    }
                    // A prober with no pair, whose wait is None.
                    _ => {}
                }
            }
        }
    }
}

/// Reads the provider's frames until it closes, the connection ends, or
/// a frame is one the connection cannot go on with.
async fn read_frames<S>(
    mut source: futures_util::stream::SplitStream<tokio_tungstenite::WebSocketStream<S>>,
    shared: Arc<Shared>,
    wake: Arc<Notify>,
    writer: tokio::task::AbortHandle,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    loop {
        let terminated = shared.terminate.notified();
        tokio::pin!(terminated);
        terminated.as_mut().enable();
        if !shared.alive.load(Ordering::SeqCst) {
            break;
        }
        let frame = tokio::select! {
            _ = &mut terminated => break,
            frame = source.next() => frame,
        };
        let Some(frame) = frame else {
            break;
        };
        // Anything at all, a Pong included, says the provider is still
        // there: that is what the prober's probe asks.
        *lock(&shared.last_heard) = Some(tokio::time::Instant::now());
        let Ok(Message::Binary(bytes)) = frame else {
            match frame {
                Ok(Message::Ping(_) | Message::Pong(_)) => continue,
                _ => break,
            }
        };
        if !read(&shared, &bytes, &wake) {
            break;
        }
    }
    end(&shared);
    // A reader that ended has no writer to keep: a provider that closed
    // may never answer the close frame, and a writer with nothing to
    // send would wait on its queue for it.
    writer.abort();
}

/// Handles one frame from the server; `false` if the connection ends.
fn read(shared: &Shared, bytes: &[u8], wake: &Notify) -> bool {
    let decoded = ProviderMessage::decode(bytes, |id| {
        let pending = lock(&shared.pending).get(&id).map(|(kind, _)| *kind);
        pending.or_else(|| lock(&shared.given_up).get(&id).copied())
    });
    let message = match decoded {
        Ok(message) => message,
        Err(error) => {
            // One line per window: an unknown type does not end the
            // connection, so a server can send any number of these
            // (bead mimid-sami).
            if let Some(suppressed) = Refusal::LiveStreamFrameRefused.count() {
                tracing::warn!(
                    name: "live_stream_frame_refused",
                    error = &error as &dyn std::error::Error,
                    suppressed,
                    "the server sent a frame that does not decode"
                );
            }
            // An unknown message type from a later version is ignored
            // (note §3); anything else ends the connection.
            return matches!(error.error, mimid_live::DecodeError::UnknownType(_));
        }
    };
    match message {
        ProviderMessage::Ack(ack) => {
            // A request that timed out is answered to nobody; a
            // `Subscribe`'s position still goes to the feed, which kept
            // its replay (bead mimid-hehk.138).
            let pending = lock(&shared.pending).remove(&ack.id);
            let Some((kind, answer)) = pending
                .map(|(kind, answer)| (kind, Some(answer)))
                .or_else(|| Some((lock(&shared.given_up).remove(&ack.id)?, None)))
            else {
                return true;
            };
            if kind == OpKind::Subscribe
                && let AckResult::Subscribe { state } = &ack.result
            {
                lock(&shared.feed)
                    .items
                    .push_back(Item::Position(state.clone()));
                // Changes from before the subscription were announced on
                // no connection of this one's (§7).
                shared.notices.mark_all();
                wake.notify_one();
            }
            if let Some(answer) = answer {
                let _ = answer.send(Ok(ack.result));
            }
            true
        }
        ProviderMessage::Error(error) => match error.id {
            Some(id) => {
                let pending = lock(&shared.pending).remove(&id);
                match pending {
                    Some((_, answer)) => drop(answer.send(Err(error))),
                    // The server keeps no subscription after an Error,
                    // as `subscribe` records for one answered in time.
                    None => {
                        let given_up = lock(&shared.given_up).remove(&id);
                        if given_up == Some(OpKind::Subscribe) {
                            lock(&shared.feed).subscribed = false;
                        }
                    }
                }
                true
            }
            None => {
                if error.code == code::RATE_LIMITED
                    && let Some(seconds) = error.retry_after.filter(|seconds| *seconds > 0)
                {
                    // The wait starts when the Error arrives, not when
                    // the reconnection task gets to the loss, and is
                    // capped at the longest reconnection delay. A call
                    // made in between waits for the same instant.
                    let wait = Duration::from_secs(seconds).min(RETRY_MAX);
                    *lock(&shared.reconnect_not_before) = Some(tokio::time::Instant::now() + wait);
                }
                tracing::debug!(code = error.code, "the live stream connection was refused");
                false
            }
        },
        ProviderMessage::Deliver(deliver) => {
            let mut feed = lock(&shared.feed);
            feed.items.push_back(Item::Deliver {
                id: deliver.message_id,
                chat: deliver.chat_id,
                fanout: deliver.fanout,
            });
            feed.delivered_at = Some(tokio::time::Instant::now());
            drop(feed);
            wake.notify_one();
            true
        }
        ProviderMessage::Position(position) => {
            lock(&shared.feed)
                .items
                .push_back(Item::Position(position.state));
            wake.notify_one();
            true
        }
        ProviderMessage::Changed(changed) => {
            for notice in changed.types.iter().filter_map(|name| Notice::named(name)) {
                shared.notices.mark(notice);
            }
            wake.notify_one();
            true
        }
        // A second hello, or a message type added later.
        _ => true,
    }
}

/// The live stream of one account.
pub(crate) struct Stream {
    link: Arc<Link>,
    /// The task that paces reconnection ([`keep`]), aborted when the
    /// stream is closed or dropped.
    keeper: tokio::task::AbortHandle,
}

/// What [`Stream`] shares with its reconnection task.
struct Link {
    url: String,
    /// The certificates its `wss:` connections accept.
    tls: ServerTls,
    token: String,
    /// What the provider said in its last hello, or, before the first
    /// connection of a stream opened offline ([`Stream::offline`]), in
    /// the hello the agent saved ([`crate::hello`]). Each connection's
    /// hello replaces it ([`Link::adopt`]).
    hello: Mutex<ProviderHello>,
    /// Whether a connection has been opened: from the start for
    /// [`Stream::open`], from the first connection for
    /// [`Stream::offline`].
    reached: AtomicBool,
    /// The user a connection's hello named in place of the one before:
    /// the stream is closed for good, and every call fails with
    /// [`AgentError::WrongUser`] (docs/design/purple-mimi.md §7.2).
    wrong_user: Mutex<Option<(String, String)>>,
    connection: tokio::sync::Mutex<Arc<Connection>>,
    wake: Arc<Notify>,
    /// Notified when a connection's reader or writer ends.
    lost: Arc<Notify>,
    /// Set by [`Stream::close`]: no connection is opened again.
    closed: AtomicBool,
    /// The notices every connection sets ([`Stream::take_changed`]).
    notices: Arc<Notices>,
    /// This provider's retry budget, breaker and slow start (module
    /// [`crate::recovery`]).
    recovery: Arc<crate::recovery::Recovery>,
    /// The connection attachments go over ([`Stream::transfer`]).
    bulk: Bulk,
    /// Test only: the requests counted and held ([`Stream::hold_next`]).
    #[cfg(feature = "fail-points")]
    points: FailPoints,
}

/// The second connection, for attachments (decision mimid-1wgh.184):
/// opened at the first transfer, never subscribed, carrying only
/// `Upload` and `FetchAsset`, closed once no transfer has used it for
/// its idle period ([`BULK_IDLE`]). At most one at a time.
struct Bulk {
    /// The connection, while it is open.
    slot: tokio::sync::Mutex<Option<Arc<Connection>>>,
    /// The transfers on it, and when the last one ended.
    usage: Mutex<Usage>,
    /// How long it stays open unused.
    idle: Mutex<Duration>,
    /// The task that closes the current connection once it is idle
    /// ([`reap`]), aborted when the stream is closed or dropped.
    reaper: Mutex<Option<tokio::task::AbortHandle>>,
    /// Notified when its reader or writer ends. Nothing waits for it:
    /// the next transfer opens another connection.
    lost: Arc<Notify>,
    /// The opens that failed in a row, and when the next may be tried
    /// ([`BULK_REOPEN`]).
    reopen: Mutex<Reopen>,
}

/// What [`Bulk::reopen`] keeps.
#[derive(Default)]
struct Reopen {
    failures: u32,
    not_before: Option<tokio::time::Instant>,
}

/// What [`Bulk::usage`] counts.
struct Usage {
    in_flight: usize,
    last: tokio::time::Instant,
}

impl Bulk {
    fn new() -> Self {
        Self {
            slot: tokio::sync::Mutex::new(None),
            usage: Mutex::new(Usage {
                in_flight: 0,
                last: tokio::time::Instant::now(),
            }),
            idle: Mutex::new(BULK_IDLE),
            reaper: Mutex::new(None),
            lost: Arc::new(Notify::new()),
            reopen: Mutex::new(Reopen::default()),
        }
    }

    /// Counts a transfer until the returned guard is dropped.
    fn enter(&self) -> InUse<'_> {
        lock(&self.usage).in_flight += 1;
        InUse(self)
    }

    fn stop_reaper(&self) {
        if let Some(reaper) = lock(&self.reaper).take() {
            reaper.abort();
        }
    }
}

/// One transfer on the bulk connection, counted while it lasts.
struct InUse<'a>(&'a Bulk);

impl Drop for InUse<'_> {
    fn drop(&mut self) {
        let mut usage = lock(&self.0.usage);
        usage.in_flight = usage.in_flight.saturating_sub(1);
        usage.last = tokio::time::Instant::now();
    }
}

/// Closes `connection`, the bulk connection, once no transfer has used
/// it for the idle period, and ends; ends at once if another connection
/// has taken its place.
async fn reap(link: Arc<Link>, connection: Arc<Connection>) {
    let bulk = &link.bulk;
    loop {
        let idle = *lock(&bulk.idle);
        let due = {
            let usage = lock(&bulk.usage);
            if usage.in_flight > 0 {
                tokio::time::Instant::now() + idle
            } else {
                usage.last + idle
            }
        };
        tokio::time::sleep_until(due).await;
        let mut slot = bulk.slot.lock().await;
        if !slot
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, &connection))
        {
            return;
        }
        {
            let usage = lock(&bulk.usage);
            if usage.in_flight > 0 || usage.last + idle > tokio::time::Instant::now() {
                continue;
            }
        }
        *slot = None;
        // Under the slot's lock, so a transfer that comes meanwhile waits
        // for the close and opens a new connection.
        connection.close().await;
        tracing::debug!("the live stream's connection for attachments was idle; closed it");
        return;
    }
}

/// Test only (feature `fail-points`): how many requests of each kind the
/// stream sent, the requests a test asked to hold before they are sent
/// ([`Stream::hold_next`]), so a test can see what was asked of the
/// provider and fix the order of two tasks' requests, the kinds whose
/// next request fails unsent ([`Stream::fail_next_request`]), and what
/// the reconnection task did ([`Stream::reconnections`]).
#[cfg(feature = "fail-points")]
#[derive(Default)]
struct FailPoints {
    counts: Mutex<HashMap<OpKind, u64>>,
    holds: Mutex<HashMap<OpKind, Hold>>,
    fails: Mutex<std::collections::HashSet<OpKind>>,
    answers: Mutex<Vec<Answered>>,
    /// Each `Update` about to be sent, by its room, with its
    /// UpdateRequest's bytes, oldest first.
    updates: Mutex<Vec<(String, Vec<u8>)>>,
    reconnections: Mutex<Vec<Reconnection>>,
    /// Notified at each entry of `reconnections`.
    reconnected: Notify,
}

/// Test only (feature `fail-points`): one step of the reconnection task
/// ([`keep`]), as [`Stream::reconnections`] lists them, so a test can
/// time the delays from the loss the task saw rather than from when it
/// cut the connection, and wait for the loss to be seen.
///
/// A loss is listed only if the task looks before a sync has opened a
/// new connection: a call made while the connection is down opens one at
/// once, and if it does so first, the task finds a live connection and
/// has nothing to pace. A test that waits for a `Lost` keeps the stream
/// refused until it has seen one.
#[cfg(feature = "fail-points")]
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reconnection {
    /// A connection was found lost.
    Lost {
        /// When.
        at: tokio::time::Instant,
        /// The delay drawn before the sync is woken.
        delay: Duration,
    },
    /// A delay ran out and the sync was woken.
    Woke {
        /// When, read before the sync was woken: whatever the sync it
        /// woke did came after this.
        at: tokio::time::Instant,
        /// The delay drawn before it is woken again, if the connection
        /// stays down.
        next: Duration,
    },
}

/// Test only (feature `fail-points`): the next `times` requests of `kind`,
/// for `room` if given, are answered with an `Error` of `code` without
/// being sent ([`Stream::answer_requests`]).
#[cfg(feature = "fail-points")]
#[derive(Debug)]
struct Answered {
    kind: OpKind,
    room: Option<String>,
    code: String,
    /// The `Error`'s `retryAfter`, in seconds.
    retry_after: Option<u64>,
    times: u32,
}

/// For a kind held: the sender that says the request has arrived, and
/// the receiver that lets it go.
#[cfg(feature = "fail-points")]
type Hold = (oneshot::Sender<()>, oneshot::Receiver<()>);

#[cfg(feature = "fail-points")]
impl FailPoints {
    /// Counts a request of `kind` and, if one is held, parks it until the
    /// test lets it go; fails it unsent if the test asked for that.
    async fn before(&self, kind: OpKind) -> Result<(), AgentError> {
        *lock(&self.counts).entry(kind).or_default() += 1;
        let hold = lock(&self.holds).remove(&kind);
        if let Some((reached, release)) = hold {
            let _ = reached.send(());
            // A dropped HeldRequest lets it go as well.
            let _ = release.await;
        }
        if lock(&self.fails).remove(&kind) {
            return Err(stream_error(
                &format!("{kind:?}"),
                "fail point: the connection was lost before the request was sent",
            ));
        }
        Ok(())
    }

    /// Records `op` if it is an `Update` ([`Stream::update_requests`]).
    fn saw(&self, op: &Op) {
        if let Op::Update { room, request } = op {
            lock(&self.updates).push((room.clone(), request.clone()));
        }
    }

    /// The `Error` a test asked to answer `op` with in place of the
    /// provider ([`Stream::answer_requests`]), counting one use of it.
    fn answer_instead(&self, op: &Op) -> Option<ErrorMessage> {
        let room = match op {
            Op::Send { room, .. } | Op::Update { room, .. } => Some(room.as_str()),
            _ => None,
        };
        let mut answers = lock(&self.answers);
        let answer = answers.iter_mut().find(|answer| {
            answer.kind == op.kind() && answer.room.as_deref().is_none_or(|r| Some(r) == room)
        })?;
        answer.times = answer.times.saturating_sub(1);
        let error = ErrorMessage {
            detail: Some("fail point: answered in place of the provider".to_owned()),
            retry_after: answer.retry_after,
            ..ErrorMessage::new(None, &answer.code)
        };
        answers.retain(|answer| answer.times > 0);
        Some(error)
    }

    /// Records a step of the reconnection task.
    fn reconnected(&self, step: Reconnection) {
        lock(&self.reconnections).push(step);
        self.reconnected.notify_waiters();
    }
}

/// Test only (feature `fail-points`): the next request of one kind,
/// parked before it is sent ([`crate::ProviderHandle::hold_next`]). It
/// goes on when this is released or dropped.
#[cfg(feature = "fail-points")]
#[doc(hidden)]
#[derive(Debug)]
pub struct HeldRequest {
    reached: Option<oneshot::Receiver<()>>,
    release: Option<oneshot::Sender<()>>,
}

#[cfg(feature = "fail-points")]
impl HeldRequest {
    /// Waits until the request has arrived and is parked. Returns at once
    /// the second time.
    pub async fn reached(&mut self) {
        if let Some(reached) = self.reached.take() {
            let _ = reached.await;
        }
    }

    /// Lets the request go.
    pub fn release(mut self) {
        if let Some(release) = self.release.take() {
            let _ = release.send(());
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.keeper.abort();
        self.link.bulk.stop_reaper();
    }
}

impl Link {
    /// A link to `url`, trusting `tls`, with `token`, its current connection `connection`
    /// and the provider's `hello`.
    #[allow(
        clippy::too_many_arguments,
        reason = "one argument per field of the link"
    )]
    fn new(
        url: String,
        tls: ServerTls,
        token: &str,
        hello: ProviderHello,
        connection: Connection,
        wake: Arc<Notify>,
        lost: Arc<Notify>,
        notices: Arc<Notices>,
    ) -> Self {
        Self {
            url,
            tls,
            token: token.to_owned(),
            hello: Mutex::new(hello),
            reached: AtomicBool::new(false),
            wrong_user: Mutex::new(None),
            connection: tokio::sync::Mutex::new(Arc::new(connection)),
            wake,
            lost,
            closed: AtomicBool::new(false),
            notices,
            recovery: Arc::new(crate::recovery::Recovery::new()),
            bulk: Bulk::new(),
            #[cfg(feature = "fail-points")]
            points: FailPoints::default(),
        }
    }

    /// The error of a call once the stream is closed: the user the
    /// provider named in place of the configured one, if that is why
    /// ([`Link::adopt`]), else that it was closed ([`Stream::close`]).
    fn closed_error(&self) -> AgentError {
        match &*lock(&self.wrong_user) {
            Some((configured, provider)) => AgentError::WrongUser {
                configured: configured.clone(),
                provider: provider.clone(),
            },
            None => stream_error("live stream", "the stream was closed"),
        }
    }

    /// Opens a connection whose reader and writer notify `lost` when
    /// they end, and takes its hello ([`Link::adopt`]); a connection
    /// whose hello is not taken is closed.
    async fn open_connection(
        &self,
        lost: &Arc<Notify>,
        main: bool,
    ) -> Result<Connection, AgentError> {
        let (connection, hello) = Connection::open(
            &self.url,
            &self.tls,
            &self.token,
            &self.wake,
            lost,
            &self.notices,
        )
        .await?;
        if let Err(error) = self.adopt(hello, main) {
            connection.close().await;
            return Err(error);
        }
        Ok(connection)
    }

    /// Takes a new connection's `hello` in place of the one before
    /// (bead mimid-7n7n.18; decision mimid-1wgh.211): what the agent
    /// reads of it is the provider's as of now, so a hub key or a
    /// capability that changed while the agent was away, or started from
    /// its saved hello, is used from here on.
    ///
    /// A hello that names another user than the one before is not taken
    /// (docs/design/purple-mimi.md §7.2: the token would run another
    /// user's rooms under this state): the stream is closed for good and
    /// every later call fails with [`AgentError::WrongUser`]. A hello
    /// whose `hubSender` does not parse is not taken either, as at the
    /// first connection, and the stream stays as it was.
    fn adopt(&self, hello: ProviderHello, main: bool) -> Result<(), AgentError> {
        let mut current = lock(&self.hello);
        if normalized_uri(&hello.user_uri) != normalized_uri(&current.user_uri) {
            // DEBUG, and nameless with it: this crate is a library
            // and does not dispose of the condition. It closes the
            // stream and returns `AgentError::WrongUser`, whose
            // `Display` is "the token is {provider}'s, not
            // {configured}'s", and the embedder decides what that
            // means. mimid-agent's `StopOnWrongUser` logs the
            // documented `agent_user_stopping_wrong_user` (or
            // `agent_stopping_wrong_user`) at ERROR with that error
            // and the user, which is the same two URIs and the
            // disposition besides; an ERROR here as well made one
            // condition two lines (bead mimid-hehk.215; decision
            // mimid-1wgh.404).
            tracing::debug!(
                configured = %current.user_uri,
                provider = %hello.user_uri,
                "the provider names another user for this agent's token; the live stream is closed"
            );
            *lock(&self.wrong_user) = Some((current.user_uri.clone(), hello.user_uri.clone()));
            self.closed.store(true, Ordering::SeqCst);
            drop(current);
            return Err(self.closed_error());
        }
        crate::provider::parse_hub_sender_bytes(&hello.hub_sender)
            .map_err(|detail| AgentError::malformed("ProviderHello", detail))?;
        if hello.hub_sender != current.hub_sender
            || hello.room_id_prefix != current.room_id_prefix
            || hello.credential_types != current.credential_types
            || hello.stores_assets != current.stores_assets
            || hello.asset_lifetime != current.asset_lifetime
            || hello.fetches_assets != current.fetches_assets
            || hello.accepted_rooms != current.accepted_rooms
        {
            tracing::info!(
                name: "agent_provider_hello_changed",
                user = %current.user_uri,
                hub_sender = hello.hub_sender != current.hub_sender,
                room_id_prefix = hello.room_id_prefix != current.room_id_prefix,
                credential_types = hello.credential_types != current.credential_types,
                stores_assets = hello.stores_assets != current.stores_assets,
                asset_lifetime = hello.asset_lifetime != current.asset_lifetime,
                fetches_assets = hello.fetches_assets != current.fetches_assets,
                accepted_rooms = hello.accepted_rooms != current.accepted_rooms,
                "the provider's hello differs from the one before; the new one is used"
            );
        }
        *current = hello;
        let reconnected = self.reached.swap(true, Ordering::SeqCst);
        if main && reconnected {
            self.recovery.reconnected();
        }
        Ok(())
    }

    /// What happens before each request of `kind` is sent: nothing,
    /// except in tests ([`FailPoints::before`]).
    #[allow(
        clippy::unused_async,
        reason = "awaits a held request under the fail-points feature"
    )]
    async fn before_request(&self, kind: OpKind) -> Result<(), AgentError> {
        #[cfg(feature = "fail-points")]
        return self.points.before(kind).await;
        #[cfg(not(feature = "fail-points"))]
        {
            let _ = kind;
            Ok(())
        }
    }

    /// The current connection once it has failed.
    async fn lost(&self) -> Arc<Connection> {
        loop {
            // Taken before the look, so a loss between the two still
            // wakes this; `notify_one` keeps a permit besides.
            let lost = self.lost.notified();
            {
                let current = self.connection.lock().await;
                if !current.alive() {
                    return Arc::clone(&current);
                }
            }
            lost.await;
        }
    }
}

/// Paces reconnection (module documentation): for as long as no
/// connection is open, notifies `link.wake` after a delay that doubles
/// from [`RETRY_MIN`] to [`RETRY_MAX`], so the caller's sync opens one.
/// The delay restarts from [`RETRY_MIN`] when a connection the provider
/// spoke on after its hello is lost. Runs until aborted.
async fn keep(link: Arc<Link>) {
    // Failed reconnections in a row, for the delay ([`RECONNECT`]).
    let mut failures = 1;
    // The connection whose loss the current delay is for.
    let mut down: Option<Arc<Connection>> = None;
    let mut due = tokio::time::Instant::now();
    loop {
        let current = link.lost().await;
        if !down
            .as_ref()
            .is_some_and(|down| Arc::ptr_eq(down, &current))
        {
            // A connection that was open has gone. One the provider
            // never spoke on after its hello does not reset the delay,
            // so a provider that closes each connection at once is not
            // reconnected to faster than the delay allows.
            if current.heard() {
                failures = 1;
            }
            let now = tokio::time::Instant::now();
            // A connection-level `rateLimited` asks for a wait of its
            // own. It started when the Error arrived, so only what is
            // left of it is added to the usual schedule's choice.
            let retry_after = current
                .reconnect_not_before()
                .map(|until| until.saturating_duration_since(now))
                .filter(|wait| !wait.is_zero());
            let wait = RECONNECT.delay(failures, retry_after);
            due = now + wait;
            #[cfg(feature = "fail-points")]
            link.points.reconnected(Reconnection::Lost {
                at: now,
                delay: wait,
            });
            tracing::info!(
                name: "agent_stream_lost",
                retry_in_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
                "the live stream's connection was lost; opening it again after a delay"
            );
            down = Some(current);
        }
        tokio::select! {
            () = tokio::time::sleep_until(due) => {
                if link.closed.load(Ordering::SeqCst) {
                    return;
                }
                // Read before the wake, so that whatever the sync it wakes
                // does comes after `now` (the test's `Woke` step), however
                // late this task runs again (bead mimid-hehk.262).
                let now = tokio::time::Instant::now();
                // The sync this wakes opens the connection, or learns it
                // cannot; while it stays down, again after the next delay.
                link.wake.notify_one();
                failures = failures.saturating_add(1);
                let next = RECONNECT.delay(failures, None);
                due = now + next;
                #[cfg(feature = "fail-points")]
                link.points.reconnected(Reconnection::Woke { at: now, next });
            }
            // A connection opened in the meantime has gone too: look
            // again at which.
            () = link.lost.notified() => {}
        }
    }
}

/// The live stream's URL at the server at `server_url`.
fn live_url(server_url: &str) -> Result<String, AgentError> {
    let base = server_url.trim_end_matches('/');
    match base.split_once("://") {
        Some(("https", rest)) => Ok(format!("wss://{rest}{}", mimid_live::PATH)),
        Some(("http", rest)) => Ok(format!("ws://{rest}{}", mimid_live::PATH)),
        _ => Err(AgentError::Invalid(format!(
            "{server_url} is not an http or https URL"
        ))),
    }
}

impl Stream {
    /// Connects to `<server_url>/mimid/live`, over TLS accepting the
    /// certificates `tls` does, and says hello.
    pub async fn open(server_url: &str, token: &str, tls: &ServerTls) -> Result<Self, AgentError> {
        let url = live_url(server_url)?;
        let wake = Arc::new(Notify::new());
        let lost = Arc::new(Notify::new());
        let notices = Arc::new(Notices::all());
        let (connection, hello) =
            Connection::open(&url, tls, token, &wake, &lost, &notices).await?;
        Ok(Self::over(
            Link::new(
                url,
                tls.clone(),
                token,
                hello,
                connection,
                wake,
                lost,
                notices,
            ),
            true,
        ))
    }

    /// A stream to `<server_url>/mimid/live` with no connection yet,
    /// whose provider says `hello` until a connection's own hello
    /// replaces it ([`Link::adopt`]): the agent started from the hello it
    /// saved, its provider out of reach (bead mimid-7n7n.18). Every call
    /// tries to connect, as after a lost connection, and the reconnection
    /// task wakes the caller's sync after its first delay.
    pub fn offline(
        server_url: &str,
        token: &str,
        hello: ProviderHello,
        tls: &ServerTls,
    ) -> Result<Self, AgentError> {
        let url = live_url(server_url)?;
        let notices = Arc::new(Notices::all());
        let lost = Arc::new(Notify::new());
        let connection = Connection::dead(&lost, &notices);
        Ok(Self::over(
            Link::new(
                url,
                tls.clone(),
                token,
                hello,
                connection,
                Arc::new(Notify::new()),
                lost,
                notices,
            ),
            false,
        ))
    }

    /// The stream over `link`, its connection already opened when
    /// `reached`, and its reconnection task started.
    fn over(link: Link, reached: bool) -> Self {
        link.reached.store(reached, Ordering::SeqCst);
        let link = Arc::new(link);
        let keeper = tokio::spawn(keep(Arc::clone(&link))).abort_handle();
        Self { link, keeper }
    }

    /// What the provider said in its last hello (or, before the first
    /// connection of an offline stream, what the agent saved of one).
    pub fn hello(&self) -> ProviderHello {
        lock(&self.link.hello).clone()
    }

    /// Whether a connection to the provider has been opened since the
    /// stream was made: always for [`Stream::open`], from the first
    /// connection for [`Stream::offline`].
    pub fn reached(&self) -> bool {
        self.link.reached.load(Ordering::SeqCst)
    }

    /// Closes the connection and waits until its reader and writer tasks
    /// have ended; every later call fails with [`AgentError::Stream`]
    /// instead of connecting again. A request in flight fails.
    pub async fn close(&self) {
        self.link.closed.store(true, Ordering::SeqCst);
        self.keeper.abort();
        self.link.bulk.stop_reaper();
        let bulk = self.link.bulk.slot.lock().await.take();
        if let Some(bulk) = bulk {
            bulk.close().await;
        }
        let current = self.link.connection.lock().await;
        current.close().await;
    }

    /// Notified on each `Deliver`, `Position` and `Changed`, and, while
    /// the connection is down, each time the reconnection delay runs out.
    pub fn wake(&self) -> Arc<Notify> {
        Arc::clone(&self.link.wake)
    }

    /// The current connection, opened again if it failed.
    async fn connection(&self) -> Result<Arc<Connection>, AgentError> {
        let link = &self.link;
        let mut current = link.connection.lock().await;
        loop {
            if link.closed.load(Ordering::SeqCst) {
                return Err(link.closed_error());
            }
            if current.alive() {
                return Ok(Arc::clone(&current));
            }
            let Some(until) = current.reconnect_not_before() else {
                break;
            };
            if until <= tokio::time::Instant::now() {
                break;
            }
            // A call in between waits for the same `retryAfter` as the
            // reconnection task. Do not hold the lock while waiting: the
            // reconnection task needs it to see the loss.
            drop(current);
            tokio::time::sleep_until(until).await;
            current = link.connection.lock().await;
        }
        // Boxed: the TLS handshake's state machine is large enough to
        // overflow a runtime worker's stack when nested under a caller's
        // own futures (AGENTS.md's stack note).
        let connection = Box::pin(link.open_connection(&link.lost, true)).await?;
        *current = Arc::new(connection);
        // The new connection is not subscribed: the sync subscribes it
        // (module documentation).
        link.wake.notify_one();
        Ok(Arc::clone(&current))
    }

    /// A new connection, replacing the current one.
    async fn reconnect(&self) -> Result<Arc<Connection>, AgentError> {
        let link = &self.link;
        let mut current = link.connection.lock().await;
        loop {
            if link.closed.load(Ordering::SeqCst) {
                return Err(link.closed_error());
            }
            let Some(until) = current.reconnect_not_before() else {
                break;
            };
            if until <= tokio::time::Instant::now() {
                break;
            }
            drop(current);
            tokio::time::sleep_until(until).await;
            current = link.connection.lock().await;
        }
        // Boxed: the TLS handshake's state machine is large enough to
        // overflow a runtime worker's stack when nested under a caller's
        // own futures (AGENTS.md's stack note).
        let connection = Box::pin(link.open_connection(&link.lost, true)).await?;
        *current = Arc::new(connection);
        Ok(Arc::clone(&current))
    }

    /// The connection for attachments, opened if there is none or it
    /// failed, and the transfer counted on it (decision mimid-1wgh.184).
    async fn bulk(&self) -> Result<(Arc<Connection>, InUse<'_>), AgentError> {
        let link = &self.link;
        let bulk = &link.bulk;
        let mut slot = bulk.slot.lock().await;
        if link.closed.load(Ordering::SeqCst) {
            return Err(link.closed_error());
        }
        let open = slot.as_ref().filter(|current| current.alive()).cloned();
        let connection = match open {
            Some(connection) => connection,
            None => {
                if let Some(dead) = slot.take() {
                    // A connection-level `rateLimited` on the
                    // attachment connection holds its reopen to the
                    // same wait (Section 4.6).
                    if let Some(until) = dead.reconnect_not_before() {
                        let mut reopen = lock(&bulk.reopen);
                        reopen.not_before =
                            Some(reopen.not_before.map_or(until, |at| at.max(until)));
                    }
                    dead.close().await;
                }
                // After a failed open, the transfers until the backoff
                // delay has passed fail without opening (bead
                // mimid-1wgh.177.1.40.8), as a failed open would.
                let now = tokio::time::Instant::now();
                if lock(&bulk.reopen).not_before.is_some_and(|at| now < at) {
                    return Err(stream_error(
                        "live stream",
                        "the connection for attachments could not be opened; \
                         it is tried again after a delay",
                    ));
                }
                // Never subscribed, so it wakes no sync: nothing is
                // delivered on it, and no Changed (binary-live-stream.md
                // Sections 4.6, 7).
                // Boxed for the same reason as the stream's own
                // connection: the TLS handshake's state machine must not
                // sit on a runtime worker's stack under a caller's
                // futures (AGENTS.md's stack note).
                let opened = Box::pin(link.open_connection(&bulk.lost, false)).await;
                let connection = match opened {
                    Ok(opened) => {
                        *lock(&bulk.reopen) = Reopen::default();
                        opened
                    }
                    Err(e) => {
                        let mut reopen = lock(&bulk.reopen);
                        reopen.failures = reopen.failures.saturating_add(1);
                        let wait = BULK_REOPEN.delay(reopen.failures, None);
                        reopen.not_before = Some(tokio::time::Instant::now() + wait);
                        return Err(e);
                    }
                };
                let connection = Arc::new(connection);
                *slot = Some(Arc::clone(&connection));
                let reaper =
                    tokio::spawn(reap(Arc::clone(link), Arc::clone(&connection))).abort_handle();
                if let Some(old) = lock(&bulk.reaper).replace(reaper) {
                    old.abort();
                }
                tracing::debug!("opened the live stream's connection for attachments");
                connection
            }
        };
        Ok((connection, bulk.enter()))
    }

    /// `op`, answered: the `Ack`'s result, or the `Error`. A
    /// `rateLimited` answer is waited out and the request sent again
    /// ([`crate::provider::rate_limited_wait`]; bead mimid-e64f.21).
    pub async fn call(
        &self,
        method: &str,
        op: Op,
    ) -> Result<Result<AckResult, ErrorMessage>, AgentError> {
        self.call_on(method, op, false).await
    }

    /// [`Stream::call`] for an `Upload` or a `FetchAsset`, over the
    /// connection for attachments rather than the agent's (decision
    /// mimid-1wgh.184), so that its large frame holds up no other
    /// answer.
    pub async fn transfer(
        &self,
        method: &str,
        op: Op,
    ) -> Result<Result<AckResult, ErrorMessage>, AgentError> {
        debug_assert!(matches!(op.kind(), OpKind::Upload | OpKind::FetchAsset));
        self.call_on(method, op, true).await
    }

    /// [`Stream::call`] on the agent's connection, or with `bulk` on the
    /// connection for attachments.
    async fn call_on(
        &self,
        method: &str,
        op: Op,
        bulk: bool,
    ) -> Result<Result<AckResult, ErrorMessage>, AgentError> {
        let mut attempt = 0;
        loop {
            // Admitted first: a request refused here is not sent, and
            // its caller keeps it for the next sync or action. The
            // connection for attachments is exempt: it has its own
            // open backoff (decision mimid-1wgh.184), and its failures
            // are not the main connection's.
            let mut pass = if bulk {
                None
            } else {
                Some(self.link.recovery.admit(method).await?)
            };
            #[cfg(feature = "fail-points")]
            self.link.points.saw(&op);
            let before = self.link.before_request(op.kind()).await;
            crate::recovery::record_opt(&mut pass, &before);
            before?;
            #[cfg(feature = "fail-points")]
            if let Some(error) = self.link.points.answer_instead(&op) {
                if let Some(pass) = pass.as_mut() {
                    pass.record(crate::recovery::Outcome::of_error(&method_error(
                        method, &error,
                    )));
                }
                return Ok(Err(error));
            }
            let answer = if bulk {
                let (connection, _in_use) = self.bulk().await?;
                connection.call(method, op.clone()).await?
            } else {
                let connection = self.connection().await;
                crate::recovery::record_opt(&mut pass, &connection);
                let connection = connection?;
                let answer = connection.call(method, op.clone()).await;
                crate::recovery::record_opt(&mut pass, &answer);
                answer?
            };
            let health = match &answer {
                Ok(_) => crate::recovery::Outcome::Answered,
                Err(error) => crate::recovery::Outcome::of_error(&method_error(method, error)),
            };
            if let Some(pass) = pass {
                pass.finish(health);
            }
            let wait = match &answer {
                Err(error) if error.code == mimid_live::code::RATE_LIMITED => {
                    crate::provider::rate_limited_wait(attempt, error.retry_after)
                }
                _ => None,
            };
            let Some(wait) = wait else {
                return Ok(answer);
            };
            tracing::info!(
                name: "agent_rate_limited",
                method,
                retry_in_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
                "the server asked this agent to slow down; sending again after the wait"
            );
            tokio::time::sleep(wait).await;
            attempt += 1;
        }
    }

    /// Test only: how many requests of `kind` this stream has sent,
    /// counting each one sent again after `rateLimited`.
    #[cfg(feature = "fail-points")]
    pub fn requests(&self, kind: OpKind) -> u64 {
        lock(&self.link.points.counts)
            .get(&kind)
            .copied()
            .unwrap_or(0)
    }

    /// Test only: the most requests in flight to the provider now
    /// (slow start; module [`crate::recovery`]).
    #[cfg(feature = "fail-points")]
    #[doc(hidden)]
    #[must_use]
    pub fn recovery_window(&self) -> usize {
        self.link.recovery.window()
    }

    /// Test only: whether the provider's breaker is open or probing.
    #[cfg(feature = "fail-points")]
    #[doc(hidden)]
    #[must_use]
    pub fn recovery_paused(&self) -> bool {
        self.link.recovery.paused()
    }

    /// Test only: the reconnection task's steps so far, in order, once
    /// there are at least `count` of them. Woken by each step, not by a
    /// clock.
    #[cfg(feature = "fail-points")]
    pub async fn reconnections(&self, count: usize) -> Vec<Reconnection> {
        let points = &self.link.points;
        loop {
            // Registered before the look, so a step between the two
            // still wakes this.
            let stepped = points.reconnected.notified();
            tokio::pin!(stepped);
            stepped.as_mut().enable();
            {
                let steps = lock(&points.reconnections);
                if steps.len() >= count {
                    return steps.clone();
                }
            }
            stepped.await;
        }
    }

    /// Test only: parks the next request of `kind` before it is sent,
    /// until the [`HeldRequest`] is released or dropped. A second hold of
    /// the same kind before the first is reached replaces it.
    #[cfg(feature = "fail-points")]
    pub fn hold_next(&self, kind: OpKind) -> HeldRequest {
        let (reached_tx, reached_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        lock(&self.link.points.holds).insert(kind, (reached_tx, release_rx));
        HeldRequest {
            reached: Some(reached_rx),
            release: Some(release_tx),
        }
    }

    /// Test only: makes the next request of `kind` fail without being
    /// sent, with the [`AgentError::Stream`] a lost connection gives,
    /// counted all the same. The connection itself stays open. It fails
    /// after any hold of the same kind is released.
    #[cfg(feature = "fail-points")]
    pub fn fail_next_request(&self, kind: OpKind) {
        lock(&self.link.points.fails).insert(kind);
    }

    /// Test only: each `Update` this stream was asked to send, oldest
    /// first, by its room, with its UpdateRequest's bytes, those failed or
    /// answered by a fail point included.
    #[cfg(feature = "fail-points")]
    pub fn update_requests(&self) -> Vec<(String, Vec<u8>)> {
        lock(&self.link.points.updates).clone()
    }

    /// Test only: answers the next `times` requests of `kind`, those for
    /// `room` only if given (a `Send` or an `Update`), with an `Error` of
    /// `code`, as the provider would, without sending them; a `rateLimited`
    /// so answered is not waited out. `times` 0 ends an earlier call's
    /// answers for the same `kind` and `room`. They are counted all the
    /// same.
    #[cfg(feature = "fail-points")]
    pub fn answer_requests(&self, kind: OpKind, room: Option<&str>, code: &str, times: u32) {
        self.answer_requests_after(kind, room, code, None, times);
    }

    /// Test only: [`Stream::answer_requests`], the `Error` carrying
    /// `retry_after` as its `retryAfter`, in seconds.
    #[cfg(feature = "fail-points")]
    pub fn answer_requests_after(
        &self,
        kind: OpKind,
        room: Option<&str>,
        code: &str,
        retry_after: Option<u64>,
        times: u32,
    ) {
        let mut answers = lock(&self.link.points.answers);
        answers.retain(|answer| answer.kind != kind || answer.room.as_deref() != room);
        if times > 0 {
            answers.push(Answered {
                kind,
                room: room.map(str::to_owned),
                code: code.to_owned(),
                retry_after,
                times,
            });
        }
    }

    /// Test only: how long the connection for attachments stays open
    /// unused, in place of [`BULK_IDLE`].
    #[cfg(test)]
    pub(crate) fn set_bulk_idle(&self, idle: Duration) {
        *lock(&self.link.bulk.idle) = idle;
    }

    /// Whether records of `notice`'s kind may have changed since the last
    /// call, clearing the notice. A caller clears it before it lists the
    /// kind and, if the list fails, sets it again with
    /// [`Stream::mark_changed`] (invariant I4).
    pub fn take_changed(&self, notice: Notice) -> bool {
        self.link.notices.take(notice)
    }

    /// Sets the notice of `notice`'s kind, as for a list that failed.
    pub fn mark_changed(&self, notice: Notice) {
        self.link.notices.mark(notice);
    }

    /// `op`, whose `Error` is an error.
    pub async fn ok(&self, method: &str, op: Op) -> Result<AckResult, AgentError> {
        self.call(method, op)
            .await?
            .map_err(|error| method_error(method, &error))
    }

    /// Sends `Barrier` on the current connection, if it is subscribed,
    /// and waits for its `Ack`. The provider sends every `Deliver` of a
    /// Message it stored before it received the request, and the
    /// `Position` that covers them, before that `Ack`
    /// (docs/design/binary-live-stream.md §6.8; decision mimid-1wgh.183),
    /// and the reader puts them in the feed in the order they come, so
    /// the next [`Stream::messages_since`] returns them. A connection that
    /// is not subscribed needs none: the `Ack` of the `Subscribe` that
    /// call sends is such a point already.
    pub async fn barrier(&self) -> Result<(), AgentError> {
        const WHAT: &str = "Barrier";
        let mut pass = self.link.recovery.admit(WHAT).await?;
        let connection = self.connection().await;
        crate::recovery::record(&mut pass, &connection);
        let connection = connection?;
        if !lock(&connection.shared.feed).subscribed {
            pass.finish(crate::recovery::Outcome::Answered);
            return Ok(());
        }
        let before = self.link.before_request(OpKind::Barrier).await;
        crate::recovery::record(&mut pass, &before);
        before?;
        let answer = connection.call(WHAT, Op::Barrier).await;
        crate::recovery::record(&mut pass, &answer);
        let answer = answer?;
        let result = match answer {
            Ok(_) => Ok(()),
            Err(error) => Err(method_error(WHAT, &error)),
        };
        let health = match &result {
            Ok(()) => crate::recovery::Outcome::Answered,
            Err(error) => crate::recovery::Outcome::of_error(error),
        };
        pass.finish(health);
        result
    }

    /// The Messages stored since `since` (every Message when `None`, or
    /// when the server cannot resume), as (id, body), and the new Message
    /// state. With `from_now` and no `since`, a new subscription replays
    /// nothing and starts at the account's current position (`fromNow`,
    /// docs/design/binary-live-stream.md §6.2; bead mimid-1wgh.177.1.38).
    pub async fn messages_since(
        &self,
        since: Option<&str>,
        after: &BTreeMap<String, String>,
        from_now: bool,
    ) -> Result<(String, Vec<Fetched>), AgentError> {
        const WHAT: &str = "Subscribe";
        let mut pass = self.link.recovery.admit(WHAT).await?;
        let connection = self.connection().await;
        crate::recovery::record(&mut pass, &connection);
        let mut connection = connection?;
        let current = {
            let feed = lock(&connection.shared.feed);
            feed.subscribed && feed.cursor.as_deref() == since
        };
        if !current {
            if lock(&connection.shared.feed).subscribed {
                let reconnected = self.reconnect().await;
                crate::recovery::record(&mut pass, &reconnected);
                connection = reconnected?;
            }
            let from_now = from_now && since.is_none();
            let first_after = if since.is_none() && !from_now {
                Some(after)
            } else {
                None
            };
            let subscribed = subscribe(&self.link, &connection, since, first_after, from_now).await;
            crate::recovery::record(&mut pass, &subscribed);
            match subscribed? {
                Ok(()) => {}
                // findings log F12: only what followed the last Message
                // handled in each Chat.
                Err(error) if error.code == code::CANNOT_RESUME && since.is_some() => {
                    let reconnected = self.reconnect().await;
                    crate::recovery::record(&mut pass, &reconnected);
                    connection = reconnected?;
                    let subscribed =
                        subscribe(&self.link, &connection, None, Some(after), false).await;
                    crate::recovery::record(&mut pass, &subscribed);
                    match subscribed? {
                        Ok(()) => {}
                        Err(error) => {
                            let error = method_error(WHAT, &error);
                            pass.record(crate::recovery::Outcome::of_error(&error));
                            return Err(error);
                        }
                    }
                }
                Err(error) => {
                    let error = method_error(WHAT, &error);
                    pass.record(crate::recovery::Outcome::of_error(&error));
                    return Err(error);
                }
            }
        }
        let mut feed = lock(&connection.shared.feed);
        let Some(last) = feed
            .items
            .iter()
            .rposition(|item| matches!(item, Item::Position(_)))
        else {
            pass.finish(crate::recovery::Outcome::Answered);
            return Ok((feed.cursor.clone().unwrap_or_default(), Vec::new()));
        };
        let mut messages = Vec::new();
        let mut state = String::new();
        for item in feed.items.drain(..=last) {
            match item {
                Item::Deliver { id, chat, fanout } => messages.push(Fetched {
                    id,
                    chat,
                    body: fanout,
                }),
                Item::Position(position) => state = position,
            }
        }
        feed.cursor = Some(state.clone());
        pass.finish(crate::recovery::Outcome::Answered);
        Ok((state, messages))
    }
}

/// Sends `Subscribe` from `since`, or without it and with `after`, or
/// with `fromNow` and neither, on `connection` and waits for its `Ack`,
/// after which the replay is in the feed.
async fn subscribe(
    link: &Link,
    connection: &Connection,
    since: Option<&str>,
    after: Option<&BTreeMap<String, String>>,
    from_now: bool,
) -> Result<Result<(), ErrorMessage>, AgentError> {
    {
        let mut feed = lock(&connection.shared.feed);
        feed.subscribed = true;
        feed.cursor = since.map(str::to_owned);
        feed.items.clear();
    }
    link.before_request(OpKind::Subscribe).await?;
    let answer = connection
        .call(
            "Subscribe",
            Op::Subscribe {
                since: since.map(str::to_owned),
                after: after.filter(|after| !after.is_empty()).cloned(),
                from_now: from_now.then_some(true),
            },
        )
        .await?;
    if answer.is_err() {
        // The server keeps no subscription after an Error; the next call
        // subscribes again.
        lock(&connection.shared.feed).subscribed = false;
    }
    Ok(answer.map(drop))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) type Socket = tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>;

    /// The hub's ExternalSender a fake provider states (RFC 9420
    /// §12.1.8.1, encoded by hand): a 32-octet key, BasicCredential
    /// (0x0001), the identity `mimi://a.example`.
    fn hub_sender() -> Vec<u8> {
        let mut bytes = vec![0x20];
        bytes.extend([7u8; 32]);
        bytes.extend([0x00, 0x01, 0x10]);
        bytes.extend(b"mimi://a.example");
        bytes
    }

    /// A `ProviderHello` for a fake provider, stating `keepalive`.
    /// The live stream's socket has Nagle's algorithm off: with it on,
    /// a frame the agent writes while one before it is unacknowledged
    /// waits for the peer's delayed ACK, about 40 ms on Linux (bead
    /// mimid-6z9i).
    #[tokio::test]
    async fn the_stream_socket_has_nagle_off() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "ws://{}{}",
            listener.local_addr().unwrap(),
            mimid_live::PATH
        );
        let provider = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            tokio_tungstenite::accept_async(tcp).await.unwrap()
        });
        let (socket, _) = connect(&url, &ServerTls::new(&[]).unwrap()).await.unwrap();
        let tokio_tungstenite::MaybeTlsStream::Plain(tcp) = socket.get_ref() else {
            panic!("a ws: URL is plain TCP")
        };
        assert!(tcp.nodelay().unwrap(), "TCP_NODELAY is not set");
        drop(provider.await.unwrap());
    }

    fn provider_hello(keepalive: Option<Keepalive>) -> ProviderHello {
        ProviderHello {
            version: VERSION,
            user_uri: "mimi://a.example/u/alice".to_owned(),
            room_id_prefix: "mimi://a.example/r/".to_owned(),
            hub_sender: hub_sender(),
            cipher_suites: vec![1],
            credential_types: None,
            max_key_packages: 10,
            max_key_package_lifetime: None,
            max_clients: None,
            max_message_bytes: MAX_MESSAGE_BYTES as u64,
            max_request_bytes: mimid_live::MAX_REQUEST_BYTES as u64,
            max_mls_object_size: None,
            stores_assets: false,
            asset_lifetime: None,
            message_retention: None,
            fetches_assets: true,
            accepted_rooms: false,
            keepalive,
            extra: Vec::new(),
        }
    }

    /// A fake provider on loopback: its base URL, and each connection to
    /// it, handed over once the hello is exchanged, for the test to
    /// script.
    pub(crate) async fn fake_provider() -> (String, mpsc::UnboundedReceiver<Socket>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let (connections, accepted) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let mut socket = tokio_tungstenite::accept_async(tcp).await.unwrap();
                let Some(Ok(Message::Binary(_))) = socket.next().await else {
                    panic!("no ClientHello")
                };
                let hello = ProviderMessage::Hello(provider_hello(None));
                socket
                    .send(Message::Binary(hello.encode().into()))
                    .await
                    .unwrap();
                if connections.send(socket).is_err() {
                    return;
                }
            }
        });
        (base, accepted)
    }

    /// The next request the agent sent on `socket`.
    pub(crate) async fn next_request(socket: &mut Socket) -> Request {
        loop {
            match socket.next().await {
                Some(Ok(Message::Binary(bytes))) => match ClientMessage::decode(&bytes) {
                    Ok(ClientMessage::Request(request)) => return request,
                    other => panic!("not a request: {other:?}"),
                },
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                other => panic!("the agent closed: {other:?}"),
            }
        }
    }

    /// Sends `message` on `socket`.
    pub(crate) async fn send(socket: &mut Socket, message: ProviderMessage) {
        socket
            .send(Message::Binary(message.encode().into()))
            .await
            .unwrap();
    }

    /// The `Ack` of request `id` with `result`.
    pub(crate) fn ack(id: u64, result: AckResult) -> ProviderMessage {
        ProviderMessage::Ack(mimid_live::Ack {
            v: VERSION,
            id,
            result,
            extra: Vec::new(),
        })
    }

    /// Two requests outstanding on one connection, answered in the other
    /// order: each caller gets the answer to its own request, matched by
    /// id (decision mimid-1wgh.74), so a call through the provider handle
    /// and one of the agent's can share the stream (bead
    /// mimid-1wgh.177.1.40.2, invariant I1). Oracle: the fake provider
    /// answers each `FetchAsset` with its own `url` as the data.
    #[tokio::test]
    async fn answers_out_of_order_are_matched_by_id() {
        let (base, mut accepted) = fake_provider().await;
        let stream = Arc::new(
            Stream::open(&base, "token", &ServerTls::new(&[]).unwrap())
                .await
                .unwrap(),
        );
        let mut socket = accepted.recv().await.unwrap();
        let fetch = |url: &str| {
            let stream = Arc::clone(&stream);
            let op = Op::FetchAsset {
                room: "mimi://a.example/r/x".to_owned(),
                url: url.to_owned(),
            };
            tokio::spawn(async move { stream.ok("FetchAsset", op).await })
        };
        let a = fetch("https://a.example/a");
        let first = next_request(&mut socket).await;
        let b = fetch("https://a.example/b");
        let second = next_request(&mut socket).await;
        assert_ne!(first.id, second.id);
        for request in [second, first] {
            let Op::FetchAsset { url, .. } = request.op else {
                panic!("not a FetchAsset: {:?}", request.op)
            };
            let result = AckResult::FetchAsset {
                data: url.into_bytes(),
            };
            send(&mut socket, ack(request.id, result)).await;
        }
        for (call, url) in [(a, "https://a.example/a"), (b, "https://a.example/b")] {
            match call.await.unwrap().unwrap() {
                AckResult::FetchAsset { data } => assert_eq!(data, url.as_bytes()),
                other => panic!("{other:?}"),
            }
        }
        stream.close().await;
    }

    /// A provider that says hello on the first connection, keeps it, and
    /// drops every later one at once, so no connection for attachments
    /// opens: its base URL, how many connections it took, and the first.
    async fn provider_refusing_more() -> (String, Arc<AtomicU64>, oneshot::Receiver<Socket>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let taken = Arc::new(AtomicU64::new(0));
        let counted = Arc::clone(&taken);
        let (first, kept) = oneshot::channel();
        tokio::spawn(async move {
            let mut first = Some(first);
            while let Ok((tcp, _)) = listener.accept().await {
                counted.fetch_add(1, Ordering::SeqCst);
                let Some(first) = first.take() else {
                    drop(tcp);
                    continue;
                };
                let mut socket = tokio_tungstenite::accept_async(tcp).await.unwrap();
                let Some(Ok(Message::Binary(_))) = socket.next().await else {
                    panic!("no ClientHello")
                };
                let hello = ProviderMessage::Hello(provider_hello(None));
                socket
                    .send(Message::Binary(hello.encode().into()))
                    .await
                    .unwrap();
                let _ = first.send(socket);
            }
        });
        (base, taken, kept)
    }

    /// Bead mimid-1wgh.177.1.40.8 (regression): after the connection for
    /// attachments fails to open, the next transfer does not open it
    /// again at once but fails until a backoff delay has passed, which
    /// doubles with each failed open. Before, every transfer opened one.
    #[tokio::test]
    async fn failed_bulk_opens_back_off() {
        let (base, taken, kept) = provider_refusing_more().await;
        let stream = Stream::open(&base, "token", &ServerTls::new(&[]).unwrap())
            .await
            .unwrap();
        let _socket = kept.await.unwrap();
        let fetch = || {
            stream.transfer(
                "FetchAsset",
                Op::FetchAsset {
                    room: "mimi://a.example/r/x".to_owned(),
                    url: "https://a.example/a".to_owned(),
                },
            )
        };
        assert!(fetch().await.is_err());
        assert_eq!(taken.load(Ordering::SeqCst), 2, "one open tried");
        for _ in 0..3 {
            assert!(fetch().await.is_err());
        }
        assert_eq!(
            taken.load(Ordering::SeqCst),
            2,
            "transfers opened again at once"
        );
        // Past the first delay's ceiling, the next transfer tries again;
        // that open fails too, and the delay doubles.
        let past = BULK_REOPEN.ceiling(1) + Duration::from_millis(50);
        tokio::time::sleep(past).await; // clock is the event: the reopen delay runs out
        assert!(fetch().await.is_err());
        assert_eq!(taken.load(Ordering::SeqCst), 3);
        let within = BULK_REOPEN.ceiling(1) * 9 / 10;
        tokio::time::sleep(within).await; // clock is the event: still inside the doubled delay
        assert!(fetch().await.is_err());
        assert_eq!(taken.load(Ordering::SeqCst), 3, "the delay did not grow");
        stream.close().await;
    }

    /// `Changed` naming `types`.
    fn changed(types: &[&str]) -> ProviderMessage {
        ProviderMessage::Changed(mimid_live::Changed {
            v: VERSION,
            types: types.iter().map(|t| (*t).to_owned()).collect(),
            extra: Vec::new(),
        })
    }

    /// Which notices are set, clearing them.
    fn take_all(stream: &Stream) -> Vec<Notice> {
        Notice::ALL
            .into_iter()
            .filter(|notice| stream.take_changed(*notice))
            .collect()
    }

    /// Sends `message` and waits until the reader has handled it: it
    /// wakes the sync.
    async fn deliver(stream: &Stream, socket: &mut Socket, message: ProviderMessage) {
        let wake = stream.wake();
        let _ = tokio::time::timeout(Duration::ZERO, wake.notified()).await;
        send(socket, message).await;
        tokio::time::timeout(Duration::from_secs(5), wake.notified())
            .await
            .expect("the reader did not handle it");
    }

    /// Bead mimid-1wgh.177.1.40.3: every notice is set when the stream
    /// opens; `Changed` sets the notices of the kinds it names and only
    /// those, ignoring a name the agent does not know without ending the
    /// connection (binary-live-stream.md §7).
    #[tokio::test]
    async fn changed_sets_the_notices_it_names() {
        let (base, mut accepted) = fake_provider().await;
        let stream = Stream::open(&base, "token", &ServerTls::new(&[]).unwrap())
            .await
            .unwrap();
        let mut socket = accepted.recv().await.unwrap();
        assert_eq!(take_all(&stream), Notice::ALL);
        assert_eq!(take_all(&stream), []);
        deliver(&stream, &mut socket, changed(&["Chat", "Consent"])).await;
        assert_eq!(take_all(&stream), [Notice::Chat, Notice::Consent]);
        deliver(&stream, &mut socket, changed(&["Message", "Client"])).await;
        assert_eq!(take_all(&stream), [Notice::Client]);
        deliver(&stream, &mut socket, changed(&["KeyPackage", "chat"])).await;
        assert_eq!(take_all(&stream), [Notice::KeyPackage]);
        assert!(stream.link.connection.lock().await.alive());
        stream.close().await;
    }

    /// Bead mimid-1wgh.177.1.40.3: the `Ack` of a `Subscribe` sets every
    /// notice, since what changed before it was announced on no
    /// subscribed connection; another request's `Ack` sets none.
    #[tokio::test]
    async fn every_subscribe_ack_sets_every_notice() {
        let (base, mut accepted) = fake_provider().await;
        let stream = Arc::new(
            Stream::open(&base, "token", &ServerTls::new(&[]).unwrap())
                .await
                .unwrap(),
        );
        let mut socket = accepted.recv().await.unwrap();
        take_all(&stream);
        let calling = Arc::clone(&stream);
        let call = tokio::spawn(async move { calling.ok("Chat/get", Op::ListChats).await });
        let request = next_request(&mut socket).await;
        let result = AckResult::ListChats {
            state: "c".to_owned(),
            chats: Vec::new(),
        };
        send(&mut socket, ack(request.id, result)).await;
        call.await.unwrap().unwrap();
        assert_eq!(take_all(&stream), []);
        // The second subscription, from a state other than the one the
        // first left, is on a new connection.
        for round in 0..2 {
            let calling = Arc::clone(&stream);
            let call = tokio::spawn(async move {
                calling
                    .messages_since(None, &BTreeMap::new(), true)
                    .await
                    .map(drop)
            });
            if round > 0 {
                socket = accepted.recv().await.unwrap();
            }
            let request = next_request(&mut socket).await;
            assert!(matches!(request.op, Op::Subscribe { .. }), "{request:?}");
            let result = AckResult::Subscribe {
                state: "p".to_owned(),
            };
            send(&mut socket, ack(request.id, result)).await;
            call.await.unwrap().unwrap();
            assert_eq!(take_all(&stream), Notice::ALL);
        }
        stream.close().await;
    }

    /// Invariant I4's two halves: a taken notice stays clear until
    /// something sets it, and a caller whose list failed sets it again.
    #[tokio::test]
    async fn a_notice_taken_stays_clear_until_marked() {
        let (base, _accepted) = fake_provider().await;
        let stream = Stream::open(&base, "token", &ServerTls::new(&[]).unwrap())
            .await
            .unwrap();
        assert!(stream.take_changed(Notice::KeyPackage));
        assert!(!stream.take_changed(Notice::KeyPackage));
        stream.mark_changed(Notice::KeyPackage);
        assert!(stream.take_changed(Notice::KeyPackage));
        assert!(!stream.take_changed(Notice::KeyPackage));
        assert!(stream.take_changed(Notice::Chat), "other kinds untouched");
        stream.close().await;
    }

    /// Bead mimid-1wgh.177.1.40.2: a call that finds the connection lost
    /// and opens another wakes the sync at once, so the new connection is
    /// subscribed even when the call came through the provider handle
    /// rather than the sync. The reconnection task, the only other thing
    /// that wakes the sync while nothing arrives, is stopped first.
    #[tokio::test]
    async fn a_call_that_reconnects_wakes_the_sync() {
        let (base, mut accepted) = fake_provider().await;
        let stream = Arc::new(
            Stream::open(&base, "token", &ServerTls::new(&[]).unwrap())
                .await
                .unwrap(),
        );
        stream.keeper.abort();
        let socket = accepted.recv().await.unwrap();
        drop(socket);
        // The reader and writer notify `lost` when the connection goes;
        // the bound is a liveness one, as elsewhere in this module.
        tokio::time::timeout(Duration::from_secs(5), stream.link.lost())
            .await
            .expect("never lost");
        let wake = stream.wake();
        // Whatever woke it before this point is not what is tested.
        let _ = tokio::time::timeout(Duration::ZERO, wake.notified()).await;
        let calling = Arc::clone(&stream);
        let call = tokio::spawn(async move { calling.ok("Chat/get", Op::ListChats).await });
        let mut socket = accepted.recv().await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), wake.notified())
            .await
            .expect("the sync was not woken for the new connection");
        let request = next_request(&mut socket).await;
        let result = AckResult::ListChats {
            state: "s".to_owned(),
            chats: Vec::new(),
        };
        send(&mut socket, ack(request.id, result)).await;
        call.await.unwrap().unwrap();
        stream.close().await;
    }

    /// A task that opens the stream again whenever its reconnection delay
    /// wakes it, so a test can watch the provider's accepted connections.
    #[cfg(feature = "fail-points")]
    async fn reconnect_on_wake(stream: Arc<Stream>) {
        let wake = stream.wake();
        loop {
            wake.notified().await;
            if stream.connection().await.is_ok() {
                return;
            }
        }
    }

    /// Sends the connection-level `error` and closes `socket`.
    #[cfg(feature = "fail-points")]
    async fn close_with(mut socket: Socket, error: ErrorMessage) {
        send(&mut socket, ProviderMessage::Error(error)).await;
        drop(socket);
    }

    /// The delay the reconnection task drew for the first lost
    /// connection, once it has seen it.
    #[cfg(feature = "fail-points")]
    async fn first_reconnect_delay(stream: &Stream) -> Duration {
        let steps = stream.reconnections(1).await;
        match steps[0] {
            Reconnection::Lost { delay, .. } => delay,
            other => panic!("not a loss: {other:?}"),
        }
    }

    /// Bead mimid-1wgh.6.98, item 4: after a reconnect the first
    /// subscription resumes from the saved message state, not from the
    /// account's whole history, and it is the one request slow start
    /// lets through before the provider has answered.
    #[cfg(feature = "fail-points")]
    #[tokio::test]
    async fn the_first_request_after_a_reconnect_resumes_and_starts_slow() {
        let (base, mut accepted) = fake_provider().await;
        let stream = Arc::new(
            Stream::open(&base, "token", &ServerTls::new(&[]).unwrap())
                .await
                .unwrap(),
        );
        let mut socket = accepted.recv().await.unwrap();
        let after = BTreeMap::new();

        // The subscription the agent makes from its saved state.
        let call = {
            let stream = Arc::clone(&stream);
            tokio::spawn(async move {
                stream
                    .messages_since(Some("saved-state"), &after, false)
                    .await
            })
        };
        let request = next_request(&mut socket).await;
        assert!(
            matches!(
                &request.op,
                Op::Subscribe { since: Some(since), .. } if since == "saved-state"
            ),
            "{:?}",
            request.op
        );
        send(
            &mut socket,
            ack(
                request.id,
                AckResult::Subscribe {
                    state: "state-after".to_owned(),
                },
            ),
        )
        .await;
        call.await.unwrap().unwrap();
        assert_eq!(stream.recovery_window(), crate::recovery::MAX_IN_FLIGHT);

        // The provider goes away. The next request opens a new
        // connection, whose subscription is held before it is sent: one
        // request in flight, at the slow-start window.
        drop(socket);
        let lost = stream.reconnections(1).await;
        assert!(matches!(lost[0], Reconnection::Lost { .. }), "{lost:?}");
        let mut held = stream.hold_next(OpKind::Subscribe);
        let call = {
            let stream = Arc::clone(&stream);
            let after = BTreeMap::new();
            tokio::spawn(async move {
                stream
                    .messages_since(Some("saved-state"), &after, false)
                    .await
            })
        };
        held.reached().await;
        let mut socket = accepted.recv().await.unwrap();
        assert_eq!(stream.recovery_window(), 1, "slow start after reconnect");
        held.release();
        let request = next_request(&mut socket).await;
        assert!(
            matches!(
                &request.op,
                Op::Subscribe { since: Some(since), .. } if since == "saved-state"
            ),
            "the first request after a reconnect pulled more than the saved state: {:?}",
            request.op
        );
        send(
            &mut socket,
            ack(
                request.id,
                AckResult::Subscribe {
                    state: "state-after".to_owned(),
                },
            ),
        )
        .await;
        call.await.unwrap().unwrap();
        assert_eq!(stream.recovery_window(), 2, "the answer doubles it");
        stream.close().await;
    }

    /// Bead mimid-hehk.333: a connection-level `rateLimited` with a
    /// `retryAfter` is waited out before a new connection is opened.
    #[cfg(feature = "fail-points")]
    #[tokio::test(start_paused = true)]
    async fn a_rate_limited_close_waits_retry_after_before_reconnecting() {
        let (base, mut accepted) = fake_provider().await;
        let stream = Arc::new(
            Stream::open(&base, "token", &ServerTls::new(&[]).unwrap())
                .await
                .unwrap(),
        );
        let socket = accepted.recv().await.unwrap();
        close_with(
            socket,
            ErrorMessage {
                retry_after: Some(5),
                ..ErrorMessage::new(None, code::RATE_LIMITED)
            },
        )
        .await;
        assert_eq!(first_reconnect_delay(&stream).await, Duration::from_secs(5));
        let reconnecting = tokio::spawn(reconnect_on_wake(Arc::clone(&stream)));

        tokio::time::advance(Duration::from_secs(5) - Duration::from_millis(1)).await; // clock is the event: just before retryAfter
        tokio::task::yield_now().await;
        assert!(
            matches!(
                accepted.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty)
            ),
            "reconnected before retryAfter"
        );
        tokio::time::advance(Duration::from_millis(1)).await; // clock is the event: retryAfter has passed
        let reconnected = tokio::time::timeout(Duration::from_secs(1), accepted.recv())
            .await
            .expect("no reconnect after retryAfter");
        assert!(reconnected.is_some(), "the provider stopped accepting");
        reconnecting.await.unwrap();
        stream.close().await;
    }

    /// Bead mimid-hehk.333: a `retryAfter` over the reconnection
    /// schedule's maximum is capped at that maximum.
    #[cfg(feature = "fail-points")]
    #[tokio::test(start_paused = true)]
    async fn a_rate_limited_close_caps_retry_after_at_the_maximum_backoff() {
        let (base, mut accepted) = fake_provider().await;
        let stream = Arc::new(
            Stream::open(&base, "token", &ServerTls::new(&[]).unwrap())
                .await
                .unwrap(),
        );
        let socket = accepted.recv().await.unwrap();
        close_with(
            socket,
            ErrorMessage {
                retry_after: Some(RETRY_MAX.as_secs() * 2),
                ..ErrorMessage::new(None, code::RATE_LIMITED)
            },
        )
        .await;
        assert_eq!(first_reconnect_delay(&stream).await, RETRY_MAX);
        let reconnecting = tokio::spawn(reconnect_on_wake(Arc::clone(&stream)));

        tokio::time::advance(RETRY_MAX - Duration::from_millis(1)).await; // clock is the event: just before the cap
        tokio::task::yield_now().await;
        assert!(
            matches!(
                accepted.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty)
            ),
            "reconnected before the cap"
        );
        tokio::time::advance(Duration::from_millis(1)).await; // clock is the event: the cap has passed
        let reconnected = tokio::time::timeout(Duration::from_secs(1), accepted.recv())
            .await
            .expect("no reconnect at the cap");
        assert!(reconnected.is_some(), "the provider stopped accepting");
        reconnecting.await.unwrap();
        stream.close().await;
    }

    /// Bead mimid-hehk.333: a `rateLimited` without `retryAfter`, or with
    /// zero, keeps the usual backoff.
    #[cfg(feature = "fail-points")]
    #[tokio::test(start_paused = true)]
    async fn a_rate_limited_close_without_retry_after_keeps_the_usual_backoff() {
        for retry_after in [None, Some(0)] {
            let (base, mut accepted) = fake_provider().await;
            let stream = Arc::new(
                Stream::open(&base, "token", &ServerTls::new(&[]).unwrap())
                    .await
                    .unwrap(),
            );
            let socket = accepted.recv().await.unwrap();
            close_with(
                socket,
                ErrorMessage {
                    retry_after,
                    ..ErrorMessage::new(None, code::RATE_LIMITED)
                },
            )
            .await;
            let delay = first_reconnect_delay(&stream).await;
            assert!(
                delay >= RETRY_MIN / 2 && delay <= RETRY_MIN,
                "{retry_after:?}: {delay:?}"
            );
            stream.close().await;
        }
    }

    /// Bead mimid-hehk.333: a connection-level error other than
    /// `rateLimited` keeps the usual backoff, whatever `retryAfter` it
    /// carries.
    #[cfg(feature = "fail-points")]
    #[tokio::test(start_paused = true)]
    async fn another_connection_level_error_keeps_the_usual_backoff() {
        let (base, mut accepted) = fake_provider().await;
        let stream = Arc::new(
            Stream::open(&base, "token", &ServerTls::new(&[]).unwrap())
                .await
                .unwrap(),
        );
        let socket = accepted.recv().await.unwrap();
        close_with(
            socket,
            ErrorMessage {
                retry_after: Some(30),
                ..ErrorMessage::new(None, code::SERVER_FAIL)
            },
        )
        .await;
        let delay = first_reconnect_delay(&stream).await;
        assert!(delay >= RETRY_MIN / 2 && delay <= RETRY_MIN, "{delay:?}");
        let reconnecting = tokio::spawn(reconnect_on_wake(Arc::clone(&stream)));

        tokio::time::advance(RETRY_MIN / 2 - Duration::from_millis(1)).await; // clock is the event: just before the shortest first backoff
        tokio::task::yield_now().await;
        assert!(
            matches!(
                accepted.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty)
            ),
            "reconnected before the usual backoff"
        );
        tokio::time::advance(RETRY_MIN).await; // clock is the event: the longest first backoff has passed
        let reconnected = tokio::time::timeout(Duration::from_secs(1), accepted.recv())
            .await
            .expect("the usual backoff was not used");
        assert!(reconnected.is_some(), "the provider stopped accepting");
        reconnecting.await.unwrap();
        stream.close().await;
    }

    /// Bead mimid-hehk.333: a call made while a connection-level
    /// `rateLimited`'s wait runs waits for it too, rather than opening a
    /// connection behind the reconnection task's back.
    #[cfg(feature = "fail-points")]
    #[tokio::test(start_paused = true)]
    async fn a_call_during_the_rate_limited_wait_does_not_open_early() {
        let (base, mut accepted) = fake_provider().await;
        let stream = Arc::new(
            Stream::open(&base, "token", &ServerTls::new(&[]).unwrap())
                .await
                .unwrap(),
        );
        let socket = accepted.recv().await.unwrap();
        close_with(
            socket,
            ErrorMessage {
                retry_after: Some(5),
                ..ErrorMessage::new(None, code::RATE_LIMITED)
            },
        )
        .await;
        assert_eq!(first_reconnect_delay(&stream).await, Duration::from_secs(5));
        let calling = {
            let stream = Arc::clone(&stream);
            tokio::spawn(async move { stream.connection().await.map(drop) })
        };

        tokio::time::advance(Duration::from_secs(5) - Duration::from_millis(1)).await; // clock is the event: just before retryAfter
        tokio::task::yield_now().await;
        assert!(
            matches!(
                accepted.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty)
            ),
            "a call opened a connection before retryAfter"
        );
        tokio::time::advance(Duration::from_millis(1)).await; // clock is the event: retryAfter has passed
        let reconnected = tokio::time::timeout(Duration::from_secs(1), accepted.recv())
            .await
            .expect("the call did not open a connection after retryAfter");
        assert!(reconnected.is_some(), "the provider stopped accepting");
        calling.await.unwrap().unwrap();
        stream.close().await;
    }

    /// Bead mimid-67e0.6: a request made on a connection whose reader
    /// has already ended fails at once. Its reader failed what was
    /// outstanding when it ended, so nothing would answer this one, and
    /// the caller (the sync loop) would wait [`TIMEOUT`] for it, with no
    /// reconnection attempt in the meantime.
    #[tokio::test]
    async fn a_call_on_a_connection_already_lost_fails_at_once() {
        let (base, mut accepted) = fake_provider().await;
        let stream = Stream::open(&base, "token", &ServerTls::new(&[]).unwrap())
            .await
            .unwrap();
        stream.keeper.abort();
        let connection = Arc::clone(&*stream.link.connection.lock().await);
        drop(accepted.recv().await.unwrap());
        let lost = stream.link.lost().await;
        assert!(Arc::ptr_eq(&lost, &connection));
        let error = connection
            .call("Chat/get", Op::ListChats)
            .await
            .expect_err("nothing can answer on a lost connection");
        assert!(!error.to_string().contains("timed out"), "{error}");
        stream.close().await;
    }

    /// Bead mimid-1wgh.177.1.35: the agent gives up on a provider that
    /// falls silent even while it keeps sending to it. What the agent
    /// sends says nothing about the provider: a carrier that is gone
    /// still lets frames into the kernel's buffers. Oracle:
    /// docs/design/binary-live-stream.md §13.3 and
    /// draft-atwood-mimi-keepalive-00 §4.4, which count the idle
    /// tolerance from when the far end was last heard.
    ///
    /// Bead mimid-1wgh.177.1.41: and it gives up exactly as long after
    /// the provider was last heard as the server would, counting from
    /// the frame and not from the end of the quiet period the frame
    /// arrived in. Oracle: the same rule, with the intervals drawn by a
    /// [`Prober`] of the same seed, which cannot exceed
    /// `maxIdleSeconds` plus one longest interval, 1.2 P (§13.4).
    ///
    /// The provider states two seconds and ten, whose shortest interval
    /// is 2.67 seconds. It sends one WebSocket Ping a tenth of a second
    /// after its `ProviderHello`, early in the agent's first quiet
    /// period, and then reads and sends nothing, so it answers no Ping.
    /// The agent sends a request every half second. The agent must
    /// still be connected just before the moment the rule gives and
    /// closed a little after it; a writer that counts from the end of
    /// the first period closes at least 2.5 seconds later than that.
    #[tokio::test]
    async fn a_provider_that_only_receives_is_given_up_when_it_falls_silent() {
        const EVERY: Duration = Duration::from_millis(500);
        const SPEAKS_AFTER: Duration = Duration::from_millis(100);
        const SLACK: Duration = Duration::from_millis(1500);
        const SEED: u64 = 1;

        let pair = Keepalive::new(2, 10).expect("15 x 2 < 4 x 10");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "ws://{}{}",
            listener.local_addr().unwrap(),
            mimid_live::PATH
        );
        // The oracle: the first quiet period, and how long after a frame
        // heard the rule gives up on a carrier that hears nothing more.
        let mut oracle = Prober::new(Some(pair), SEED);
        let first = oracle.wait().unwrap();
        oracle.heard();
        let mut silent = Duration::ZERO;
        loop {
            silent += oracle.wait().unwrap();
            if oracle.quiet() == Outcome::Dead {
                break;
            }
        }
        assert!(
            silent <= pair.max_idle() + pair.period() * 6 / 5,
            "{silent:?}"
        );
        assert!(
            first > SPEAKS_AFTER + SLACK + Duration::from_secs(1),
            "{first:?}"
        );
        let (spoke, last_heard) = oneshot::channel::<tokio::time::Instant>();
        let (done, until) = oneshot::channel::<()>();
        let provider = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let Some(Ok(Message::Binary(_))) = socket.next().await else {
                panic!("no ClientHello")
            };
            let hello = ProviderMessage::Hello(provider_hello(Some(pair)));
            socket
                .send(Message::Binary(hello.encode().into()))
                .await
                .unwrap();
            tokio::time::sleep(SPEAKS_AFTER).await; // clock is the event: the provider's silence, an input
            socket.send(Message::Ping(Vec::new().into())).await.unwrap();
            let _ = spoke.send(tokio::time::Instant::now());
            // Held open and never read from or written to again.
            let _ = until.await;
            drop(socket);
        });
        let wake = Arc::new(Notify::new());
        let lost = Arc::new(Notify::new());
        let notices = Arc::new(Notices::all());
        let (connection, _) = Connection::open_seeded(
            &url,
            &ServerTls::new(&[]).unwrap(),
            "token",
            &wake,
            &lost,
            &notices,
            SEED,
        )
        .await
        .unwrap();
        let connection = Arc::new(connection);
        let sending = Arc::clone(&connection);
        let sender = tokio::spawn(async move {
            let mut every = tokio::time::interval(EVERY);
            for id in 1..u64::MAX {
                every.tick().await;
                let frame = ClientMessage::Request(Request {
                    v: VERSION,
                    id,
                    op: Op::ListChats,
                    extra: Vec::new(),
                })
                .encode();
                if sending
                    .out
                    .send(Out::Frame {
                        bytes: frame,
                        written: Arc::new(AtomicBool::new(false)),
                    })
                    .await
                    .is_err()
                {
                    return id;
                }
            }
            u64::MAX
        });
        let last_heard = last_heard.await.unwrap();
        let before = last_heard + silent - Duration::from_secs(1);
        tokio::time::sleep_until(before).await; // clock is the event: just before the idle limit
        let alive_before = connection.alive();
        let after = last_heard + silent + SLACK;
        tokio::time::sleep_until(after).await; // clock is the event: just past the idle limit
        let alive = connection.alive();
        let sent = if sender.is_finished() {
            sender.await.unwrap()
        } else {
            sender.abort();
            0
        };
        let _ = done.send(());
        provider.await.unwrap();
        connection.close().await;
        assert!(alive_before, "the agent gave up on the provider early");
        assert!(!alive, "the agent kept a silent provider's connection open");
        // The agent was sending until the end, so the test tested
        // something.
        assert!(sent > 2, "{sent} requests sent");
    }

    /// Bead mimid-7n7n.18: a stream opened offline from a saved hello
    /// has reached nobody and connects at its first call; the provider's
    /// own hello then replaces the saved one, a hub key and room prefix
    /// changed while the agent was away included.
    #[tokio::test]
    async fn an_offline_stream_takes_the_first_connections_hello() {
        let (base, mut accepted) = fake_provider().await;
        let mut saved = provider_hello(None);
        saved.room_id_prefix = "mimi://a.example/old/".to_owned();
        saved.hub_sender[1] = 9;
        let stream =
            Stream::offline(&base, "token", saved.clone(), &ServerTls::new(&[]).unwrap()).unwrap();
        assert!(!stream.reached());
        assert_eq!(stream.hello(), saved);
        stream.barrier().await.unwrap();
        let _socket = accepted.recv().await.unwrap();
        assert!(stream.reached());
        assert_eq!(stream.hello(), provider_hello(None));
        stream.close().await;
    }

    /// Bead mimid-hehk.203: every member of a changed ProviderHello that
    /// can trigger the event is reported, with the user, and no token.
    #[test]
    fn a_changed_provider_hello_reports_every_changed_member() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _entered = runtime.enter();
        let token = "provider-token-that-must-not-be-logged";
        let stream = Stream::offline(
            "http://127.0.0.1:1",
            token,
            provider_hello(None),
            &ServerTls::new(&[]).unwrap(),
        )
        .unwrap();
        let mut next = provider_hello(None);
        next.hub_sender[1] = 9;
        next.room_id_prefix = "mimi://a.example/other/".to_owned();
        next.credential_types = Some(vec![2]);
        next.stores_assets = true;
        next.asset_lifetime = Some(60);
        next.fetches_assets = false;
        next.accepted_rooms = true;
        let captured = mimid_telemetry::logging::testing::lines(|| {
            stream.link.adopt(next, true).unwrap();
        });
        let event = captured
            .iter()
            .find(|line| line["event"] == "agent_provider_hello_changed")
            .unwrap_or_else(|| panic!("{captured:?}"));
        assert_eq!(event["fields"]["user"], "mimi://a.example/u/alice");
        for field in [
            "hub_sender",
            "room_id_prefix",
            "credential_types",
            "stores_assets",
            "asset_lifetime",
            "fetches_assets",
            "accepted_rooms",
        ] {
            assert_eq!(event["fields"][field], true, "{field}: {event}");
        }
        let rendered = serde_json::to_string(&captured).unwrap();
        assert!(!rendered.contains(token), "{rendered}");
    }

    /// docs/design/purple-mimi.md §7.2 at an offline start: the saved
    /// hello names bob; the provider names alice for the token. The
    /// connection is not used, and the stream stays closed with
    /// `WrongUser`, at this call and every later one.
    #[tokio::test]
    async fn an_offline_stream_whose_provider_names_another_user_closes() {
        let (base, _accepted) = fake_provider().await;
        let mut saved = provider_hello(None);
        saved.user_uri = "mimi://a.example/u/bob".to_owned();
        let stream = Stream::offline(&base, "token", saved, &ServerTls::new(&[]).unwrap()).unwrap();
        for _ in 0..2 {
            match stream.barrier().await {
                Err(AgentError::WrongUser {
                    configured,
                    provider,
                }) => {
                    assert_eq!(configured, "mimi://a.example/u/bob");
                    assert_eq!(provider, "mimi://a.example/u/alice");
                }
                other => panic!("{other:?}"),
            }
        }
        assert!(!stream.reached());
    }

    /// A connection over no socket, for tests that drive time with
    /// Tokio's paused clock: the receiver gets what the agent sends, and
    /// the test hands the provider's frames to [`read`].
    fn bare_connection() -> (Arc<Connection>, mpsc::Receiver<Out>) {
        let (out, sent) = mpsc::channel(OUT_BUFFER);
        let connection = Connection {
            shared: Arc::new(Shared {
                last_heard: Mutex::new(None),
                reconnect_not_before: Mutex::new(None),
                pending: Mutex::default(),
                given_up: Mutex::default(),
                feed: Mutex::default(),
                alive: AtomicBool::new(true),
                notices: Arc::new(Notices::all()),
                lost: Arc::new(Notify::new()),
                terminate: Notify::new(),
            }),
            out,
            next_id: AtomicU64::new(1),
            writer_abort: None,
            tasks: Mutex::new(None),
        };
        (Arc::new(connection), sent)
    }

    /// The request the agent sent next on a [`bare_connection`], marked
    /// written so the call's timeout keeps the connection for a late
    /// answer.
    async fn sent_request(sent: &mut mpsc::Receiver<Out>) -> Request {
        let Some(Out::Frame { bytes, written }) = sent.recv().await else {
            panic!("the agent sent no request")
        };
        written.store(true, Ordering::SeqCst);
        match ClientMessage::decode(&bytes) {
            Ok(ClientMessage::Request(request)) => request,
            other => panic!("not a request: {other:?}"),
        }
    }

    /// `Op` on `connection`, called from a task of its own.
    fn spawn_call(
        connection: &Arc<Connection>,
        op: Op,
    ) -> tokio::task::JoinHandle<Result<Answer, AgentError>> {
        let connection = Arc::clone(connection);
        tokio::spawn(async move { connection.call("test", op).await })
    }

    fn subscribe_op() -> Op {
        Op::Subscribe {
            since: None,
            after: None,
            from_now: None,
        }
    }

    /// An `Upload` of the largest attachment, one frame of about 16 MiB, is
    /// not held to the 30 s deadline of an ordinary request (bead
    /// mimid-hehk.287). The clock is advanced, never slept through.
    #[tokio::test(start_paused = true)]
    async fn a_maximum_size_upload_gets_more_than_the_base_timeout() {
        let (connection, mut sent) = bare_connection();
        let call = spawn_call(
            &connection,
            Op::Upload {
                data: vec![0; crate::provider::MAX_ASSET_LEN],
                media_type: None,
            },
        );
        let _request = sent_request(&mut sent).await;
        tokio::time::advance(TIMEOUT + Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(
            !call.is_finished(),
            "a maximum-size Upload timed out at the ordinary request deadline"
        );
        call.abort();
    }

    /// A `FetchAsset` answer can carry the largest attachment, so its wait
    /// is not held to the ordinary request deadline either (bead
    /// mimid-hehk.287).
    #[tokio::test(start_paused = true)]
    async fn a_maximum_size_fetch_gets_more_than_the_base_timeout() {
        let (connection, mut sent) = bare_connection();
        let call = spawn_call(
            &connection,
            Op::FetchAsset {
                room: "mimi://a.example/r/x".to_owned(),
                url: "https://a.example/assets/large".to_owned(),
            },
        );
        let _request = sent_request(&mut sent).await;
        tokio::time::advance(TIMEOUT + Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(
            !call.is_finished(),
            "a FetchAsset timed out at the ordinary request deadline"
        );
        call.abort();
    }

    /// The size-aware deadline is for bulk transfers only: an ordinary
    /// request still times out at [`TIMEOUT`] (bead mimid-hehk.287).
    #[tokio::test(start_paused = true)]
    async fn an_ordinary_request_keeps_the_base_timeout() {
        let (connection, mut sent) = bare_connection();
        let start = tokio::time::Instant::now();
        let call = spawn_call(&connection, Op::ListChats);
        let _request = sent_request(&mut sent).await;
        tokio::time::advance(TIMEOUT - Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        assert!(!call.is_finished(), "an ordinary request timed out early");
        tokio::time::advance(Duration::from_millis(1)).await;
        let error = call
            .await
            .expect("the call task panicked")
            .expect_err("an unanswered ordinary request was not timed out");
        assert!(error.to_string().contains("timed out"), "{error}");
        assert_eq!(start.elapsed(), TIMEOUT);
    }

    /// [`request_timeout`] adds one second per whole
    /// [`TRANSFER_FLOOR_RATE`] octets, leaves every ordinary request at
    /// [`TIMEOUT`], and caps a frame at the protocol's largest so an
    /// oversized length cannot overflow the deadline (bead
    /// mimid-hehk.287).
    #[test]
    fn a_transfer_deadline_is_size_aware_and_bounded() {
        let rate = TRANSFER_FLOOR_RATE as usize;
        assert_eq!(request_timeout(OpKind::ListChats, usize::MAX), TIMEOUT);
        assert_eq!(request_timeout(OpKind::Upload, 0), TIMEOUT);
        assert_eq!(request_timeout(OpKind::Upload, rate - 1), TIMEOUT);
        assert_eq!(
            request_timeout(OpKind::Upload, rate),
            TIMEOUT + Duration::from_secs(1)
        );
        assert_eq!(
            request_timeout(OpKind::Upload, MAX_MESSAGE_BYTES),
            MAX_TRANSFER_TIMEOUT
        );
        assert_eq!(
            request_timeout(OpKind::Upload, usize::MAX),
            MAX_TRANSFER_TIMEOUT,
            "an oversized frame gets no longer than the protocol's largest"
        );
        assert_eq!(
            request_timeout(OpKind::FetchAsset, 0),
            MAX_TRANSFER_TIMEOUT,
            "a FetchAsset answer's size is unknown until it arrives"
        );
        assert_eq!(
            MAX_TRANSFER_TIMEOUT,
            TIMEOUT + Duration::from_secs(MAX_MESSAGE_BYTES as u64 / TRANSFER_FLOOR_RATE)
        );
    }

    fn deliver_message(n: u32) -> ProviderMessage {
        ProviderMessage::Deliver(mimid_live::Deliver {
            v: VERSION,
            message_id: format!("m{n}"),
            chat_id: "c".to_owned(),
            fanout: vec![1, 2, 3],
            extra: Vec::new(),
        })
    }

    /// Bead mimid-hehk.138: the provider answers `Subscribe` only after
    /// the whole replay, so a replay that takes longer than [`TIMEOUT`]
    /// in all, but never goes [`TIMEOUT`] without a `Deliver`, is waited
    /// for. Before the fix the call timed out at [`TIMEOUT`], the
    /// connection ended at the late `Ack`, and the next sync started the
    /// same replay again.
    #[tokio::test(start_paused = true)]
    async fn a_subscribe_waits_while_its_replay_arrives() {
        let (connection, mut sent) = bare_connection();
        let wake = Notify::new();
        let start = tokio::time::Instant::now();
        let call = spawn_call(&connection, subscribe_op());
        let id = sent_request(&mut sent).await.id;
        for n in 0..3 {
            tokio::time::sleep(TIMEOUT * 2 / 3).await; // clock is the event: a slow replay's gap between Delivers
            assert!(read(
                &connection.shared,
                &deliver_message(n).encode(),
                &wake
            ));
        }
        let state = AckResult::Subscribe {
            state: "1.3.0".to_owned(),
        };
        assert!(read(
            &connection.shared,
            &ack(id, state.clone()).encode(),
            &wake
        ));
        let answer = call.await.unwrap().expect("the Subscribe was waited for");
        assert_eq!(answer.unwrap(), state);
        assert_eq!(
            start.elapsed(),
            TIMEOUT * 2,
            "the replay took longer than one TIMEOUT"
        );
        assert_eq!(lock(&connection.shared.feed).items.len(), 4);
    }

    /// Bead mimid-hehk.138: a replay that goes [`TIMEOUT`] without a
    /// `Deliver` still times out, [`TIMEOUT`] after the last one; its
    /// late `Ack` neither ends the connection nor is lost: the position
    /// goes to the feed after the replay it covers.
    #[tokio::test(start_paused = true)]
    async fn a_silent_replay_times_out_and_its_late_ack_is_kept() {
        const GAP: Duration = Duration::from_secs(10);
        let (connection, mut sent) = bare_connection();
        let wake = Notify::new();
        let start = tokio::time::Instant::now();
        let call = spawn_call(&connection, subscribe_op());
        let id = sent_request(&mut sent).await.id;
        tokio::time::sleep(GAP).await; // clock is the event: the replay's first Deliver comes late
        assert!(read(
            &connection.shared,
            &deliver_message(0).encode(),
            &wake
        ));
        let error = call.await.unwrap().expect_err("a silent replay times out");
        assert!(error.to_string().contains("timed out"), "{error}");
        assert_eq!(start.elapsed(), GAP + TIMEOUT);
        let state = AckResult::Subscribe {
            state: "1.1.0".to_owned(),
        };
        assert!(
            read(&connection.shared, &ack(id, state).encode(), &wake),
            "a late Ack ended the connection"
        );
        let feed = lock(&connection.shared.feed);
        assert!(matches!(
            feed.items.iter().collect::<Vec<_>>()[..],
            [Item::Deliver { .. }, Item::Position(state)] if state == "1.1.0"
        ));
        assert!(lock(&connection.shared.given_up).is_empty());
    }

    /// Bead mimid-hehk.138: any other request still times out after
    /// [`TIMEOUT`] in all, `Deliver`s or not, and its late `Ack` or
    /// `Error` is dropped without ending the connection, which before
    /// the fix failed every other request outstanding on it. A late
    /// `Error` for a `Subscribe` leaves the connection unsubscribed, as
    /// one in time does. An `Ack` of an ID never sent still ends it.
    #[tokio::test(start_paused = true)]
    async fn a_late_answer_to_a_request_that_timed_out_is_dropped() {
        let (connection, mut sent) = bare_connection();
        let wake = Notify::new();
        let start = tokio::time::Instant::now();
        let barrier = spawn_call(&connection, Op::Barrier);
        let barrier_id = sent_request(&mut sent).await.id;
        lock(&connection.shared.feed).subscribed = true;
        let subscribe = spawn_call(&connection, subscribe_op());
        let subscribe_id = sent_request(&mut sent).await.id;
        tokio::time::sleep(TIMEOUT / 2).await; // clock is the event: a Deliver halfway, which moves no Barrier's timeout
        assert!(read(
            &connection.shared,
            &deliver_message(0).encode(),
            &wake
        ));
        assert!(barrier.await.unwrap().is_err());
        assert_eq!(start.elapsed(), TIMEOUT);
        assert!(subscribe.await.unwrap().is_err());
        assert_eq!(start.elapsed(), TIMEOUT * 3 / 2);
        assert!(
            read(
                &connection.shared,
                &ack(barrier_id, AckResult::Done).encode(),
                &wake
            ),
            "a late Ack ended the connection"
        );
        let error =
            ProviderMessage::Error(ErrorMessage::new(Some(subscribe_id), code::SERVER_FAIL));
        assert!(read(&connection.shared, &error.encode(), &wake));
        assert!(!lock(&connection.shared.feed).subscribed);
        assert!(lock(&connection.shared.given_up).is_empty());
        assert!(!read(
            &connection.shared,
            &ack(barrier_id, AckResult::Done).encode(),
            &wake
        ));
    }

    // ---- bead mimid-hehk.147: a blocked write ----

    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    /// A transport whose writes succeed until `block` is set and then
    /// wait forever, and whose reads wait forever: a test stops the
    /// writer at an exact moment, with no socket buffer to fill.
    struct BlockWrites {
        block: Arc<AtomicBool>,
        blocked: Arc<Notify>,
        blocked_at: Arc<Mutex<Option<tokio::time::Instant>>>,
    }

    impl AsyncRead for BlockWrites {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for BlockWrites {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.block.load(Ordering::SeqCst) {
                let mut at = lock(&self.blocked_at);
                if at.is_none() {
                    *at = Some(tokio::time::Instant::now());
                }
                drop(at);
                self.blocked.notify_one();
                return Poll::Pending;
            }
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// A real [`Connection`] over a [`BlockWrites`], the handles that
    /// block its writer and see it block, and its `lost` notification.
    async fn blocking_connection(
        keepalive: Option<Keepalive>,
        seed: u64,
    ) -> (
        Arc<Connection>,
        Arc<AtomicBool>,
        Arc<Notify>,
        Arc<Mutex<Option<tokio::time::Instant>>>,
        Arc<Notify>,
    ) {
        let io = BlockWrites {
            block: Arc::new(AtomicBool::new(false)),
            blocked: Arc::new(Notify::new()),
            blocked_at: Arc::new(Mutex::new(None)),
        };
        let (block, blocked, blocked_at) = (
            Arc::clone(&io.block),
            Arc::clone(&io.blocked),
            Arc::clone(&io.blocked_at),
        );
        let socket = tokio_tungstenite::WebSocketStream::from_raw_socket(
            io,
            tokio_tungstenite::tungstenite::protocol::Role::Client,
            None,
        )
        .await;
        let wake = Arc::new(Notify::new());
        let lost = Arc::new(Notify::new());
        let notices = Arc::new(Notices::all());
        let connection = Connection::attach(
            socket,
            &provider_hello(keepalive),
            &wake,
            &lost,
            &notices,
            seed,
        );
        (Arc::new(connection), block, blocked, blocked_at, lost)
    }

    /// Blocks `connection`'s writer on its next frame and waits until it
    /// is stuck there.
    async fn block_writer(connection: &Connection, block: &Arc<AtomicBool>, blocked: &Arc<Notify>) {
        block.store(true, Ordering::SeqCst);
        connection
            .out
            .send(Out::Frame {
                bytes: vec![7; 256],
                written: Arc::new(AtomicBool::new(false)),
            })
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), blocked.notified())
            .await
            .expect("the writer did not block");
    }

    /// When `blocked_at` says the writer stuck.
    fn blocked_at(at: &Arc<Mutex<Option<tokio::time::Instant>>>) -> tokio::time::Instant {
        lock(at).expect("the writer has not blocked")
    }

    /// Bead mimid-hehk.147 (regression): a write the provider never takes
    /// is bounded, and at the deadline the connection ends: a caller
    /// waiting on it is woken, and the connection is dead. Before, the
    /// writer awaited `sink.send` without a deadline, so a full socket
    /// buffer held it, its queue and every caller until TCP gave up.
    #[tokio::test(start_paused = true)]
    async fn a_blocked_write_is_bounded_and_ends_the_connection() {
        let pair = Keepalive::new(1, 5).expect("a usable pair");
        let (connection, block, blocked, at, lost) = blocking_connection(Some(pair), 1).await;
        block_writer(&connection, &block, &blocked).await;
        let deadline = blocked_at(&at) + pair.max_idle();
        let call = spawn_call(&connection, Op::ListChats);
        tokio::time::sleep_until(deadline - Duration::from_millis(1)).await; // clock is the event: just before the write's deadline
        assert!(connection.alive(), "the connection ended before its write");
        tokio::time::sleep_until(deadline + Duration::from_secs(1)).await; // clock is the event: just past the write's deadline
        assert!(
            !connection.alive(),
            "a blocked write did not end the connection"
        );
        tokio::time::timeout(Duration::from_secs(1), lost.notified())
            .await
            .expect("the stream was not told the connection ended");
        let error = tokio::time::timeout(Duration::from_secs(1), call)
            .await
            .expect("the caller was not woken")
            .expect("the call task panicked")
            .expect_err("the call was answered");
        assert!(error.to_string().contains("closed"), "{error}");
        let error = connection
            .call("test", Op::ListChats)
            .await
            .expect_err("a dead connection took a request");
        assert!(error.to_string().contains("closed"), "{error}");
    }

    /// Bead mimid-hehk.147 (regression): a sink whose write blocks does
    /// not stop the keepalive. The writer is stuck after two quiet
    /// periods; the prober's next two periods end the connection at the
    /// idle tolerance, before the write's own bound (measured from the
    /// block) would. Before, the prober ran in the writer's `select!`, so
    /// the blocked write stopped it too.
    #[tokio::test(start_paused = true)]
    async fn a_blocked_write_does_not_stop_the_keepalive() {
        let pair = Keepalive::new(1, 10).expect("a usable pair");
        let seed = 7;
        let (connection, block, blocked, at, _lost) = blocking_connection(Some(pair), seed).await;
        let start = tokio::time::Instant::now();
        let mut oracle = Prober::new(Some(pair), seed);
        let mut due = start;
        for _ in 0..2 {
            due += oracle.wait().expect("the provider stated a pair");
            assert_eq!(oracle.quiet(), Outcome::Probe);
        }
        let mut dead_at = due;
        loop {
            dead_at += oracle.wait().expect("the provider stated a pair");
            if oracle.quiet() == Outcome::Dead {
                break;
            }
        }
        tokio::time::sleep_until(due + Duration::from_millis(1)).await; // clock is the event: two probes have gone unanswered
        block_writer(&connection, &block, &blocked).await;
        let blocked = blocked_at(&at);
        assert!(
            dead_at - blocked < pair.max_idle(),
            "the keepalive would end it after the write's own bound"
        );
        tokio::time::sleep_until(dead_at - Duration::from_millis(1)).await; // clock is the event: just before the keepalive gives up
        assert!(connection.alive(), "the keepalive gave up early");
        tokio::time::sleep_until(dead_at + Duration::from_millis(1)).await; // clock is the event: two probes unanswered for the idle tolerance
        assert!(
            !connection.alive(),
            "a blocked write kept the keepalive from ending the connection"
        );
    }

    /// Bead mimid-hehk.147 (regression): a caller that finds the
    /// writer's queue full does not wait forever. Before, `out.send`
    /// had no deadline.
    #[tokio::test(start_paused = true)]
    async fn a_full_writer_queue_does_not_wait_forever() {
        let (connection, block, blocked, _at, _lost) = blocking_connection(None, 0).await;
        block_writer(&connection, &block, &blocked).await;
        for _ in 0..OUT_BUFFER {
            connection
                .out
                .send(Out::Frame {
                    bytes: vec![7; 8],
                    written: Arc::new(AtomicBool::new(false)),
                })
                .await
                .unwrap();
        }
        let start = tokio::time::Instant::now();
        let call = spawn_call(&connection, Op::ListChats);
        let error = tokio::time::timeout(TIMEOUT + Duration::from_secs(1), call)
            .await
            .expect("a full queue waited forever")
            .expect("the call task panicked")
            .expect_err("the call was answered");
        assert!(error.to_string().contains("timed out"), "{error}");
        assert!(start.elapsed() >= TIMEOUT, "the queue did not wait");
        assert!(
            !connection.alive(),
            "a queue full for the request's timeout left the connection up"
        );
    }

    /// Bead mimid-hehk.147 (regression): a request that times out with
    /// its frame still unwritten ends the connection, so the next call
    /// fails at once instead of after another [`TIMEOUT`]. A request
    /// whose frame was written keeps the connection for its late answer
    /// (bead mimid-hehk.138).
    #[tokio::test(start_paused = true)]
    async fn a_request_that_times_out_unwritten_ends_the_connection() {
        let (connection, block, blocked, _at, _lost) = blocking_connection(None, 0).await;
        block_writer(&connection, &block, &blocked).await;
        let start = tokio::time::Instant::now();
        let call = spawn_call(&connection, Op::ListChats);
        tokio::time::sleep_until(start + Duration::from_secs(1)).await; // clock is the event: the request is queued behind the write
        tokio::time::sleep_until(start + TIMEOUT - Duration::from_millis(1)).await; // clock is the event: just before the request's timeout
        assert!(connection.alive(), "the connection ended early");
        tokio::time::sleep_until(start + TIMEOUT + Duration::from_millis(1)).await; // clock is the event: the request's timeout
        let error = tokio::time::timeout(Duration::from_secs(1), call)
            .await
            .expect("the caller was not woken")
            .expect("the call task panicked")
            .expect_err("the call was answered");
        assert!(error.to_string().contains("timed out"), "{error}");
        assert!(
            !connection.alive(),
            "an unwritten request timed out and left the connection up"
        );
        let error = connection
            .call("test", Op::ListChats)
            .await
            .expect_err("a dead connection took a request");
        assert!(error.to_string().contains("closed"), "{error}");
    }
}
