//! One connection to the agent, over any of its transports: the hello, a
//! reader and a writer task, and requests matched to their answers by
//! `id` (docs/design/agent-frontend-protocol.md §4.1).
//!
//! The Unix socket, TCP and TLS carry frames, a length and a body; a
//! WebSocket carries one body to a binary message (decision
//! mimid-1wgh.334 item 6).
//!
//! The reader routes every frame as it comes: `Changed` and
//! `CredentialRevoked` to the channels [`Pushed`] holds, everything with
//! an `id` to the request that sent it. At most
//! [`flow::MAX_OUTSTANDING`] requests are outstanding at once: one more
//! waits for a place rather than being refused by the agent. When the
//! connection ends, every request still waiting is answered
//! [`RemoteError::Lost`], and any request after it [`RemoteError::AgentDown`].
//!
//! `Changed` frames wait for the client's change hook in a queue of at
//! most [`MAX_LOGGED_CHANGES`] (the feed's own log size). A queue that
//! fills has more frames than the agent's log keeps: the reader reports
//! the overflow and stops, and the client takes the reload path rather
//! than growing without bound or losing the frame silently (bead
//! mimid-hehk.298).

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use mimid_agent_store::api::RemoteError;
use mimid_agent_store::feed::MAX_LOGGED_CHANGES;
use mimid_frontend::{
    AgentHello, AgentMessage, Changed, ErrorMessage, FrontEndHello, FrontEndMessage, MAX_FRAME_LEN,
    Op, Payload, RecordEntry, Request, Secret, flow, frame,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::http::header::ORIGIN;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

use crate::{ConnectError, IDLE_PING_AFTER, IDLE_PONG_TIMEOUT, REQUEST_TIMEOUT, Transport};

/// A byte stream to the agent, whatever carries it.
trait Io: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}

/// A boxed byte stream.
type Stream = Box<dyn Io>;

/// Where frames come from.
enum Input {
    /// A byte stream, framed.
    Stream(ReadHalf<Stream>),
    /// A WebSocket: one body to a binary message.
    WebSocket(SplitStream<WebSocketStream<Stream>>),
}

/// Where frames go.
enum Output {
    /// A byte stream: each frame with its length.
    Stream(WriteHalf<Stream>),
    /// A WebSocket: each body as one binary message.
    WebSocket(SplitSink<WebSocketStream<Stream>, Message>),
}

/// The octets of a frame's length, which a WebSocket message does not
/// carry.
const LENGTH_PREFIX: usize = 4;

/// How many frames the writer holds before a request waits for it.
/// INVENTED, NOT FROM SPEC: the outstanding requests and a few more.
const WRITE_QUEUE: usize = flow::MAX_OUTSTANDING * 2;

/// How many `Changed` frames the reader holds for the client task while
/// its change hook runs: the feed's own log size.
///
/// Past this many queued frames the agent's log may no longer reach
/// back to the mirror, so the client reloads instead of keeping frames
/// the agent would answer `TooOld` for (bead mimid-hehk.298).
pub(crate) const CHANGE_QUEUE: usize = MAX_LOGGED_CHANGES;

/// How many octets the reader asks the socket for at once.
const READ_CHUNK: usize = 64 * 1024;

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Resolves once `flag` is true, or its sender is gone. The guard
/// `wait_for` returns is dropped here, so a caller's future stays `Send`.
pub(crate) async fn until_set(flag: &mut watch::Receiver<bool>) {
    let _ = flag.wait_for(|set| *set).await;
}

/// The requests waiting for their answers, by id; `None` once the
/// connection has ended, so no request can wait on it after that.
type Pending = Mutex<Option<HashMap<u64, mpsc::UnboundedSender<AgentMessage>>>>;

/// What the agent pushes with no `id`, in the order it came.
pub(crate) struct Pushed {
    /// `Changed` frames, at most [`CHANGE_QUEUE`] of them.
    pub(crate) changes: mpsc::Receiver<Changed>,
    /// One notice if `changes` overflowed: the reader has stopped and the
    /// client must load the mirror again before it follows the feed.
    pub(crate) overflow: mpsc::Receiver<()>,
    /// The ids of `CredentialRevoked` frames.
    pub(crate) revoked: mpsc::UnboundedReceiver<i64>,
}

/// The reader's bounded hand-off of `Changed` frames to the client task.
struct ChangeSink {
    changes: mpsc::Sender<Changed>,
    overflow: mpsc::Sender<()>,
}

impl ChangeSink {
    /// Queues `changed`; `false` once the reader must stop.
    ///
    /// A full queue is not a silently dropped change: it is the agent's
    /// `TooOld` known without waiting for it. The overflow notice is sent
    /// first, then the reader stops, which ends the connection. The
    /// client task takes the reload path when it can run again, after
    /// its hook.
    fn send(&mut self, changed: Changed) -> bool {
        match self.changes.try_send(changed) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                let _ = self.overflow.try_send(());
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    }
}

/// One connection, past its hello.
pub(crate) struct Link {
    frames: mpsc::Sender<Vec<u8>>,
    pending: Arc<Pending>,
    next_id: Arc<AtomicU64>,
    slots: Arc<Semaphore>,
    closed: watch::Receiver<bool>,
    closer: Arc<watch::Sender<bool>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    /// Which connection of this client this is, from 1: a SCRAM exchange
    /// started on one is no exchange on the next.
    pub(crate) generation: u64,
    /// The version the hello agreed, which the connection speaks
    /// (decision mimid-1wgh.382).
    pub(crate) version: u64,
}

impl std::fmt::Debug for Link {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Link")
            .field("generation", &self.generation)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

/// A request sent and not yet wholly answered.
pub(crate) struct Call {
    pending: Arc<Pending>,
    id: u64,
    rx: mpsc::UnboundedReceiver<AgentMessage>,
    permit: Option<OwnedSemaphorePermit>,
    /// Whether the id stays registered when this is dropped: a live
    /// `Subscribe`, whose `TooOld` may come at any time.
    keep: bool,
}

impl Call {
    /// The next frame for this request; [`RemoteError::Lost`] if the
    /// connection ended first.
    pub(crate) async fn next(&mut self) -> Result<AgentMessage, RemoteError> {
        self.rx.recv().await.ok_or(RemoteError::Lost)
    }

    /// Keeps the id registered for frames to come, and gives back its
    /// place among the outstanding requests: the agent no longer counts
    /// a `Subscribe` once it has answered it.
    pub(crate) fn keep(&mut self) {
        self.keep = true;
        self.permit = None;
    }

    /// A call no connection carries, for a test of the connection task:
    /// the returned sender is what a frame for it would come on, and
    /// keeps [`Call::next`] waiting while it is held.
    #[cfg(test)]
    pub(crate) fn detached() -> (Self, mpsc::UnboundedSender<AgentMessage>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let call = Self {
            pending: Arc::new(Mutex::new(None)),
            id: 0,
            rx,
            permit: None,
            keep: true,
        };
        (call, tx)
    }
}

impl Drop for Call {
    fn drop(&mut self) {
        if !self.keep
            && let Some(pending) = lock(&self.pending).as_mut()
        {
            pending.remove(&self.id);
        }
    }
}

/// The `Error` frame `error` as a refusal.
pub(crate) fn refusal(error: &ErrorMessage) -> RemoteError {
    RemoteError::Refused {
        code: error.code.name().to_owned(),
        text: error
            .text
            .clone()
            .unwrap_or_else(|| error.code.name().to_owned()),
        capability: error.capability.clone(),
        hub: error.hub,
    }
}

/// Ends the connection: no request waits on it after this.
fn end(pending: &Pending, closer: &watch::Sender<bool>) {
    lock(pending).take();
    closer.send_replace(true);
}

/// Routes one frame body; `false` if it cannot be read, and the
/// connection is to be dropped. Anything that reads is the agent's sign
/// of life, for the keepalive ([`keepalive`]).
fn take_body(
    body: &[u8],
    pending: &Pending,
    hello: &mut Option<oneshot::Sender<AgentMessage>>,
    changes: &mut ChangeSink,
    revoked: &mpsc::UnboundedSender<i64>,
    activity: &Notify,
) -> bool {
    match AgentMessage::decode(body) {
        Ok(message) => {
            activity.notify_one();
            route(message, pending, hello, changes, revoked)
        }
        Err(error) => {
            tracing::warn!(
                name: "frontend_client_bad_frame",
                error = &error as &dyn std::error::Error,
                "the agent sent a message this client does not read; the connection is dropped"
            );
            false
        }
    }
}

fn bad_frame(error: &(dyn std::error::Error + 'static)) {
    tracing::warn!(
        name: "frontend_client_bad_frame",
        error,
        "the agent sent a frame that cannot be read; the connection is dropped"
    );
}

async fn read_frames(
    input: Input,
    pending: Arc<Pending>,
    closer: Arc<watch::Sender<bool>>,
    mut hello: Option<oneshot::Sender<AgentMessage>>,
    mut changes: ChangeSink,
    revoked: mpsc::UnboundedSender<i64>,
    activity: Arc<Notify>,
) {
    match input {
        Input::Stream(mut read) => {
            let mut reader = frame::Reader::new();
            let mut buffer = vec![0u8; READ_CHUNK];
            'read: loop {
                loop {
                    let body = match reader.next_frame() {
                        Ok(Some(body)) => body,
                        Ok(None) => break,
                        Err(error) => {
                            bad_frame(&error);
                            break 'read;
                        }
                    };
                    if !take_body(
                        &body,
                        &pending,
                        &mut hello,
                        &mut changes,
                        &revoked,
                        &activity,
                    ) {
                        break 'read;
                    }
                }
                let want = reader.wanted().min(READ_CHUNK);
                match read.read(&mut buffer[..want]).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => reader.push(&buffer[..n]),
                }
            }
        }
        Input::WebSocket(mut socket) => loop {
            match socket.next().await {
                None | Some(Ok(Message::Close(_))) => break,
                Some(Err(error)) => {
                    bad_frame(&error);
                    break;
                }
                // Answered by the library; a frame from the agent all
                // the same, so it is a sign of life.
                Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => {
                    activity.notify_one();
                }
                Some(Ok(Message::Text(_))) => {
                    tracing::warn!(
                        name: "frontend_client_bad_frame",
                        "the agent sent a text message; the connection is dropped"
                    );
                    break;
                }
                Some(Ok(Message::Binary(body))) => {
                    if body.is_empty() || body.len() > MAX_FRAME_LEN {
                        tracing::warn!(
                            name: "frontend_client_bad_frame",
                            len = body.len(),
                            "the agent sent a message that is no frame; the connection is dropped"
                        );
                        break;
                    }
                    if !take_body(
                        &body,
                        &pending,
                        &mut hello,
                        &mut changes,
                        &revoked,
                        &activity,
                    ) {
                        break;
                    }
                }
            }
        },
    }
    end(&pending, &closer);
}

/// Runs one request exchange, bounded by [`REQUEST_TIMEOUT`]. A request
/// still unanswered then is [`RemoteError::Lost`]: the connection may
/// still be alive, and the agent may still do it.
async fn within<T>(future: impl Future<Output = Result<T, RemoteError>>) -> Result<T, RemoteError> {
    match tokio::time::timeout(REQUEST_TIMEOUT, future).await {
        Ok(result) => result,
        Err(_) => {
            tracing::warn!(
                name: "frontend_client_request_timeout",
                timeout_secs = REQUEST_TIMEOUT.as_secs(),
                "the agent did not answer a request within the timeout; the request is lost"
            );
            Err(RemoteError::Lost)
        }
    }
}

/// The client's half of the front-end connection's liveness (bead
/// mimid-hehk.189): after [`IDLE_PING_AFTER`] with no frame from the
/// agent it sends a `Ping`, and after [`IDLE_PONG_TIMEOUT`] more with
/// still nothing it ends the connection. Any frame at all answers the
/// probe, as on the live stream (mimid-live `keepalive`), so an agent
/// that pushes a change while a `Ping` is out is alive.
///
/// A probe takes a place among the outstanding requests, as the agent
/// counts one, and is skipped while they are all taken: the requests
/// themselves have [`REQUEST_TIMEOUT`] then. Its id comes from the
/// connection's one counter, so a `Ping`'s answer cannot be mistaken for
/// a request's.
async fn keepalive(
    frames: mpsc::Sender<Vec<u8>>,
    slots: Arc<Semaphore>,
    next_id: Arc<AtomicU64>,
    pending: Arc<Pending>,
    closer: Arc<watch::Sender<bool>>,
    activity: Arc<Notify>,
) {
    let mut closed = closer.subscribe();
    loop {
        tokio::select! {
            () = until_set(&mut closed) => return,
            () = activity.notified() => continue,
            () = tokio::time::sleep(IDLE_PING_AFTER) => {}
        }
        let Ok(_place) = Arc::clone(&slots).try_acquire_owned() else {
            // Every place is a request in flight: those are bounded by
            // REQUEST_TIMEOUT, and there is no room for a probe.
            continue;
        };
        let id = next_id.fetch_add(1, Ordering::Relaxed);
        let Ok(frame) = (FrontEndMessage::Request(Request {
            id,
            op: Op::Ping,
            extra: Vec::new(),
        }))
        .to_frame() else {
            return;
        };
        if frames.send(frame).await.is_err() {
            return;
        }
        let alive = tokio::select! {
            () = until_set(&mut closed) => return,
            () = activity.notified() => true,
            () = tokio::time::sleep(IDLE_PONG_TIMEOUT) => false,
        };
        if !alive {
            tracing::warn!(
                name: "frontend_client_idle_timeout",
                idle_secs = IDLE_PING_AFTER.as_secs(),
                timeout_secs = IDLE_PONG_TIMEOUT.as_secs(),
                "the agent answered no Ping and sent no frame; the connection is dropped"
            );
            end(&pending, &closer);
            return;
        }
    }
}

fn route(
    message: AgentMessage,
    pending: &Pending,
    hello: &mut Option<oneshot::Sender<AgentMessage>>,
    changes: &mut ChangeSink,
    revoked: &mpsc::UnboundedSender<i64>,
) -> bool {
    let id = match &message {
        AgentMessage::Hello(_) | AgentMessage::Error(ErrorMessage { id: None, .. }) => {
            match hello.take() {
                Some(tx) => {
                    let _ = tx.send(message);
                }
                None => tracing::debug!(?message, "a frame without an id after the hello"),
            }
            return true;
        }
        AgentMessage::Changed(_) => {
            if let AgentMessage::Changed(changed) = message {
                return changes.send(changed);
            }
            return true;
        }
        AgentMessage::CredentialRevoked(r) => {
            let _ = revoked.send(r.credential);
            return true;
        }
        AgentMessage::Records(r) => r.id,
        AgentMessage::Loaded(l) => l.id,
        AgentMessage::TooOld(t) => t.id,
        AgentMessage::Answer(a) => a.id,
        AgentMessage::Error(ErrorMessage { id: Some(id), .. }) => *id,
        _ => {
            tracing::debug!("a message of a kind this client does not take");
            return true;
        }
    };
    let tx = lock(pending).as_ref().and_then(|p| p.get(&id).cloned());
    match tx {
        Some(tx) => {
            let _ = tx.send(message);
        }
        None => tracing::debug!(id, "an answer to no request outstanding"),
    }
    true
}

impl Output {
    /// Writes `frame`, a length and a body; `false` once the agent is
    /// gone.
    async fn write(&mut self, frame: &[u8]) -> bool {
        match self {
            Self::Stream(write) => write.write_all(frame).await.is_ok(),
            Self::WebSocket(sink) => {
                let body = frame.get(LENGTH_PREFIX..).unwrap_or_default().to_vec();
                sink.send(Message::Binary(body.into())).await.is_ok()
            }
        }
    }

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

async fn write_frames(
    mut output: Output,
    mut frames: mpsc::Receiver<Vec<u8>>,
    pending: Arc<Pending>,
    closer: Arc<watch::Sender<bool>>,
) {
    let mut closed = closer.subscribe();
    loop {
        tokio::select! {
            frame = frames.recv() => {
                let Some(frame) = frame else { break };
                if !output.write(&frame).await {
                    break;
                }
            }
            () = until_set(&mut closed) => break,
        }
    }
    output.close().await;
    end(&pending, &closer);
}

/// A TCP connection to `address`, with Nagle's algorithm off
/// (`TCP_NODELAY`; bead mimid-6z9i): requests are small frames, often
/// written back to back, and with it on each after the first waits for
/// the agent's delayed ACK, about 40 ms on Linux. A socket on which it
/// cannot be set is used anyway, as it was before.
async fn tcp(address: impl tokio::net::ToSocketAddrs) -> std::io::Result<TcpStream> {
    let stream = TcpStream::connect(address).await?;
    // Only slower without it, never wrong.
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// A TLS connection to `address` whose certificate `config` must accept
/// for `server_name`.
async fn tls(
    address: &str,
    server_name: &tokio_rustls::rustls::pki_types::ServerName<'static>,
    config: &Arc<tokio_rustls::rustls::ClientConfig>,
) -> std::io::Result<Stream> {
    let tcp = tcp(address).await?;
    let connector = tokio_rustls::TlsConnector::from(Arc::clone(config));
    let stream = connector.connect(server_name.clone(), tcp).await?;
    Ok(Box::new(stream))
}

/// Opens `transport`: the frames' input and output.
async fn connect(transport: &Transport) -> Result<(Input, Output), ConnectError> {
    let io = |source| ConnectError::Connect {
        endpoint: transport.to_string(),
        source,
    };
    let stream: Stream = match transport {
        Transport::Unix(path) => {
            let stream =
                UnixStream::connect(path)
                    .await
                    .map_err(|source| ConnectError::Socket {
                        path: path.clone(),
                        source,
                    })?;
            Box::new(stream)
        }
        Transport::Tcp(addr) => Box::new(tcp(addr).await.map_err(io)?),
        Transport::Tls {
            address,
            server_name,
            config,
        } => tls(address, server_name, config).await.map_err(io)?,
        Transport::WebSocket {
            url,
            tls: config,
            origin,
        } => {
            return websocket(transport, url, config, origin).await;
        }
    };
    let (read, write) = tokio::io::split(stream);
    Ok((Input::Stream(read), Output::Stream(write)))
}

/// Opens the WebSocket at `url`, which must be `wss:`, over TLS with
/// `config`, sending `origin` as its `Origin` (decision mimid-1wgh.334
/// items 5 and 7: the agent serves it over TLS only, and refuses an
/// upgrade without an allowed Origin).
async fn websocket(
    transport: &Transport,
    url: &str,
    config: &Arc<tokio_rustls::rustls::ClientConfig>,
    origin: &str,
) -> Result<(Input, Output), ConnectError> {
    let failed = |status: Option<u16>, text: String| ConnectError::WebSocket {
        endpoint: transport.to_string(),
        status,
        text,
    };
    let mut request = url
        .into_client_request()
        .map_err(|e| failed(None, e.to_string()))?;
    let origin = HeaderValue::from_str(origin)
        .map_err(|_| failed(None, "the Origin is not a header value".to_owned()))?;
    request.headers_mut().insert(ORIGIN, origin);
    let uri = request.uri();
    if uri.scheme_str() != Some("wss") {
        return Err(failed(None, "the URL is not wss:".to_owned()));
    }
    let host = uri
        .host()
        .ok_or_else(|| failed(None, "the URL has no host".to_owned()))?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
        .to_owned();
    let port = uri.port_u16().unwrap_or(443);
    let address = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let io = |source| ConnectError::Connect {
        endpoint: transport.to_string(),
        source,
    };
    let server_name = tokio_rustls::rustls::pki_types::ServerName::try_from(host.clone())
        .map_err(|e| failed(None, e.to_string()))?;
    let stream: Stream = tls(&address, &server_name, config).await.map_err(io)?;
    let limits = WebSocketConfig::default()
        .max_message_size(Some(MAX_FRAME_LEN))
        .max_frame_size(Some(MAX_FRAME_LEN));
    let (socket, _) = tokio_tungstenite::client_async_with_config(request, stream, Some(limits))
        .await
        .map_err(|error| match error {
            tokio_tungstenite::tungstenite::Error::Http(response) => failed(
                Some(response.status().as_u16()),
                "the agent refused the upgrade".to_owned(),
            ),
            other => failed(None, other.to_string()),
        })?;
    let (sink, stream) = socket.split();
    Ok((Input::WebSocket(stream), Output::WebSocket(sink)))
}

impl Link {
    /// Connects over `transport` and says `FrontEndHello` of `version`.
    ///
    /// # Errors
    ///
    /// [`ConnectError`]: the transport, the agent's refusal of the hello,
    /// or an answer that is no hello or a hello of another version.
    pub(crate) async fn open(
        transport: &Transport,
        front_end: &str,
        instance: &str,
        credential: &Secret,
        (generation, version): (u64, u64),
    ) -> Result<(Self, AgentHello, Pushed), ConnectError> {
        let (read, write) = connect(transport).await?;
        let pending: Arc<Pending> = Arc::new(Mutex::new(Some(HashMap::new())));
        let (closer, closed) = watch::channel(false);
        let closer = Arc::new(closer);
        let (hello_tx, hello_rx) = oneshot::channel();
        let (changes_tx, changes) = mpsc::channel(CHANGE_QUEUE);
        let (overflow_tx, overflow) = mpsc::channel(1);
        let (revoked_tx, revoked) = mpsc::unbounded_channel();
        let (frames, frames_rx) = mpsc::channel(WRITE_QUEUE);
        let activity = Arc::new(Notify::new());
        let reader = tokio::spawn(read_frames(
            read,
            Arc::clone(&pending),
            Arc::clone(&closer),
            Some(hello_tx),
            ChangeSink {
                changes: changes_tx,
                overflow: overflow_tx,
            },
            revoked_tx,
            Arc::clone(&activity),
        ));
        let writer = tokio::spawn(write_frames(
            write,
            frames_rx,
            Arc::clone(&pending),
            Arc::clone(&closer),
        ));
        let link = Self {
            frames,
            pending,
            next_id: Arc::new(AtomicU64::new(1)),
            slots: Arc::new(Semaphore::new(flow::MAX_OUTSTANDING)),
            closed,
            closer,
            tasks: Mutex::new(vec![reader, writer]),
            generation,
            version,
        };
        let hello = FrontEndMessage::Hello(FrontEndHello {
            v: version,
            front_end: front_end.to_owned(),
            instance: instance.to_owned(),
            credential: credential.clone(),
            extra: Vec::new(),
        });
        let frame = hello
            .to_frame()
            .map_err(|e| ConnectError::Protocol(e.to_string()))?;
        if link.frames.send(frame).await.is_err() {
            return Err(ConnectError::Protocol(
                "the connection closed before the hello".to_owned(),
            ));
        }
        let answer = hello_rx.await.map_err(|_| {
            ConnectError::Protocol("the agent closed the connection unanswered".to_owned())
        })?;
        match answer {
            AgentMessage::Hello(hello) if hello.v == version => {
                let prober = tokio::spawn(keepalive(
                    link.frames.clone(),
                    Arc::clone(&link.slots),
                    Arc::clone(&link.next_id),
                    Arc::clone(&link.pending),
                    Arc::clone(&link.closer),
                    activity,
                ));
                lock(&link.tasks).push(prober);
                Ok((
                    link,
                    hello,
                    Pushed {
                        changes,
                        overflow,
                        revoked,
                    },
                ))
            }
            AgentMessage::Hello(hello) => Err(ConnectError::Protocol(format!(
                "the agent answered a hello of version {version} with version {}",
                hello.v
            ))),
            AgentMessage::Error(error) => Err(ConnectError::Refused {
                code: error.code.name().to_owned(),
                text: error.text,
            }),
            other => Err(ConnectError::Protocol(format!(
                "the agent answered the hello with {other:?}"
            ))),
        }
    }

    /// Whether the connection has ended.
    pub(crate) fn is_closed(&self) -> bool {
        *self.closed.borrow()
    }

    /// Resolves once the connection has ended.
    pub(crate) async fn wait_closed(&self) {
        let mut closed = self.closed.clone();
        until_set(&mut closed).await;
    }

    /// Ends the connection now.
    pub(crate) fn close(&self) {
        end(&self.pending, &self.closer);
        for task in lock(&self.tasks).drain(..) {
            task.abort();
        }
    }

    /// Sends `op` as a request and returns it, to read its frames.
    ///
    /// # Errors
    ///
    /// [`RemoteError::AgentDown`] if the connection has ended, so nothing
    /// was sent; [`RemoteError::Refused`] with `tooLarge` for a request
    /// that does not fit in a frame.
    pub(crate) async fn start(&self, op: Op) -> Result<Call, RemoteError> {
        let permit = tokio::select! {
            permit = Arc::clone(&self.slots).acquire_owned() => {
                permit.map_err(|_| RemoteError::AgentDown)?
            }
            () = self.wait_closed() => return Err(RemoteError::AgentDown),
        };
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let frame = FrontEndMessage::Request(Request {
            id,
            op,
            extra: Vec::new(),
        })
        .to_frame()
        .map_err(|e| RemoteError::Refused {
            code: "tooLarge".to_owned(),
            text: e.to_string(),
            capability: None,
            hub: false,
        })?;
        let (tx, rx) = mpsc::unbounded_channel();
        {
            let mut pending = lock(&self.pending);
            let Some(pending) = pending.as_mut() else {
                return Err(RemoteError::AgentDown);
            };
            pending.insert(id, tx);
        }
        let call = Call {
            pending: Arc::clone(&self.pending),
            id,
            rx,
            permit: Some(permit),
            keep: false,
        };
        if self.frames.send(frame).await.is_err() {
            return Err(RemoteError::AgentDown);
        }
        Ok(call)
    }

    /// `op`'s answer: its result, or the agent's refusal.
    ///
    /// # Errors
    ///
    /// Those of [`Link::start`], [`RemoteError::Lost`], the agent's
    /// refusal, and [`RemoteError::BadAnswer`] for a frame that answers
    /// no request of this kind.
    pub(crate) async fn request(&self, op: Op) -> Result<Option<Payload>, RemoteError> {
        within(async move {
            let mut call = self.start(op).await?;
            match call.next().await? {
                AgentMessage::Answer(answer) => Ok(answer.result),
                AgentMessage::Error(error) => Err(refusal(&error)),
                other => Err(RemoteError::BadAnswer(format!(
                    "{other:?} answers no request of this kind"
                ))),
            }
        })
        .await
    }

    /// `Load`: the records, and the sequence number they were read at.
    ///
    /// # Errors
    ///
    /// As [`Link::request`].
    pub(crate) async fn load(&self) -> Result<(Vec<RecordEntry>, u64), RemoteError> {
        within(async {
            let mut call = self.start(Op::Load).await?;
            let mut records = Vec::new();
            loop {
                match call.next().await? {
                    AgentMessage::Records(r) => records.extend(r.records),
                    AgentMessage::Loaded(l) => return Ok((records, l.seq)),
                    AgentMessage::Error(error) => return Err(refusal(&error)),
                    other => {
                        return Err(RemoteError::BadAnswer(format!(
                            "{other:?} in answer to Load"
                        )));
                    }
                }
            }
        })
        .await
    }

    /// `Subscribe` from `from`: the live subscription, whose next frame is
    /// a `TooOld` if the agent ever sends one, or `None` if the feed
    /// cannot serve `from`.
    ///
    /// # Errors
    ///
    /// As [`Link::request`].
    pub(crate) async fn subscribe(&self, from: u64) -> Result<Option<Call>, RemoteError> {
        within(async move {
            let mut call = self.start(Op::Subscribe { from }).await?;
            match call.next().await? {
                AgentMessage::Answer(_) => {
                    call.keep();
                    Ok(Some(call))
                }
                AgentMessage::TooOld(_) => Ok(None),
                AgentMessage::Error(error) => Err(refusal(&error)),
                other => Err(RemoteError::BadAnswer(format!(
                    "{other:?} in answer to Subscribe"
                ))),
            }
        })
        .await
    }

    /// A link with no reader or writer, for a test of what the
    /// connection task does with the frames the reader pushed.
    #[cfg(test)]
    pub(crate) fn detached() -> Self {
        let (frames, _) = mpsc::channel(1);
        let (closer, closed) = watch::channel(false);
        Self {
            frames,
            pending: Arc::new(Mutex::new(Some(HashMap::new()))),
            next_id: Arc::new(AtomicU64::new(1)),
            slots: Arc::new(Semaphore::new(1)),
            closed,
            closer: Arc::new(closer),
            tasks: Mutex::new(Vec::new()),
            generation: 1,
            version: mimid_frontend::VERSION,
        }
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ws(url: &str, origin: &str) -> Transport {
        let config = tokio_rustls::rustls::ClientConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(tokio_rustls::rustls::RootCertStore::empty())
        .with_no_client_auth();
        Transport::WebSocket {
            url: url.to_owned(),
            tls: Arc::new(config),
            origin: origin.to_owned(),
        }
    }

    /// A TCP connection, plain or under TLS or a WebSocket, has Nagle's
    /// algorithm off.
    #[tokio::test]
    async fn tcp_connections_have_nagle_off() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = tcp(listener.local_addr().unwrap()).await.unwrap();
        assert!(stream.nodelay().unwrap(), "TCP_NODELAY is not set");
    }

    /// A URL that is no WebSocket's, a `ws:` one (the agent serves the
    /// WebSocket over TLS only), and an Origin that is no header value
    /// are refused before anything is connected to.
    #[tokio::test]
    async fn a_websocket_url_is_checked_before_connecting() {
        for (url, origin) in [
            ("http://127.0.0.1:1/mimid/frontend", "https://a.example"),
            ("ws://127.0.0.1:1/mimid/frontend", "https://a.example"),
            ("not a url", "https://a.example"),
            ("wss://localhost:1/mimid/frontend", "https://a.example\n"),
        ] {
            match connect(&ws(url, origin)).await {
                Err(ConnectError::WebSocket { status: None, .. }) => {}
                Err(other) => panic!("{url}: {other}"),
                Ok(_) => panic!("{url}: connected"),
            }
        }
    }

    #[test]
    fn a_transport_is_written_as_where_it_goes() {
        assert_eq!(
            Transport::Tcp("127.0.0.1:8486".parse().unwrap()).to_string(),
            "tcp://127.0.0.1:8486"
        );
        assert_eq!(
            ws("wss://127.0.0.1:8448/mimid/frontend", "https://a.example").to_string(),
            "wss://127.0.0.1:8448/mimid/frontend"
        );
        assert_eq!(
            Transport::Unix("/run/fe.sock".into()).to_string(),
            "/run/fe.sock"
        );
    }

    /// The connection's failure is its source, said once: in the chain,
    /// not also in the message (bead mimid-hehk.160).
    #[test]
    fn a_connect_error_says_its_cause_once() {
        for error in [
            ConnectError::Socket {
                path: "/run/agent/frontend.sock".into(),
                source: std::io::Error::other("no agent here"),
            },
            ConnectError::Connect {
                endpoint: "tcp 127.0.0.1:1".to_owned(),
                source: std::io::Error::other("no agent here"),
            },
        ] {
            assert!(!error.to_string().contains("no agent here"), "{error}");
            let cause = std::error::Error::source(&error).map(ToString::to_string);
            assert_eq!(cause.as_deref(), Some("no agent here"), "{error}");
        }
    }

    fn changed(seq: u64) -> Changed {
        Changed {
            seq,
            change: mimid_frontend::Change::InvitePending(7),
            record: None,
            stub: None,
            extra: Vec::new(),
        }
    }

    /// The reader's hand-off holds the feed's log size and no more. One
    /// frame past it is an overflow, reported once, and stops the reader
    /// rather than growing the queue or losing the frame silently.
    #[test]
    fn the_change_queue_is_bounded_and_overflows_once() {
        assert_eq!(CHANGE_QUEUE, MAX_LOGGED_CHANGES);
        let (changes, queued) = mpsc::channel(CHANGE_QUEUE);
        let (overflow, mut overflowed) = mpsc::channel(1);
        let mut sink = ChangeSink { changes, overflow };
        for seq in 0..CHANGE_QUEUE as u64 {
            assert!(sink.send(changed(seq)), "frame {seq} fits");
        }
        assert_eq!(queued.len(), CHANGE_QUEUE);
        assert!(overflowed.try_recv().is_err(), "nothing overflowed");

        assert!(!sink.send(changed(CHANGE_QUEUE as u64)), "the reader stops");
        assert_eq!(queued.len(), CHANGE_QUEUE, "the queue stays bounded");
        assert_eq!(overflowed.try_recv(), Ok(()), "the overflow is reported");
        assert!(overflowed.try_recv().is_err(), "reported once");
    }
}
