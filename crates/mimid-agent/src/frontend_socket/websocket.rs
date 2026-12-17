//! The front-end protocol over a WebSocket at [`WEBSOCKET_PATH`] (beads
//! mimid-wmdj.1.10, mimid-wmdj.1.15; decision mimid-1wgh.334 items 5 to 7
//! as Mark decided and revised them; decision mimid-1wgh.340), over TLS
//! only. One route, one set of checks and one handler, mounted on two
//! listeners:
//!
//! - its own ([`FrontendWebSocket`]), `[frontend] websocket`: TLS on any
//!   address with the `[tls]` certificate, whose handshakes run as the
//!   HTTPS listener's do ([`crate::https::TlsListener`]: in their own
//!   tasks, at most [`crate::https::MAX_HANDSHAKES`] at once, each within
//!   [`crate::https::HANDSHAKE_WITHIN`]). It serves `GET
//!   /mimid/frontend` and nothing else: every other path, and every
//!   other method on that one, is `404` with an RFC 7807 body, before any
//!   check. It needs no `[jmap]` at all;
//! - `[jmap] listen_tls`, when that is on too, where the `http` module
//!   merges [`websocket_router`] outside its own guard.
//!
//! The plain loopback HTTP listener never serves it.
//!
//! Before the upgrade, in this order:
//!
//! 1. **Host.** The request's authority must be a name of the listener
//!    it came to: a loopback name or a `[tls] names` entry at its port,
//!    or its address (`http::host_allowed`, the check every path of
//!    `[jmap] listen_tls` has; decision mimid-1wgh.340 item 2), else
//!    `421`;
//! 2. **Origin.** The upgrade must carry one `Origin` naming one in
//!    `allowed_origins`, else `403`; one with no `Origin` too (decision
//!    mimid-1wgh.334 item 5 as Mark decided it). A browser always sends
//!    one on a WebSocket and CORS does not apply to it, so a page on
//!    another origin is refused before it can try a credential; a program
//!    front end sends the one it is configured with.
//!
//! No HTTP credential is read on this path. After the upgrade the
//! connection goes to `connection::admit`, where the hello's credential is
//! checked and a failure is slowed against the peer's address, as over
//! TCP and TLS; the connection limit and the instance names are the
//! [`Shared`] every transport has.
//!
//! axum's `WebSocketUpgrade` fixes a connection's frame and message limits
//! before it knows whether the peer will authenticate. Instead the upgrade
//! is done here, as on the server's live stream (bead mimid-hehk.300), and
//! the connection's bytes pass through a [`HelloGuard`] that reads the
//! client's frame headers until its first message ends: a header that
//! would take that message past [`flow::MAX_HELLO_LEN`], the hello cap
//! of bead mimid-hehk.277, is refused as it arrives, before its payload
//! is read or buffered. Once the first message has ended the guard is
//! done, and the WebSocket layer holds the rest to
//! [`mimid_frontend::MAX_FRAME_LEN`], as before.
//!
//! # Limitations
//!
//! - Only HTTP/1.1 upgrades are served; WebSocket over HTTP/2 (RFC 8441)
//!   is not, nor is it enabled on mimid's listeners.
//! - Before the upgrade, [`crate::serve`] gives the connection the HTTP
//!   listeners' head, body and idle deadlines. After the `101` the
//!   connection is the WebSocket's, and those deadlines no longer
//!   apply: the front-end hello and keepalives decide when it ends.
//! - The TLS handshake is bounded by
//!   [`crate::https::HANDSHAKE_WITHIN`], as on the HTTPS listener.
//! - Control frames before the hello are not counted against the limit:
//!   tungstenite holds each to 125 octets and does not keep them, and the
//!   hello timeout ends the connection.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use axum::Router;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Version, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use hyper_util::rt::TokioIo;
use mimid_frontend::flow;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::rustls::ServerConfig;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};

use super::{Input, Output, Peer, Shared, SocketError, WEBSOCKET_PATH, admit};
use crate::http::{
    FORBIDDEN_BODY, MISDIRECTED_BODY, NOT_FOUND_BODY, allowed_origin, host_allowed,
    problem_response,
};
use crate::https::TlsListener;

/// What the route needs on one listener: the shared front-end state, the
/// origins allowed, and the port and names its Host check accepts.
pub(crate) struct WebSocketMount {
    shared: Arc<Shared>,
    allowed_origins: Vec<String>,
    port: u16,
    names: Vec<String>,
    stop: watch::Receiver<bool>,
}

impl WebSocketMount {
    /// The route on a listener at `port` whose Host check accepts
    /// `names` besides the loopback names, letting in upgrades from
    /// `allowed_origins`, serving connections with `shared` until `stop`.
    pub(crate) fn new(
        shared: Arc<Shared>,
        allowed_origins: Vec<String>,
        port: u16,
        names: Vec<String>,
        stop: watch::Receiver<bool>,
    ) -> Arc<Self> {
        Arc::new(Self {
            shared,
            allowed_origins,
            port,
            names,
            stop,
        })
    }
}

/// `GET /mimid/frontend` on `mount`'s listener; any other method there is
/// `404`. No fallback for other paths: the listener merging it has its
/// own, or [`FrontendWebSocket`] adds one.
pub(crate) fn websocket_router(mount: Arc<WebSocketMount>) -> Router {
    Router::new()
        .route(WEBSOCKET_PATH, get(upgrade).fallback(not_found))
        .with_state(mount)
}

/// The `404` of everything the front-end WebSocket's own listener does
/// not serve.
async fn not_found() -> Response {
    problem_response(StatusCode::NOT_FOUND, NOT_FOUND_BODY)
}

/// The `Sec-WebSocket-Accept` value for an acceptable upgrade request,
/// or `None`, to be answered [`refusal`] (RFC 6455 §4.2.1, §4.2.2).
fn accept<B>(request: &Request<B>) -> Option<HeaderValue> {
    let headers = request.headers();
    let ok = request.version() == Version::HTTP_11
        && has_token(headers, &header::CONNECTION, "upgrade")
        && has_token(headers, &header::UPGRADE, "websocket")
        && headers
            .get(header::SEC_WEBSOCKET_VERSION)
            .is_some_and(|v| v == "13");
    let key = headers
        .get(header::SEC_WEBSOCKET_KEY)
        .filter(|key| {
            base64::engine::general_purpose::STANDARD
                .decode(key.as_bytes())
                .is_ok_and(|nonce| nonce.len() == 16)
        })
        .filter(|_| ok);
    HeaderValue::try_from(derive_accept_key(key?.as_bytes())).ok()
}

/// The answer to an upgrade request [`accept`] refused: `400`, naming the
/// version this server speaks (RFC 6455 §4.4).
fn refusal() -> Response {
    (
        StatusCode::BAD_REQUEST,
        [(header::SEC_WEBSOCKET_VERSION, "13")],
    )
        .into_response()
}

/// The `101 Switching Protocols` answer carrying `accept`.
fn switching(accept: HeaderValue) -> Response {
    (
        StatusCode::SWITCHING_PROTOCOLS,
        [
            (header::CONNECTION, HeaderValue::from_static("upgrade")),
            (header::UPGRADE, HeaderValue::from_static("websocket")),
            (header::SEC_WEBSOCKET_ACCEPT, accept),
        ],
    )
        .into_response()
}

/// Whether some `name` header lists `token`, compared without case.
fn has_token(headers: &HeaderMap, name: &header::HeaderName, token: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|item| item.trim().eq_ignore_ascii_case(token))
}

/// The connection's bytes, with the client's frame headers read until its
/// first message ends, and the read that brings a header taking that
/// message past [`flow::MAX_HELLO_LEN`] failed. Writes pass through.
struct HelloGuard<S> {
    io: S,
    scan: Scan,
}

impl<S> HelloGuard<S> {
    fn new(io: S) -> Self {
        Self {
            io,
            scan: Scan::default(),
        }
    }
}

/// Where the client's frames stand before its first message ends.
#[derive(Debug, Default)]
struct Scan {
    at: At,
    /// The payload octets of the first message announced so far.
    message: u64,
}

#[derive(Debug)]
enum At {
    /// In a frame header (RFC 6455 §5.2), at most 14 octets.
    Header { bytes: [u8; 14], have: usize },
    /// In a payload, with this many octets left; `last` if it ends the
    /// first message.
    Payload { left: u64, last: bool },
    /// The first message has ended: the rest passes unread.
    Done,
    /// A header took the first message past the limit.
    Refused,
}

impl Default for At {
    fn default() -> Self {
        Self::Header {
            bytes: [0; 14],
            have: 0,
        }
    }
}

impl Scan {
    /// Reads `bytes`, the next ones the client sent.
    fn feed(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while let Some((&first, rest)) = bytes.split_first() {
            match &mut self.at {
                At::Done => return Ok(()),
                At::Refused => return Err(refused()),
                At::Payload { left, last } => {
                    let n = usize::try_from(*left).map_or(bytes.len(), |l| l.min(bytes.len()));
                    *left -= n as u64;
                    bytes = &bytes[n..];
                    if *left == 0 {
                        self.at = if *last { At::Done } else { At::default() };
                    }
                }
                At::Header {
                    bytes: header,
                    have,
                } => {
                    header[*have] = first;
                    *have += 1;
                    bytes = rest;
                    let Some((len, last)) = frame(&header[..*have]) else {
                        continue;
                    };
                    let data = header[0] & 0x08 == 0;
                    if data {
                        self.message = self.message.saturating_add(len);
                        if self.message > flow::MAX_HELLO_LEN as u64 {
                            self.at = At::Refused;
                            return Err(refused());
                        }
                    }
                    let last = data && last;
                    self.at = match (len, last) {
                        (0, true) => At::Done,
                        (0, false) => At::default(),
                        (left, last) => At::Payload { left, last },
                    };
                }
            }
        }
        Ok(())
    }
}

/// A whole frame header's payload length and FIN bit, or `None` while
/// `header` is not yet whole.
fn frame(header: &[u8]) -> Option<(u64, bool)> {
    let [first, second, rest @ ..] = header else {
        return None;
    };
    let extended = match second & 0x7f {
        126 => 2,
        127 => 8,
        _ => 0,
    };
    let mask = if second & 0x80 == 0 { 0 } else { 4 };
    if rest.len() < extended + mask {
        return None;
    }
    let len = match extended {
        0 => u64::from(second & 0x7f),
        _ => rest[..extended]
            .iter()
            .fold(0, |len, &b| len << 8 | u64::from(b)),
    };
    Some((len, first & 0x80 != 0))
}

/// The error a hello header past [`flow::MAX_HELLO_LEN`] leaves in the
/// WebSocket's read, recognized by [`input_error`].
#[derive(Debug)]
struct HelloRefused;

impl fmt::Display for HelloRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the first message is past the hello limit")
    }
}

impl std::error::Error for HelloRefused {}

fn refused() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, HelloRefused)
}

/// What the connection reads for `error`. The guard's refusal becomes a
/// body one octet past [`flow::MAX_HELLO_LEN`]: the connection's existing
/// hello size check answers that `tooLarge` before it decodes anything, so
/// the refused frame's own payload, which was never read, stays unseen.
/// Any other WebSocket error is the connection's to report.
fn input_error(error: tungstenite::Error) -> Result<tungstenite::Message, axum::Error> {
    let hello = match &error {
        tungstenite::Error::Io(io) => io
            .get_ref()
            .is_some_and(|source| source.is::<HelloRefused>()),
        _ => false,
    };
    if hello {
        return Ok(tungstenite::Message::Binary(
            vec![0; flow::MAX_HELLO_LEN + 1].into(),
        ));
    }
    Err(axum::Error::new(error))
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for HelloGuard<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if matches!(this.scan.at, At::Refused) {
            return Poll::Ready(Err(refused()));
        }
        let before = buf.filled().len();
        ready!(Pin::new(&mut this.io).poll_read(cx, buf))?;
        Poll::Ready(this.scan.feed(&buf.filled()[before..]))
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for HelloGuard<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// The upgrade: the Host and Origin checks of the module documentation,
/// then the connection to `connection::admit`, its reads through
/// [`HelloGuard`] until the hello ends.
async fn upgrade(
    State(mount): State<Arc<WebSocketMount>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    mut request: Request,
) -> Response {
    if !host_allowed(request.headers(), request.uri(), mount.port, &mount.names) {
        tracing::debug!("front-end WebSocket refused: Host is not a name for the port");
        return problem_response(StatusCode::MISDIRECTED_REQUEST, MISDIRECTED_BODY);
    }
    if allowed_origin(request.headers(), &mount.allowed_origins).is_none() {
        tracing::debug!("front-end WebSocket refused: Origin is not allowed");
        let mut response = problem_response(StatusCode::FORBIDDEN, FORBIDDEN_BODY);
        if !mount.allowed_origins.is_empty() {
            response
                .headers_mut()
                .append(header::VARY, HeaderValue::from_static("Origin"));
        }
        return response;
    }
    let Some(accept) = accept(&request) else {
        return refusal();
    };
    let on_upgrade = hyper::upgrade::on(&mut request);
    let shared = Arc::clone(&mount.shared);
    let stop = mount.stop.clone();
    tokio::spawn(async move {
        let upgraded = match on_upgrade.await {
            Ok(upgraded) => upgraded,
            Err(error) => {
                tracing::debug!(
                    error = &error as &dyn std::error::Error,
                    "front-end WebSocket: the upgrade failed"
                );
                return;
            }
        };
        let mut config = WebSocketConfig::default();
        config.max_message_size = Some(mimid_frontend::MAX_FRAME_LEN);
        config.max_frame_size = Some(mimid_frontend::MAX_FRAME_LEN);
        let socket = WebSocketStream::from_raw_socket(
            HelloGuard::new(TokioIo::new(upgraded)),
            Role::Server,
            Some(config),
        )
        .await;
        let (sink, stream) = socket.split();
        let sink = sink.sink_map_err(axum::Error::new);
        let stream = stream.map(|item| match item {
            Ok(message) => Ok(message),
            Err(error) => input_error(error),
        });
        admit(
            Input::WebSocket(Box::new(stream)),
            Output::WebSocket(Box::new(sink)),
            Peer::WebSocket(peer),
            shared,
            stop,
        )
        .await;
    });
    switching(accept)
}

/// The front-end WebSocket's own TLS listener, bound, until
/// [`FrontendWebSocket::serve`] runs it.
pub(crate) struct FrontendWebSocket {
    listener: TcpListener,
    local_addr: SocketAddr,
    config: Arc<ServerConfig>,
    mount: Arc<WebSocketMount>,
}

impl std::fmt::Debug for FrontendWebSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrontendWebSocket")
            .field("local_addr", &self.local_addr)
            .finish_non_exhaustive()
    }
}

impl FrontendWebSocket {
    /// Binds `addr`, to serve the WebSocket over TLS with `config`, the
    /// agent's certificate. `names` gives the names the Host check
    /// accepts at the bound port besides the loopback ones, given that
    /// port; `allowed_origins`, `shared` and `stop` are
    /// [`WebSocketMount::new`]'s.
    ///
    /// # Errors
    ///
    /// [`SocketError::Bind`].
    pub(crate) async fn bind(
        addr: SocketAddr,
        config: Arc<ServerConfig>,
        names: impl FnOnce(SocketAddr) -> Vec<String>,
        allowed_origins: Vec<String>,
        shared: Arc<Shared>,
        stop: watch::Receiver<bool>,
    ) -> Result<Self, SocketError> {
        crate::tls::warn_if_public("frontend-websocket", addr);
        let error = |source| SocketError::Bind { addr, source };
        let listener = TcpListener::bind(addr).await.map_err(error)?;
        let local_addr = listener.local_addr().map_err(error)?;
        let mount = WebSocketMount::new(
            shared,
            allowed_origins,
            local_addr.port(),
            names(local_addr),
            stop,
        );
        Ok(Self {
            listener,
            local_addr,
            config,
            mount,
        })
    }

    /// The listener's address (the port filled in if it was 0).
    pub(crate) fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Serves the listener until `stop` is raised.
    ///
    /// # Errors
    ///
    /// The server's I/O error.
    pub(crate) async fn serve(self, stop: watch::Receiver<bool>) -> std::io::Result<()> {
        tracing::info!(
            name: "frontend_websocket_listening",
            listen = %self.local_addr,
            "the front-end WebSocket listener is listening"
        );
        let stopping = stop.clone();
        let listener = TlsListener::spawn(self.listener, self.local_addr, self.config, stop);
        let served = crate::serve::serve(
            listener,
            websocket_router(self.mount).fallback(not_found),
            stopping,
        )
        .await;
        tracing::info!(
            name: "frontend_websocket_stopped",
            "the front-end WebSocket listener stopped"
        );
        served
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: u64 = flow::MAX_HELLO_LEN as u64;

    /// A masked client frame header with the 64-bit length form.
    fn header(fin: bool, opcode: u8, len: u64) -> Vec<u8> {
        let mut header = vec![u8::from(fin) << 7 | opcode, 0x80 | 127];
        header.extend_from_slice(&len.to_be_bytes());
        header.extend_from_slice(&[0; 4]);
        header
    }

    /// Feeds `bytes` one octet at a time, so every header is split.
    fn trickle(scan: &mut Scan, bytes: &[u8]) -> io::Result<()> {
        bytes.chunks(1).try_for_each(|b| scan.feed(b))
    }

    #[test]
    fn a_hello_at_the_limit_passes_and_then_anything_does() {
        let mut bytes = header(true, 2, LIMIT);
        bytes.extend(std::iter::repeat_n(0, flow::MAX_HELLO_LEN));
        // After the hello, a header far past the limit is not read.
        bytes.extend(header(true, 2, 1 << 40));
        let mut scan = Scan::default();
        trickle(&mut scan, &bytes).unwrap();
        assert!(matches!(scan.at, At::Done));
        Scan::default().feed(&bytes).unwrap();
    }

    #[test]
    fn a_header_past_the_limit_is_refused_and_stays_refused() {
        for len in [LIMIT + 1, u64::MAX] {
            let mut scan = Scan::default();
            assert!(trickle(&mut scan, &header(true, 2, len)).is_err());
            assert!(scan.feed(&[0]).is_err());
        }
    }

    #[test]
    fn fragments_and_control_frames_are_counted_as_they_should_be() {
        // A Ping of 125 octets, short length form and masked, between
        // fragments, is not counted; the fragments add up.
        let mut ping = vec![0x89, 0x80 | 125, 0, 0, 0, 0];
        ping.extend([0; 125]);
        let mut bytes = header(false, 2, LIMIT - 1);
        bytes.extend(std::iter::repeat_n(0, flow::MAX_HELLO_LEN - 1));
        bytes.extend(&ping);
        let mut at = bytes.clone();
        at.extend(header(true, 0, 1));
        at.push(0);
        let mut scan = Scan::default();
        trickle(&mut scan, &at).unwrap();
        assert!(matches!(scan.at, At::Done));

        let mut past = bytes;
        past.extend(header(true, 0, 2));
        assert!(trickle(&mut Scan::default(), &past).is_err());
    }

    #[test]
    fn short_and_16_bit_lengths_are_read() {
        assert_eq!(frame(&[0x82, 0x85, 0, 0, 0]), None);
        assert_eq!(frame(&[0x82, 0x85, 0, 0, 0, 0]), Some((5, true)));
        assert_eq!(frame(&[0x02, 126, 0x01]), None);
        assert_eq!(frame(&[0x02, 126, 0x01, 0x02]), Some((258, false)));
    }

    #[test]
    fn the_guards_own_refusal_is_the_hellos_too_large() {
        match input_error(tungstenite::Error::Io(refused())) {
            Ok(tungstenite::Message::Binary(body)) => {
                assert_eq!(body.len(), flow::MAX_HELLO_LEN + 1);
            }
            other => panic!("the guard's refusal is past the hello limit: {other:?}"),
        }
        let other = io::Error::new(io::ErrorKind::InvalidData, "something else");
        assert!(input_error(tungstenite::Error::Io(other)).is_err());
    }
}
