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
//! # Limitations
//!
//! - Before the upgrade, [`crate::serve`] gives the connection the HTTP
//!   listeners' head, body and idle deadlines. After the `101` the
//!   connection is the WebSocket's, and those deadlines no longer
//!   apply: the front-end hello and keepalives decide when it ends.
//! - The TLS handshake is bounded by
//!   [`crate::https::HANDSHAKE_WITHIN`], as on the HTTPS listener.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::rustls::ServerConfig;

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

/// The upgrade: the Host and Origin checks of the module documentation,
/// then the connection to `connection::admit`. A message is at most a
/// frame's body, [`mimid_frontend::MAX_FRAME_LEN`].
async fn upgrade(
    State(mount): State<Arc<WebSocketMount>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    uri: Uri,
    headers: HeaderMap,
    upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    use futures_util::StreamExt;

    if !host_allowed(&headers, &uri, mount.port, &mount.names) {
        tracing::debug!("front-end WebSocket refused: Host is not a name for the port");
        return problem_response(StatusCode::MISDIRECTED_REQUEST, MISDIRECTED_BODY);
    }
    if allowed_origin(&headers, &mount.allowed_origins).is_none() {
        tracing::debug!("front-end WebSocket refused: Origin is not allowed");
        let mut response = problem_response(StatusCode::FORBIDDEN, FORBIDDEN_BODY);
        if !mount.allowed_origins.is_empty() {
            response
                .headers_mut()
                .append(header::VARY, HeaderValue::from_static("Origin"));
        }
        return response;
    }
    let upgrade = match upgrade {
        Ok(upgrade) => upgrade,
        Err(rejection) => return rejection.into_response(),
    };
    let shared = Arc::clone(&mount.shared);
    let stop = mount.stop.clone();
    upgrade
        .max_message_size(mimid_frontend::MAX_FRAME_LEN)
        .max_frame_size(mimid_frontend::MAX_FRAME_LEN)
        .on_upgrade(move |socket| {
            let (sink, stream) = socket.split();
            admit(
                Input::WebSocket(stream),
                Output::WebSocket(sink),
                Peer::WebSocket(peer),
                shared,
                stop,
            )
        })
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
