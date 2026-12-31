//! The HTTP listeners' connection loop: the deadlines axum 0.8's
//! `axum::serve` has no hook for (bead mimid-hehk.344).
//!
//! `axum::serve` builds hyper's connection without a timer, so hyper's
//! header timeout never runs, a request body has no deadline, and a
//! connection that sends nothing, or stops between requests, is held
//! until the client closes it. The loop here is mimid-server's
//! `net::serve` (bead mimid-hehk.31), which the agent cannot depend on:
//! the agent's JMAP layer is copied from the server's, not shared with
//! it. It gives every listener that serves HTTP the same deadlines:
//!
//! - each HTTP/1 request head, [`REQUEST_DEADLINE`] from when the server
//!   starts waiting for it, which hyper's timer enforces as one deadline
//!   for the whole head, not one per byte;
//! - each request body, [`REQUEST_DEADLINE`] from its head: a body not
//!   received by then fails with an [`io::ErrorKind::TimedOut`] error;
//! - the connection, closed gracefully once no request has been in
//!   flight on it for [`REQUEST_DEADLINE`]: one that never sends a
//!   request, and an idle keep-alive connection, HTTP/1 or HTTP/2;
//! - a graceful close, for whatever reason, [`REQUEST_DEADLINE`] to
//!   finish, after which the connection is dropped.
//!
//! At shutdown the accept loop stops and each connection gets that same
//! grace, so a peer that sends part of a request head or body and then
//! stops cannot hold the daemon's exit open (bead mimid-hehk.106).
//!
//! A connection that upgraded to a WebSocket is not held by this loop:
//! hyper's connection future ends with the `101`, axum's upgrade callback
//! owns the socket in its own task, and the HTTP idle timer goes with the
//! connection future. A long-lived response such as an EventSource
//! stream stays in flight, so the idle timer does not run.
//!
//! TLS is the listener's: [`crate::https::TlsListener`] hands over a
//! stream whose handshake finished within
//! [`crate::https::HANDSHAKE_WITHIN`], and a plain listener's stream has
//! no handshake to bound.
//!
//! [`serve_limited`], which the agent's JMAP listeners and the CA
//! bootstrap listener use, also holds each connection against the
//! shared limiter's unauthenticated caps
//! (docs/design/frontend-auth.md §7.1) until a request on it logs in
//! or passes its own authorization (an attachment link's MAC):
//! [`ConnectionAdmission`] rides in the request's extensions, and
//! [`http::guard`](crate::http::guard) releases it at a successful
//! login. A connection that has not logged in within
//! [`LOGIN_WITHIN`] is closed, whether or not it is sending requests.
//! An upgraded WebSocket's connection ends with the `101`, which drops
//! the admission with it: the protocol it upgrades to has its own
//! limit (the front-end hello, JMAP's own places after the guard).
//!
//! # Limitations
//!
//! - The deadlines are fixed, not configurable: a client that needs
//!   longer than [`REQUEST_DEADLINE`] for a head or a body is cut off.
//!   The handler's own time is not bounded here.
//! - [`LOGIN_WITHIN`] is fixed too: a JMAP client that sends no
//!   credential for 30 seconds is closed, and must reconnect to log in.
//!   A login that succeeded, or an attachment link whose MAC passed, is
//!   not subject to it. The CA bootstrap has no such authorization, so
//!   its connections are closed at the deadline.
//! - A body that arrives in pieces is bounded by one deadline from its
//!   head, not by a fresh one per piece. Data still unread by the handler
//!   when the deadline passes is subject to it, so a handler that does
//!   not read its body until after the deadline gets a timeout even if
//!   the bytes reached the socket earlier.
//! - An upgraded WebSocket is not tracked by this loop. Its own protocol
//!   (the front end's hello and pings, JMAP's) decides when it ends, and
//!   the accept loop does not wait for it at shutdown, as `axum::serve`'s
//!   upgrade tasks were not waited for either.
//! - The listener's own accept errors are handled by the
//!   [`axum::serve::Listener`] implementation, as they were by
//!   `axum::serve`.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::ConnectInfo;
use hyper::body::{Body, Frame, SizeHint};
use mimid_agent_store::credentials::limits::{LOGIN_WITHIN, Limiter, Unauthenticated};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tower::ServiceExt;

use crate::http::stopped;

/// How long a client has to send an HTTP/1 request head, the body after
/// a head, or a first request after its last ended. INVENTED, NOT FROM
/// SPEC: mimid-server's `peer::REQUEST_TIMEOUT` (bead mimid-hehk.31), so
/// every HTTP listener of the agent and server cuts a stalled client off
/// at the same point.
pub(crate) const REQUEST_DEADLINE: Duration = Duration::from_secs(30);

/// Serves `app` on `listener` until `stopping` is true, then lets each
/// connection finish the requests it has in flight, for up to
/// [`REQUEST_DEADLINE`], and returns once they have. Every request
/// carries its peer's [`ConnectInfo`].
pub(crate) async fn serve<L>(
    listener: L,
    app: Router,
    stopping: watch::Receiver<bool>,
) -> io::Result<()>
where
    L: axum::serve::Listener<Addr = SocketAddr>,
{
    serve_inner(listener, app, stopping, None).await
}

/// [`serve`], with every connection counted against `limiter`'s
/// unauthenticated caps (docs/design/frontend-auth.md §7.1) until a
/// request on it logs in or passes its own authorization (an attachment
/// link's MAC). The agent's JMAP listeners use this. The CA bootstrap
/// listener uses it too, and has no authorization to release a place, so
/// its connections stay counted and are closed at [`LOGIN_WITHIN`]. The
/// front-end WebSocket's own listener keeps [`serve`]: it has no HTTP
/// login, and its hello counts its own connections in the same limiter.
pub(crate) async fn serve_limited<L>(
    listener: L,
    app: Router,
    stopping: watch::Receiver<bool>,
    limiter: Arc<Limiter>,
) -> io::Result<()>
where
    L: axum::serve::Listener<Addr = SocketAddr>,
{
    serve_inner(listener, app, stopping, Some(limiter)).await
}

/// The connection's place in the limiter's unauthenticated counts until
/// it logs in, passes a route's own authorization, or closes, as a
/// request extension so the guard can release it at a successful login.
pub(crate) struct ConnectionAdmission {
    slot: Mutex<Option<Unauthenticated>>,
}

impl ConnectionAdmission {
    /// Holds `slot` until it is released.
    fn new(slot: Unauthenticated) -> Self {
        Self {
            slot: Mutex::new(Some(slot)),
        }
    }

    /// Stops counting the connection as unauthenticated: its request
    /// logged in. Idempotent, and does nothing after the connection
    /// closed.
    pub(crate) fn release(&self) {
        let slot = self
            .slot
            // The state is only ever taken or inspected, never left
            // half changed by a panic.
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        drop(slot);
    }

    /// Whether [`ConnectionAdmission::release`] has run.
    fn released(&self) -> bool {
        self.slot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_none()
    }
}

async fn serve_inner<L>(
    mut listener: L,
    app: Router,
    mut stopping: watch::Receiver<bool>,
    limiter: Option<Arc<Limiter>>,
) -> io::Result<()>
where
    L: axum::serve::Listener<Addr = SocketAddr>,
{
    let mut connections = JoinSet::new();
    loop {
        let (io, peer) = tokio::select! {
            () = stopped(&mut stopping) => break,
            // A connection ended: the end of an accept pause after a
            // descriptor ran out, if the listener had one.
            Some(_) = connections.join_next(), if !connections.is_empty() => continue,
            accepted = listener.accept() => accepted,
        };
        // The limiter's place is taken before the connection has a task
        // of its own: a flood past the caps is refused at the accept
        // loop, not after a task was made for every stream.
        let admission = match &limiter {
            Some(limiter) => match limiter.admit(peer.ip()) {
                Some(slot) => Some(Arc::new(ConnectionAdmission::new(slot))),
                None => {
                    tracing::debug!(
                        remote = %peer,
                        "connection refused: too many connections have not logged in"
                    );
                    continue;
                }
            },
            None => None,
        };
        connections.spawn(connection(
            io,
            peer,
            app.clone(),
            stopping.clone(),
            admission,
        ));
    }
    while connections.join_next().await.is_some() {}
    Ok(())
}

/// Serves one connection until it ends, closing it gracefully when the
/// daemon stops or its idle deadline passes.
async fn connection<I>(
    io: I,
    peer: SocketAddr,
    app: Router,
    mut stopping: watch::Receiver<bool>,
    admission: Option<Arc<ConnectionAdmission>>,
) where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service_admission = admission.clone();
    let (in_flight, mut idle) = watch::channel(0_usize);
    let service =
        hyper::service::service_fn(move |mut request: hyper::Request<hyper::body::Incoming>| {
            request.extensions_mut().insert(ConnectInfo(peer));
            if let Some(admission) = &service_admission {
                request.extensions_mut().insert(Arc::clone(admission));
            }
            let busy = InFlight::new(&in_flight);
            let request = request.map(|body| {
                axum::body::Body::new(Deadline {
                    body,
                    deadline: Box::pin(tokio::time::sleep(REQUEST_DEADLINE)),
                })
            });
            let response = app.clone().oneshot(request);
            async move {
                // The request is in flight until its response body ends,
                // not until its headers: a streaming response (an
                // EventSource) must not look idle while it streams.
                let response = response.await;
                response.map(|response| {
                    response.map(|body| {
                        axum::body::Body::new(InFlightBody {
                            body,
                            _in_flight: busy,
                        })
                    })
                })
            }
        });
    let mut builder =
        hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
    // hyper's header timeout runs only with a timer. It is one deadline
    // for the whole head: trickling bytes does not restart it.
    builder
        .http1()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(REQUEST_DEADLINE);
    // axum::serve enables this for its WebSockets. The routes here use an
    // HTTP/1.1 Upgrade, but keep the HTTP/2 behavior the listeners had.
    builder.http2().enable_connect_protocol();
    // With upgrades: `/jmap/ws` and `/mimid/frontend` are WebSockets.
    let conn = builder.serve_connection_with_upgrades(hyper_util::rt::TokioIo::new(io), service);
    tokio::pin!(conn);
    let idle_deadline = idle_for(&mut idle, REQUEST_DEADLINE);
    tokio::pin!(idle_deadline);
    let login_deadline = tokio::time::sleep(LOGIN_WITHIN);
    tokio::pin!(login_deadline);
    let mut login_armed = admission.is_some();
    let ended = loop {
        tokio::select! {
            result = conn.as_mut() => break Some(result),
            () = stopped(&mut stopping) => break None,
            () = &mut idle_deadline => break None,
            () = &mut login_deadline, if login_armed => {
                // The guard releases the admission in another task; a
                // login that made the deadline keeps the connection.
                if admission
                    .as_ref()
                    .is_some_and(|admission| admission.released())
                {
                    login_armed = false;
                    continue;
                }
                tracing::debug!(
                    remote = %peer,
                    "connection did not log in within {LOGIN_WITHIN:?}; closing"
                );
                break None;
            }
        }
    };
    let result = match ended {
        Some(result) => result,
        None => {
            conn.as_mut().graceful_shutdown();
            // An HTTP/2 close waits for the client to answer a PING,
            // which a stalled client never does.
            match tokio::time::timeout(REQUEST_DEADLINE, conn).await {
                Ok(result) => result,
                Err(_elapsed) => {
                    tracing::debug!(remote = %peer, "connection not closed in time; dropped");
                    return;
                }
            }
        }
    };
    if let Err(error) = result {
        tracing::debug!(remote = %peer, error = %error, "connection ended with an error");
    }
}

/// One request in flight on a connection, counted until it is dropped
/// with its response body: answered, streamed to its end, or cancelled.
struct InFlight(watch::Sender<usize>);

impl InFlight {
    fn new(count: &watch::Sender<usize>) -> Self {
        count.send_modify(|n| *n += 1);
        Self(count.clone())
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.send_modify(|n| *n -= 1);
    }
}

/// A response body that keeps its request counted as in flight until
/// the body ends or is dropped.
struct InFlightBody<B> {
    body: B,
    _in_flight: InFlight,
}

impl<B> Body for InFlightBody<B>
where
    B: Body<Data = Bytes> + Unpin,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        Pin::new(&mut self.body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// Resolves once no request has been in flight for `period`.
async fn idle_for(in_flight: &mut watch::Receiver<usize>, period: Duration) {
    loop {
        if in_flight.wait_for(|n| *n == 0).await.is_err() {
            return;
        }
        tokio::select! {
            () = tokio::time::sleep(period) => return,
            changed = in_flight.changed() => if changed.is_err() { return },
        }
    }
}

/// A request body that fails with [`io::ErrorKind::TimedOut`] once its
/// deadline has passed before it ended. The deadline is checked before
/// the body, so a peer that trickles one byte at a time cannot keep the
/// body from ever looking stalled.
struct Deadline<B = hyper::body::Incoming> {
    body: B,
    deadline: Pin<Box<tokio::time::Sleep>>,
}

impl<B> Body for Deadline<B>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    type Data = Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = &mut *self;
        if this.deadline.as_mut().poll(cx).is_ready() && !this.body.is_end_stream() {
            return Poll::Ready(Some(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the request body was not received in time",
            )
            .into())));
        }
        Pin::new(&mut this.body).poll_frame(cx).map_err(Into::into)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::routing::{get, post};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    fn fixture(name: &str) -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/tls")
            .join(name)
    }

    /// The server's end of a test connection.
    async fn server(app: Router) -> (SocketAddr, watch::Sender<bool>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopping) = watch::channel(false);
        tokio::spawn(async move {
            let _ = serve(listener, app, stopping).await;
        });
        (addr, stop)
    }

    fn app() -> Router {
        Router::new()
            .route("/", get(|| async { "ok" }))
            .route(
                "/body",
                post(|body: axum::body::Body| async move {
                    match axum::body::to_bytes(body, 1024).await {
                        Ok(bytes) => (axum::http::StatusCode::OK, bytes.len().to_string()),
                        Err(_) => (axum::http::StatusCode::REQUEST_TIMEOUT, String::new()),
                    }
                }),
            )
            .route(
                "/ws",
                get(|ws: axum::extract::ws::WebSocketUpgrade| async move {
                    ws.on_upgrade(|mut socket| async move {
                        use futures_util::StreamExt;
                        while let Some(Ok(message)) = socket.next().await {
                            if socket.send(message).await.is_err() {
                                break;
                            }
                        }
                    })
                }),
            )
            .route(
                "/stream",
                get(|| async {
                    let stream = futures_util::stream::unfold(0_u8, |state| async move {
                        match state {
                            0 => Some((
                                Ok::<Bytes, std::io::Error>(Bytes::from_static(b"start\n")),
                                1,
                            )),
                            1 => {
                                tokio::time::sleep(3 * REQUEST_DEADLINE).await; // clock is the event: the second chunk is late, past the HTTP idle deadline.
                                Some((
                                    Ok::<Bytes, std::io::Error>(Bytes::from_static(b"later\n")),
                                    2,
                                ))
                            }
                            _ => std::future::pending().await,
                        }
                    });
                    axum::body::Body::from_stream(stream)
                }),
            )
    }

    /// The server's answer on `stream` until it closes. Panics if it is
    /// still open a second past `within` on the paused clock.
    async fn read_closed<S>(stream: &mut S, within: Duration) -> String
    where
        S: AsyncRead + Unpin,
    {
        let mut answer = Vec::new();
        let read = tokio::time::timeout(within + Duration::from_secs(1), async {
            let mut buf = [0_u8; 4096];
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => answer.extend_from_slice(&buf[..n]),
                }
            }
        })
        .await;
        assert!(
            read.is_ok(),
            "the server kept the connection open past {within:?}"
        );
        String::from_utf8_lossy(&answer).into_owned()
    }

    /// `sent`, then the server's answer until it closes.
    async fn closed_after(addr: SocketAddr, sent: &[u8], within: Duration) -> String {
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(sent).await.unwrap();
        read_closed(&mut client, within).await
    }

    /// A connection that sends nothing, part of a request head, part of
    /// a body, or an HTTP/2 preface and no request is closed by the
    /// server, as is an idle keep-alive connection, rather than held
    /// until the client gives up. A whole request is answered.
    #[tokio::test(start_paused = true)]
    async fn stalled_connections_are_closed() {
        let (addr, _stop) = server(app()).await;
        assert_eq!(closed_after(addr, b"", REQUEST_DEADLINE).await, "");
        assert_eq!(closed_after(addr, b"P", REQUEST_DEADLINE).await, "");
        assert_eq!(
            closed_after(addr, b"GET / HTTP/1.1\r\nHost:", REQUEST_DEADLINE).await,
            ""
        );
        let answer =
            closed_after(addr, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", REQUEST_DEADLINE).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert!(answer.ends_with("ok"), "{answer}");
        let answer = closed_after(
            addr,
            b"POST /body HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nabc",
            REQUEST_DEADLINE,
        )
        .await;
        assert!(answer.starts_with("HTTP/1.1 408"), "{answer}");
        // The HTTP/2 preface and an empty SETTINGS frame (RFC 9113 §3.4,
        // §6.5), and no request: closed once idle.
        let answer = closed_after(
            addr,
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00",
            2 * REQUEST_DEADLINE,
        )
        .await;
        assert!(!answer.is_empty(), "no HTTP/2 SETTINGS from the server");
    }

    /// At shutdown a connection with a partial request head gets the
    /// same grace as any other, and is dropped when it ends: one
    /// half-sent request cannot keep the daemon from exiting (bead
    /// mimid-hehk.106).
    #[tokio::test(start_paused = true)]
    async fn stopping_drops_a_half_sent_request_at_the_grace_deadline() {
        let (stop, stopping) = watch::channel(false);
        let (client, server) = tokio::io::duplex(1024);
        let peer = SocketAddr::from(([127, 0, 0, 1], 12345));
        let task = tokio::spawn(connection(server, peer, app(), stopping, None));
        let mut client = client;
        client.write_all(b"P").await.unwrap();
        let started = tokio::time::Instant::now();
        stop.send(true).unwrap();
        assert_eq!(read_closed(&mut client, REQUEST_DEADLINE).await, "");
        assert!(
            started.elapsed() <= REQUEST_DEADLINE + Duration::from_secs(1),
            "the half-sent request was held for {:?}",
            started.elapsed()
        );
        task.await.unwrap();
    }

    /// A body whose frames keep arriving after the deadline is still
    /// refused: the deadline is checked before the body, not only when
    /// the body has nothing ready.
    #[tokio::test(start_paused = true)]
    async fn a_body_trickling_past_the_deadline_is_refused() {
        struct Trickle;

        impl Body for Trickle {
            type Data = Bytes;
            type Error = Box<dyn std::error::Error + Send + Sync>;

            fn poll_frame(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
                Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"x")))))
            }
        }

        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut body = Box::pin(Deadline {
            body: Trickle,
            deadline: Box::pin(tokio::time::sleep(REQUEST_DEADLINE)), // clock is the event: the test advances to the body's deadline.
        });
        assert!(
            body.as_mut().poll_frame(&mut cx).is_ready(),
            "the body answers at once"
        );
        tokio::time::advance(REQUEST_DEADLINE + Duration::from_secs(1)).await;
        let next = body.as_mut().poll_frame(&mut cx);
        let Poll::Ready(Some(Err(error))) = next else {
            panic!("a body that never ends was not cut off at its deadline");
        };
        assert_eq!(
            error.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(io::ErrorKind::TimedOut),
            "{error}"
        );
    }

    /// The server's answer on `stream` until it contains `needle`. Panics
    /// if it ends or stalls first.
    async fn read_until<S>(stream: &mut S, needle: &[u8]) -> String
    where
        S: AsyncRead + Unpin,
    {
        let mut answer = Vec::new();
        let mut buf = [0_u8; 4096];
        while !answer.windows(needle.len()).any(|window| window == needle) {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => answer.extend_from_slice(&buf[..n]),
            }
        }
        String::from_utf8_lossy(&answer).into_owned()
    }

    /// An upgraded WebSocket outlives the HTTP idle deadline.
    #[tokio::test(start_paused = true)]
    async fn a_websocket_outlives_the_http_idle_deadline() {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message;

        let (addr, _stop) = server(app()).await;
        let (mut socket, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws"))
            .await
            .unwrap();
        tokio::time::advance(3 * REQUEST_DEADLINE).await;
        tokio::time::resume();
        socket.send(Message::Text("hello".into())).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(1), socket.next())
            .await
            .expect("the WebSocket was closed by the HTTP idle timer")
            .unwrap()
            .unwrap();
        assert_eq!(reply.into_text().unwrap(), "hello");
    }

    /// A response whose body is still streaming is not an idle
    /// connection: the idle close must wait for the body to end.
    #[tokio::test(start_paused = true)]
    async fn a_streaming_response_is_not_closed_as_idle() {
        let (addr, _stop) = server(app()).await;
        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET /stream HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let answer =
            tokio::time::timeout(4 * REQUEST_DEADLINE, read_until(&mut client, b"later\n"))
                .await
                .expect("the streaming response was closed by the HTTP idle timer");
        assert!(answer.contains("later\n"), "{answer}");
    }

    /// The CA setup page is served by the same loop, so it has the same
    /// deadlines (decision mimid-1wgh.127).
    #[tokio::test(start_paused = true)]
    async fn the_ca_page_has_the_same_deadlines() {
        let page = Arc::new(crate::http::CaPage {
            html: "ca".to_owned(),
            crt: b"crt".to_vec(),
            mobileconfig: "profile".to_owned(),
        });
        let (addr, _stop) = server(crate::http::ca_router(page)).await;
        assert_eq!(
            closed_after(addr, b"GET /mimid/ca HTTP/1.1\r\nHost:", REQUEST_DEADLINE).await,
            ""
        );
        let answer = closed_after(
            addr,
            b"GET /mimid/ca HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
            REQUEST_DEADLINE,
        )
        .await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert!(answer.ends_with("ca"), "{answer}");
    }

    /// A client configuration trusting only the test CA.
    fn tls_client_config() -> Arc<rustls::ClientConfig> {
        use rustls::pki_types::pem::PemObject;
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls::pki_types::CertificateDer::pem_file_iter(fixture("ca.pem")).unwrap() {
            roots.add(cert.unwrap()).unwrap();
        }
        Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
        )
    }

    /// A TLS connection to `addr` as `localhost`.
    async fn tls_connect(addr: SocketAddr) -> tokio_rustls::client::TlsStream<TcpStream> {
        let stream = TcpStream::connect(addr).await.unwrap();
        tokio_rustls::TlsConnector::from(tls_client_config())
            .connect(
                rustls::pki_types::ServerName::try_from("localhost".to_owned()).unwrap(),
                stream,
            )
            .await
            .unwrap()
    }

    /// The TLS listener's handshake deadline is unchanged, and a stream
    /// that finished it is served by the same loop.
    #[tokio::test(start_paused = true)]
    async fn a_tls_handshake_times_out_and_a_finished_one_is_served() {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};

        let chain: Vec<CertificateDer<'static>> =
            CertificateDer::pem_file_iter(fixture("server.pem"))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
        let key = PrivateKeyDer::from_pem_file(fixture("server.key")).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopping) = watch::channel(false);
        let listener =
            crate::https::TlsListener::spawn(listener, addr, Arc::new(config), stopping.clone());
        tokio::spawn(async move {
            let _ = serve(listener, app(), stopping).await;
        });
        let _stop = stop;

        // A client that never starts the handshake.
        assert_eq!(
            closed_after(addr, b"", crate::https::HANDSHAKE_WITHIN).await,
            ""
        );

        // A real handshake, then a request head that never ends.
        let mut client = tls_connect(addr).await;
        client.write_all(b"GET / HTTP/1.1\r\nHost:").await.unwrap();
        assert_eq!(read_closed(&mut client, REQUEST_DEADLINE).await, "");

        // A complete request over the finished handshake is served.
        let mut client = tls_connect(addr).await;
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let answer = read_closed(&mut client, REQUEST_DEADLINE).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert!(answer.ends_with("ok"), "{answer}");
    }
}
