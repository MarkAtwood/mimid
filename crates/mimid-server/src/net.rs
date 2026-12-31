//! Accepting TCP connections with Nagle's algorithm off (`TCP_NODELAY`;
//! bead mimid-6z9i), for every listener the binary serves: the protocol
//! listener, plain or TLS ([`serve`], through [`accept`]), and the local
//! control listener ([`serve_local`], also through [`accept`]).
//!
//! The live stream writes small frames back to back: an agent's own
//! message delivered back to it, then a reply. With Nagle's algorithm on
//! the second waits until the first is acknowledged, and the agent delays
//! that ACK, about 40 ms on Linux. Measured over loopback on tmpfs, it was
//! most of a 53 ms round trip, which turning it off took to 11 ms (bead
//! mimid-1wgh.46.23).
//!
//! [`serve`] is the protocol listener's accept loop. It limits each
//! source address before anything is read from it
//! ([`crate::connections`]; bead mimid-1wgh.6.92): a connection over its
//! source's limits is closed as it is accepted, before a TLS or HTTP
//! byte. A connection let in carries a [`ConnectionHandle`] in each
//! request, through which a handler can have it closed once its
//! responses are written. On shutdown it stops accepting, asks every
//! connection to close once its requests in flight are answered, and
//! returns when they have.
//!
//! It also gives every connection deadlines, so that one which stalls
//! is closed rather than holding its place in its source's count and a
//! file descriptor until the client gives up (bead mimid-hehk.31):
//!
//! - its TLS handshake, [`HANDSHAKE_DEADLINE`] from the accept;
//! - each HTTP/1 request head, [`REQUEST_DEADLINE`] from when the server
//!   starts waiting for it, which also ends an idle keep-alive connection;
//! - each request body, [`REQUEST_DEADLINE`] from its head: a body not
//!   received by then ends with an [`io::ErrorKind::TimedOut`] error,
//!   which `crate::provider_auth::check` answers `408`; a response body
//!   still streaming keeps its request in flight, so it is not an idle
//!   connection;
//! - the connection, closed gracefully once no request has been in
//!   flight on it for [`REQUEST_DEADLINE`]: one that never sends a
//!   request, HTTP/1 or HTTP/2, and an idle HTTP/2 connection;
//! - a graceful close, for whatever reason, [`REQUEST_DEADLINE`] to
//!   finish (an HTTP/2 close waits for the client's answer to a PING),
//!   after which the connection is dropped.
//!
//! The local control listener ([`serve_local`]) has the same deadlines
//! without the per-source admission: its boundary is loopback and its
//! `loopback_host_only` checks (bead mimid-hehk.344).
//!
//! # Limitations
//!
//! - A socket on which the option cannot be set is served anyway, with
//!   Nagle's algorithm on, and a DEBUG line says so.
//! - The deadlines are mimid's own peer client's (`crate::peer`), not
//!   configurable: a peer whose client waits longer than mimid's is cut
//!   off at mimid's. A request may take [`REQUEST_DEADLINE`] for its head
//!   and again for its body; the handler's own time is not bounded here.
//!   A body is bounded by that one deadline from its head, not by a
//!   fresh one per read: a handler that does not read its body until
//!   after the deadline gets a timeout even if the bytes reached the
//!   socket earlier.
//! - A source can still hold [`ConnectionLimits::source_connections`](crate::connections::ConnectionLimits::source_connections)
//!   connections by sending one request in each deadline on each.
//! - A connection upgraded to a WebSocket (the live stream) is not closed
//!   by shutdown or by [`ConnectionHandle::close`](crate::connections::ConnectionHandle::close); it keeps its place in
//!   its source's count until it ends.
//! - The local control listener has no per-source connection limit: any
//!   process on the host can open connections to it, bounded only by the
//!   same deadlines and by its reserved slots in the
//!   [`ConnectionBudget`].
//! - Accepted connections over all listeners share one
//!   [`ConnectionBudget`], computed from the soft `RLIMIT_NOFILE` less
//!   the descriptors the process needs for itself (bead
//!   mimid-hehk.339; see [`crate::budget`]). At the budget a listener
//!   does not accept until a connection ends. A connection still only
//!   holds its place in its source's count and, through this budget, one
//!   descriptor; outgoing connections, SQLite and blob files are
//!   reserved for rather than counted.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::ConnectInfo;
use axum::serve::{ListenerExt, TapIo};
use hyper::body::{Body, Frame, SizeHint};
use mimid_telemetry::refusals::Refusal;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tower::ServiceExt;

use crate::budget::{ConnectionBudget, ConnectionKind, ConnectionPermit};
use crate::connections::{Admitted, ConnectionHandle, Connections};
use crate::tls::{CertificateSource, ClientCertificate};

/// A listener for [`axum::serve()`] whose connections have Nagle's
/// algorithm off ([`plain`]).
pub type NoDelayListener = TapIo<TcpListener, fn(&mut TcpStream)>;

/// `listener` for [`axum::serve()`], each connection it accepts with
/// Nagle's algorithm off. [`axum::extract::ConnectInfo`] still works on
/// it.
#[must_use]
pub fn plain(listener: TcpListener) -> NoDelayListener {
    listener.tap_io(no_delay as fn(&mut TcpStream))
}

/// How long [`accept`] waits after the listener's own failure before
/// accepting again. INVENTED, NOT FROM SPEC: hyper's and axum's second.
/// The failure is out of file descriptors most often, and the queued
/// connection that met it is still queued, so accepting again at once
/// fails again at once (bead mimid-hehk.29). In [`serve`] the wait also
/// ends when one of its connections ends, which frees a descriptor.
const ACCEPT_ERROR_PAUSE: Duration = Duration::from_secs(1);

/// How long a client has to finish its TLS handshake, from the accept:
/// [`crate::peer::CONNECT_TIMEOUT`], how long mimid's own peer client
/// gives connecting, its TLS handshake included, so a peer that takes
/// longer has given up on the connection already.
pub const HANDSHAKE_DEADLINE: Duration = crate::peer::CONNECT_TIMEOUT;

/// How long a client has to send an HTTP/1 request head, the body after
/// a head, or a first request after its last ended:
/// [`crate::peer::REQUEST_TIMEOUT`], how long mimid's own peer client
/// gives a whole request, so a request slower than that has been given
/// up on by its sender. It is also hyper's default header timeout.
pub const REQUEST_DEADLINE: Duration = crate::peer::REQUEST_TIMEOUT;

/// The next connection on `listener`, with Nagle's algorithm off.
///
/// An error that is one connection's (aborted, reset or refused before
/// it was accepted) is skipped. Any other is the listener's own, out of
/// file descriptors (`EMFILE`, `ENFILE`) or memory most often: it is
/// logged as `accept_failed`, at most once per [`Refusal`] window, and
/// a second (`ACCEPT_ERROR_PAUSE`) passes before the next attempt. Cancel safe:
/// dropping the future during the pause loses no connection.
pub async fn accept(listener: &TcpListener) -> (TcpStream, SocketAddr) {
    loop {
        match listener.accept().await {
            Ok((mut stream, peer)) => {
                no_delay(&mut stream);
                return (stream, peer);
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionRefused
                ) =>
            {
                tracing::debug!(
                    error = &error as &dyn std::error::Error,
                    "a connection ended before it was accepted"
                );
            }
            Err(error) => {
                if let Some(suppressed) = Refusal::AcceptFailed.count() {
                    tracing::warn!(
                        name: "accept_failed",
                        error = &error as &dyn std::error::Error,
                        suppressed,
                        "accepting a connection failed; accepting again in a second or when \
                         a connection ends"
                    );
                }
                // ponytail: a fixed pause, not a wake on every descriptor
                // the process frees (a SQLite file closed, an outgoing
                // connection ended); serve's own connections ending is
                // the event it does wait on.
                tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
            }
        }
    }
}

/// Turns Nagle's algorithm off on `stream`.
fn no_delay(stream: &mut TcpStream) {
    if let Err(error) = stream.set_nodelay(true) {
        tracing::debug!(
            error = &error as &dyn std::error::Error,
            "TCP_NODELAY could not be set"
        );
    }
}

/// A connection's stream, plain or TLS, with its place in its source's
/// count, released when the stream is dropped: after an upgrade too,
/// since the upgraded connection keeps the stream. A local control
/// connection has no admission count.
struct Counted<I> {
    stream: I,
    _admitted: Option<Admitted>,
    /// The connection's place in the shared budget, held as long as
    /// the stream: after an upgrade too, since the upgraded connection
    /// keeps the stream.
    _permit: ConnectionPermit,
}

enum Stream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Plain(stream) => stream.is_write_vectored(),
            Self::Tls(stream) => stream.is_write_vectored(),
        }
    }
}

impl<I> AsyncRead for Counted<I>
where
    I: AsyncRead + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(cx, buf)
    }
}

impl<I> AsyncWrite for Counted<I>
where
    I: AsyncWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
}

/// Serves `app` on `listener`, over TLS with `tls` or plain HTTP
/// without, until `shutdown` resolves; then lets every connection finish
/// the requests it has in flight, for up to [`REQUEST_DEADLINE`], and
/// returns once they have.
///
/// Each connection is counted against its source address in
/// `connections` and closed at once if over its limits
/// ([`Connections::open`], [`Connections::handshake`]), and holds a
/// place in the shared `budget` until it ends, so accepted connections
/// cannot take the descriptors the process needs for its own files
/// ([`crate::budget`]). At the budget the listener waits before
/// accepting another. Each request carries the connection's
/// [`ConnectInfo`], its [`ConnectionHandle`] and, over TLS, the peer's
/// [`ClientCertificate`] if it presented one.
pub async fn serve(
    listener: TcpListener,
    tls: Option<Arc<rustls::ServerConfig>>,
    app: Router,
    connections: Arc<Connections>,
    budget: Arc<ConnectionBudget>,
    shutdown: impl Future<Output = ()>,
) {
    let acceptor = tls.map(TlsAcceptor::from);
    let (stop, stopping) = tokio::sync::watch::channel(false);
    let mut tasks = JoinSet::new();
    tokio::pin!(shutdown);
    loop {
        // Room in the budget first, so the connection this accepts is
        // not one too many. Not a permit: an idle listener must not
        // hold one while it waits for a connection.
        tokio::select! {
            () = &mut shutdown => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => continue,
            () = budget.wait_for_capacity(ConnectionKind::General) => {}
        }
        let (stream, peer) = tokio::select! {
            () = &mut shutdown => break,
            // A connection ended: also the end of accept's pause after
            // running out of descriptors, since this cancels it.
            Some(_) = tasks.join_next(), if !tasks.is_empty() => continue,
            accepted = accept(&listener) => accepted,
        };
        let Some(permit) = budget.try_acquire(peer.ip(), ConnectionKind::General) else {
            continue;
        };
        // Over its source's limits: closed before a byte is read, the
        // cheapest refusal there is (decision mimid-1wgh.365).
        let Ok(admitted) = connections.open(peer.ip()) else {
            continue;
        };
        if acceptor.is_some() && connections.handshake(&admitted).is_err() {
            continue;
        }
        tasks.spawn(connection(
            stream,
            peer,
            admitted,
            permit,
            acceptor.clone(),
            app.clone(),
            stopping.clone(),
        ));
    }
    let _ = stop.send(true);
    while tasks.join_next().await.is_some() {}
}

/// Serves the local control listener's `app` on `listener` until
/// `shutdown` resolves, with the same deadlines as [`serve`] but no
/// per-source admission: the listener is loopback only and its
/// `loopback_host_only` checks are its boundary (bead mimid-hehk.344).
/// Its connections share `budget` with the protocol listener, with up to
/// [`ConnectionBudget::local_reserved`] slots of their own, so a flood
/// of protocol connections cannot lock `mimid admin` out. Every request
/// carries its peer's [`ConnectInfo`].
pub async fn serve_local(
    listener: TcpListener,
    app: Router,
    budget: Arc<ConnectionBudget>,
    shutdown: impl Future<Output = ()>,
) {
    let (stop, stopping) = tokio::sync::watch::channel(false);
    let mut tasks = JoinSet::new();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => continue,
            () = budget.wait_for_capacity(ConnectionKind::Local) => {}
        }
        let (stream, peer) = tokio::select! {
            () = &mut shutdown => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => continue,
            accepted = accept(&listener) => accepted,
        };
        let Some(permit) = budget.try_acquire(peer.ip(), ConnectionKind::Local) else {
            continue;
        };
        let io = Counted {
            stream,
            _admitted: None,
            _permit: permit,
        };
        tasks.spawn(serve_http(
            io,
            peer,
            app.clone(),
            stopping.clone(),
            None,
            None,
        ));
    }
    let _ = stop.send(true);
    while tasks.join_next().await.is_some() {}
}

/// Serves one connection until it ends, closing it gracefully when its
/// handle asks or the server stops.
async fn connection(
    stream: TcpStream,
    peer: SocketAddr,
    admitted: Admitted,
    permit: ConnectionPermit,
    acceptor: Option<TlsAcceptor>,
    app: Router,
    mut stopping: tokio::sync::watch::Receiver<bool>,
) {
    let handle = admitted.handle().clone();
    let (stream, certificate) = match acceptor {
        None => (Stream::Plain(stream), None),
        Some(acceptor) => {
            let stream = tokio::select! {
                accepted = tokio::time::timeout(HANDSHAKE_DEADLINE, acceptor.accept(stream)) => match accepted {
                    Ok(Ok(stream)) => stream,
                    Err(_elapsed) => {
                        tracing::debug!(remote = %peer, "TLS handshake not finished in time");
                        return;
                    }
                    Ok(Err(error)) => {
                        // A peer's failed handshake is not this server's
                        // failure.
                        tracing::debug!(
                            remote = %peer,
                            error = &error as &dyn std::error::Error,
                            "TLS handshake failed"
                        );
                        return;
                    }
                },
                () = stopped(&mut stopping) => return,
            };
            let certificate =
                stream
                    .get_ref()
                    .1
                    .peer_certificates()
                    .map(|chain| ClientCertificate {
                        chain: Arc::new(chain.iter().map(|c| c.as_ref().to_vec()).collect()),
                        source: CertificateSource::Direct,
                    });
            (Stream::Tls(Box::new(stream)), certificate)
        }
    };
    let io = Counted {
        stream,
        _admitted: Some(admitted),
        _permit: permit,
    };
    serve_http(io, peer, app, stopping, Some(handle), certificate).await;
}

/// The HTTP half of one connection: hyper with its timer, a body
/// deadline, an idle close and a bounded graceful close. `handle` and
/// `certificate` are the protocol listener's; the local control
/// listener has neither.
async fn serve_http<I>(
    io: I,
    peer: SocketAddr,
    app: Router,
    mut stopping: tokio::sync::watch::Receiver<bool>,
    handle: Option<ConnectionHandle>,
    certificate: Option<ClientCertificate>,
) where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let request_handle = handle.clone();
    let (in_flight, mut idle) = tokio::sync::watch::channel(0_usize);
    let in_flight = Arc::new(in_flight);
    let service =
        hyper::service::service_fn(move |mut request: hyper::Request<hyper::body::Incoming>| {
            let extensions = request.extensions_mut();
            extensions.insert(ConnectInfo(peer));
            if let Some(handle) = &request_handle {
                extensions.insert(handle.clone());
            }
            if let Some(certificate) = &certificate {
                extensions.insert(certificate.clone());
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
                // not until its headers: a streaming response must not
                // look idle while it streams.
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
    // hyper's header timeout runs only with a timer.
    builder
        .http1()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(REQUEST_DEADLINE);
    // With upgrades: the live stream at /mimid/live is a WebSocket, and
    // plain serve_connection closes it after the 101 (mtls_binaries.rs).
    let conn = builder.serve_connection_with_upgrades(hyper_util::rt::TokioIo::new(io), service);
    tokio::pin!(conn);
    let ended = tokio::select! {
        result = conn.as_mut() => Some(result),
        () = closed(&handle) => None,
        () = stopped(&mut stopping) => None,
        () = idle_for(&mut idle, REQUEST_DEADLINE) => None,
    };
    let result = match ended {
        Some(result) => result,
        None => {
            conn.as_mut().graceful_shutdown();
            // An HTTP/2 close waits for the client to answer a PING, which
            // a stalled client never does.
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
        tracing::debug!(
            remote = %peer,
            error = error.as_ref() as &dyn std::error::Error,
            "connection ended with an error"
        );
    }
}

/// Resolves when the connection's handle asks it to close, or never for
/// a connection that has none.
async fn closed(handle: &Option<ConnectionHandle>) {
    match handle {
        Some(handle) => handle.closed().await,
        None => std::future::pending().await,
    }
}

/// One request in flight on a connection, counted until it is dropped
/// with its response body: answered, streamed to its end, or cancelled.
struct InFlight(Arc<tokio::sync::watch::Sender<usize>>);

impl InFlight {
    fn new(count: &Arc<tokio::sync::watch::Sender<usize>>) -> Self {
        count.send_modify(|n| *n += 1);
        Self(Arc::clone(count))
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
async fn idle_for(in_flight: &mut tokio::sync::watch::Receiver<usize>, period: Duration) {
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

/// Resolves once the server is stopping.
async fn stopped(stopping: &mut tokio::sync::watch::Receiver<bool>) {
    let _ = stopping.wait_for(|stopping| *stopping).await;
}

#[cfg(test)]
mod tests {
    use axum::serve::Listener;

    use super::*;

    /// The server's end of each connection either way of accepting has
    /// Nagle's algorithm off.
    #[tokio::test]
    async fn accepted_connections_have_nagle_off() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (stream, peer) = accept(&listener).await;
        assert_eq!(peer, client.local_addr().unwrap());
        assert!(stream.nodelay().unwrap(), "accept: TCP_NODELAY is not set");

        let mut listener = plain(listener);
        let client = TcpStream::connect(addr).await.unwrap();
        let (stream, peer) = listener.accept().await;
        assert_eq!(peer, client.local_addr().unwrap());
        assert!(stream.nodelay().unwrap(), "plain: TCP_NODELAY is not set");
    }

    /// A server on a free loopback port, plain or over TLS with the test
    /// certificate, serving `/` and, at `/body`, the length of a body or
    /// `408` when reading it fails.
    async fn deadline_server(tls: bool) -> SocketAddr {
        const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/tls");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let tls = tls.then(|| {
            crate::tls::server_config(&crate::tls::TlsConfig {
                cert: format!("{FIXTURES}/server.pem").into(),
                key: format!("{FIXTURES}/server.key").into(),
            })
            .unwrap()
        });
        let app = Router::new()
            .route("/", axum::routing::get(|| async { "ok" }))
            .route(
                "/body",
                axum::routing::post(|body: axum::body::Body| async move {
                    match axum::body::to_bytes(body, 1024).await {
                        Ok(bytes) => (axum::http::StatusCode::OK, bytes.len().to_string()),
                        Err(_) => (axum::http::StatusCode::REQUEST_TIMEOUT, String::new()),
                    }
                }),
            )
            .route(
                "/stream",
                axum::routing::get(|| async {
                    let stream = futures_util::stream::unfold(0_u8, |state| async move {
                        match state {
                            0 => Some((Ok::<Bytes, io::Error>(Bytes::from_static(b"start\n")), 1)),
                            1 => {
                                tokio::time::sleep(3 * REQUEST_DEADLINE).await; // clock is the event: the second chunk is late, past the HTTP idle deadline.
                                Some((Ok::<Bytes, io::Error>(Bytes::from_static(b"later\n")), 2))
                            }
                            _ => std::future::pending().await,
                        }
                    });
                    axum::body::Body::from_stream(stream)
                }),
            );
        let connections = Arc::new(Connections::new(
            crate::connections::ConnectionLimits::default(),
        ));
        tokio::spawn(serve(
            listener,
            tls,
            app,
            connections,
            ConnectionBudget::with_limit(usize::MAX),
            std::future::pending(),
        ));
        addr
    }

    /// Writes `sent` to a new connection to `addr`, then reads until the
    /// server closes it; what it answered. Panics if the connection is
    /// still open a second past `within`: on the test's paused clock,
    /// which jumps to each timer as it falls due, the server missed the
    /// deadline that should have closed it.
    async fn closed_after(addr: SocketAddr, sent: &[u8], within: Duration) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(sent).await.unwrap();
        let mut answer = Vec::new();
        let read = tokio::time::timeout(within + Duration::from_secs(1), async {
            let mut buf = [0_u8; 4096];
            loop {
                match client.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => answer.extend_from_slice(&buf[..n]),
                }
            }
        })
        .await;
        assert!(
            read.is_ok(),
            "the server kept the connection open past {within:?} after {sent:?}"
        );
        String::from_utf8_lossy(&answer).into_owned()
    }

    /// A connection that sends nothing, part of a request head, part of
    /// a body, or an HTTP/2 preface and no request is closed by the
    /// server, as is an idle keep-alive connection, rather than held
    /// until the client gives up (bead mimid-hehk.31). Time is paused,
    /// so the deadlines pass as soon as the server is waiting on them.
    #[tokio::test(start_paused = true)]
    async fn stalled_connections_are_closed() {
        let addr = deadline_server(false).await;
        // Nothing, or less than tells HTTP/1 from HTTP/2: no request in
        // flight for the deadline.
        assert_eq!(closed_after(addr, b"", REQUEST_DEADLINE).await, "");
        assert_eq!(closed_after(addr, b"P", REQUEST_DEADLINE).await, "");
        // hyper's header timeout, for a first head and after a response.
        assert_eq!(
            closed_after(addr, b"GET / HTTP/1.1\r\nHost:", REQUEST_DEADLINE).await,
            ""
        );
        let answer =
            closed_after(addr, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", REQUEST_DEADLINE).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        // The body's deadline, answered by the handler.
        let answer = closed_after(
            addr,
            b"POST /body HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nabc",
            REQUEST_DEADLINE,
        )
        .await;
        assert!(answer.starts_with("HTTP/1.1 408"), "{answer}");
        // The HTTP/2 preface and an empty SETTINGS frame (RFC 9113 §3.4,
        // §6.5), and no request: the server's SETTINGS, its GOAWAY and
        // PING once idle, and the drop when the PING goes unanswered.
        let answer = closed_after(
            addr,
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00",
            2 * REQUEST_DEADLINE,
        )
        .await;
        assert!(!answer.is_empty(), "no HTTP/2 SETTINGS from the server");
    }

    /// A response whose body is still streaming is not an idle
    /// connection: the idle close must wait for the body to end.
    #[tokio::test(start_paused = true)]
    async fn a_streaming_response_is_not_closed_as_idle() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let addr = deadline_server(false).await;
        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET /stream HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut answer = Vec::new();
        let read = tokio::time::timeout(4 * REQUEST_DEADLINE, async {
            let mut buf = [0_u8; 4096];
            loop {
                match client.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        answer.extend_from_slice(&buf[..n]);
                        if answer
                            .windows(b"later\n".len())
                            .any(|window| window == b"later\n")
                        {
                            break;
                        }
                    }
                }
            }
        })
        .await;
        assert!(
            read.is_ok(),
            "the streaming response ended before its late chunk: {}",
            String::from_utf8_lossy(&answer)
        );
        assert!(
            String::from_utf8_lossy(&answer).contains("later\n"),
            "{}",
            String::from_utf8_lossy(&answer)
        );
    }

    /// A TLS connection whose client never starts the handshake is
    /// closed by the server (bead mimid-hehk.31).
    #[tokio::test(start_paused = true)]
    async fn a_stalled_tls_handshake_is_closed() {
        let addr = deadline_server(true).await;
        assert_eq!(closed_after(addr, b"", HANDSHAKE_DEADLINE).await, "");
    }

    /// A local control listener on a free loopback port, serving `/` and,
    /// at `/body`, the length of a body or `408` when reading it fails.
    async fn local_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new()
            .route("/", axum::routing::get(|| async { "ok" }))
            .route(
                "/body",
                axum::routing::post(|body: axum::body::Body| async move {
                    match axum::body::to_bytes(body, 1024).await {
                        Ok(bytes) => (axum::http::StatusCode::OK, bytes.len().to_string()),
                        Err(_) => (axum::http::StatusCode::REQUEST_TIMEOUT, String::new()),
                    }
                }),
            );
        tokio::spawn(serve_local(
            listener,
            app,
            ConnectionBudget::with_limit(usize::MAX),
            std::future::pending(),
        ));
        addr
    }

    /// The local control listener has the protocol listener's deadlines
    /// (bead mimid-hehk.344): a connection that sends nothing, a partial
    /// head or a partial body is closed, and a whole request is
    /// answered.
    #[tokio::test(start_paused = true)]
    async fn stalled_local_connections_are_closed() {
        let addr = local_server().await;
        assert_eq!(closed_after(addr, b"", REQUEST_DEADLINE).await, "");
        assert_eq!(
            closed_after(addr, b"GET / HTTP/1.1\r\nHost:", REQUEST_DEADLINE).await,
            ""
        );
        let answer = closed_after(
            addr,
            b"POST /body HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nabc",
            REQUEST_DEADLINE,
        )
        .await;
        assert!(answer.starts_with("HTTP/1.1 408"), "{answer}");
        let answer =
            closed_after(addr, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", REQUEST_DEADLINE).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert!(answer.ends_with("ok"), "{answer}");
    }

    /// A body whose frames keep arriving after the deadline is still
    /// refused: the deadline is checked before the body, not only when
    /// the body has nothing ready (bead mimid-hehk.344).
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

        let waker = futures_util::task::noop_waker();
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

    /// Out of file descriptors, `serve` neither spins nor floods the log,
    /// and accepts the waiting connection once a descriptor is free
    /// (bead mimid-hehk.29). Run in a child process with a low
    /// `RLIMIT_NOFILE` (set by `sh`'s `ulimit`, so no `unsafe`), since
    /// exhausting the descriptors would fail any test sharing the process.
    #[cfg(unix)]
    #[test]
    fn out_of_descriptors_pauses_and_recovers() {
        let output = std::process::Command::new("sh")
            .args(["-c", r#"ulimit -n 256 && exec "$@""#, "sh"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "net::tests::out_of_descriptors_child",
                "--exact",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "the child failed: {}\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "the child ran no test: {}",
            String::from_utf8_lossy(&output.stdout)
        );
    }

    /// Counts the log's `accept_failed` lines and publishes the count.
    #[derive(Clone)]
    struct AcceptFailures(Arc<tokio::sync::watch::Sender<usize>>);

    impl std::io::Write for AcceptFailures {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let lines = String::from_utf8_lossy(buf)
                .matches("accept_failed")
                .count();
            if lines > 0 {
                self.0.send_modify(|n| *n += lines);
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// The child of [`out_of_descriptors_pauses_and_recovers`], alone in
    /// its process.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "run by out_of_descriptors_pauses_and_recovers, under a low RLIMIT_NOFILE"]
    async fn out_of_descriptors_child() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (count, mut counted) = tokio::sync::watch::channel(0_usize);
        let writer = AcceptFailures(Arc::new(count));
        tracing::subscriber::set_global_default(mimid_telemetry::logging::json_subscriber(
            tracing_subscriber::EnvFilter::new("warn"),
            move || writer.clone(),
        ))
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route("/", axum::routing::get(|| async { "ok" }));
        let connections = Arc::new(Connections::new(
            crate::connections::ConnectionLimits::default(),
        ));
        // The client's socket before the descriptors run out; connecting
        // it then takes no new one.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        let mut held = Vec::new();
        loop {
            match std::fs::File::open("/dev/null") {
                Ok(file) => held.push(file),
                Err(error) => {
                    assert_eq!(error.raw_os_error(), Some(24), "EMFILE: {error}");
                    break;
                }
            }
        }
        let mut client = socket.connect(addr).await.unwrap();
        tokio::spawn(serve(
            listener,
            None,
            app,
            connections,
            ConnectionBudget::from_rlimit(),
            std::future::pending(),
        ));
        counted.wait_for(|n| *n >= 1).await.unwrap();
        let attempts = Refusal::AcceptFailed.total();

        tokio::time::sleep(Duration::from_secs(2)).await; // clock is the event: whether the loop spins is a rate over time
        let lines = *counted.borrow();
        assert!(
            lines <= 1,
            "{lines} accept_failed lines in two seconds: the log is flooded"
        );
        let attempts = Refusal::AcceptFailed.total() - attempts;
        assert!(
            attempts <= 3,
            "{attempts} failed accepts in two seconds: the loop spins"
        );

        // A descriptor freed: the waiting connection is accepted and
        // served.
        drop(held.pop());
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut answer = String::new();
        client.read_to_string(&mut answer).await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert!(answer.ends_with("ok"), "{answer}");
        drop(held);
    }

    /// Runs `future`, failing the test if it takes half a minute. No
    /// test waits on a guessed delay: the future is an event (a line on
    /// a pipe, a connection ending, the budget's count) and this only
    /// bounds how long a broken one may hang the suite.
    async fn within<F: Future>(future: F) -> F::Output {
        tokio::time::timeout(Duration::from_secs(30), future)
            .await
            .expect("timed out waiting for an event")
    }

    /// Starts the test binary again as the flood client of
    /// [`connection_budget_child`], with a limit high enough for its own
    /// sockets, and returns its stdin and stdout.
    fn spawn_flood_client(
        addr: SocketAddr,
        count: usize,
    ) -> (
        tokio::process::Child,
        tokio::process::ChildStdin,
        tokio::io::BufReader<tokio::process::ChildStdout>,
    ) {
        use std::process::Stdio;

        let mut child = tokio::process::Command::new("sh")
            .args(["-c", r#"ulimit -n 4096 && exec "$@""#, "sh"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "net::tests::budget_flood_client",
                "--exact",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("MIMID_BUDGET_ADDR", addr.to_string())
            .env("MIMID_BUDGET_COUNT", count.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        (child, stdin, tokio::io::BufReader::new(stdout))
    }

    /// The budget from a low `RLIMIT_NOFILE` is shared by the protocol
    /// and local listeners: the general listener stops accepting at its
    /// share, the local listener keeps its reserved slots, the
    /// process's own database, blob file and outgoing connection still
    /// work, and closing the flood lets the next connection in
    /// (bead mimid-hehk.339). The flood's client sockets are in another
    /// process, so they do not use the limit under test.
    #[cfg(unix)]
    #[test]
    fn connection_budget_holds_under_a_low_rlimit() {
        let output = std::process::Command::new("sh")
            .args([
                "-c",
                // Soft 256 for the budget under test; the hard limit
                // stays high enough for the child to give its flood
                // client a limit of its own (soft first, since a hard
                // limit may not be below the soft one).
                r#"ulimit -Sn 256 && ulimit -Hn 4096 && exec "$@""#,
                "sh",
            ])
            .arg(std::env::current_exe().unwrap())
            .args([
                "net::tests::connection_budget_child",
                "--exact",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "the child failed: {}\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "the child ran no test: {}",
            String::from_utf8_lossy(&output.stdout)
        );
    }

    /// The child of [`connection_budget_holds_under_a_low_rlimit`],
    /// alone in its process with `RLIMIT_NOFILE` 256: a budget of 192
    /// (64 reserved), 190 general slots and 2 for the local listener.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "run by connection_budget_holds_under_a_low_rlimit, under a low RLIMIT_NOFILE"]
    async fn connection_budget_child() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};

        use crate::store::{BlobQuota, Store};

        let budget = ConnectionBudget::from_rlimit();
        assert_eq!((budget.limit(), budget.reserved()), (192, 64));
        assert_eq!((budget.general_limit(), budget.local_reserved()), (190, 2));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route("/", axum::routing::get(|| async { "ok" }));
        let connections = Arc::new(Connections::new(crate::connections::ConnectionLimits {
            source_connections: 1024,
            ..crate::connections::ConnectionLimits::default()
        }));
        tokio::spawn(serve(
            listener,
            None,
            app,
            connections,
            Arc::clone(&budget),
            std::future::pending(),
        ));

        let local_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = local_listener.local_addr().unwrap();
        let local_app = Router::new().route("/", axum::routing::get(|| async { "local" }));
        tokio::spawn(serve_local(
            local_listener,
            local_app,
            Arc::clone(&budget),
            std::future::pending(),
        ));

        // 190 connections from ten source addresses, all served.
        let (mut flood, mut flood_stdin, mut flood_stdout) =
            spawn_flood_client(addr, budget.general_limit());
        let mut line = String::new();
        loop {
            line.clear();
            let read = within(flood_stdout.read_line(&mut line)).await.unwrap();
            assert!(read > 0, "the flood client ended before it was ready");
            if line.contains("MIMID_FLOOD_READY") {
                break;
            }
            // libtest writes its own header to stdout, sometimes on
            // the same line; the marker is what this waits for.
        }
        within(budget.wait_for_used(190)).await;

        // One more protocol connection is not accepted at the budget:
        // the TCP handshake completes in the kernel's queue, but no
        // request is answered.
        let mut extra = TcpStream::connect(addr).await.unwrap();
        extra
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut buf = [0_u8; 64];
        let served = tokio::time::timeout(Duration::from_millis(250), extra.read(&mut buf)).await;
        assert!(served.is_err(), "a connection past the budget was served");
        assert_eq!(budget.used(), 190);
        drop(extra);

        // The local listener keeps its two reserved slots while the
        // general listener is full; a third local one waits too.
        let mut locals = Vec::new();
        for expected in [191, 192] {
            let mut local = TcpStream::connect(local_addr).await.unwrap();
            local
                .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
                .await
                .unwrap();
            let mut answer = Vec::new();
            while !String::from_utf8_lossy(&answer).contains("local") {
                let n = within(local.read(&mut buf)).await.unwrap();
                assert!(n > 0, "the local listener closed without an answer");
                answer.extend_from_slice(&buf[..n]);
            }
            within(budget.wait_for_used(expected)).await;
            locals.push(local);
        }
        let mut extra_local = TcpStream::connect(local_addr).await.unwrap();
        extra_local
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let served =
            tokio::time::timeout(Duration::from_millis(250), extra_local.read(&mut buf)).await;
        assert!(
            served.is_err(),
            "a third local connection was served with two reserved slots"
        );
        assert_eq!(budget.used(), 192);
        drop(extra_local);

        // The process's own files and sockets still work with the
        // budget full: the database's connections, a blob's file, and an
        // outgoing connection.
        let dir = tempfile::tempdir().unwrap();
        let domain = crate::config::Domain::try_from("a.example".to_owned()).unwrap();
        let store = Store::open_without_fsync(&dir.path().join("mimid.sqlite"), &domain)
            .await
            .unwrap();
        let account = store
            .create_account(&domain, "mimi://a.example/u/alice", 1)
            .await
            .unwrap();
        let blob = store
            .insert_blob(&account, "text/plain", b"hello", 1, BlobQuota::default())
            .await
            .unwrap();
        assert_eq!(
            store.asset(&blob).await.unwrap().unwrap(),
            b"hello".to_vec()
        );
        assert_eq!(store.accounts().await.unwrap().len(), 1);
        store.close().await;

        let outgoing_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let outgoing_addr = outgoing_listener.local_addr().unwrap();
        let outgoing_task = tokio::spawn(async move {
            let (mut stream, _) = outgoing_listener.accept().await.unwrap();
            let mut byte = [0_u8; 1];
            stream.read_exact(&mut byte).await.unwrap();
            stream.write_all(&byte).await.unwrap();
        });
        let mut outgoing = TcpStream::connect(outgoing_addr).await.unwrap();
        outgoing.write_all(b"x").await.unwrap();
        let mut byte = [0_u8; 1];
        outgoing.read_exact(&mut byte).await.unwrap();
        assert_eq!(&byte, b"x");
        drop(outgoing);
        within(outgoing_task).await.unwrap();

        // Closing connections gives their places back: the flood ends,
        // and a new connection is served.
        drop(locals);
        within(budget.wait_for_used(190)).await;
        flood_stdin.write_all(b"close\n").await.unwrap();
        drop(flood_stdin);
        let status = within(flood.wait()).await.unwrap();
        assert!(status.success(), "the flood client failed: {status}");
        within(budget.wait_for_used(0)).await;

        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let n = within(client.read(&mut buf)).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));
        within(budget.wait_for_used(1)).await;
        drop(client);
        within(budget.wait_for_used(0)).await;
    }

    /// The flood client of [`connection_budget_child`], in its own
    /// process with its own limit: opens `MIMID_BUDGET_COUNT`
    /// connections, ten source addresses in turn, keeps them open until
    /// a line arrives on stdin, then ends.
    #[tokio::test]
    #[ignore = "run by connection_budget_child as its flood client"]
    async fn budget_flood_client() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let addr: SocketAddr = std::env::var("MIMID_BUDGET_ADDR").unwrap().parse().unwrap();
        let count: usize = std::env::var("MIMID_BUDGET_COUNT")
            .unwrap()
            .parse()
            .unwrap();
        let mut clients = Vec::with_capacity(count);
        for n in 0..count {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            let source = format!("127.0.0.{}", n % 10 + 1);
            socket.bind(format!("{source}:0").parse().unwrap()).unwrap();
            let mut client = socket
                .connect(addr)
                .await
                .unwrap_or_else(|error| panic!("connection {n} to {addr}: {error}"));
            client
                .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
                .await
                .unwrap();
            let mut buf = [0_u8; 64];
            let read = client
                .read(&mut buf)
                .await
                .unwrap_or_else(|error| panic!("reading the answer of connection {n}: {error}"));
            assert!(
                String::from_utf8_lossy(&buf[..read]).starts_with("HTTP/1.1 200"),
                "connection {n} was not served"
            );
            clients.push(client);
        }
        println!("MIMID_FLOOD_READY");
        use std::io::Write;
        std::io::stdout().flush().unwrap();
        let release = tokio::task::spawn_blocking(|| {
            let mut line = String::new();
            std::io::stdin().read_line(&mut line).unwrap();
            line
        })
        .await
        .unwrap();
        assert_eq!(release.trim(), "close");
        drop(clients);
    }
}
