//! Accepting TCP connections with Nagle's algorithm off (`TCP_NODELAY`;
//! bead mimid-6z9i), for every listener the binary serves: the protocol
//! listener, plain or TLS ([`serve`], through [`accept`]), and the local
//! control listener ([`plain`]).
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
//! byte. A connection let in carries a [`ConnectionHandle`](crate::connections::ConnectionHandle) in each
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
//!   which `crate::provider_auth::check` answers `408`;
//! - the connection, closed gracefully once no request has been in
//!   flight on it for [`REQUEST_DEADLINE`]: one that never sends a
//!   request, HTTP/1 or HTTP/2, and an idle HTTP/2 connection;
//! - a graceful close, for whatever reason, [`REQUEST_DEADLINE`] to
//!   finish (an HTTP/2 close waits for the client's answer to a PING),
//!   after which the connection is dropped.
//!
//! # Limitations
//!
//! - A socket on which the option cannot be set is served anyway, with
//!   Nagle's algorithm on, and a DEBUG line says so.
//! - The deadlines are mimid's own peer client's (`crate::peer`), not
//!   configurable: a peer whose client waits longer than mimid's is cut
//!   off at mimid's. A request may take [`REQUEST_DEADLINE`] for its head
//!   and again for its body; the handler's own time is not bounded here.
//! - A source can still hold [`ConnectionLimits::source_connections`](crate::connections::ConnectionLimits::source_connections)
//!   connections by sending one request in each deadline on each.
//! - A connection upgraded to a WebSocket (the live stream) is not closed
//!   by shutdown or by [`ConnectionHandle::close`](crate::connections::ConnectionHandle::close); it keeps its place in
//!   its source's count until it ends.
//! - There is no limit on connections over all sources, only per source,
//!   so enough sources can hold the process's file descriptors. Then
//!   [`accept`] fails: it waits a second, or in [`serve`]
//!   until a connection ends, before trying again, and logs one
//!   `accept_failed` line per [`Refusal`] window; the descriptor limit
//!   (`RLIMIT_NOFILE`) is the operator's to raise.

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

use crate::connections::{Admitted, Connections};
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
/// since the upgraded connection keeps the stream.
struct Counted {
    stream: Stream,
    _admitted: Admitted,
}

enum Stream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for Counted {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.get_mut().stream {
            Stream::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Stream::Tls(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.get_mut().stream {
            Stream::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            Stream::Tls(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().stream {
            Stream::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Stream::Tls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().stream {
            Stream::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Stream::Tls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match &mut self.get_mut().stream {
            Stream::Plain(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
            Stream::Tls(stream) => Pin::new(stream.as_mut()).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match &self.stream {
            Stream::Plain(stream) => stream.is_write_vectored(),
            Stream::Tls(stream) => stream.is_write_vectored(),
        }
    }
}

/// Serves `app` on `listener`, over TLS with `tls` or plain HTTP
/// without, until `shutdown` resolves; then lets every connection finish
/// the requests it has in flight, for up to [`REQUEST_DEADLINE`], and
/// returns once they have.
///
/// Each connection is counted against its source address in
/// `connections` and closed at once if over its limits
/// ([`Connections::open`], [`Connections::handshake`]). Each request
/// carries the connection's [`ConnectInfo`], its [`ConnectionHandle`](crate::connections::ConnectionHandle)
/// and, over TLS, the peer's [`ClientCertificate`] if it presented one.
pub async fn serve(
    listener: TcpListener,
    tls: Option<Arc<rustls::ServerConfig>>,
    app: Router,
    connections: Arc<Connections>,
    shutdown: impl Future<Output = ()>,
) {
    let acceptor = tls.map(TlsAcceptor::from);
    let (stop, stopping) = tokio::sync::watch::channel(false);
    let mut tasks = JoinSet::new();
    tokio::pin!(shutdown);
    loop {
        let (stream, peer) = tokio::select! {
            () = &mut shutdown => break,
            // A connection ended: also the end of accept's pause after
            // running out of descriptors, since this cancels it.
            Some(_) = tasks.join_next(), if !tasks.is_empty() => continue,
            accepted = accept(&listener) => accepted,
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
            acceptor.clone(),
            app.clone(),
            stopping.clone(),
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
                        tracing::debug!(peer = %peer, "TLS handshake not finished in time");
                        return;
                    }
                    Ok(Err(error)) => {
                        // A peer's failed handshake is not this server's
                        // failure.
                        tracing::debug!(
                            peer = %peer,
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
        _admitted: admitted,
    };
    let request_handle = handle.clone();
    let (in_flight, mut idle) = tokio::sync::watch::channel(0_usize);
    let in_flight = Arc::new(in_flight);
    let service =
        hyper::service::service_fn(move |mut request: hyper::Request<hyper::body::Incoming>| {
            let extensions = request.extensions_mut();
            extensions.insert(ConnectInfo(peer));
            extensions.insert(request_handle.clone());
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
                let _busy = busy;
                response.await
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
        () = handle.closed() => None,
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
                    tracing::debug!(peer = %peer, "connection not closed in time; dropped");
                    return;
                }
            }
        }
    };
    if let Err(error) = result {
        tracing::debug!(peer = %peer, error = %error, "connection ended with an error");
    }
}

/// One request in flight on a connection, counted until it is dropped
/// with its response future: answered or cancelled.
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
/// deadline has passed before it ended.
struct Deadline {
    body: hyper::body::Incoming,
    deadline: Pin<Box<tokio::time::Sleep>>,
}

impl Body for Deadline {
    type Data = Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = &mut *self;
        match Pin::new(&mut this.body).poll_frame(cx) {
            Poll::Pending if this.deadline.as_mut().poll(cx).is_ready() => {
                Poll::Ready(Some(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the request body was not received in time",
                )
                .into())))
            }
            polled => polled.map_err(Into::into),
        }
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
            );
        let connections = Arc::new(Connections::new(
            crate::connections::ConnectionLimits::default(),
        ));
        tokio::spawn(serve(
            listener,
            tls,
            app,
            connections,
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

    /// A TLS connection whose client never starts the handshake is
    /// closed by the server (bead mimid-hehk.31).
    #[tokio::test(start_paused = true)]
    async fn a_stalled_tls_handshake_is_closed() {
        let addr = deadline_server(true).await;
        assert_eq!(closed_after(addr, b"", HANDSHAKE_DEADLINE).await, "");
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
}
