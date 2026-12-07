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
//! # Limitations
//!
//! - A socket on which the option cannot be set is served anyway, with
//!   Nagle's algorithm on, and a DEBUG line says so.
//! - A TLS handshake has no deadline of its own; the source's connection
//!   limit bounds how many one source can hold open.
//! - A connection upgraded to a WebSocket (the live stream) is not closed
//!   by shutdown or by [`ConnectionHandle::close`](crate::connections::ConnectionHandle::close); it keeps its place in
//!   its source's count until it ends.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::Router;
use axum::extract::ConnectInfo;
use axum::serve::{ListenerExt, TapIo};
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

/// The next connection on `listener`, with Nagle's algorithm off.
///
/// # Errors
///
/// The listener's accept error.
pub async fn accept(listener: &TcpListener) -> std::io::Result<(TcpStream, SocketAddr)> {
    let (mut stream, peer) = listener.accept().await?;
    no_delay(&mut stream);
    Ok((stream, peer))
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
/// the requests it has in flight and returns once they have.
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
            Some(_) = tasks.join_next(), if !tasks.is_empty() => continue,
            accepted = accept(&listener) => match accepted {
                Ok(accepted) => accepted,
                Err(error) => {
                    tracing::warn!(
                        name: "accept_failed",
                        error = &error as &dyn std::error::Error,
                        "accepting a connection failed"
                    );
                    continue;
                }
            },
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
                accepted = acceptor.accept(stream) => match accepted {
                    Ok(stream) => stream,
                    Err(error) => {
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
    let service =
        hyper::service::service_fn(move |mut request: hyper::Request<hyper::body::Incoming>| {
            let extensions = request.extensions_mut();
            extensions.insert(ConnectInfo(peer));
            extensions.insert(request_handle.clone());
            if let Some(certificate) = &certificate {
                extensions.insert(certificate.clone());
            }
            app.clone().oneshot(request.map(axum::body::Body::new))
        });
    let builder =
        hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
    // With upgrades: the live stream at /mimid/live is a WebSocket, and
    // plain serve_connection closes it after the 101 (mtls_binaries.rs).
    let conn = builder.serve_connection_with_upgrades(hyper_util::rt::TokioIo::new(io), service);
    tokio::pin!(conn);
    let ended = tokio::select! {
        result = conn.as_mut() => Some(result),
        () = handle.closed() => None,
        () = stopped(&mut stopping) => None,
    };
    let result = match ended {
        Some(result) => result,
        None => {
            conn.as_mut().graceful_shutdown();
            conn.await
        }
    };
    if let Err(error) = result {
        tracing::debug!(peer = %peer, error = %error, "connection ended with an error");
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
        let (stream, peer) = accept(&listener).await.unwrap();
        assert_eq!(peer, client.local_addr().unwrap());
        assert!(stream.nodelay().unwrap(), "accept: TCP_NODELAY is not set");

        let mut listener = plain(listener);
        let client = TcpStream::connect(addr).await.unwrap();
        let (stream, peer) = listener.accept().await;
        assert_eq!(peer, client.local_addr().unwrap());
        assert!(stream.nodelay().unwrap(), "plain: TCP_NODELAY is not set");
    }
}
