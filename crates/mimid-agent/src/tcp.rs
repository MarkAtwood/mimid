//! Accepting TCP connections with Nagle's algorithm off (`TCP_NODELAY`;
//! bead mimid-6z9i), for the listeners that carry a front end's traffic:
//! the plain HTTP listener ([`plain`]), every TLS listener (the
//! [`crate::https`] accept loop, through [`accept`]: `[jmap] listen_tls`,
//! `[frontend] listen_tls` and `websocket`) and `[frontend] listen`.
//! mimid-agent-irc does the same for IRC.
//!
//! A front end's answers and events are small writes, often back to back;
//! with Nagle's algorithm on, the second waits until the first is
//! acknowledged, and the client may delay that ACK by about 40 ms (bead
//! mimid-1wgh.46.23 measured it on the server's end of the live stream).
//!
//! # Limitations
//!
//! - A socket on which the option cannot be set is served anyway, with
//!   Nagle's algorithm on, and a DEBUG line says so.
//! - The CA bootstrap listener (`[tls.local-ca] bootstrap`) is left as
//!   it is: it answers one request with one certificate per connection.

use std::net::SocketAddr;

use axum::serve::{ListenerExt, TapIo};
use tokio::net::{TcpListener, TcpStream};

/// `listener` for [`axum::serve()`], each connection it accepts with
/// Nagle's algorithm off. [`axum::extract::ConnectInfo`] still works on
/// it.
pub(crate) fn plain(listener: TcpListener) -> TapIo<TcpListener, fn(&mut TcpStream)> {
    listener.tap_io(no_delay as fn(&mut TcpStream))
}

/// The next connection on `listener`, with Nagle's algorithm off.
pub(crate) async fn accept(listener: &TcpListener) -> std::io::Result<(TcpStream, SocketAddr)> {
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

#[cfg(test)]
mod tests {
    use axum::serve::Listener;

    use super::*;

    /// The agent's end of each connection either way of accepting has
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
