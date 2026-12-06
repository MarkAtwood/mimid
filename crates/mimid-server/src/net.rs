//! Accepting TCP connections with Nagle's algorithm off (`TCP_NODELAY`;
//! bead mimid-6z9i), for every listener the binary serves: the protocol
//! listener, plain ([`plain`]) or TLS ([`crate::tls::serve`], through
//! [`accept`]), and the local control listener.
//!
//! The live stream writes small frames back to back: an agent's own
//! message delivered back to it, then a reply. With Nagle's algorithm on
//! the second waits until the first is acknowledged, and the agent delays
//! that ACK, about 40 ms on Linux. Measured over loopback on tmpfs, it was
//! most of a 53 ms round trip, which turning it off took to 11 ms (bead
//! mimid-1wgh.46.23).
//!
//! # Limitations
//!
//! - A socket on which the option cannot be set is served anyway, with
//!   Nagle's algorithm on, and a DEBUG line says so.

use std::net::SocketAddr;

use axum::serve::{ListenerExt, TapIo};
use tokio::net::{TcpListener, TcpStream};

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
