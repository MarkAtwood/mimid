//! [`TlsListener`]: the HTTPS listener of `[jmap] listen_tls`
//! (docs/design/frontend-auth.md §4.2, §5.3; bead mimid-e13m.6).
//!
//! `axum::serve` takes any [`axum::serve::Listener`], so TLS is a listener
//! that hands it streams whose handshake is already done. The handshakes
//! run in their own tasks, at most [`MAX_HANDSHAKES`] at once and each
//! within [`HANDSHAKE_WITHIN`], and the finished streams arrive over a
//! channel of [`BACKLOG`]: a peer that opens a connection and then says
//! nothing therefore costs one task and one slot, and never blocks the
//! accept loop, which is what a single-threaded accept-then-handshake
//! would do to a listener facing the network.
//!
//! The certificate itself comes from [`crate::tls::Tls`], which every TLS
//! listener shares, so a renewal reaches this listener with no restart.
//!
//! # Limitations
//!
//! - No ALPN and no SNI routing: one certificate, one port per front end
//!   (docs/design/frontend-auth.md §5.3). HTTP/2 is not offered, so a
//!   client speaks HTTP/1.1 over TLS.
//! - A handshake that fails is logged at DEBUG and counted nowhere: the
//!   per-source slowdown of §7.1 counts failed *logins*, which is after
//!   TLS. A flood of unfinished handshakes is bounded by
//!   [`MAX_HANDSHAKES`] and nothing else.
//! - The listener's own accept failures are logged as
//!   `agent_https_accept_failed`, at most one per [`Refusal`] window;
//!   while descriptors are short, accepting waits a second, or until a
//!   handshake ends, and a connection that ended before it was accepted
//!   is a DEBUG line (bead mimid-hehk.338).
//! - A stream whose handshake finished is served by [`crate::serve`],
//!   which bounds each request head and body and each idle HTTP
//!   connection; [`MAX_HANDSHAKES`] bounds handshakes only, not the
//!   connections they become. On the JMAP listener, [`crate::serve_limited`]
//!   also holds each such connection against the shared limiter's
//!   unauthenticated caps until a request on it logs in or passes its
//!   own authorization (an attachment link's MAC), and closes one
//!   that has not done so within the limiter's `LOGIN_WITHIN` (bead
//!   mimid-hehk.74).

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use mimid_telemetry::refusals::Refusal;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::server::TlsStream;

use crate::http::stopped;

/// How long a TLS handshake may take, as mimid-agent-irc allows its own.
pub const HANDSHAKE_WITHIN: Duration = Duration::from_secs(10);

/// The most handshakes running at once. Past it the accept loop waits,
/// which is back pressure on the listener rather than unbounded tasks.
pub const MAX_HANDSHAKES: usize = 32;

/// How many finished streams wait to be served before the accept loop
/// waits for one to be taken.
pub const BACKLOG: usize = 16;

/// A listener that gives [`axum::serve()`] streams whose TLS handshake is
/// done. See the module documentation.
pub(crate) struct TlsListener {
    local_addr: SocketAddr,
    accepted: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
}

impl TlsListener {
    /// Starts accepting on `listener` with `config`, until `stop` is true.
    pub(crate) fn spawn(
        listener: TcpListener,
        local_addr: SocketAddr,
        config: Arc<ServerConfig>,
        stop: watch::Receiver<bool>,
    ) -> Self {
        let (sender, accepted) = mpsc::channel(BACKLOG);
        tokio::spawn(accept_loop(listener, config, sender, stop));
        Self {
            local_addr,
            accepted,
        }
    }
}

impl axum::serve::Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.accepted.recv().await {
            Some(accepted) => accepted,
            // The accept loop has ended, which happens only at shutdown:
            // the server is already stopping, so there is nothing to
            // hand it and no error to report.
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(self.local_addr)
    }
}

/// Accepts connections and sends the ones whose handshake finishes.
async fn accept_loop(
    listener: TcpListener,
    config: Arc<ServerConfig>,
    sender: mpsc::Sender<(TlsStream<TcpStream>, SocketAddr)>,
    mut stop: watch::Receiver<bool>,
) {
    let acceptor = TlsAcceptor::from(config);
    let handshake_slots = Arc::new(tokio::sync::Semaphore::new(MAX_HANDSHAKES));
    let mut handshakes = JoinSet::new();
    'accept: loop {
        // A place for a handshake first, so a flood waits here rather
        // than in a task of its own.
        let permit = tokio::select! {
            () = stopped(&mut stop) => break 'accept,
            permit = Arc::clone(&handshake_slots).acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => break 'accept,
            },
        };
        let accepted = tokio::select! {
            () = stopped(&mut stop) => break 'accept,
            // A handshake ending is a connection ending, which may have
            // freed the descriptor an accept was waiting for.
            accepted = crate::tcp::accept_or_reap(
                accept_connection(&listener),
                &mut handshakes,
                "TLS handshake",
            ) => {
                match accepted {
                    Some(accepted) => accepted,
                    None => continue,
                }
            }
        };
        let (stream, peer) = accepted;
        let acceptor = acceptor.clone();
        let sender = sender.clone();
        handshakes.spawn(async move {
            let _permit = permit;
            match tokio::time::timeout(HANDSHAKE_WITHIN, acceptor.accept(stream)).await {
                Ok(Ok(stream)) => {
                    // The receiver is gone only once the server has
                    // stopped; dropping the stream closes it.
                    let _ = sender.send((stream, peer)).await;
                }
                Ok(Err(error)) => tracing::debug!(
                    remote = %peer,
                    error = &error as &dyn std::error::Error,
                    "an HTTPS TLS handshake failed"
                ),
                Err(_) => tracing::debug!(remote = %peer, "an HTTPS TLS handshake timed out"),
            }
        });
    }
    // As before, handshakes already under way are left to finish, or
    // time out, on their own; dropping the set would abort them.
    handshakes.detach_all();
}

/// The next connection on `listener`, with this listener's own refusal
/// and event name.
async fn accept_connection(listener: &TcpListener) -> (TcpStream, SocketAddr) {
    crate::tcp::accept(listener, Refusal::AgentHttpsAcceptFailed, log_accept_failed).await
}

/// `agent_https_accept_failed`: at most one line per window, with the
/// failures the window suppressed.
fn log_accept_failed(error: &io::Error, suppressed: u64) {
    tracing::warn!(
        name: "agent_https_accept_failed",
        error = error as &dyn std::error::Error,
        suppressed,
        "accepting an HTTPS connection failed; accepting again in a second or when a connection \
         ends"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The listener's own accept failure keeps its event name, the
    /// refusal that rate-limits it, and the number the window suppressed
    /// (bead mimid-hehk.338).
    #[test]
    fn accept_failures_are_named_and_counted() {
        assert_eq!(
            Refusal::AgentHttpsAcceptFailed.event(),
            "agent_https_accept_failed"
        );
        let lines = mimid_telemetry::logging::testing::lines(|| {
            log_accept_failed(&io::Error::from(io::ErrorKind::InvalidInput), 7);
        });
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["level"], "WARN");
        assert_eq!(lines[0]["event"], "agent_https_accept_failed");
        assert_eq!(lines[0]["fields"]["suppressed"], 7);
        assert!(
            lines[0]["fields"].get("peer").is_none(),
            "no peer text: {lines:?}"
        );
    }
}
