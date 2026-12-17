//! The front-end protocol over TCP (bead mimid-wmdj.1.10; decision
//! mimid-1wgh.273 as Mark reviewed it): `[frontend] listen`,
//! plain TCP on a loopback address only, and `[frontend]
//! listen_tls`, TLS on any address with the `[tls]` certificate every
//! TLS listener of the agent shares. The frames are the Unix socket's
//! (docs/design/agent-frontend-protocol.md §4.1), and every connection
//! goes through `connection::admit`, where the hello's credential is the
//! only gate.
//!
//! The TLS handshakes run as the HTTPS listener's do
//! ([`crate::https::TlsListener`]): in their own tasks, at most
//! [`crate::https::MAX_HANDSHAKES`] at once, each within
//! [`crate::https::HANDSHAKE_WITHIN`].

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use mimid_telemetry::refusals::Refusal;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio_rustls::rustls::ServerConfig;

use super::{Input, Output, Peer, Shared, SocketError, admit};
use crate::http::stopped;
use crate::https::TlsListener;

/// The bound TCP and TLS listeners, until [`FrontendNet::serve`] runs
/// them.
pub struct FrontendNet {
    plain: Option<(TcpListener, SocketAddr)>,
    tls: Option<(TcpListener, SocketAddr, Arc<ServerConfig>)>,
    shared: Arc<Shared>,
}

impl std::fmt::Debug for FrontendNet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrontendNet")
            .field("listen", &self.local_addr())
            .field("listen_tls", &self.tls_addr())
            .finish_non_exhaustive()
    }
}

/// Binds `addr`.
async fn bind(addr: SocketAddr) -> Result<(TcpListener, SocketAddr), SocketError> {
    let error = |source| SocketError::Bind { addr, source };
    let listener = TcpListener::bind(addr).await.map_err(error)?;
    let local = listener.local_addr().map_err(error)?;
    Ok((listener, local))
}

impl FrontendNet {
    /// Binds `listen`, plain, which must be a loopback address, and
    /// `listen_tls` with `tls`, the agent's certificate, to serve
    /// connections with `shared`.
    ///
    /// # Errors
    ///
    /// [`SocketError::Bind`]; a non-loopback `listen` is refused as
    /// [`std::io::ErrorKind::InvalidInput`] before any bind
    /// (`Config::check` refuses it first), and so is `listen_tls` without
    /// `tls`.
    pub async fn bind(
        listen: Option<SocketAddr>,
        listen_tls: Option<SocketAddr>,
        tls: Option<Arc<ServerConfig>>,
        shared: Arc<Shared>,
    ) -> Result<Self, SocketError> {
        if let Some(addr) = listen
            && !addr.ip().is_loopback()
        {
            return Err(SocketError::Bind {
                addr,
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "plain TCP is served on loopback only",
                ),
            });
        }
        let tls = match (listen_tls, tls) {
            (Some(addr), Some(config)) => {
                crate::tls::warn_if_public("frontend", addr);
                let (listener, local) = bind(addr).await?;
                Some((listener, local, config))
            }
            (Some(addr), None) => {
                return Err(SocketError::Bind {
                    addr,
                    source: std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "listen_tls needs [tls]",
                    ),
                });
            }
            (None, _) => None,
        };
        let plain = match listen {
            Some(addr) => Some(bind(addr).await?),
            None => None,
        };
        Ok(Self { plain, tls, shared })
    }

    /// The plain listener's address (the port filled in if it was 0).
    #[must_use]
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.plain.as_ref().map(|(_, addr)| *addr)
    }

    /// The TLS listener's address.
    #[must_use]
    pub fn tls_addr(&self) -> Option<SocketAddr> {
        self.tls.as_ref().map(|(_, addr, _)| *addr)
    }

    /// Accepts and serves connections on both listeners until `stop` is
    /// raised, then waits for the open ones to end.
    pub async fn serve(self, mut stop: watch::Receiver<bool>) {
        tracing::info!(
            name: "frontend_net_listening",
            listen = %self.local_addr().map_or_else(|| "none".to_owned(), |a| a.to_string()),
            listen_tls = %self.tls_addr().map_or_else(|| "none".to_owned(), |a| a.to_string()),
            "the front-end TCP listeners are listening"
        );
        let Self { plain, tls, shared } = self;
        let mut tls = tls.map(|(listener, local, config)| {
            TlsListener::spawn(listener, local, config, stop.clone())
        });
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                () = stopped(&mut stop) => break,
                accepted = crate::tcp::accept_or_reap(
                    next_connection(plain.as_ref(), tls.as_mut()),
                    &mut connections,
                    "front-end connection",
                ) => match accepted {
                    Some(Accepted::Plain(stream, peer)) => {
                        let (read, write) = stream.into_split();
                        connections.spawn(admit(
                            Input::stream(read),
                            Output::stream(write),
                            Peer::Tcp(peer),
                            Arc::clone(&shared),
                            stop.clone(),
                        ));
                    }
                    Some(Accepted::Tls(stream, peer)) => {
                        let (read, write) = tokio::io::split(*stream);
                        connections.spawn(admit(
                            Input::stream(read),
                            Output::stream(write),
                            Peer::Tls(peer),
                            Arc::clone(&shared),
                            stop.clone(),
                        ));
                    }
                    // A connection ended: the pause, if any, ended with it.
                    None => {}
                },
            }
        }
        mimid_agent_store::runner::reap_tasks(&mut connections, "front-end connection").await;
        tracing::info!(
            name: "frontend_net_stopped",
            "the front-end TCP listeners stopped"
        );
    }
}

/// The next connection on either listener.
enum Accepted {
    Plain(TcpStream, SocketAddr),
    Tls(Box<tokio_rustls::server::TlsStream<TcpStream>>, SocketAddr),
}

/// The next plain or TLS connection; each listener's accept ends the
/// other's pause, as a connection ending does.
async fn next_connection(
    plain: Option<&(TcpListener, SocketAddr)>,
    tls: Option<&mut TlsListener>,
) -> Accepted {
    tokio::select! {
        accepted = accept_plain(plain) => Accepted::Plain(accepted.0, accepted.1),
        accepted = accept_tls(tls) => Accepted::Tls(Box::new(accepted.0), accepted.1),
    }
}

/// The next plain connection; never, without the listener.
async fn accept_plain(listener: Option<&(TcpListener, SocketAddr)>) -> (TcpStream, SocketAddr) {
    match listener {
        Some((listener, _)) => {
            crate::tcp::accept(
                listener,
                Refusal::FrontendNetAcceptFailed,
                log_accept_failed,
            )
            .await
        }
        None => std::future::pending().await,
    }
}

/// The next TLS connection past its handshake; never, without the
/// listener.
async fn accept_tls(
    listener: Option<&mut TlsListener>,
) -> (tokio_rustls::server::TlsStream<TcpStream>, SocketAddr) {
    match listener {
        Some(listener) => axum::serve::Listener::accept(listener).await,
        None => std::future::pending().await,
    }
}

/// `frontend_net_accept_failed`: at most one line per window, with the
/// failures the window suppressed.
fn log_accept_failed(error: &io::Error, suppressed: u64) {
    tracing::warn!(
        name: "frontend_net_accept_failed",
        error = error as &dyn std::error::Error,
        suppressed,
        "the front-end TCP listener could not accept a connection; accepting again in a second or \
         when a connection ends"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The plain listener's own accept failure keeps its event name, the
    /// refusal that rate-limits it, and the number the window suppressed
    /// (bead mimid-hehk.338).
    #[test]
    fn accept_failures_are_named_and_counted() {
        assert_eq!(
            Refusal::FrontendNetAcceptFailed.event(),
            "frontend_net_accept_failed"
        );
        let lines = mimid_telemetry::logging::testing::lines(|| {
            log_accept_failed(&io::Error::from(io::ErrorKind::InvalidInput), 7);
        });
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["level"], "WARN");
        assert_eq!(lines[0]["event"], "frontend_net_accept_failed");
        assert_eq!(lines[0]["fields"]["suppressed"], 7);
        assert!(
            lines[0]["fields"].get("peer").is_none(),
            "no peer text: {lines:?}"
        );
    }
}
