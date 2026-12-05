//! The front-end protocol over TCP (bead mimid-wmdj.1.10; decision
//! mimid-1wgh.273 as Mark reviewed it): `[frontend_socket] listen`,
//! plain TCP on a loopback address only, and `[frontend_socket]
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

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio_rustls::rustls::ServerConfig;

use super::{ACCEPT_ERROR_PAUSE, Input, Output, Peer, Shared, SocketError, admit};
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
                Some(_) = connections.join_next(), if !connections.is_empty() => {}
                accepted = accept_plain(plain.as_ref()) => match accepted {
                    Ok((stream, peer)) => {
                        let (read, write) = stream.into_split();
                        connections.spawn(admit(
                            Input::stream(read),
                            Output::stream(write),
                            Peer::Tcp(peer),
                            Arc::clone(&shared),
                            stop.clone(),
                        ));
                    }
                    Err(error) => {
                        tracing::warn!(
                            name: "frontend_net_accept_failed",
                            error = &error as &dyn std::error::Error,
                            "the front-end TCP listener could not accept a connection"
                        );
                        tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
                    }
                },
                (stream, peer) = accept_tls(tls.as_mut()) => {
                    let (read, write) = tokio::io::split(stream);
                    connections.spawn(admit(
                        Input::stream(read),
                        Output::stream(write),
                        Peer::Tls(peer),
                        Arc::clone(&shared),
                        stop.clone(),
                    ));
                }
            }
        }
        while connections.join_next().await.is_some() {}
        tracing::info!(
            name: "frontend_net_stopped",
            "the front-end TCP listeners stopped"
        );
    }
}

/// The next plain connection; never, without the listener.
async fn accept_plain(
    listener: Option<&(TcpListener, SocketAddr)>,
) -> std::io::Result<(TcpStream, SocketAddr)> {
    match listener {
        Some((listener, _)) => listener.accept().await,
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
