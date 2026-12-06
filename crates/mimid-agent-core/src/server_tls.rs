//! Which certificates the agent accepts from its own server over TLS
//! (bead mimid-9ebz): those that lead to a Web PKI root (the
//! `webpki-roots` bundle, which the live stream trusted before this
//! setting existed), and, with
//! [`AgentConfig::server_roots`](crate::AgentConfig::server_roots), to any
//! further CA certificate the caller names, for a server whose
//! certificate a private CA issued. mimid-server's `[peer_tls] roots` is
//! the same thing for its peers. INVENTED, NOT FROM SPEC: the live stream
//! is mimid's own protocol.
//!
//! The rustls configuration names its crypto provider, aws-lc-rs
//! (decision mimid-1wgh.26), rather than leaving tokio-tungstenite to
//! build one from the process default: a build in which rustls has both
//! aws-lc-rs and ring, as mimid-agent's does through reqwest, has no
//! process default unless something installs one, and rustls panics at
//! the first `wss:` connection.
//!
//! # Limitations
//!
//! - The Web PKI roots are the bundle compiled in, not the operating
//!   system's store.
//! - A root is trusted for every name, as a Web PKI root is: no name
//!   constraints are added.

use std::sync::Arc;

use tokio_tungstenite::Connector;

use crate::AgentError;

/// The trust the live stream's TLS connections use: the Web PKI roots and
/// any further roots ([`ServerTls::new`]).
#[derive(Clone)]
pub struct ServerTls {
    config: Arc<rustls::ClientConfig>,
    /// How many roots were given beside the Web PKI ones.
    extra_roots: usize,
}

impl std::fmt::Debug for ServerTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerTls")
            .field("extra_roots", &self.extra_roots)
            .finish_non_exhaustive()
    }
}

impl ServerTls {
    /// Trusts the Web PKI roots and each of `roots`, DER X.509 CA
    /// certificates; with none, the Web PKI roots alone.
    ///
    /// # Errors
    ///
    /// [`AgentError::Invalid`] if a root is not a certificate rustls can
    /// take as a trust anchor, naming which one by its place in `roots`
    /// (from 1).
    pub fn new(roots: &[Vec<u8>]) -> Result<Self, AgentError> {
        let mut store = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        for (index, der) in roots.iter().enumerate() {
            store
                .add(rustls::pki_types::CertificateDer::from(der.as_slice()).into_owned())
                .map_err(|error| {
                    AgentError::Invalid(format!(
                        "server root {} is not a usable CA certificate: {error}",
                        index + 1
                    ))
                })?;
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|error| AgentError::Invalid(format!("TLS: {error}")))?
            .with_root_certificates(store)
            .with_no_client_auth();
        Ok(Self {
            config: Arc::new(config),
            extra_roots: roots.len(),
        })
    }

    /// The connector for tokio-tungstenite.
    pub(crate) fn connector(&self) -> Connector {
        Connector::Rustls(Arc::clone(&self.config))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bytes that are no certificate are refused, naming their place.
    #[test]
    fn a_root_that_is_no_certificate_is_refused() {
        assert!(ServerTls::new(&[]).is_ok());
        let error = ServerTls::new(&[b"not a certificate".to_vec()]).unwrap_err();
        assert!(error.to_string().contains("server root 1"), "{error}");
    }
}
