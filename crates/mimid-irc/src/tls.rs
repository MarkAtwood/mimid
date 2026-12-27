//! The TLS listener's certificate, from the program's own `[tls]` files
//! (decision mimid-1wgh.270): the agent's ACME or local-CA
//! certificate is not shared with a front end out of its process.
//!
//! The files are read at start and again at each `REHASH` (and SIGHUP);
//! a connection keeps the certificate it started with.

use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};

use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

use crate::config::TlsTable;

/// Why a certificate could not be read.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TlsError {
    /// A file could not be read, or holds no PEM item of its kind.
    #[error("reading the {what} in {}: {detail}", path.display())]
    File {
        /// `certificate` or `key`.
        what: &'static str,
        /// The file.
        path: PathBuf,
        /// What is wrong, without the file's content.
        detail: String,
    },
    /// The key is not one the TLS library can sign with, or is not the
    /// key of the certificate chain's leaf.
    #[error("the key in {} cannot be used: {detail}", path.display())]
    Key {
        /// The key file.
        path: PathBuf,
        /// The library's reason.
        detail: String,
    },
    /// The TLS configuration could not be built.
    #[error("building the TLS configuration: {0}")]
    Config(String),
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Reads the chain and key `files` name, and checks that the key is the
/// leaf's.
fn load(files: &TlsTable) -> Result<CertifiedKey, TlsError> {
    let bad = |what, path: &Path, detail: String| TlsError::File {
        what,
        path: path.to_owned(),
        detail,
    };
    let chain = CertificateDer::pem_file_iter(&files.cert)
        .map_err(|e| bad("certificate", &files.cert, e.to_string()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| bad("certificate", &files.cert, e.to_string()))?;
    if chain.is_empty() {
        return Err(bad(
            "certificate",
            &files.cert,
            "no CERTIFICATE item".to_owned(),
        ));
    }
    // The key's own error would name nothing secret, but it is reduced
    // to its kind anyway: this line goes to the log.
    let key = PrivateKeyDer::from_pem_file(&files.key).map_err(|_| {
        bad(
            "key",
            &files.key,
            "no PEM private key could be read".to_owned(),
        )
    })?;
    // `from_der` and not `new`: it also refuses a key that is not the
    // leaf's (bead mimid-hehk.33), as a renewal caught between writing
    // the two files gives, rather than serving a pair no handshake can use.
    CertifiedKey::from_der(chain, key, &provider()).map_err(|e| TlsError::Key {
        path: files.key.clone(),
        detail: e.to_string(),
    })
}

/// The certificate in use, which a reload swaps.
#[derive(Debug)]
pub struct Certificate {
    files: TlsTable,
    key: RwLock<Arc<CertifiedKey>>,
}

impl ResolvesServerCert for Certificate {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(
            &self.key.read().unwrap_or_else(PoisonError::into_inner),
        ))
    }
}

impl Certificate {
    /// Reads `files`.
    ///
    /// # Errors
    ///
    /// [`TlsError::File`] if either file cannot be read or holds no PEM
    /// item of its kind, and [`TlsError::Key`] if the key is one the
    /// TLS library cannot sign with or is not the key of the chain's
    /// leaf.
    pub fn load(files: &TlsTable) -> Result<Arc<Self>, TlsError> {
        Ok(Arc::new(Self {
            files: files.clone(),
            key: RwLock::new(Arc::new(load(files)?)),
        }))
    }

    /// Reads the files again and serves what they now hold; on a failure
    /// the certificate in use stays.
    ///
    /// # Errors
    ///
    /// The same as [`Certificate::load`]: [`TlsError::File`] if either
    /// file cannot be read or holds no PEM item of its kind, and
    /// [`TlsError::Key`] if the key cannot be used with the chain's
    /// leaf.
    pub fn reload(&self) -> Result<(), TlsError> {
        let key = load(&self.files)?;
        *self.key.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(key);
        Ok(())
    }

    /// A server configuration that serves this certificate, as the agent
    /// builds its own: aws-lc-rs (decision mimid-1wgh.26), the library's
    /// safe default versions, no client certificates.
    ///
    /// # Errors
    ///
    /// [`TlsError::Config`].
    pub fn server_config(self: &Arc<Self>) -> Result<Arc<ServerConfig>, TlsError> {
        let config = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| TlsError::Config(e.to_string()))?
            .with_no_client_auth()
            .with_cert_resolver(Arc::clone(self) as Arc<dyn ResolvesServerCert>);
        Ok(Arc::new(config))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A self-signed certificate and its key, as PEM.
    fn pair() -> (String, String) {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["irc.example".to_owned()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    fn files(dir: &Path, cert: &str, key: &str) -> TlsTable {
        let files = TlsTable {
            cert: dir.join("cert.pem"),
            key: dir.join("key.pem"),
        };
        std::fs::write(&files.cert, cert).unwrap();
        std::fs::write(&files.key, key).unwrap();
        files
    }

    fn served(certificate: &Certificate) -> Vec<u8> {
        certificate
            .key
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .end_entity_cert()
            .unwrap()
            .to_vec()
    }

    /// Bead mimid-hehk.33: a certificate whose key is another's is
    /// refused at start, not served to handshakes that all fail.
    #[test]
    fn a_key_that_is_not_the_certificates_is_refused_at_start() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, _) = pair();
        let (_, other_key) = pair();
        let err = Certificate::load(&files(dir.path(), &cert, &other_key)).unwrap_err();
        assert!(matches!(err, TlsError::Key { .. }), "{err}");
    }

    /// Bead mimid-hehk.33: a reload that finds the certificate replaced
    /// and the key not yet is refused, and the old certificate stays.
    #[test]
    fn a_reload_of_a_mismatched_pair_keeps_the_old_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = pair();
        let files = files(dir.path(), &cert, &key);
        let certificate = Certificate::load(&files).unwrap();
        let before = served(&certificate);

        let (renewed, _) = pair();
        std::fs::write(&files.cert, &renewed).unwrap();
        let err = certificate.reload().unwrap_err();
        assert!(matches!(err, TlsError::Key { .. }), "{err}");
        assert_eq!(served(&certificate), before);

        // A matching pair is still taken.
        let (cert, key) = pair();
        std::fs::write(&files.cert, &cert).unwrap();
        std::fs::write(&files.key, &key).unwrap();
        certificate.reload().unwrap();
        assert_ne!(served(&certificate), before);
    }
}
