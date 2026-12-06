//! `[server_tls] roots` (bead mimid-9ebz): the agent reaches a server
//! whose certificate a private CA issued only when that CA is one of its
//! roots.
//!
//! The server is the test provider behind a TLS front with the test
//! certificate (tests/fixtures/tls: `localhost`, issued by the test CA,
//! which no Web PKI root vouches for).
//!
//! Oracles: rustls's verdict on the chain (`UnknownIssuer` without the
//! CA); the daemon starting, which needs the server's `ProviderHello`
//! over that connection, with it.

#![forbid(unsafe_code)]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;

use common::{ALICE, config_toml, fixture, server};
use mimid_agent::{Config, Daemon};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

/// Serves TLS with the test certificate on a loopback port of its own,
/// passing each connection's bytes to `back`; its address.
async fn tls_front(back: SocketAddr) -> SocketAddr {
    let chain = CertificateDer::pem_file_iter(fixture("server.pem"))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_file(fixture("server.key")).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(chain, key)
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((inbound, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                // A refused handshake is what one of the tests wants.
                let Ok(mut inbound) = acceptor.accept(inbound).await else {
                    return;
                };
                let Ok(mut outbound) = tokio::net::TcpStream::connect(back).await else {
                    return;
                };
                let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
            });
        }
    });
    addr
}

/// alice's configuration with `server_url` at `https://localhost:<port>`
/// of `front` and `extra` after it.
fn alice_config(
    server: &common::Server,
    dir: &std::path::Path,
    front: SocketAddr,
    extra: &str,
) -> Config {
    let toml = config_toml(server, ALICE, dir, "from-allowed", extra);
    let plain = format!("server_url = \"{}\"", server.base);
    assert!(toml.contains(&plain));
    let toml = toml.replace(
        &plain,
        &format!("server_url = \"https://localhost:{}\"", front.port()),
    );
    Config::parse(&toml).unwrap()
}

/// Every error in `error`'s chain, written out.
fn chain(error: &(dyn std::error::Error + 'static)) -> String {
    let mut text = format!("{error:?}");
    let mut source = error.source();
    while let Some(next) = source {
        text.push_str(&format!(" / {next:?}"));
        source = next.source();
    }
    text
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_of_a_private_ca_is_reached_only_with_its_root() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let back: SocketAddr = server
        .base
        .strip_prefix("http://")
        .unwrap()
        .parse()
        .unwrap();
    let front = tls_front(back).await;

    // Without the root: the Web PKI roots do not lead to the test CA, and
    // a first start, with no saved hello, cannot start offline.
    let Err(refused) = Daemon::start(&alice_config(&server, dir.path(), front, "")).await else {
        panic!("the server's certificate is not trusted");
    };
    let text = chain(&refused);
    assert!(text.contains("UnknownIssuer"), "{text}");

    // With it: the live stream opens, and the daemon starts.
    let roots = format!(
        "[server_tls]\nroots = [\"{}\"]\n",
        fixture("ca.pem").display()
    );
    let config = alice_config(&server, dir.path(), front, &roots);
    assert_eq!(config.server_tls.roots, vec![fixture("ca.pem")]);
    let daemon = Daemon::start(&config).await.unwrap();
    drop(daemon);
}
