//! protocol-07 §5.10.2 `GET /proxyDownload/{downloadUrl}` (bead
//! mimid-1wgh.8): the hub fetches an asset for a downloading provider, so
//! the asset provider sees the hub, not the client.
//!
//! The hub "MUST verify that the host part of the downloadUrl is associated
//! with the asset server domain for one of its peer providers" so it is not
//! an open proxy. mimid's reading: the URL is `https`, its host is a domain
//! name (not an IP literal), and that host is a configured peer's domain or
//! a subdomain of one. Only configured peers may ask (as for `/notify`,
//! decision mimid-1wgh.7.4).
//!
//! The hub serves its own asset URLs (`{base}/assets/{blobId}`, bead
//! mimid-1wgh.14) from its store, with no fetch, to a peer as to its own
//! users ([`super::Hub::proxy_download`], [`super::Hub::fetch_asset`]);
//! the peer check still applies to a peer. A hub's own users skip the
//! requester check ([`check_url`]).
//!
//! The fetch sends no client headers, follows no redirects, and is bounded
//! in time ([`ASSET_TIMEOUT`]) and size ([`MAX_ASSET_LEN`] for
//! proxyDownload; a `FetchAsset` passes the lower limit its one-frame
//! answer must fit, [`crate::stream::blobs::MAX_FETCH_ASSET_LEN`]). The body is
//! returned as received, with the asset provider's `Content-Type`. The
//! asset hosts are peers', so the binary gives the hub a client
//! ([`client_builder`]) that trusts `[peer_tls] roots` as the peer client
//! does (bead mimid-9ebz).
//!
//! # Limitations
//!
//! - The asset hosts are inferred from the peer map; room-policy-04's
//!   `asset_policy` (download domains per provider) is not consulted,
//!   since the request names no room.
//! - No caching (§5.10.2 allows it) and no rate limit.
//! - A peer domain's DNS is trusted: a host under it that resolves to an
//!   internal address is fetched.
//! - Oblivious HTTP (§5.10.3) is not implemented.

use std::sync::OnceLock;
use std::time::Duration;

use axum::http::header::CONTENT_TYPE;

use super::HubError;
use crate::config::{BaseUrl, Domain};
use crate::peer::PeerClient;
use crate::store::BlobId;

/// The largest asset proxied. INVENTED, NOT FROM SPEC.
pub const MAX_ASSET_LEN: usize = 64 * 1024 * 1024;

/// How long one asset fetch may take. INVENTED, NOT FROM SPEC.
pub const ASSET_TIMEOUT: Duration = Duration::from_secs(60);

/// A proxied asset: the asset provider's `Content-Type`, if any, and the
/// body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asset {
    /// The `Content-Type` the asset provider sent.
    pub content_type: Option<String>,
    /// The body, as received.
    pub body: Vec<u8>,
}

/// Why a proxyDownload request is refused before any fetch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AssetRefusal {
    /// The requester is not a configured peer.
    #[error("the requester is not a configured peer")]
    NotAPeer,
    /// The download URL does not parse or is not `https`.
    #[error("the download URL is not an https URL")]
    NotHttps,
    /// The download URL's host is an IP address, not a domain name.
    #[error("the download URL's host is not a domain name")]
    NotADomain,
    /// The host is not a peer's domain or under one.
    #[error("the download URL's host is not a peer provider's")]
    NotAPeerHost,
}

/// Checks `download_url` for a request from `from` against the peer map
/// `peers` (see the module documentation), returning the URL to fetch.
///
/// # Errors
///
/// The [`AssetRefusal`] for the first check that fails.
pub fn check(
    peers: &PeerClient,
    from: &Domain,
    download_url: &str,
) -> Result<reqwest::Url, AssetRefusal> {
    if !peers.knows(from) {
        return Err(AssetRefusal::NotAPeer);
    }
    check_url(peers, download_url)
}

/// [`check`] without the requester check: the URL checks alone, for a
/// fetch this hub makes for one of its own users (bead mimid-1wgh.14).
///
/// # Errors
///
/// The [`AssetRefusal`] for the first check that fails; never
/// [`AssetRefusal::NotAPeer`].
pub fn check_url(peers: &PeerClient, download_url: &str) -> Result<reqwest::Url, AssetRefusal> {
    let url = reqwest::Url::parse(download_url).map_err(|_| AssetRefusal::NotHttps)?;
    if url.scheme() != "https" {
        return Err(AssetRefusal::NotHttps);
    }
    let host = url.host_str().ok_or(AssetRefusal::NotADomain)?;
    // An IPv6 literal keeps its brackets in host_str.
    if host.starts_with('[') || host.parse::<std::net::IpAddr>().is_ok() {
        return Err(AssetRefusal::NotADomain);
    }
    // The host or any parent of it with at least two labels.
    let labels: Vec<&str> = host.split('.').collect();
    let known = (0..labels.len().saturating_sub(1)).any(|start| {
        Domain::try_from(labels[start..].join(".")).is_ok_and(|domain| peers.knows(&domain))
    });
    if known {
        Ok(url)
    } else {
        Err(AssetRefusal::NotAPeerHost)
    }
}

/// The blob id of `url` if it is one of this server's own asset URLs,
/// `{base_url}/assets/{blobId}` exactly (the `assetUrl` template;
/// INVENTED, NOT FROM SPEC, bead mimid-1wgh.14).
pub fn local_asset_id(base_url: &BaseUrl, url: &str) -> Option<BlobId> {
    let id = url
        .strip_prefix(base_url.to_string().as_str())?
        .strip_prefix(ASSET_PATH)?;
    BlobId::parse(id).ok()
}

/// The path under the base URL at which the asset server serves blobs,
/// before the blob id.
pub const ASSET_PATH: &str = "/assets/";

/// An HTTP client for asset fetches, for [`super::Hub::with_asset_client`]:
/// no redirects, https only, bounded in time, trusting `roots` in
/// addition to the system's (`[peer_tls] roots`, read by
/// [`crate::peer::read_roots`]).
pub fn client_builder(roots: &[reqwest::Certificate]) -> reqwest::ClientBuilder {
    let builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .timeout(ASSET_TIMEOUT);
    if roots.is_empty() {
        builder
    } else {
        builder.tls_certs_merge(roots.to_vec())
    }
}

/// The HTTP client for asset fetches of a hub given none: the system's
/// roots alone ([`client_builder`]).
fn client() -> Result<&'static reqwest::Client, HubError> {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    if let Some(client) = CLIENT.get() {
        return Ok(client);
    }
    let client = client_builder(&[]).build().map_err(HubError::AssetFetch)?;
    Ok(CLIENT.get_or_init(|| client))
}

/// Fetches `url`, already [`check`]ed, with `client` or this module's
/// own, up to [`MAX_ASSET_LEN`] octets.
///
/// # Errors
///
/// [`HubError::AssetFetch`] if the request fails or the asset provider
/// answers with an HTTP error, [`HubError::AssetStatus`] for a redirect
/// (which is not followed), and [`HubError::AssetTooLarge`] if the body
/// exceeds [`MAX_ASSET_LEN`].
pub async fn fetch(client: Option<&reqwest::Client>, url: reqwest::Url) -> Result<Asset, HubError> {
    fetch_up_to(client, url, MAX_ASSET_LEN).await
}

/// [`fetch`] with the body limit `limit` in place of [`MAX_ASSET_LEN`].
///
/// A `Content-Length` over `limit` is refused before any body is read;
/// a body without one is counted as it arrives. This is how a
/// `FetchAsset` keeps its answer inside one live-stream frame while
/// proxyDownload keeps [`MAX_ASSET_LEN`] (bead mimid-hehk.305).
///
/// # Errors
///
/// As [`fetch`], with `limit` for [`MAX_ASSET_LEN`].
pub(crate) async fn fetch_up_to(
    client: Option<&reqwest::Client>,
    url: reqwest::Url,
    limit: usize,
) -> Result<Asset, HubError> {
    let client = match client {
        Some(client) => client,
        None => self::client()?,
    };
    let response = client.get(url).send().await.map_err(HubError::AssetFetch)?;
    if !response.status().is_success() {
        let status = response.status().as_u16();
        return Err(match response.error_for_status() {
            // reqwest reports 4xx and 5xx: keep its error, as before.
            Err(error) => HubError::AssetFetch(error),
            // A redirect the client did not follow; reqwest leaves a 1xx as
            // the final response too.
            Ok(_) => HubError::AssetStatus(status),
        });
    }
    if response
        .content_length()
        .is_some_and(|len| len > limit as u64)
    {
        return Err(HubError::AssetTooLarge);
    }
    let content_type = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let mut body = Vec::new();
    let mut response = response;
    while let Some(chunk) = response.chunk().await.map_err(HubError::AssetFetch)? {
        if body.len() + chunk.len() > limit {
            return Err(HubError::AssetTooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Asset { content_type, body })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Router;
    use axum::body::Body;
    use axum::http::{StatusCode, header};
    use axum::routing::get;

    use super::*;

    const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/tls");

    /// The fixture CA, trusted by the test asset client as `[peer_tls]
    /// roots` is in the binary (bead mimid-9ebz).
    fn ca() -> reqwest::Certificate {
        reqwest::Certificate::from_pem(&std::fs::read(format!("{FIXTURES}/ca.pem")).unwrap())
            .unwrap()
    }

    /// The shipped asset client ([`client_builder`]), finding
    /// `assets.b.example` at `addr`.
    fn client(addr: std::net::SocketAddr) -> reqwest::Client {
        client_builder(&[ca()])
            .resolve("assets.b.example", addr)
            .build()
            .unwrap()
    }

    fn server_config() -> Arc<rustls::ServerConfig> {
        crate::tls::server_config(&crate::tls::TlsConfig {
            cert: format!("{FIXTURES}/assets.pem").into(),
            key: format!("{FIXTURES}/assets.key").into(),
        })
        .unwrap()
    }

    async fn bind() -> (tokio::net::TcpListener, std::net::SocketAddr) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        (listener, addr)
    }

    fn serve(listener: tokio::net::TcpListener, config: Arc<rustls::ServerConfig>, app: Router) {
        tokio::spawn(crate::tls::serve(
            listener,
            config,
            app,
            std::future::pending(),
        ));
    }

    fn domain(name: &str) -> Domain {
        Domain::try_from(name.to_owned()).unwrap()
    }

    fn peers() -> PeerClient {
        PeerClient::new(
            &domain("a.example"),
            BTreeMap::from([(
                domain("b.example"),
                BaseUrl::try_from("https://mimi.b.example".to_owned()).unwrap(),
            )]),
        )
        .unwrap()
    }

    /// The shipped asset client follows no redirect: a `302` is a failed
    /// fetch, not a new URL to check. The second endpoint must stay
    /// untouched, and the hub maps the failure to `502 Bad Gateway` (the
    /// route is exercised in `tests/proxy_download.rs`).
    #[tokio::test]
    async fn the_shipped_asset_client_refuses_a_redirect() {
        let target_hits = Arc::new(AtomicUsize::new(0));
        let (listener, addr) = bind().await;
        let location = format!("https://assets.b.example:{}/target", addr.port());
        let app = Router::new()
            .route(
                "/start",
                get({
                    let location = location.clone();
                    move || {
                        let location = location.clone();
                        async move { (StatusCode::FOUND, [(header::LOCATION, location)]) }
                    }
                }),
            )
            .route(
                "/target",
                get({
                    let target_hits = Arc::clone(&target_hits);
                    move || {
                        let target_hits = Arc::clone(&target_hits);
                        async move {
                            target_hits.fetch_add(1, Ordering::SeqCst);
                            "the redirect target"
                        }
                    }
                }),
            );
        serve(listener, server_config(), app);

        let url = reqwest::Url::parse(&format!("https://assets.b.example:{}/start", addr.port()))
            .unwrap();
        let fetched = fetch(Some(&client(addr)), url).await;
        assert_eq!(target_hits.load(Ordering::SeqCst), 0);
        assert!(
            matches!(fetched, Err(HubError::AssetStatus(302))),
            "{fetched:?}"
        );
    }

    /// A declared length over [`MAX_ASSET_LEN`] is refused before any body
    /// is read.
    #[tokio::test]
    async fn the_asset_limit_refuses_a_long_content_length() {
        let app = Router::new().route(
            "/large",
            get(|| async {
                // The declared length and the body are both over the
                // limit; fetch refuses on the header, before reading it.
                let body = vec![0_u8; MAX_ASSET_LEN + 1];
                (
                    [(
                        header::CONTENT_LENGTH,
                        (MAX_ASSET_LEN as u64 + 1).to_string(),
                    )],
                    Body::from(body),
                )
            }),
        );
        let (listener, addr) = bind().await;
        serve(listener, server_config(), app);

        let url = reqwest::Url::parse(&format!("https://assets.b.example:{}/large", addr.port()))
            .unwrap();
        let fetched = fetch(Some(&client(addr)), url).await;
        assert!(
            matches!(fetched, Err(HubError::AssetTooLarge)),
            "{fetched:?}"
        );
    }

    /// With no `Content-Length`, the chunks are counted against
    /// [`MAX_ASSET_LEN`] as they arrive. This uses HTTP/1.1 so the body is
    /// on the wire chunked.
    #[tokio::test]
    async fn the_asset_limit_counts_a_chunked_body() {
        let app = Router::new().route(
            "/chunked",
            get(|| async {
                // 65 chunks of just over 1 MiB: 64 MiB plus a little.
                let chunks =
                    (0..65).map(|_| Ok::<_, std::io::Error>(vec![0_u8; MAX_ASSET_LEN / 64 + 1]));
                Body::from_stream(futures_util::stream::iter(chunks))
            }),
        );
        // `Body::from_stream` has no length; HTTP/1.1 frames it chunked.
        let mut config = server_config();
        Arc::get_mut(&mut config).unwrap().alpn_protocols = vec![b"http/1.1".to_vec()];
        let (listener, addr) = bind().await;
        serve(listener, config, app);

        let url = reqwest::Url::parse(&format!("https://assets.b.example:{}/chunked", addr.port()))
            .unwrap();
        let fetched = fetch(Some(&client(addr)), url).await;
        assert!(
            matches!(fetched, Err(HubError::AssetTooLarge)),
            "{fetched:?}"
        );
    }

    /// Exactly MAX_ASSET_LEN octets is still an asset.
    #[tokio::test]
    async fn the_asset_limit_accepts_a_body_at_the_limit() {
        let app = Router::new().route(
            "/at-limit",
            get(|| async {
                let chunks =
                    (0..64).map(|_| Ok::<_, std::io::Error>(vec![0_u8; MAX_ASSET_LEN / 64]));
                Body::from_stream(futures_util::stream::iter(chunks))
            }),
        );
        let mut config = server_config();
        Arc::get_mut(&mut config).unwrap().alpn_protocols = vec![b"http/1.1".to_vec()];
        let (listener, addr) = bind().await;
        serve(listener, config, app);

        let url = reqwest::Url::parse(&format!(
            "https://assets.b.example:{}/at-limit",
            addr.port()
        ))
        .unwrap();
        let fetched = fetch(Some(&client(addr)), url).await.unwrap();
        assert_eq!(fetched.body.len(), MAX_ASSET_LEN);
    }

    #[test]
    fn only_peers_may_ask_for_peer_hosted_https_assets() {
        let peers = peers();
        let b = domain("b.example");
        for ok in [
            "https://b.example/a/1",
            "https://assets.b.example/x?y=1",
            "https://deep.assets.b.example/z",
        ] {
            assert!(check(&peers, &b, ok).is_ok(), "{ok}");
        }
        for (url, why) in [
            ("http://assets.b.example/1", AssetRefusal::NotHttps),
            ("not a url", AssetRefusal::NotHttps),
            ("https://192.0.2.1/1", AssetRefusal::NotADomain),
            ("https://[2001:db8::1]/1", AssetRefusal::NotADomain),
            ("https://c.example/1", AssetRefusal::NotAPeerHost),
            ("https://b.example.evil/1", AssetRefusal::NotAPeerHost),
            ("https://evilb.example/1", AssetRefusal::NotAPeerHost),
        ] {
            assert_eq!(check(&peers, &b, url), Err(why), "{url}");
        }
        assert_eq!(
            check(&peers, &domain("c.example"), "https://b.example/1"),
            Err(AssetRefusal::NotAPeer)
        );
        // For a local user, the URL checks alone.
        assert!(check_url(&peers, "https://assets.b.example/1").is_ok());
        assert_eq!(
            check_url(&peers, "https://c.example/1"),
            Err(AssetRefusal::NotAPeerHost)
        );
    }

    #[test]
    fn local_asset_ids_are_exact_matches_of_the_template() {
        let base = BaseUrl::try_from("https://mimi.a.example".to_owned()).unwrap();
        let id = "AAECAwQFBgcICQoLDA0ODw";
        assert_eq!(
            local_asset_id(&base, &format!("https://mimi.a.example/assets/{id}"))
                .unwrap()
                .as_str(),
            id
        );
        for other in [
            format!("http://mimi.a.example/assets/{id}"),
            format!("https://mimi.a.example:443/assets/{id}"),
            format!("https://mimi.a.example.evil/assets/{id}"),
            format!("https://mimi.a.example/assets/{id}?x"),
            format!("https://mimi.a.example/assets/{id}/"),
            format!("https://mimi.a.example/asset/{id}"),
            "https://mimi.a.example/assets/short".to_owned(),
        ] {
            assert_eq!(local_asset_id(&base, &other), None, "{other}");
        }
    }

    /// `HubError::AssetRefused` says what was refused and leaves the
    /// reason to its source (bead mimid-hehk.128).
    #[test]
    fn a_refused_download_says_its_reason_once() {
        let error = crate::hub::HubError::AssetRefused(AssetRefusal::NotHttps);
        assert!(!crate::stream::repeats_source(&error), "{error}");
        assert_eq!(
            crate::stream::error_chain(&error),
            "proxyDownload refused: the download URL is not an https URL"
        );
    }
}
