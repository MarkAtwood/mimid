//! `mimid`: the MIMI provider server of the mimid reference implementation.
//!
//! One binary plays both MIMI roles at once: hub for the rooms this provider
//! hosts and follower for rooms hosted elsewhere (decision mimid-1wgh.15).
//! It serves the directory document of draft-ietf-mimi-protocol-07 §5.1 at
//! `/.well-known/mimi-protocol-directory`, routes the hub and follower
//! endpoints, and runs fanout, a worker per destination, delivering to the
//! configured peers and, for this provider's own domain, to the follower
//! in-process.
//!
//! Usage: `mimid <config.toml>`. See `mimid_server::config` for the file
//! format. `mimid admin <config.toml> <command>` is a client of the running
//! server's local control listener instead; see `mimid_server::admin`.
//!
//! Environment:
//!
//! - `RUST_LOG` filters the log and defaults to `info`.
//! - `MIMID_LOG_FORMAT` selects the log format on standard output: `text`
//!   (the default, also when unset or empty) or `json`, one JSON object per
//!   line with each INFO, WARN and ERROR event's stable name. Any other
//!   value stops `mimid` at startup. See [`mimid_telemetry::logging`].
//!
//! With `[telemetry]` in the configuration, spans, the events `RUST_LOG`
//! keeps and mimid's metrics also go to an OpenTelemetry collector over
//! OTLP/HTTP; see [`mimid_telemetry`].
//!
//! # Limitations
//!
//! - Providers are authenticated by [`mimid_server::provider_auth`]
//!   (`enforce` by default). Its mechanisms, and the peer-testing status
//!   of protocol-07 §4.1's mutually authenticated TLS, are stated once
//!   in [`mimid_server`]'s `# Limitations`.
//! - Peer providers are found through the configured peer map, not DNS.
//! - The listener speaks plain HTTP unless `[tls]` is configured, when it
//!   serves HTTPS and asks for client certificates ([`mimid_server::tls`]).
//! - `/notify` is accepted only from configured peers (decision
//!   mimid-1wgh.7.4), so fanout from any other provider is refused (`403`).
//! - The live stream ([`mimid_server::stream`]) is how local users'
//!   agents reach the server: they publish KeyPackages, fetch other
//!   users', create rooms hosted here, update, send to and unbind rooms,
//!   fetch a room's GroupInfo for an external join, upload and fetch
//!   attachments, and receive what arrives for them.
//! - The hub, follower, relay and fanout worker each have their own
//!   [`PeerClient`], so each fetches and caches peer directories
//!   separately.
//! - SIGINT and SIGTERM stop it gracefully and alike, once logging is set
//!   up; one that arrives during startup stops it as soon as it serves. A
//!   signal before that (while the configuration loads) kills it. Unix
//!   only. On the signal it stops accepting connections and ends every
//!   live stream at once; requests in flight get
//!   [`SHUTDOWN_GRACE`] to finish, and whatever is still running then is
//!   abandoned and the process exits (bead mimid-9q1u). The background
//!   sweeps and the catch-up probe are stopped before the database
//!   closes, mid-pass if need be; the next start sweeps what is left
//!   (bead mimid-hehk.340).
//! - SIGUSR1 logs the server's state as one `state_dump` event, and
//!   SIGUSR2 switches the log to `debug` and back (`log_level_changed`;
//!   bead mimid-1wgh.196). Both are handled from the start of `main`;
//!   one that arrives before that, while the process is still being
//!   loaded, takes the default action and ends it. The dump leaves out
//!   the number of open live-stream connections, which has no accessor,
//!   and the depth of the fanout queue, which `mimid admin <config> views
//!   outbox` shows (`Store::outbox_depths`).
//! - On shutdown the fanout workers are abandoned mid-request; the row is
//!   sent again on the next start.
//! - The hub's signing and franking keys are stored unencrypted in the
//!   database file. It is created mode 0600; the store refuses to open one
//!   that grants others any access (mode bits 0o007) unless
//!   `allow_world_access_to_state` is set, and warns about one its group
//!   can access (0o070). `[provider_auth] key_file` is held to the same
//!   rule when it holds the request-signing key instead.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use base64::Engine;
use mimid_server::config::{Config, Domain};
use mimid_server::directory::directory;
use mimid_server::follower::Follower;
use mimid_server::follower::key_packages::KeyPackages;
use mimid_server::follower::relay::Relay;
use mimid_server::http::router_with_admission;
use mimid_server::httpsig::SigningKey;
use mimid_server::hub::HubRequirements;
use mimid_server::hub::fanout::Fanout;
use mimid_server::hub::{Clock, Hub, SystemClock};
use mimid_server::peer::PeerClient;
use mimid_server::peer_clock::{self, PeerClocks};
use mimid_server::provider_auth::{
    AuthMode, HickoryTxtResolver, PkixCertificates, ProviderAuth, RequestSigner, TxtResolver,
    check_validation,
};
use mimid_server::store::Store;
use mimid_server::stream::blobs::BlobSweeper;
use mimid_server::stream::{self, StreamOptions};
use mimid_server::tls::ProxyPolicy;
use mimid_telemetry::Telemetry;
use mimid_telemetry::logging::{LogFormat, LogLevel, log_layer};
use tokio::signal::unix::{Signal, SignalKind, signal};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// How long after SIGINT or SIGTERM the requests in flight, the local
/// control listener and the database get to finish before `mimid` exits
/// without them (bead mimid-9q1u). Push streams do not count against it:
/// they end as soon as shutdown starts. INVENTED, NOT FROM SPEC.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // `mimid admin <config.toml> <command> ...`: a client of the local
    // control listener, not a server (bead mimid-1wgh.47.6).
    let all: Vec<String> = std::env::args().skip(1).collect();
    if all.first().map(String::as_str) == Some("admin") {
        let Some(config_path) = all.get(1) else {
            bail!("usage: mimid admin <config.toml> <command> [arguments]");
        };
        let config = Config::load(std::path::Path::new(config_path))
            .with_context(|| format!("loading {config_path}"))?;
        let body =
            mimid_server::admin::run(config.local_listen, config.local_token.as_ref(), &all[2..])
                .await?;
        println!("{body}");
        return Ok(());
    }
    // First of all, before anything that can take time: until these are
    // installed, SIGUSR1 and SIGUSR2 end the process (bead
    // mimid-1wgh.196). A failure is logged once there is a log.
    let started = Instant::now();
    let diagnostic = DiagnosticSignals::install();
    let format = LogFormat::from_env()?;
    let mut args = std::env::args_os().skip(1);
    let (Some(config_path), None) = (args.next().map(PathBuf::from), args.next()) else {
        bail!("usage: mimid <config.toml>");
    };
    // The configuration comes first, since it says where telemetry goes;
    // an error loading it is printed by the runtime (bead mimid-ndov).
    let config = Config::load(&config_path)?;
    let telemetry = Telemetry::new(config.telemetry.as_ref(), config.domain.as_str())
        .context("starting telemetry")?;
    // Kept as directives, not as one `EnvFilter`, because each layer
    // needs its own: `[telemetry] span_level` asks the collector for
    // spans the text log does not print, and a filter on the subscriber
    // would refuse them before any layer saw them (decision
    // mimid-1wgh.46.20.1.2). An unparsable `RUST_LOG` falls back to
    // `info`, as it did when `try_from_default_env` chose it, and comes
    // back in `rejected` to be reported once the subscriber is installed
    // (bead mimid-hehk.224).
    //
    // The WebSocket layer writes frames, the live stream's bearer token
    // among them, at TRACE: `directives_from_env` caps them whatever
    // RUST_LOG says.
    let logs = mimid_telemetry::logging::directives_from_env();
    let log_directives = logs.directives;
    // A registry rather than `fmt()`'s subscriber: every layer here has
    // a filter of its own, which only a registry supports. SIGUSR2
    // changes the log layer's alone.
    let (log, log_level) = log_layer(format, &log_directives, std::io::stdout);
    tracing_subscriber::registry()
        .with(log)
        .with(telemetry.layers(&log_directives))
        .init();
    // The first thing the log says, before the server's own lines: the
    // filter in force is not the one the operator asked for. A bad
    // MIMID_LOG_FORMAT stops the start, but a filter has a usable
    // default and a server is not worth refusing to start over one
    // (bead mimid-hehk.224).
    if let Some(filter) = &logs.rejected {
        tracing::warn!(
            name: "log_filter_invalid",
            filter = filter.as_str(),
            "RUST_LOG does not parse; the default filter is in force"
        );
    }
    // Before any other startup work, so a signal from here on shuts down
    // cleanly (bead mimid-8jsy).
    let signals = shutdown_signal();
    // Set once the database is open; a SIGUSR1 before then says so.
    let serving: Arc<OnceLock<DumpSources>> = Arc::new(OnceLock::new());
    tokio::spawn(diagnostic.run(
        log_level,
        Arc::clone(&serving),
        config.peers.keys().cloned().collect(),
        started,
    ));
    if let Some(telemetry_config) = &config.telemetry {
        tracing::info!(
            name: "telemetry_configured",
            endpoint = telemetry_config.endpoint,
            traces = telemetry_config.traces,
            logs = telemetry_config.logs,
            metrics = telemetry_config.metrics,
            // Which spans the collector gets, which is not always what
            // the log prints (decision mimid-1wgh.46.20.1.2).
            span_level = telemetry_config.span_level.as_deref().unwrap_or(&log_directives),
            "OpenTelemetry export configured"
        );
    }
    // Everything that can fail from here runs inside `serve`, so its
    // failure is an event in the log and the export like any other,
    // and the flush below runs whatever happened. A `?` here would
    // leave only the runtime's print on stderr and skip the flush,
    // losing the buffered records about the failure itself (bead
    // mimid-hehk.224).
    let served = serve(&config, signals, &serving).await;
    if let Err(error) = &served {
        tracing::error!(
            name: "server_stopped_with_error",
            error = error.as_ref() as &dyn std::error::Error,
            "mimid stopped with an error"
        );
    }
    tracing::info!(name: "server_stopped", "mimid stopped");
    for failure in telemetry.shutdown() {
        tracing::warn!(
            name: "telemetry_flush_failed",
            failure,
            "telemetry not flushed at shutdown"
        );
    }
    served
}

/// Opens the store and serves until a signal stops it: every fallible
/// step after the subscriber is installed, so one place logs what went
/// wrong (bead mimid-hehk.224).
///
/// `serving` is set once the database is open, for the SIGUSR1 handler
/// that was spawned before this.
///
/// # Errors
///
/// Whatever stopped the server: opening the database, reading a key or
/// an anchor, binding a listener, or serving.
async fn serve(
    config: &Config,
    signals: impl Future<Output = ()> + Send + 'static,
    serving: &Arc<OnceLock<DumpSources>>,
) -> anyhow::Result<()> {
    // The process-wide did:webvh log cache's share of memory, from the
    // memory available now and again whenever the cache is about to grow,
    // at most once a second (beads mimid-hehk.289, mimid-hehk.321,
    // mimid-hehk.328): mimi-mls does no I/O, so it calls this to read
    // it. Without `/proc/meminfo` (not Linux) it keeps its fallback
    // share, mimi_mls::didwebvh::LOG_CACHE_FALLBACK_SHARE (256 MiB).
    match mimi_mls::didwebvh::set_log_cache_memory_source(read_mem_available) {
        Some((available, share)) => tracing::info!(
            name: "did_webvh_cache_sized",
            available,
            share,
            "did:webvh log cache sized from available memory"
        ),
        None => tracing::warn!(
            name: "did_webvh_cache_sized",
            share = mimi_mls::didwebvh::LOG_CACHE_FALLBACK_SHARE,
            "available memory unknown; the did:webvh log cache keeps its fixed fallback share"
        ),
    }

    let world_access = if config.allow_world_access_to_state {
        mimid_server::store::WorldAccess::Allow
    } else {
        mimid_server::store::WorldAccess::Refuse
    };
    let store = Store::open_with_access(&config.database, &config.domain, world_access)
        .await
        .with_context(|| format!("opening database {}", config.database.display()))?
        // Before any clone: every handle the server makes enforces the
        // same cap (decision mimid-1wgh.360).
        .with_outbox_limits(config.fanout_outbox.limits());
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    // This server's key for signing requests to peers (bead mimid-75nk.1).
    // From `[provider_auth] key_file` when the operator supplies one, so
    // they hold the provider's identity and can back it up or move it
    // (bead mimid-75nk.13); otherwise made on first start and kept in the
    // database.
    let seed = match config.provider_auth.key_file.as_deref() {
        Some(path) => {
            mimid_server::provider_auth::read_signing_seed_with_access(path, world_access)
                .with_context(|| format!("reading the request-signing key {}", path.display()))?
        }
        None => {
            store
                .provider_signing_seed_or_insert(|| {
                    mimi_mls::label::random_array::<32>()
                        .context("generating the request-signing key")
                })
                .await?
        }
    };
    let signer = Arc::new(RequestSigner::new(
        SigningKey::from_seed(&seed),
        config.provider_auth.selector.clone(),
    ));
    drop(seed);
    // One clock tracker for every peer client and the request middleware.
    let clocks = PeerClocks::new(
        config.peers.keys().cloned(),
        Duration::from_secs(config.peer_clock_tolerance_secs),
    );
    // docs/design/peer-posture.md; decision mimid-1wgh.371. The stopgap
    // list of bead mimid-dcha is read as mode `allow`, with a warning.
    mimid_server::peer_posture::warn_legacy(&config.unfranked_peers);
    let posture = Arc::new(
        mimid_server::peer_posture::PeerPosture::open(
            store.clone(),
            config.domain.clone(),
            Arc::clone(&clock),
            &config.franking,
            &config.unfranked_peers,
            config
                .peers
                .keys()
                .map(|peer| peer.as_str().to_owned())
                .collect(),
        )
        .await
        .context("reading the peer posture")?,
    );
    // Only this sets it, once.
    let _ = serving.set(DumpSources {
        store: store.clone(),
        clocks: Arc::clone(&clocks),
    });
    // Peers on the mimi-protocol #190 extension points (bead
    // mimid-1wgh.55.5); protocol-07 for every other.
    let wire_profiles: BTreeMap<Domain, mimi_protocol::WireProfile> = config
        .wire_profiles
        .iter()
        .map(|(domain, setting)| (domain.clone(), (*setting).into()))
        .collect();
    let peers = || {
        PeerClient::with_tls(&config.domain, config.peers.clone(), &config.peer_tls)
            .map(|client| {
                client
                    .with_clocks(Arc::clone(&clocks))
                    .with_signer(Arc::clone(&signer))
                    .with_wire_profiles(wire_profiles.clone())
                    .with_posture(Arc::clone(&posture))
            })
            .context("building the peer client")
    };
    let key_packages = Arc::new(
        KeyPackages::new(store.clone(), config.domain.clone(), Arc::clone(&clock))
            .with_did_webvh(config.did_webvh)
            .with_last_resort_reuse(config.reuse_last_resort_key_packages)
            .with_inbound_key_material_limits(config.inbound_key_material_rate.limits()),
    );
    let follower = Arc::new(
        Follower::new(config.domain.clone(), store.clone(), Arc::clone(&clock))
            .with_peers(peers()?)
            .with_key_packages(Arc::clone(&key_packages))
            .with_limits(config.field_limits())
            .with_posture(Arc::clone(&posture)),
    );
    // The hub's own domain is delivered to the follower in-process
    // (decision mimid-1wgh.6.17).
    let fanout = Fanout::new(
        store.clone(),
        config.domain.clone(),
        peers()?,
        Arc::clone(&follower),
        Arc::clone(&clock),
    )
    .with_batching(config.fanout_batch.batching())
    .with_retry_policy(config.fanout_retry.policy())
    .with_posture(Arc::clone(&posture))
    .spawn();
    // Asset fetches go to peers' asset hosts, so they trust the peer
    // roots too (bead mimid-9ebz).
    let peer_roots =
        mimid_server::peer::read_roots(&config.peer_tls).context("reading [peer_tls] roots")?;
    let asset_client = mimid_server::hub::assets::client_builder(&peer_roots)
        .build()
        .context("building the asset client")?;
    let hub = Arc::new(
        Hub::open_with_requirements(
            store.clone(),
            config.domain.clone(),
            Arc::clone(&clock),
            HubRequirements::new(config.require_franking, config.require_room_policy)
                .with_did_webvh(config.did_webvh),
        )
        .await
        .context("starting the hub")?
        .with_fanout(fanout)
        .with_posture(Arc::clone(&posture))
        .with_peers(peers()?)
        .with_base_url(config.base_url.clone())
        .with_local_key_material(Arc::clone(&key_packages) as _)
        .with_limits(config.field_limits())
        .with_admission(config.admission.limits())
        .with_wire_profiles(wire_profiles.clone())
        .with_asset_client(asset_client),
    );
    // The KeyPackages is the hub's local key material, so the hub owns
    // it; a Weak reference back is what makes hosted-room contact
    // possible without a strong cycle (decision mimid-1wgh.369).
    key_packages.set_contact_oracle(&hub);
    if follower
        .set_relay(Relay::new(Arc::clone(&hub), peers()?))
        .is_err()
    {
        bail!("the follower already has a relay");
    }

    // The live stream shares the protocol listener (decision
    // mimid-1wgh.12.28).
    let mut stream_options = StreamOptions::default();
    stream_options.max_key_packages = config.max_key_packages;
    // Fired when shutdown starts, so open live streams end and the
    // graceful shutdown below can finish.
    let (stop_streams, streams_stopped) = tokio::sync::watch::channel(false);
    stream_options.stop = Some(streams_stopped.clone());
    let mut stopping = streams_stopped;
    let shutdown = async move {
        signals.await;
        let _ = stop_streams.send(true);
    };
    stream_options.clock = Arc::clone(&clock);
    // Uploads expire (decision mimid-1wgh.67); the sweep runs until shutdown,
    // and the live stream says when (assetLifetime).
    stream_options.asset_lifetime = Some(config.blob_lifetime_secs);
    let blob_sweep = BlobSweeper::new(
        store.clone(),
        Arc::clone(&clock),
        Duration::from_secs(config.blob_lifetime_secs),
    )
    .spawn();
    // Messages expire (decision mimid-1wgh.82): the sweep runs until shutdown,
    // and the live stream says when (messageRetention).
    stream_options.message_retention = config.message_retention_secs.seconds();
    // Bead mimid-e64f.21.
    stream_options.key_material_limit = config.key_material_rate.limit();
    // Bead mimid-1wgh.6.95: each local account's queue.
    stream_options.admission = Arc::new(
        mimid_server::admission::Accounts::new(config.admission.limits())
            .with_places_by_user(config.admission.accounts.clone()),
    );
    // Unanswered consent requests and destroyed Consent records end with
    // the same window (bead mimid-hehk.301).
    let consent_sweep = config
        .message_retention_secs
        .seconds()
        .map(|seconds| follower.spawn_consent_sweep(Duration::from_secs(seconds)));
    let message_sweep = config.message_retention_secs.seconds().map(|seconds| {
        mimid_server::retention::MessageSweeper::new(
            store.clone(),
            Arc::clone(&clock),
            Duration::from_secs(seconds),
        )
        // Bead mimid-hehk.302: idle rooms close on the same window.
        .with_hub(Arc::clone(&hub))
        .spawn()
    });
    // Decision mimid-1wgh.37.104.11: a follower cannot tell from its own
    // state that it missed a room's MOST RECENT fanout, because nothing
    // later arrives to reveal the jump. The probe asks. It runs once at
    // once, for a provider that was down, and then on its interval, for
    // one that never restarts.
    let catch_up_probe = (config.catch_up_probe_secs > 0)
        .then(|| follower.spawn_probe(Duration::from_secs(config.catch_up_probe_secs)));
    // Clean-room finding C6: idle signature keys are unbound; expired
    // KeyPackages are deleted with or without that (bead
    // mimid-hehk.312). The sweep runs until shutdown.
    let idle_client_sweep = mimid_server::client_idle::IdleClientSweeper::new(
        Arc::clone(&key_packages),
        config
            .client_idle_unbind_secs
            .seconds()
            .map(Duration::from_secs),
    )
    .spawn();
    // Ended before the store closes (bead mimid-hehk.340).
    let background: Vec<_> = [Some(blob_sweep), Some(idle_client_sweep)]
        .into_iter()
        .chain([consent_sweep, message_sweep, catch_up_probe])
        .flatten()
        .collect();
    let stream = stream::router(
        &config.base_url,
        store.clone(),
        Arc::clone(&hub),
        Arc::clone(&follower),
        stream_options,
    )
    .context("building the live stream router")?;
    // The protocol listener's connections, limited by source address
    // before authentication; a trusted proxy's addresses are exempt
    // (decision mimid-1wgh.365). One admission for the router, the
    // authentication layer, which refuses a boxed peer's known
    // certificate before reading its body (decision mimid-1wgh.361), and
    // the admin view of peers.
    let connections = Arc::new(
        mimid_server::connections::Connections::new(config.admission.connection_limits())
            .with_proxies(
                config
                    .trusted_proxy
                    .as_ref()
                    .map_or(&[][..], |proxy| &proxy.addresses),
            ),
    );
    // Every listener shares one budget of accepted connections, computed
    // from RLIMIT_NOFILE less the descriptors the process needs for its
    // database, blob files and outgoing peer connections, one more per
    // configured peer (bead mimid-hehk.339).
    let connection_budget =
        mimid_server::budget::ConnectionBudget::from_rlimit_with_reserved(config.peers.len());
    let admission = Arc::new(
        mimid_server::admission::Peers::new(config.admission.limits())
            .with_connections(Arc::clone(&connections))
            .with_blocked(config.admission.blocked()),
    );
    // The local control listener, loopback only (bead mimid-1wgh.47).
    let (stop_local, local_stopped) = tokio::sync::watch::channel(());
    let local = match config.local_listen {
        Some(addr) => {
            if !addr.ip().is_loopback() {
                bail!("local_listen {addr} is not a loopback address");
            }
            let listener = tokio::net::TcpListener::bind(addr)
                .await
                .with_context(|| format!("binding local_listen {addr}"))?;
            let port = listener.local_addr()?.port();
            tracing::info!(
                name: "local_listening",
                local_listen = %addr,
                "local control listener on"
            );
            if config.local_token.is_none() {
                tracing::warn!(
                    name: "local_listen_without_token",
                    local_listen = %addr,
                    "local_listen is set without local_token: any process on this host \
                     can call the local control routes; set local_token"
                );
            }
            let mut stopped = local_stopped;
            Some(tokio::spawn(mimid_server::net::serve_local(
                listener,
                // The Host and Origin checks outermost, before the
                // token (beads mimid-hehk.55, mimid-hehk.343).
                mimid_server::local::loopback_host_only(
                    mimid_server::local::router_with_signer(
                        Arc::clone(&hub),
                        store.clone(),
                        config.local_token.clone(),
                        Some(Arc::clone(&signer)),
                    )
                    .merge(mimid_server::local::peers_router(
                        Arc::clone(&admission),
                        config.local_token.clone(),
                    )),
                    port,
                ),
                Arc::clone(&connection_budget),
                async move {
                    let _ = stopped.changed().await;
                },
            )))
        }
        None => None,
    };
    // Provider authentication on the protocol routes only (bead
    // mimid-75nk.1); live stream clients authenticate with bearer tokens.
    let mut provider_auth =
        ProviderAuth::new(&config.provider_auth, &config.base_url, Arc::clone(&clock));
    // One validating resolver for DNS key records and TLSA records.
    if config.provider_auth.dns_keys || config.provider_auth.dane {
        match HickoryTxtResolver::new(&config.provider_auth.dns_servers) {
            Ok(resolver) => {
                let resolver = Arc::new(resolver);
                // In the background: a slow resolver does not hold up start.
                let check = Arc::clone(&resolver);
                tokio::spawn(async move { check_validation(check.as_ref()).await });
                provider_auth = provider_auth
                    .with_dns(Arc::clone(&resolver) as Arc<dyn TxtResolver>)
                    .with_dane(resolver);
            }
            Err(error) => tracing::warn!(
                name: "provider_auth_dns_unavailable",
                error = &error as &dyn std::error::Error,
                "no DNS resolver; DNS-published provider keys and DANE are off"
            ),
        }
    }
    let pkix = PkixCertificates::new(&config.provider_auth)
        .context("reading [provider_auth] pkix_anchors")?;
    let (global_anchors, peer_anchors) = pkix.as_ref().map_or((0, 0), PkixCertificates::counts);
    if let Some(pkix) = pkix {
        provider_auth = provider_auth.with_pkix(pkix);
    }
    let provider_auth = Arc::new(provider_auth.with_admission(Arc::clone(&admission)));
    tracing::info!(
        name: "provider_auth_configured",
        mode = ?config.provider_auth.mode,
        selector = signer.selector(),
        dns_keys = config.provider_auth.dns_keys,
        dane = config.provider_auth.dane,
        require_dnssec = config.provider_auth.require_dnssec,
        global_anchors,
        peer_anchors,
        client_certificate = config.peer_tls.identity.is_some(),
        // Which peers it is actually presented to, which is none unless
        // they asked (bead mimid-75nk.14).
        client_certificate_peers = config.peer_tls.presenting_to().len(),
        peer_roots = config.peer_tls.roots.len(),
        public_key = %base64::engine::general_purpose::STANDARD.encode(signer.public_key().to_bytes()),
        trusted_peers = config.provider_auth.peers.values().filter(|p| !p.keys.is_empty()).count(),
        observed_peers = config.provider_auth.peers.values().filter(|p| p.mode == Some(AuthMode::Observe)).count(),
        "provider authentication configured"
    );
    // A forwarded client certificate is taken from a trusted proxy only,
    // before provider authentication reads it (bead mimid-75nk.4).
    let proxy_policy =
        ProxyPolicy::new(config.trusted_proxy.as_ref()).context("reading [trusted_proxy]")?;
    let app = router_with_admission(directory(&config.base_url), hub, follower, admission)
        .layer(axum::middleware::from_fn_with_state(
            provider_auth,
            mimid_server::provider_auth::check,
        ))
        .layer(axum::middleware::from_fn_with_state(
            proxy_policy.clone(),
            mimid_server::tls::forwarded_certificate,
        ))
        .layer(axum::middleware::from_fn_with_state(
            proxy_policy,
            mimid_server::tls::forwarded_client,
        ))
        .merge(stream)
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(&clocks),
            peer_clock::check_request,
        ));

    let listener = tokio::net::TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("binding {}", config.listen))?;
    tracing::info!(
        name: "server_listening",
        domain = %config.domain,
        listen = %config.listen,
        base_url = %config.base_url,
        tls = config.tls.is_some(),
        trusted_proxy = config.trusted_proxy.is_some(),
        peers = config.peers.len(),
        "mimid listening"
    );

    let tls = match &config.tls {
        Some(tls) => Some(mimid_server::tls::server_config(tls).context("reading [tls]")?),
        None => None,
    };
    let serve_and_close = async {
        // With [tls], mimid terminates TLS and asks for client
        // certificates (bead mimid-75nk.4); without, plain HTTP, whose
        // connection info lets a trusted proxy's address be recognised.
        // Either way each source address is limited at accept (decision
        // mimid-1wgh.365).
        mimid_server::net::serve(listener, tls, app, connections, connection_budget, shutdown)
            .await;
        if let Some(local) = local {
            // Nothing waits for a stop if the receiver is gone already.
            let _ = stop_local.send(());
            local.await.context("joining the local control listener")?;
        }
        close_store(background, &store).await;
        anyhow::Ok(())
    };
    // Resolves SHUTDOWN_GRACE after shutdown starts. Without it a request
    // whose client never finished sending it held the process up for good
    // (bead mimid-9q1u).
    let grace_over = async {
        if stopping.wait_for(|stopping| *stopping).await.is_err() {
            std::future::pending::<()>().await;
        }
        tokio::time::sleep(SHUTDOWN_GRACE).await;
    };
    tokio::select! {
        result = serve_and_close => result?,
        () = grace_over => tracing::warn!(
            name: "shutdown_grace_expired",
            grace_secs = SHUTDOWN_GRACE.as_secs(),
            "requests still in flight after the shutdown grace period are abandoned"
        ),
    }
    Ok(())
}

/// Installs the SIGINT and SIGTERM handlers now and returns a future that
/// resolves on the first of them, including one that arrived before it was
/// first polled. Installing them at the start of `main` rather than when
/// the serving loop first polls the future closes the window in which a
/// signal took the default action and killed the process (bead
/// mimid-8jsy). A signal during startup is kept and stops the server as
/// soon as it serves. If a handler cannot be installed, logs the failure
/// and waits for the other signal only; if neither can be, never resolves,
/// so the server keeps running rather than exiting at once.
fn shutdown_signal() -> impl Future<Output = ()> {
    let install = |kind: SignalKind, name: &'static str| match signal(kind) {
        Ok(signal) => Some(signal),
        Err(error) => {
            tracing::error!(
                name: "shutdown_signal_unavailable",
                error = &error as &dyn std::error::Error,
                signal = name,
                "cannot listen for the signal; graceful shutdown on it disabled"
            );
            None
        }
    };
    let interrupt = install(SignalKind::interrupt(), "SIGINT");
    let terminate = install(SignalKind::terminate(), "SIGTERM");
    async move {
        let wait = |signal: Option<Signal>| async move {
            match signal {
                Some(mut signal) => {
                    signal.recv().await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        let signal = tokio::select! {
            () = wait(interrupt) => "SIGINT",
            () = wait(terminate) => "SIGTERM",
        };
        tracing::info!(name: "shutdown_requested", signal, "shutting down");
    }
}

/// What the SIGUSR1 dump reads, once the database is open.
struct DumpSources {
    store: Store,
    clocks: Arc<PeerClocks>,
}

/// SIGUSR1 and SIGUSR2, installed at the start of `main` (bead
/// mimid-1wgh.196): each one's default action ends the process, and a
/// stray one must not. A signal that arrives before [`Self::run`] is
/// polled is kept and handled then.
struct DiagnosticSignals {
    dump: Option<Signal>,
    level: Option<Signal>,
    /// The handlers that could not be installed, logged by
    /// [`Self::run`], since there is no log yet when they are installed.
    failures: Vec<(&'static str, std::io::Error)>,
}

impl DiagnosticSignals {
    fn install() -> Self {
        let mut failures = Vec::new();
        let mut install = |kind: SignalKind, name: &'static str| match signal(kind) {
            Ok(signal) => Some(signal),
            Err(error) => {
                failures.push((name, error));
                None
            }
        };
        let dump = install(SignalKind::user_defined1(), "SIGUSR1");
        let level = install(SignalKind::user_defined2(), "SIGUSR2");
        Self {
            dump,
            level,
            failures,
        }
    }

    /// Logs the state on every SIGUSR1 ([`log_state`], in a task of its
    /// own, since it reads the database) and switches the log level on
    /// every SIGUSR2 ([`toggle_log_level`]). Never returns.
    async fn run(
        self,
        level: LogLevel,
        serving: Arc<OnceLock<DumpSources>>,
        peers: Vec<Domain>,
        started: Instant,
    ) {
        let Self {
            mut dump,
            level: mut toggle,
            failures,
        } = self;
        for (signal, error) in failures {
            tracing::error!(
                name: "diagnostic_signal_unavailable",
                error = &error as &dyn std::error::Error,
                signal,
                "cannot listen for the signal; a stray one ends the process"
            );
        }
        let peers = Arc::new(peers);
        loop {
            tokio::select! {
                () = next(&mut dump) => {
                    tokio::spawn(log_state(started, Arc::clone(&serving), Arc::clone(&peers)));
                }
                () = next(&mut toggle) => toggle_log_level(&level),
            }
        }
    }
}

/// Resolves on `signal`'s next delivery; never, if there is no handler.
async fn next(signal: &mut Option<Signal>) {
    match signal {
        Some(handler) => {
            if handler.recv().await.is_none() {
                // The runtime's signal driver is gone: nothing more comes.
                *signal = None;
                std::future::pending::<()>().await;
            }
        }
        None => std::future::pending::<()>().await,
    }
}

/// SIGUSR1: the server's state as one INFO event, `state_dump` (bead
/// mimid-1wgh.196), from accessors that already exist: the configured
/// peers and how many are skewed now ([`PeerClocks::is_skewed`]), the
/// local accounts, the rooms hosted here, and the events of the hub's
/// and the follower's logs. The database counts are absent while it is
/// still opening (`serving` false); a query that fails leaves its count
/// out and puts its error in `query_error`, with its source chain in
/// `query_error.sources`. Counts only: no secret, no user, no room.
async fn log_state(started: Instant, serving: Arc<OnceLock<DumpSources>>, peers: Arc<Vec<Domain>>) {
    let mut query_error: Option<mimid_server::store::StoreError> = None;
    let mut keep = |result: Result<_, mimid_server::store::StoreError>| match result {
        Ok(value) => Some(value),
        Err(error) => {
            query_error.get_or_insert(error);
            None
        }
    };
    let sources = serving.get();
    let (mut skewed, mut accounts, mut rooms, mut events) = (None, None, None, None);
    if let Some(sources) = sources {
        skewed = Some(
            peers
                .iter()
                .filter(|peer| sources.clocks.is_skewed(peer))
                .count(),
        );
        accounts = keep(sources.store.accounts().await.map(|all| all.len()));
        rooms = keep(sources.store.rooms().await.map(|all| all.len()));
        events = sources
            .store
            .event_counts()
            .await
            .map_err(|error| {
                query_error.get_or_insert(error);
            })
            .ok();
    }
    tracing::info!(
        name: "state_dump",
        signal = "SIGUSR1",
        uptime_secs = started.elapsed().as_secs(),
        serving = sources.is_some(),
        peers = peers.len(),
        peers_skewed = skewed,
        local_accounts = accounts,
        hub_rooms = rooms,
        hub_events = events.as_ref().map(|e| e.hub),
        follower_events = events.as_ref().map(|e| e.follower),
        query_error = query_error.as_ref().map(|error| error as &dyn std::error::Error),
        "state dump"
    );
}

/// SIGUSR2: the log's filter to `debug`, or back to `RUST_LOG`'s, with
/// one INFO event, `log_level_changed`, saying which is now in effect.
/// The OpenTelemetry export keeps its own filters.
fn toggle_log_level(level: &LogLevel) {
    let toggled = level.toggle(|change| {
        tracing::info!(
            name: "log_level_changed",
            signal = "SIGUSR2",
            level = if change.debug { "debug" } else { "configured" },
            filter = change.directives,
            "log level changed"
        );
    });
    if let Err(error) = toggled {
        tracing::error!(
            name: "log_level_change_failed",
            error = &error as &dyn std::error::Error,
            "the log level was not changed"
        );
    }
}

/// `MemAvailable` from `/proc/meminfo`, for the did:webvh log cache,
/// which calls this as it is about to grow, at most once a second (bead
/// mimid-hehk.328). A blocking read, but of procfs, which answers from
/// memory without waiting on a device.
fn read_mem_available() -> Option<u64> {
    let available = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .as_deref()
        .and_then(mimi_mls::didwebvh::mem_available);
    tracing::debug!(
        available,
        "available memory read for the did:webvh log cache"
    );
    available
}

/// Stops `background`, the sweeps that use the store, and waits until
/// each has ended, then closes the store. A sweep left running would
/// find the pool closed and log its `*_sweep_failed` WARN (bead
/// mimid-hehk.340). A sweep cut off mid-pass loses nothing: it only
/// deletes or ends what has expired, each statement commits on its own,
/// and what is left is swept at the next start.
async fn close_store(background: Vec<tokio::task::JoinHandle<()>>, store: &Store) {
    for task in &background {
        task.abort();
    }
    for task in background {
        // Cancelled, or ended on its own: either way it is done.
        let _ = task.await;
    }
    store.close().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No sweep outlives the pool: by the time the store is closed, every
    /// background task has ended, so none can run on the closed pool and
    /// log a failure (bead mimid-hehk.340).
    #[tokio::test]
    async fn close_store_ends_the_sweeps_first() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open_without_fsync(
            &dir.path().join("mimid.sqlite"),
            &Domain::try_from("b.example".to_owned()).unwrap(),
        )
        .await
        .unwrap();
        let sweep = mimid_server::retention::MessageSweeper::new(
            store.clone(),
            Arc::new(SystemClock),
            Duration::from_secs(60),
        )
        .spawn();
        let watched = sweep.abort_handle();
        close_store(vec![sweep], &store).await;
        assert!(watched.is_finished(), "a sweep outlived the pool");
    }
}
