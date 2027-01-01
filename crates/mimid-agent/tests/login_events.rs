//! Every accepted login leaves `agent_login` at INFO, as a refused one
//! leaves `agent_login_failed` (docs/design/frontend-auth.md §7.2; bead
//! mimid-hehk.186):
//!
//! - over the front-end protocol's TLS and WebSocket, each hello;
//! - from a network peer over JMAP, a fresh check of the credential;
//!   a request the Bearer cache answers has only the cache's TRACE;
//! - over its Unix socket and plain TCP, and from a loopback peer over
//!   JMAP and IRC, the credential's first login of the run, and a later
//!   one at DEBUG with no event name;
//! - each `Login` of a front end's own user, and from a loopback
//!   `source` as a loopback login;
//! - each call of the operator's users endpoint, with its operation;
//! - an IRC login refused when it is attached, because the user is no
//!   longer served, is a failure (`user-not-served`), never a login.
//!
//! Its own test binary, because it installs the process's global
//! subscriber, once for the tests: the daemon logs from the runtime's
//! worker threads. The tests' events are told apart by credential name,
//! front end and reason.
//!
//! Oracle: the JSON log's `event`, `level` and `fields` members, as
//! mimid-telemetry's `logging` writes them.

#![forbid(unsafe_code)]

mod common;
#[path = "common/multi.rs"]
mod multi;

use std::io::Write;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use common::irc::Irc;
use common::{ALICE, BOB, Running, b64, config_toml, fixture, server, tls_client_config};
use mimid_agent::Config;
use mimid_agent::frontend_socket::WEBSOCKET_PATH;
use mimid_frontend::{Op, Secret};
use mimid_frontend_client::{Client, Config as ClientConfig, Transport};
use multi::{Enrolled, Multi, enrol, table_config};
use serde_json::Value;

/// A `tracing` writer into a shared buffer.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The JSON log's `name` member, either at the top level or in `fields`.
fn event_field<'a>(event: &'a Value, name: &str) -> Option<&'a str> {
    event
        .get(name)
        .or_else(|| event.get("fields").and_then(|fields| fields.get(name)))
        .and_then(Value::as_str)
}

impl Capture {
    /// The process's capture: INFO, the agent and its store at TRACE,
    /// installed as its global subscriber at the first call.
    fn installed() -> Self {
        static CAPTURE: OnceLock<Capture> = OnceLock::new();
        CAPTURE
            .get_or_init(|| {
                let capture = Capture::default();
                let writer = capture.clone();
                let subscriber = mimid_telemetry::logging::json_subscriber(
                    tracing_subscriber::EnvFilter::new(
                        "info,mimid_agent=debug,mimid_agent_store=trace,\
                         mimid_agent_irc=debug",
                    ),
                    move || writer.clone(),
                );
                tracing::subscriber::set_global_default(subscriber).unwrap();
                capture
            })
            .clone()
    }

    fn events(&self) -> Vec<Value> {
        String::from_utf8_lossy(&self.0.lock().unwrap_or_else(PoisonError::into_inner))
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .collect()
    }

    /// The events with message `message` at `level` whose fields have
    /// every `(name, value)` of `fields`.
    fn count(&self, message: &str, level: &str, fields: &[(&str, &str)]) -> usize {
        self.events()
            .iter()
            .filter(|event| {
                event_field(event, "message") == Some(message)
                    && event_field(event, "level") == Some(level)
                    && fields
                        .iter()
                        .all(|(name, value)| event_field(event, name) == Some(value))
            })
            .count()
    }

    /// `agent_login` events at INFO with `fields`, and the same line at
    /// DEBUG (which has no event name), for `message`.
    fn logins(&self, message: &str, fields: &[(&str, &str)]) -> (usize, usize) {
        let mut named = fields.to_vec();
        named.push(("event", "agent_login"));
        (
            self.count(message, "INFO", &named),
            self.count(message, "DEBUG", fields),
        )
    }
}

/// A client from `::ffff:127.0.0.n` reaching the HTTPS listener at
/// `::ffff:127.0.0.1`. An IPv4-mapped IPv6 address is not loopback to
/// Rust, so the guard sees a network peer without leaving this machine.
/// The URL's name stays `localhost`, which the Host check and the test
/// certificate accept.
fn mapped_client(port: u16, n: u8) -> reqwest::Client {
    let ca = std::fs::read(fixture("ca.pem")).unwrap();
    let source: std::net::Ipv6Addr = format!("::ffff:127.0.0.{n}").parse().unwrap();
    let destination: std::net::Ipv6Addr = "::ffff:127.0.0.1".parse().unwrap();
    let address = std::net::SocketAddr::new(std::net::IpAddr::V6(destination), port);
    reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(&ca).unwrap())
        .local_address(std::net::IpAddr::V6(source))
        .resolve("localhost", address)
        .build()
        .unwrap()
}

/// A `GET` with `Bearer secret`, answering its status.
async fn get_bearer(client: &reqwest::Client, url: &str, secret: &str) -> reqwest::StatusCode {
    client
        .get(url)
        .bearer_auth(secret)
        .send()
        .await
        .unwrap()
        .status()
}

/// A `GET` with `Basic base64(user:secret)`, answering its status.
async fn get_basic(
    client: &reqwest::Client,
    url: &str,
    user: &str,
    secret: &str,
) -> reqwest::StatusCode {
    client
        .get(url)
        .header(
            reqwest::header::AUTHORIZATION,
            format!("Basic {}", b64(format!("{user}:{secret}").as_bytes())),
        )
        .send()
        .await
        .unwrap()
        .status()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_accepted_login_is_at_info_and_a_repeated_loopback_one_at_debug() {
    let capture = Capture::installed();
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = Config::parse(&config_toml(
        &server,
        ALICE,
        dir.path(),
        "never",
        &format!(
            "allowed_origins = [\"https://fe.example\"]\n\
             [irc]\nlisten = \"127.0.0.1:0\"\n\
             listen_tls = \"127.0.0.1:0\"\n\
             [frontend]\nenabled = true\nlisten = \"127.0.0.1:0\"\n\
             listen_tls = \"127.0.0.1:0\"\nwebsocket = \"127.0.0.1:0\"\n\
             [tls]\nsource = \"files\"\nnames = [\"localhost\"]\n\
             [tls.files]\ncert = \"{}\"\nkey = \"{}\"\n",
            fixture("server.pem").display(),
            fixture("server.key").display()
        ),
    ))
    .unwrap();
    let alice = Running::start(&config).await;
    let mut passwords = std::collections::BTreeMap::new();
    for name in [
        "ev-jmap", "ev-basic", "ev-irc", "ev-unix", "ev-tcp", "ev-tls", "ev-ws", "ev-far",
        "ev-near",
    ] {
        let (_, secret) = alice.credentials.add(name, "test").await.unwrap();
        passwords.insert(name, secret.shown().to_owned());
    }

    // JMAP from loopback, twice.
    for _ in 0..2 {
        let answer = reqwest::Client::new()
            .get(format!("{}/.well-known/jmap", alice.base()))
            .bearer_auth(&passwords["ev-jmap"])
            .send()
            .await
            .unwrap();
        assert_eq!(answer.status(), 200);
    }
    assert_eq!(
        capture
            .logins(
                "JMAP login",
                &[("credential", "ev-jmap"), ("front_end", "jmap")]
            )
            .0,
        1
    );
    assert_eq!(
        capture.logins("JMAP login", &[("credential", "ev-jmap")]),
        (1, 1),
        "the second loopback JMAP login is at DEBUG"
    );
    assert_eq!(
        capture.count(
            "bearer credential from the cache",
            "TRACE",
            &[("credential", "ev-jmap")]
        ),
        1,
        "the cached loopback request also keeps its TRACE line"
    );

    // The same over HTTP Basic, with its own credential.
    for _ in 0..2 {
        let answer = reqwest::Client::new()
            .get(format!("{}/.well-known/jmap", alice.base()))
            .header(
                reqwest::header::AUTHORIZATION,
                format!(
                    "Basic {}",
                    b64(format!("alice:{}", passwords["ev-basic"]).as_bytes())
                ),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(answer.status(), 200);
    }
    assert_eq!(
        capture.logins(
            "JMAP login",
            &[("credential", "ev-basic"), ("mechanism", "basic")]
        ),
        (1, 1),
        "the second loopback Basic login is at DEBUG"
    );
    assert_eq!(
        capture.count(
            "bearer credential from the cache",
            "TRACE",
            &[("credential", "ev-basic")]
        ),
        1
    );

    // IRC from loopback, twice; the burst follows the login's line.
    for _ in 0..2 {
        let (mut irc, _) =
            Irc::register(alice.irc.unwrap(), &passwords["ev-irc"], "alice", &[]).await;
        irc.send("QUIT").await;
    }
    assert_eq!(
        capture.logins(
            "IRC login",
            &[("credential", "ev-irc"), ("mechanism", "PASS")]
        ),
        (1, 1),
        "the second loopback IRC login is at DEBUG"
    );
    // The same credential over TLS, on the same daemon: both IRC
    // transports are up at once, so the two assertions below cannot
    // both hold for any constant. The value has to come from the
    // accept site, which is the only place that knows which branch
    // took the connection (bead mimid-hehk.211.1).
    let (mut over_tls, _) = Irc::register_tls(
        alice.irc_tls.unwrap(),
        "localhost",
        &passwords["ev-irc"],
        "alice",
        &[],
    )
    .await;
    over_tls.send("QUIT").await;
    assert_eq!(
        capture.logins(
            "IRC login",
            &[("credential", "ev-irc"), ("transport", "tcp")]
        ),
        (1, 1),
        "the plain IRC listener logs transport=tcp at both levels"
    );
    assert_eq!(
        capture.logins(
            "IRC login",
            &[("credential", "ev-irc"), ("transport", "tls")]
        ),
        (0, 1),
        "the TLS IRC listener logs transport=tls, at DEBUG: loopback and          not this credential's first login"
    );

    // The front-end protocol: each transport twice with its own
    // credential. A connection is up once its mirror is loaded, which
    // is after the hello's line.
    let ws = Transport::WebSocket {
        url: format!(
            "wss://localhost:{}{WEBSOCKET_PATH}",
            alice.frontend_ws.unwrap().port()
        ),
        tls: tls_client_config(),
        origin: "https://fe.example".to_owned(),
    };
    let transports = [
        (
            "ev-unix",
            "frontend-socket",
            Transport::Unix(config.frontend.socket_path(&config.state_dir)),
            (1, 1),
        ),
        (
            "ev-tcp",
            "frontend-tcp",
            Transport::Tcp(alice.frontend_tcp.unwrap()),
            (1, 1),
        ),
        (
            "ev-tls",
            "frontend-tls",
            Transport::Tls {
                address: format!("localhost:{}", alice.frontend_tls.unwrap().port()),
                server_name: "localhost".try_into().unwrap(),
                config: tls_client_config(),
            },
            (2, 0),
        ),
        ("ev-ws", "frontend-websocket", ws, (2, 0)),
    ];
    let mut kept = None;
    for (credential, transport_name, transport, expected) in transports {
        for n in 0..2 {
            let client = Client::connect(
                ClientConfig::over(
                    transport.clone(),
                    "events",
                    format!("{credential}-{n}"),
                    passwords[credential].as_bytes().to_vec(),
                ),
                None,
            )
            .await
            .unwrap();
            if credential == "ev-tcp" {
                kept = Some(client);
            }
        }
        let (info, debug) = capture.logins(
            "front-end connection admitted",
            &[("credential", credential)],
        );
        assert_eq!((info, debug), expected, "{credential}");
        assert_eq!(
            capture
                .logins(
                    "front-end connection admitted",
                    &[
                        ("credential", credential),
                        ("transport", transport_name),
                        ("front_end", "events"),
                        ("mechanism", "hello"),
                    ],
                )
                .0,
            info,
            "{credential}"
        );
    }

    // A front end's own users: each `Login` from off loopback at INFO;
    // from loopback, the first at INFO and the next at DEBUG.
    let client = kept.unwrap();
    for (credential, source, expected) in [
        ("ev-far", "192.0.2.7:51000", (2, 0)),
        ("ev-near", "127.0.0.1:51000", (1, 1)),
    ] {
        for _ in 0..2 {
            client
                .request(Op::Login {
                    secret: Secret::new(passwords[credential].as_bytes().to_vec()),
                    source: Some(source.to_owned()),
                })
                .await
                .unwrap();
        }
        assert_eq!(
            capture.logins(
                "front-end user login checked at the agent",
                &[
                    ("credential", credential),
                    ("front_end", "events"),
                    ("mechanism", "plain"),
                ],
            ),
            expected,
            "{credential}"
        );
    }
    drop(client);
    alice.stop().await;
}

/// bead mimid-hehk.177: a JMAP request over the network listener is not
/// a login each time. The first use of a credential is `agent_login` at
/// INFO; a request the Bearer cache answers has only the cache's TRACE
/// line. A different credential, and a different source, each log their
/// own login. The source here is an IPv4-mapped IPv6 loopback address
/// ([`mapped_client`]), which is not loopback to Rust.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_network_jmap_login_is_at_info_once_and_a_cached_request_at_trace() {
    let capture = Capture::installed();
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = Config::parse(&config_toml(
        &server,
        ALICE,
        dir.path(),
        "never",
        &format!(
            "[jmap]\nlisten_tls = \"[::]:0\"\n\
             [tls]\nsource = \"files\"\nnames = [\"localhost\"]\n\
             [tls.files]\ncert = \"{}\"\nkey = \"{}\"\n",
            fixture("server.pem").display(),
            fixture("server.key").display()
        ),
    ))
    .unwrap();
    let alice = Running::start(&config).await;
    let port = alice.https.unwrap().port();
    let url = format!("https://localhost:{port}/.well-known/jmap");
    let mut passwords = std::collections::BTreeMap::new();
    for name in [
        "ev-net-bearer",
        "ev-net-basic",
        "ev-net-other",
        "ev-net-away",
    ] {
        let (_, secret) = alice.credentials.add(name, "test").await.unwrap();
        passwords.insert(name, secret.shown().to_owned());
    }
    let near = mapped_client(port, 1);
    let away = mapped_client(port, 2);

    // A Bearer app password: its first use is a login at INFO, its
    // second a cache hit with only the cache's TRACE line.
    assert_eq!(
        get_bearer(&near, &url, &passwords["ev-net-bearer"]).await,
        200
    );
    let bearer_login = [("credential", "ev-net-bearer"), ("mechanism", "bearer")];
    assert_eq!(
        capture.logins("JMAP login", &bearer_login),
        (1, 0),
        "the first use of a credential from a source logs its login"
    );
    assert_eq!(
        capture.count(
            "bearer credential from the cache",
            "TRACE",
            &[("credential", "ev-net-bearer")]
        ),
        0
    );
    assert_eq!(
        get_bearer(&near, &url, &passwords["ev-net-bearer"]).await,
        200
    );
    assert_eq!(
        capture.logins("JMAP login", &bearer_login),
        (1, 0),
        "the cached network request is not another login"
    );
    assert_eq!(
        capture.count(
            "bearer credential from the cache",
            "TRACE",
            &[("credential", "ev-net-bearer")]
        ),
        1,
        "the cache hit is exactly one TRACE line"
    );

    // HTTP Basic, with its own credential: one login, one cache hit.
    assert_eq!(
        get_basic(&near, &url, "alice", &passwords["ev-net-basic"]).await,
        200
    );
    let basic_login = [("credential", "ev-net-basic"), ("mechanism", "basic")];
    assert_eq!(capture.logins("JMAP login", &basic_login), (1, 0));
    assert_eq!(
        get_basic(&near, &url, "alice", &passwords["ev-net-basic"]).await,
        200
    );
    assert_eq!(capture.logins("JMAP login", &basic_login), (1, 0));
    assert_eq!(
        capture.count(
            "bearer credential from the cache",
            "TRACE",
            &[("credential", "ev-net-basic")]
        ),
        1
    );

    // Another credential from the same source logs its own login.
    assert_eq!(
        get_bearer(&near, &url, &passwords["ev-net-other"]).await,
        200
    );
    assert_eq!(
        capture.logins("JMAP login", &[("credential", "ev-net-other")]),
        (1, 0)
    );
    assert_eq!(
        capture.count(
            "bearer credential from the cache",
            "TRACE",
            &[("credential", "ev-net-other")]
        ),
        0
    );

    // Another source logs its own login too, under its own peer.
    assert_eq!(
        get_bearer(&away, &url, &passwords["ev-net-away"]).await,
        200
    );
    assert_eq!(
        capture.logins("JMAP login", &[("credential", "ev-net-away")]),
        (1, 0)
    );
    let events = capture.events();
    let event = events
        .iter()
        .find(|event| {
            event_field(event, "message") == Some("JMAP login")
                && event_field(event, "credential") == Some("ev-net-away")
        })
        .expect("the second source's login");
    let remote = event_field(event, "remote").unwrap_or_default();
    assert!(remote.contains("127.0.0.2"), "{remote}");
    alice.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slowed_source_logs_its_failure_count() {
    let capture = Capture::installed();
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = Config::parse(&config_toml(
        &server,
        ALICE,
        dir.path(),
        "never",
        &format!(
            "[jmap]\nlisten_tls = \"[::]:0\"\n\
             [tls]\nsource = \"files\"\nnames = [\"localhost\"]\n\
             [tls.files]\ncert = \"{}\"\nkey = \"{}\"\n",
            fixture("server.pem").display(),
            fixture("server.key").display()
        ),
    ))
    .unwrap();
    let alice = Running::start(&config).await;
    let port = alice.https.unwrap().port();
    let url = format!("https://localhost:{port}/.well-known/jmap");
    // An IPv4-mapped IPv6 source is not loopback to Rust, so the
    // network threshold applies (five failures); a unique source keeps
    // this test's count independent of every other test's.
    let client = mapped_client(port, 250);
    let wrong = "slowed-source-250-wrong-credential";
    for _ in 0..6 {
        assert_eq!(get_bearer(&client, &url, wrong).await, 401);
    }
    let events = capture.events();
    let event = events
        .iter()
        .find(|event| {
            event["event"] == "agent_login_slowed"
                && event["fields"]["remote"]
                    .as_str()
                    .is_some_and(|remote| remote.contains("127.0.0.250"))
        })
        .unwrap_or_else(|| panic!("{events:?}"));
    assert_eq!(event["level"], "WARN");
    assert_eq!(event["fields"]["failures"], 6, "{event}");
    let rendered = serde_json::to_string(&events).unwrap();
    assert!(!rendered.contains(wrong), "{rendered}");
    alice.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn operator_calls_are_logged_and_an_irc_login_refused_at_attach_is_a_failure() {
    let capture = Capture::installed();
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let [_alice, bob] = <[Enrolled; 2]>::try_from(enrol(&server, dir.path(), &[ALICE, BOB]).await)
        .ok()
        .unwrap();
    let config = table_config(&server, dir.path(), "[irc]\nlisten = \"127.0.0.1:0\"\n");
    let daemon = Multi::start(&config).await;

    // Each operator call, at INFO with its operation; a refused one is
    // the operator endpoint's failure, not JMAP's.
    let status = |token: String| {
        let url = format!("{}/mimid/users/status", daemon.base());
        async move {
            reqwest::Client::new()
                .get(url)
                .bearer_auth(token)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };
    assert_eq!(status(daemon.token().trim().to_owned()).await, 200);
    assert_eq!(status(daemon.token().trim().to_owned()).await, 200);
    assert_eq!(status("not-the-token".to_owned()).await, 401);
    assert_eq!(
        capture
            .logins(
                "operator users call",
                &[
                    ("front_end", "operator"),
                    ("operation", "/mimid/users/status"),
                    ("method", "GET"),
                ],
            )
            .0,
        2
    );
    assert_eq!(
        capture.count(
            "HTTP login failed",
            "INFO",
            &[("event", "agent_login_failed"), ("front_end", "operator")]
        ),
        1
    );

    // Bob logs in by SASL, then is disabled before registration ends:
    // the attach at registration refuses, and the log says so.
    let mut irc = Irc::connect(daemon.irc.unwrap()).await;
    irc.send("CAP LS 302").await;
    irc.send("CAP REQ :sasl").await;
    irc.send("AUTHENTICATE PLAIN").await;
    irc.until_command("AUTHENTICATE").await;
    irc.send(&format!(
        "AUTHENTICATE {}",
        b64(format!("\0bob\0{}", bob.password).as_bytes())
    ))
    .await;
    irc.until_command("903").await;
    let mut live = config.clone();
    live.listen = Some(daemon.addr);
    let mut out = Vec::new();
    mimid_agent::users::users(&live, &["disable".to_owned(), "bob".to_owned()], &mut out)
        .await
        .unwrap();
    irc.send("NICK bob").await;
    irc.send("USER bob 0 * :a test client").await;
    irc.send("CAP END").await;
    irc.until_command("464").await;
    let refused = capture.count(
        "IRC login failed",
        "INFO",
        &[("mechanism", "SASL"), ("reason", "user-not-served")],
    ) + capture.count(
        "IRC login failed",
        "DEBUG",
        &[("mechanism", "SASL"), ("reason", "user-not-served")],
    );
    assert_eq!(refused, 1, "the refusal at attach is logged");
    daemon.stop().await;
}
