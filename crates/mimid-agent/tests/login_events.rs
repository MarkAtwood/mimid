//! Every accepted login leaves `agent_login` at INFO, as a refused one
//! leaves `agent_login_failed` (docs/design/frontend-auth.md §7.2; bead
//! mimid-hehk.186):
//!
//! - over the front-end protocol's TLS and WebSocket, each hello;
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
//! subscriber, once for both tests: the daemon logs from the runtime's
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

impl Capture {
    /// The process's capture at DEBUG, installed as its global
    /// subscriber at the first call.
    fn installed() -> Self {
        static CAPTURE: OnceLock<Capture> = OnceLock::new();
        CAPTURE
            .get_or_init(|| {
                let capture = Capture::default();
                let writer = capture.clone();
                let subscriber = mimid_telemetry::logging::json_subscriber(
                    tracing_subscriber::EnvFilter::new(
                        "info,mimid_agent=debug,mimid_agent_irc=debug",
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
                let field = |name: &str| {
                    event
                        .get(name)
                        .or_else(|| event.get("fields").and_then(|f| f.get(name)))
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                };
                field("message").as_deref() == Some(message)
                    && field("level").as_deref() == Some(level)
                    && fields
                        .iter()
                        .all(|(name, value)| field(name).as_deref() == Some(value))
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
        "ev-jmap", "ev-irc", "ev-unix", "ev-tcp", "ev-tls", "ev-ws", "ev-far", "ev-near",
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
                        ("front_end", transport_name),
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
