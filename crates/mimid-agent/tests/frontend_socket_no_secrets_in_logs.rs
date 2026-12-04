//! The canary of AGENTS.md's "secrets never reach logs" for the
//! front-end socket (bead mimid-wmdj.1.3): a daemon's whole `tracing`
//! output, at TRACE for the agent crates, through hellos with the local
//! token, an app password and a wrong secret, a `Login` right and wrong,
//! a whole SCRAM-SHA-256 exchange and a failed one, and a `*mimid
//! password add` whose answer carries a new app password, holds none of
//! those secrets and no SCRAM value, and has the socket's start, refusal
//! and failed-login events.
//!
//! Its own test binary, because it installs the process's subscriber.

#![forbid(unsafe_code)]

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex, PoisonError};

use common::{ALICE, Running, b64, config_toml, scram_client, server};
use mimid_agent::Config;
use mimid_frontend::frame;
use mimid_frontend::result::{AnswerResult, ScramChallenge, ServiceReply};
use mimid_frontend::{
    AgentMessage, ErrorCode, FrontEndHello, FrontEndMessage, Op, Request, Secret, VERSION, flow,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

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

/// One connection: a hello, then requests one at a time.
struct Fe {
    stream: UnixStream,
    reader: frame::Reader,
    next_id: u64,
}

impl Fe {
    /// A connection whose hello presented `credential`, and the answer.
    async fn hello(path: &std::path::Path, credential: &str) -> (Self, AgentMessage) {
        let mut fe = Self {
            stream: UnixStream::connect(path).await.unwrap(),
            reader: frame::Reader::new(),
            next_id: 0,
        };
        fe.send(&FrontEndMessage::Hello(FrontEndHello {
            v: VERSION,
            front_end: "canary".to_owned(),
            instance: format!("canary-{}", credential.len()),
            credential: Secret::new(credential.as_bytes().to_vec()),
            extra: Vec::new(),
        }))
        .await;
        let answer = fe.recv().await;
        (fe, answer)
    }

    async fn send(&mut self, message: &FrontEndMessage) {
        let framed = message.to_frame().unwrap();
        self.stream.write_all(&framed).await.unwrap();
    }

    async fn recv(&mut self) -> AgentMessage {
        loop {
            if let Some(body) = self.reader.next_frame().unwrap() {
                return AgentMessage::decode(&body).unwrap();
            }
            let mut buffer = vec![0; 64 * 1024];
            let n = self.stream.read(&mut buffer).await.unwrap();
            assert_ne!(n, 0, "the agent closed the connection");
            self.reader.push(&buffer[..n]);
        }
    }

    /// `op`'s answer: its result, or its error's code.
    async fn ask(&mut self, op: Op) -> Result<Option<mimid_frontend::Payload>, ErrorCode> {
        self.next_id += 1;
        let id = self.next_id;
        self.send(&FrontEndMessage::Request(Request {
            id,
            op,
            extra: Vec::new(),
        }))
        .await;
        loop {
            match self.recv().await {
                AgentMessage::Answer(a) if a.id == id => return Ok(a.result),
                AgentMessage::Error(e) if e.id == Some(id) => return Err(e.code),
                _ => {}
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_secret_of_the_frontend_socket_reaches_the_log() {
    let capture = Capture::default();
    let writer = capture.clone();
    tracing_subscriber::fmt()
        .with_env_filter(
            "mimid_agent=trace,mimid_agent_core=trace,mimid_agent_jmap=trace,\
             mimid_agent_store=trace,mimid_agent_irc=trace",
        )
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .init();

    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = Config::parse(&config_toml(
        &server,
        ALICE,
        dir.path(),
        "never",
        "[frontend_socket]\nenabled = true\n",
    ))
    .unwrap();
    let path = config.state_dir.join(flow::SOCKET_NAME);
    let alice = Running::start(&config).await;
    let token = alice.token();
    let (_, password) = alice.credentials.add("canary", "test").unwrap();
    let password = password.shown().to_owned();
    let wrong = format!("{password}x");

    // Hellos: the token, an app password, a wrong secret.
    let (mut fe, answer) = Fe::hello(&path, &token).await;
    assert!(matches!(answer, AgentMessage::Hello(_)), "{answer:?}");
    let (_by_password, answer) = Fe::hello(&path, &password).await;
    assert!(matches!(answer, AgentMessage::Hello(_)), "{answer:?}");
    let (_refused, answer) = Fe::hello(&path, &wrong).await;
    assert!(
        matches!(&answer, AgentMessage::Error(e) if e.code == ErrorCode::Unauthorized),
        "{answer:?}"
    );

    // Login, right and wrong.
    let login = |secret: &str| Op::Login {
        secret: Secret::new(secret.as_bytes().to_vec()),
        source: Some("192.0.2.7:51000".to_owned()),
    };
    assert!(fe.ask(login(&password)).await.is_ok());
    assert_eq!(
        fe.ask(login(&wrong)).await.unwrap_err(),
        ErrorCode::Unauthorized
    );

    // A whole SCRAM-SHA-256 exchange, and one with a wrong proof.
    let mut scram_parts = Vec::new();
    for (secret, ok) in [(&password, true), (&wrong, false)] {
        let bare = "n=alice,r=socketcanarynonce";
        let challenge = fe
            .ask(Op::ScramStart {
                client_first: format!("n,,{bare}").into_bytes(),
                source: None,
            })
            .await
            .unwrap()
            .unwrap();
        let challenge = ScramChallenge::from_payload(challenge).unwrap();
        let server_first = String::from_utf8(challenge.server_first).unwrap();
        let nonce = server_first.split(',').next().unwrap().to_owned();
        let without_proof = format!("c=biws,{nonce}");
        let (proof, expected) = scram_client(secret, bare, &server_first, &without_proof);
        let client_final = format!("{without_proof},p={proof}");
        let finished = fe
            .ask(Op::ScramFinish {
                session: challenge.session,
                client_final: Secret::new(client_final.clone().into_bytes()),
            })
            .await;
        assert_eq!(finished.is_ok(), ok, "{finished:?}");
        scram_parts.extend([server_first, nonce, proof, expected, client_final]);
    }

    // `*mimid password add`: its answer is the only place the new
    // password is shown.
    let reply = fe
        .ask(Op::Service {
            text: "password add canary2".to_owned(),
        })
        .await
        .unwrap()
        .unwrap();
    let lines = ServiceReply::from_payload(reply).unwrap().lines;
    let made = lines
        .iter()
        .find_map(|line| line.rsplit_once(": ").map(|(_, p)| p.to_owned()))
        .expect("the new password is shown once");
    assert_eq!(made.len(), password.len(), "{lines:?}");
    drop(fe);
    alice.stop().await;

    let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(
        log.contains("frontend_socket_listening") || log.contains("front-end socket is listening"),
        "{log}"
    );
    assert!(
        log.contains("a front end's hello credential failed"),
        "{log}"
    );
    assert!(
        log.contains("login through the front-end socket failed"),
        "{log}"
    );
    assert!(log.contains("front-end socket stopped"), "{log}");
    assert!(!log.contains(&token), "the local token is in the log");
    for secret in [&password, &wrong, &made] {
        assert!(
            !log.contains(secret.as_str()),
            "an app password is in the log"
        );
        assert!(
            !log.contains(&secret.replace('-', "")),
            "an app password is in the log"
        );
        assert!(
            !log.contains(&b64(secret.as_bytes())),
            "an app password is in the log"
        );
    }
    for part in &scram_parts {
        assert!(
            !log.contains(part.as_str()),
            "a SCRAM value is in the log: {part}"
        );
    }
    assert!(
        !log.contains(&server.tokens[ALICE]),
        "the server token is in the log"
    );
}
