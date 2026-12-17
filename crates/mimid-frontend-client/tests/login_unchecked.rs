//! `frontend_client_login_unchecked` is a WARN: a login the agent
//! cannot check (here a `serverFail` answer) is a failure of the
//! authentication system, not a wrong credential, which the agent
//! answers `unauthorized` and which is not logged here at all (bead
//! mimid-hehk.193).
//!
//! The peer is a small fake agent over TCP: the real [`Client`] path,
//! with no daemon. The oracle is the event's level and that neither
//! presented secret reaches the log.

#![forbid(unsafe_code)]

use std::net::SocketAddr;

use mimid_frontend::{
    AgentHello, AgentMessage, Answer, ErrorCode, ErrorMessage, FrontEndMessage, Loaded, Op, frame,
};
use mimid_frontend_client::{Client, Config, Transport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const USER: &str = "mimi://a.example/u/alice";
const WRONG: &[u8] = b"wrong-secret-value";
const CHECK_FAILS: &[u8] = b"check-fails-secret-value";

async fn listener() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}

fn config(address: SocketAddr) -> Config {
    Config::over(Transport::Tcp(address), "test", "one", b"secret".to_vec())
}

/// The next frame from `stream`, or `None` at its end or a framing error.
async fn next_message(
    stream: &mut TcpStream,
    reader: &mut frame::Reader,
) -> Option<FrontEndMessage> {
    loop {
        if let Some(body) = reader.next_frame().ok()? {
            return FrontEndMessage::decode(&body).ok();
        }
        let mut buffer = [0u8; 4096];
        let read = stream.read(&mut buffer).await.ok()?;
        if read == 0 {
            return None;
        }
        reader.push(&buffer[..read]);
    }
}

async fn send(stream: &mut TcpStream, message: &AgentMessage) {
    stream
        .write_all(&message.to_frame().unwrap())
        .await
        .unwrap();
}

/// A fake agent: answers the hello and the mirror's setup, then answers
/// every `Login` with `unauthorized` except one carrying `CHECK_FAILS`,
/// which gets `serverFail` as an agent whose check failed answers.
async fn fake_agent(listener: TcpListener) {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut reader = frame::Reader::new();
    while let Some(message) = next_message(&mut stream, &mut reader).await {
        let request = match message {
            FrontEndMessage::Hello(hello) => {
                send(
                    &mut stream,
                    &AgentMessage::Hello(AgentHello {
                        v: hello.v,
                        boot: [7; 16],
                        user: USER.to_owned(),
                        extra: Vec::new(),
                    }),
                )
                .await;
                continue;
            }
            FrontEndMessage::Request(request) => request,
        };
        let answer = match request.op {
            Op::Load => AgentMessage::Loaded(Loaded {
                id: request.id,
                seq: 0,
                extra: Vec::new(),
            }),
            Op::Subscribe { .. } | Op::Ping => AgentMessage::Answer(Answer {
                id: request.id,
                result: None,
                extra: Vec::new(),
            }),
            Op::Login { secret, .. } => {
                let code = if secret.expose() == CHECK_FAILS {
                    ErrorCode::ServerFail
                } else {
                    ErrorCode::Unauthorized
                };
                AgentMessage::Error(ErrorMessage {
                    text: Some("simulated".to_owned()),
                    ..ErrorMessage::new(Some(request.id), code)
                })
            }
            _ => continue,
        };
        send(&mut stream, &answer).await;
    }
}

#[test]
fn a_check_the_agent_could_not_make_is_warned_and_a_wrong_credential_is_not() {
    let lines = mimid_telemetry::logging::testing::lines(|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (listener, address) = listener().await;
            let peer = tokio::spawn(fake_agent(listener));
            let client = Client::connect(config(address), None).await.unwrap();
            assert!(client.check_plain_from(WRONG, None, None).await.is_none());
            assert!(
                client
                    .check_plain_from(CHECK_FAILS, None, None)
                    .await
                    .is_none()
            );
            drop(client);
            peer.abort();
        });
    });

    let unchecked: Vec<&serde_json::Value> = lines
        .iter()
        .filter(|line| line["event"] == "frontend_client_login_unchecked")
        .collect();
    assert_eq!(unchecked.len(), 1, "{lines:?}");
    assert_eq!(unchecked[0]["level"], "WARN", "{lines:?}");
    assert!(
        unchecked[0]["fields"]["error"]
            .as_str()
            .is_some_and(|error| error.contains("simulated")),
        "{lines:?}"
    );
    let text = serde_json::to_string(&lines).unwrap();
    assert!(!text.contains("wrong-secret-value"), "{text}");
    assert!(!text.contains("check-fails-secret-value"), "{text}");
}
