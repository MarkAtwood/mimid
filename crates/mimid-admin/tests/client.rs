use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;

use mimid_admin::{AdminApi, AdminClient, AdminError, AdminToken, Answer, Command};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

#[derive(Debug)]
struct Recorded {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

impl Recorded {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }
}

/// Serves one HTTP response on an ephemeral loopback port and gives
/// the request back through the receiver. No sleeps: the test waits on
/// the channel, and the socket.
async fn fake_listener(
    status: u16,
    reason: &'static str,
    response_body: &'static str,
) -> (SocketAddr, oneshot::Receiver<Recorded>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut data = Vec::new();
        let mut buf = [0_u8; 4096];
        let header_end = loop {
            let read = socket.read(&mut buf).await.unwrap();
            assert_ne!(read, 0, "client closed before sending a request head");
            data.extend_from_slice(&buf[..read]);
            if let Some(at) = data.windows(4).position(|window| window == b"\r\n\r\n") {
                break at + 4;
            }
        };
        let head = String::from_utf8(data[..header_end].to_vec()).unwrap();
        let mut lines = head.split("\r\n");
        let request_line = lines.next().unwrap();
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap().to_owned();
        let target = parts.next().unwrap().to_owned();
        let mut headers = BTreeMap::new();
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
            }
        }
        let length = headers
            .get("content-length")
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(0);
        while data.len() < header_end + length {
            let read = socket.read(&mut buf).await.unwrap();
            assert_ne!(read, 0, "client closed before sending its body");
            data.extend_from_slice(&buf[..read]);
        }
        let request_body = data[header_end..header_end + length].to_vec();
        tx.send(Recorded {
            method,
            target,
            headers,
            body: request_body,
        })
        .unwrap();

        let response = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
            response_body.len()
        );
        socket.write_all(response.as_bytes()).await.unwrap();
    });
    (addr, rx)
}

fn args(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_owned()).collect()
}

#[tokio::test]
async fn the_client_sends_the_typed_request_with_a_bearer_token() {
    let (addr, request) = fake_listener(
        200,
        "OK",
        r#"{"id":"00ff","name":"Pidgin at home","token":"secret-token"}"#,
    )
    .await;
    let token = AdminToken::new("loopback-secret");
    assert!(!format!("{token:?}").contains("loopback-secret"));
    let client = AdminClient::new(addr, Some(token)).unwrap();
    assert!(!format!("{client:?}").contains("loopback-secret"));

    let command = Command::Token {
        user: "mimi://a.example/u/alice".to_owned(),
        name: Some("Pidgin at home".to_owned()),
    };
    let response = client.execute(&command).await.unwrap();
    assert_eq!(response.status(), Some(200));
    assert_eq!(
        response.body(),
        r#"{"id":"00ff","name":"Pidgin at home","token":"secret-token"}"#
    );
    let shown = format!("{response:?}");
    assert!(!shown.contains("secret-token"), "{shown}");
    match response.answer() {
        Answer::Token(answer) => {
            assert_eq!(answer.id, "00ff");
            assert_eq!(answer.name.as_deref(), Some("Pidgin at home"));
            assert_eq!(answer.token, "secret-token");
        }
        other => panic!("wrong answer: {other:?}"),
    }

    let request = request.await.unwrap();
    assert_eq!(request.method, "POST");
    assert_eq!(
        request.target,
        "/local/v1/users/mimi%3A%2F%2Fa.example%2Fu%2Falice/tokens"
    );
    assert_eq!(
        request.header("authorization"),
        Some("Bearer loopback-secret")
    );
    assert_eq!(request.header("content-type"), Some("application/json"));
    assert_eq!(request.body, br#"{"name":"Pidgin at home"}"#);
}

#[tokio::test]
async fn run_returns_the_listeners_exact_json_without_a_token() {
    let (addr, request) = fake_listener(200, "OK", r#"{"users":[]}"#).await;
    let body = mimid_admin::run(Some(addr), None, &args(&["users"]))
        .await
        .unwrap();
    assert_eq!(body, r#"{"users":[]}"#);
    let request = request.await.unwrap();
    assert_eq!(request.method, "GET");
    assert_eq!(request.target, "/local/v1/users");
    assert_eq!(request.header("authorization"), None);
}

#[tokio::test]
async fn run_returns_a_secret_answers_exact_json() {
    let body = r#"{"id":"00ff","name":null,"token":"secret-token"}"#;
    let (addr, request) = fake_listener(201, "Created", body).await;
    let user = "mimi://a.example/u/alice";
    let answered = mimid_admin::run(Some(addr), None, &args(&["token", user, "Pidgin at home"]))
        .await
        .unwrap();
    assert_eq!(answered, body);
    let request = request.await.unwrap();
    assert_eq!(request.method, "POST");
    assert_eq!(
        request.target,
        "/local/v1/users/mimi%3A%2F%2Fa.example%2Fu%2Falice/tokens"
    );
    assert_eq!(request.body, br#"{"name":"Pidgin at home"}"#);
}

#[tokio::test]
async fn an_error_status_is_refused_with_its_body() {
    let (addr, _request) =
        fake_listener(404, "Not Found", r#"{"type":"no-such-token","status":404}"#).await;
    let client = AdminClient::new(addr, None).unwrap();
    match client
        .execute(&Command::RevokeToken("nosuchid".to_owned()))
        .await
    {
        Err(AdminError::Refused { status, body }) => {
            assert_eq!(status, 404);
            assert!(body.contains("no-such-token"), "{body}");
        }
        other => panic!("not refused: {other:?}"),
    }
}

#[tokio::test]
async fn a_successful_answer_is_decoded_strictly() {
    let (addr, _request) = fake_listener(200, "OK", r#"{"users":[],"extra":true}"#).await;
    let client = AdminClient::new(addr, None).unwrap();
    match client.execute(&Command::Users).await {
        Err(AdminError::Decode { command, .. }) => assert_eq!(command, "users"),
        other => panic!("not a decode failure: {other:?}"),
    }
}

#[test]
fn the_client_refuses_a_non_loopback_listener() {
    let addr = "192.0.2.1:1234".parse().unwrap();
    match AdminClient::new(addr, Some(AdminToken::new("secret"))) {
        Err(AdminError::NotLoopback { addr: actual }) => assert_eq!(actual, addr),
        other => panic!("not refused: {other:?}"),
    }
}

#[tokio::test]
async fn with_timeout_bounds_the_wait_for_an_answer() {
    use std::time::Duration;
    use tokio::io::AsyncReadExt as _;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut data = Vec::new();
        let mut buf = [0_u8; 1024];
        while !data.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = socket.read(&mut buf).await.unwrap();
            assert_ne!(read, 0, "the client closed before its request head");
            data.extend_from_slice(&buf[..read]);
        }
        // No answer: the caller's timeout is the event that ends it.
        std::future::pending::<()>().await;
    });

    let client = AdminClient::new(addr, None)
        .unwrap()
        .with_timeout(Duration::from_millis(50));
    let answered =
        tokio::time::timeout(Duration::from_secs(5), client.execute(&Command::HubSender))
            .await
            .expect("the client's own timeout did not fire");
    match answered {
        Err(AdminError::Http { source, .. }) => {
            assert!(source.is_timeout(), "not a timeout: {source}");
        }
        other => panic!("not a transport failure: {other:?}"),
    }
}

#[cfg(unix)]
#[tokio::test]
async fn a_dump_file_is_new_0600_and_an_existing_one_is_left_alone() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir: PathBuf = std::env::temp_dir().join(format!(
        "mimid-admin-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&dir).unwrap();
    let to = dir.join("hub_secret.json");
    let to_arg = to.display().to_string();
    let command = ["dump", "hub_secret", "--to", &to_arg];

    let (addr, _request) = fake_listener(
        200,
        "OK",
        r#"{"rows":[{"secret":"key material"}],"table":"hub_secret"}"#,
    )
    .await;
    let written = mimid_admin::run(Some(addr), None, &args(&command))
        .await
        .unwrap();
    assert_eq!(written, format!("written to {}", to.display()));
    let mode = std::fs::metadata(&to).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert_eq!(
        std::fs::read(&to).unwrap(),
        br#"{"rows":[{"secret":"key material"}],"table":"hub_secret"}"#
    );

    let (addr, _request) = fake_listener(
        200,
        "OK",
        r#"{"rows":[{"secret":"new"}],"table":"hub_secret"}"#,
    )
    .await;
    match mimid_admin::run(Some(addr), None, &args(&command)).await {
        Err(AdminError::File { path, source }) => {
            assert_eq!(path, to);
            assert_eq!(source.kind(), std::io::ErrorKind::AlreadyExists);
        }
        other => panic!("an existing file was not refused: {other:?}"),
    }
    assert_eq!(
        std::fs::read(&to).unwrap(),
        br#"{"rows":[{"secret":"key material"}],"table":"hub_secret"}"#
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
