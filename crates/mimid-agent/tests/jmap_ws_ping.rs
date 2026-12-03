//! WebSocket Ping and Pong frames on the agent's JMAP WebSocket
//! (`/jmap/ws`, RFC 8887) belong to the transport and never reach JMAP
//! (bead mimid-1wgh.193).
//!
//! A client that keeps its socket alive with Pings is owed a Pong for
//! each (RFC 6455 §5.5.2) and nothing else: no RFC 8887 §4.4
//! `RequestError`, and a socket that still answers the next request.
//! An unsolicited Pong is answered with nothing at all (RFC 6455
//! §5.5.3).
//!
//! Frames on one socket arrive in order, so the `Response` to a request
//! sent after the Ping and the Pong is the event waited for: anything
//! the agent said about those two frames arrives before it. No deadline.
//!
//! Oracles: RFC 6455 §5.5.2 and §5.5.3; RFC 8887 §4.4 (a `RequestError`
//! answers a malformed JMAP message, and a control frame is not one);
//! RFC 8620 §4 (`Core/echo` returns its arguments).

#![forbid(unsafe_code)]

mod common;

use common::{ALICE, Running, config, server};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;

/// A Ping gets its Pong, a Pong gets nothing, and neither gets a JMAP
/// error; the request after them is answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ping_and_pong_frames_never_reach_jmap() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&config(&server, ALICE, dir.path(), "any")).await;

    let url = alice.base().replacen("http://", "ws://", 1) + "/jmap/ws";
    let request = tokio_tungstenite::tungstenite::http::Request::builder()
        .uri(&url)
        .header(
            "Host",
            url.trim_start_matches("ws://").split('/').next().unwrap(),
        )
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header(
            "Sec-WebSocket-Key",
            tokio_tungstenite::tungstenite::handshake::client::generate_key(),
        )
        .header("Sec-WebSocket-Protocol", "jmap")
        .header("Authorization", format!("Bearer {}", alice.token()))
        .body(())
        .unwrap();
    let (mut socket, _) = tokio_tungstenite::connect_async(request).await.unwrap();

    socket
        .send(Message::Ping(b"keepalive".to_vec().into()))
        .await
        .unwrap();
    socket
        .send(Message::Pong(b"unsolicited".to_vec().into()))
        .await
        .unwrap();
    let echo = json!({"hello": [1, 2]});
    socket
        .send(Message::Text(
            json!({
                "@type": "Request",
                "id": "after-control-frames",
                "using": ["urn:ietf:params:jmap:core"],
                "methodCalls": [["Core/echo", echo, "c0"]],
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();

    let mut pongs = Vec::new();
    let response = loop {
        let frame = socket.next().await.expect("the socket closed").unwrap();
        match frame {
            Message::Pong(payload) => pongs.push(payload.to_vec()),
            Message::Text(text) => {
                let value: Value = serde_json::from_str(&text).unwrap();
                assert_ne!(
                    value["@type"],
                    json!("RequestError"),
                    "a control frame reached JMAP: {value}"
                );
                if value["@type"] == json!("Response") {
                    break value;
                }
            }
            other => panic!("unexpected frame: {other:?}"),
        }
    };

    assert_eq!(pongs, vec![b"keepalive".to_vec()], "one Pong, for the Ping");
    assert_eq!(response["requestId"], json!("after-control-frames"));
    assert_eq!(
        response["methodResponses"],
        json!([["Core/echo", echo, "c0"]])
    );

    drop(socket);
    alice.stop().await;
}
