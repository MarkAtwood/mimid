//! `mimid admin` reaches the local control listener directly, never
//! through the environment's HTTP proxy, so `local_token` stays on the
//! host (bead mimid-hehk.56).
//!
//! The binary runs as a child with every proxy variable reqwest reads
//! pointed at a listener this test owns. The proxy listener closes each
//! connection it takes, so a client that went to it fails rather than
//! waits; it reports each one on a channel before closing it, so once
//! the child has exited, an empty channel means no connection was made.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::mpsc;

const TOKEN: &str = "admin-no-proxy-test-token-0123456789abcdef";

#[test]
fn admin_ignores_the_environments_proxy_for_the_local_listener() {
    // The local control listener, standing in: one request, answered.
    let local = TcpListener::bind("127.0.0.1:0").unwrap();
    let local_addr = local.local_addr().unwrap();
    let (seen_tx, seen) = mpsc::channel();
    std::thread::spawn(move || {
        let (stream, _) = local.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut head = Vec::new();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                break;
            }
            head.push(line);
        }
        let mut stream = stream;
        let body = r#"{"identity":"mimi://a.example","signatureKey":"a2V5"}"#;
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .unwrap();
        seen_tx.send(head).unwrap();
    });

    // The proxy: every connection reported, then closed.
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_url = format!("http://{}", proxy.local_addr().unwrap());
    let (proxied_tx, proxied) = mpsc::channel();
    std::thread::spawn(move || {
        for stream in proxy.incoming() {
            let _ = proxied_tx.send(());
            drop(stream);
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("mimid.toml");
    std::fs::write(
        &config,
        format!(
            r#"
            domain = "a.example"
            listen = "127.0.0.1:0"
            base_url = "https://mimi.a.example/"
            database = "{}"
            local_listen = "{local_addr}"
            local_token = "{TOKEN}"
            [peers]
            "#,
            dir.path().join("mimid.sqlite").display(),
        ),
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_mimid"))
        .arg("admin")
        .arg(&config)
        .arg("hub-sender")
        .env("HTTP_PROXY", &proxy_url)
        .env("http_proxy", &proxy_url)
        .env("ALL_PROXY", &proxy_url)
        .env("all_proxy", &proxy_url)
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .output()
        .unwrap();

    assert!(
        proxied.try_recv().is_err(),
        "mimid admin connected to the environment's proxy"
    );
    assert!(
        output.status.success(),
        "mimid admin failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let head = seen.try_recv().expect("the local listener saw no request");
    assert!(
        head.iter().any(|line| line
            .trim_end()
            .eq_ignore_ascii_case(&format!("authorization: Bearer {TOKEN}"))),
        "{head:?}"
    );
}
