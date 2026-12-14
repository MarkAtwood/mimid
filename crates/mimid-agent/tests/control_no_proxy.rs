//! `mimid-agent <config> dump live` (and every command that asks the
//! running daemon over its loopback endpoint: `dump sync`, `do`, the
//! `users` commands) reaches the daemon directly, never through the
//! environment's HTTP proxy, so the local token stays on the host (bead
//! mimid-hehk.56).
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

const TOKEN: &str = "control-no-proxy-test-token-0123456789abcdef";

#[test]
fn dump_live_ignores_the_environments_proxy_for_the_daemon() {
    // The daemon's endpoint, standing in: one request, answered.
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
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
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
    let state_dir = dir.path().join("state");
    std::fs::create_dir(&state_dir).unwrap();
    std::fs::write(state_dir.join(mimid_agent::token::TOKEN_FILE), TOKEN).unwrap();
    let server_token = dir.path().join("server-token");
    std::fs::write(&server_token, "unused\n").unwrap();
    let config = dir.path().join("agent.toml");
    std::fs::write(
        &config,
        format!(
            r#"
            server_url = "http://127.0.0.1:9"
            user_uri = "mimi://a.example/u/alice"
            token_file = "{}"
            state_dir = "{}"
            listen = "127.0.0.1:0"
            "#,
            server_token.display(),
            state_dir.display(),
        ),
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_mimid-agent"))
        .arg(&config)
        .args(["dump", "live", "--at", &local_addr.to_string()])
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
        "mimid-agent connected to the environment's proxy"
    );
    assert!(
        output.status.success(),
        "mimid-agent dump live failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let head = seen.try_recv().expect("the daemon saw no request");
    assert!(
        head.iter().any(|line| line
            .trim_end()
            .eq_ignore_ascii_case(&format!("authorization: Bearer {TOKEN}"))),
        "{head:?}"
    );
}
