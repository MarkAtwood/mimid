//! The canary of AGENTS.md's "secrets never reach logs": a daemon's whole
//! `tracing` output, at TRACE for the agent crates, through start, served
//! and refused requests, IRC connections with a right and a wrong `PASS`
//! and with the token mistyped as `OPER`'s password, sync, the live
//! stream to the server opened, lost, refused and opened again (its hello
//! carries the server token), and shutdown,
//! contains none of the local token, the user's token at the server,
//! the server secret the fake SCRAM salts are made with or a fake salt,
//! a WebSocket ticket used and then refused as spent, any SCRAM value,
//! an app password `<name>.<secret>` in any spelling it was used in,
//! its secret alone, an HTTP Basic value `base64("alice:<password>")` of
//! a successful or a failed login, or a successful or failed SASL PLAIN
//! payload exactly as sent (an unknown name's SCRAM exchange and PLAIN
//! login, and a valid password under another username, are among the
//! logins; bead mimid-vc8m.5); and has the start event with both listen
//! addresses and the accepted JMAP and IRC logins of the app password.

#![forbid(unsafe_code)]

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex, PoisonError};

use common::irc::Irc;
use common::{ALICE, BOB, Running, b64, config, scram_client, server};
use serde_json::json;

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

/// The page origin the daemon allows, for the WebSocket ticket.
const APP: &str = "http://app.example:3000";

/// The status of a browser's upgrade of `/jmap/ws` with `ticket` in the
/// query, from [`APP`], with no `Authorization` header.
async fn ws_with_ticket(daemon: &Running, ticket: &str) -> u16 {
    let url = format!(
        "{}/jmap/ws?ticket={ticket}",
        daemon.base().replacen("http://", "ws://", 1)
    );
    let request = tokio_tungstenite::tungstenite::http::Request::builder()
        .uri(&url)
        .header("Host", daemon.addr.to_string())
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header(
            "Sec-WebSocket-Key",
            tokio_tungstenite::tungstenite::handshake::client::generate_key(),
        )
        .header("Sec-WebSocket-Protocol", "jmap")
        .header("Origin", APP)
        .body(())
        .unwrap();
    match tokio_tungstenite::connect_async(request).await {
        Ok((_, response)) => response.status().as_u16(),
        Err(tokio_tungstenite::tungstenite::Error::Http(response)) => response.status().as_u16(),
        Err(other) => panic!("the upgrade failed below HTTP: {other}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_token_reaches_the_log() {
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
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice_config = config(&server, ALICE, dir.path(), "from-allowed");
    alice_config.irc = Some(mimid_agent::config::IrcSetting {
        listen: "127.0.0.1:0".parse().unwrap(),
        ..mimid_agent::config::IrcSetting::default()
    });
    alice_config.allowed_origins = vec![APP.to_owned()];
    let alice = Running::start(&alice_config).await;
    let token = alice.token();
    // A WebSocket ticket (decision mimid-1wgh.195): minted, used from the
    // allowed page, then used again and refused. Its text is in the
    // upgrade's request line both times.
    let minted = reqwest::Client::new()
        .post(format!("{}/mimid/ws-ticket", alice.base()))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let ticket = serde_json::from_slice::<serde_json::Value>(&minted).unwrap()["ticket"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(ws_with_ticket(&alice, &ticket).await, 101);
    assert_eq!(ws_with_ticket(&alice, &ticket).await, 401);
    // An app password, used as PASS (spelled loudly) and as a bearer token.
    let (_, password) = alice
        .store_credentials()
        .await
        .add("canary", "cli")
        .await
        .unwrap();
    let password = password.shown().to_owned();
    let mut scram_parts: Vec<String> = Vec::new();
    let secret = password
        .strip_prefix("alice.")
        .expect("an app password names its user")
        .to_owned();
    let loud = format!("alice.{}", secret.to_ascii_uppercase());
    // Every encoded credential this test sends, in the exact form sent:
    // HTTP Basic's base64 of `username:secret` for success and failure,
    // then SASL PLAIN's base64 for success and failure.
    let mut encoded_credentials: Vec<String> = Vec::new();
    let bearer = reqwest::Client::new()
        .get(format!("{}/.well-known/jmap", alice.base()))
        .bearer_auth(&password)
        .send()
        .await
        .unwrap();
    assert_eq!(bearer.status(), 200);
    // The same app password as HTTP Basic, right and wrong, which puts
    // base64 of `user:secret` through the guard (§7.2 asks for it). The
    // alignment of this payload differs from SASL PLAIN's, so each exact
    // value goes into `encoded_credentials`.
    let wrong = format!("{password}x");
    for (secret, expected) in [(&password, 200), (&wrong, 401)] {
        use base64::Engine;
        let encoded = base64::engine::general_purpose::STANDARD.encode(format!("alice:{secret}"));
        encoded_credentials.push(encoded.clone());
        let header = format!("Basic {encoded}");
        let response = reqwest::Client::new()
            .get(format!("{}/.well-known/jmap", alice.base()))
            .header(reqwest::header::AUTHORIZATION, header)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
    }
    let (mut by_password, _) = Irc::register(alice.irc.unwrap(), &loud, "alice", &[]).await;
    by_password.send("QUIT").await;
    // SASL PLAIN with the app password, a failed one, and a whole
    // SCRAM-SHA-256 exchange.
    let mut sasl = Irc::connect(alice.irc.unwrap()).await;
    sasl.send("CAP REQ :sasl").await;
    sasl.send("AUTHENTICATE PLAIN").await;
    sasl.until_command("AUTHENTICATE").await;
    let plain = b64(format!("\0alice\0{password}").as_bytes());
    encoded_credentials.push(plain.clone());
    sasl.send(&format!("AUTHENTICATE {plain}")).await;
    sasl.until_command("903").await;
    let mut failed = Irc::connect(alice.irc.unwrap()).await;
    failed.send("AUTHENTICATE PLAIN").await;
    failed.until_command("AUTHENTICATE").await;
    let failed_plain = b64(format!("\0{password}\0{loud}x").as_bytes());
    encoded_credentials.push(failed_plain.clone());
    failed.send(&format!("AUTHENTICATE {failed_plain}")).await;
    failed.until_command("904").await;
    let mut scram = Irc::connect(alice.irc.unwrap()).await;
    scram.send("AUTHENTICATE SCRAM-SHA-256").await;
    scram.until_command("AUTHENTICATE").await;
    let bare = "n=alice,r=canaryclientnonce";
    scram
        .send(&format!(
            "AUTHENTICATE {}",
            b64(format!("n,,{bare}").as_bytes())
        ))
        .await;
    let server_first = {
        use base64::Engine;
        let text = scram.until_command("AUTHENTICATE").await.text().to_owned();
        scram_parts.push(text.clone());
        String::from_utf8(
            base64::engine::general_purpose::STANDARD
                .decode(text)
                .unwrap(),
        )
        .unwrap()
    };
    let nonce = server_first.split(',').next().unwrap().to_owned();
    let without_proof = format!("c=biws,{nonce}");
    let (proof, expected) = scram_client(&password, bare, &server_first, &without_proof);
    let client_final = b64(format!("{without_proof},p={proof}").as_bytes());
    scram.send(&format!("AUTHENTICATE {client_final}")).await;
    let last = scram.until_command("AUTHENTICATE").await.text().to_owned();
    scram.send("AUTHENTICATE +").await;
    scram.until_command("903").await;
    scram_parts.extend([
        server_first.clone(),
        nonce.clone(),
        proof,
        expected,
        client_final,
        last,
    ]);
    let client = alice.client().await;
    client.create("ChatContact", json!({"identity": BOB})).await;
    let refused = reqwest::Client::new()
        .get(format!("{}/.well-known/jmap", alice.base()))
        .bearer_auth(format!("{token}x"))
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), 401);
    // IRC: the token as PASS, then a wrong one.
    let irc_addr = alice.irc.unwrap();
    let (mut irc, _) = Irc::register(irc_addr, &token, "alice", &[]).await;
    irc.send("JOIN #canary").await;
    irc.until_command("366").await;
    irc.send(&format!("PRIVMSG *mimid :allow {token}")).await;
    irc.until_command("NOTICE").await;
    // The token mistyped as OPER's password: the verb is refused without
    // reading a parameter, so the log has the verb and not the token
    // (bead mimid-1wgh.140.2).
    irc.send(&format!("OPER alice {token}")).await;
    assert_eq!(irc.until_command("491").await.params.len(), 2);
    // A Web Push subscription and a push (a moved read marker): neither
    // the endpoint's path nor the keys reach the log.
    let mut service = common::webpush::FakePushService::start(201).await;
    let push_path = "/push/canary-capability-path";
    let endpoint = format!("http://{}{push_path}", service.addr);
    let keys = common::webpush::ClientKeys::new();
    let register_keys = keys.register_keys();
    let (mut pushing, _) = Irc::register(
        irc_addr,
        &token,
        "alice",
        &[
            "message-tags",
            "server-time",
            "echo-message",
            "draft/read-marker",
            "soju.im/webpush",
        ],
    )
    .await;
    pushing
        .send(&format!("WEBPUSH REGISTER {endpoint} {register_keys}"))
        .await;
    pushing.until_command("WEBPUSH").await;
    pushing.send("PRIVMSG #canary :to be read").await;
    let read = pushing.until_command("PRIVMSG").await;
    pushing
        .send(&format!("MARKREAD #canary timestamp={}", read.tags["time"]))
        .await;
    service.next().await;
    let mut wrong = Irc::connect(irc_addr).await;
    wrong.send(&format!("PASS {token}x")).await;
    wrong.send("NICK alice").await;
    wrong.send("USER alice 0 * :x").await;
    assert_eq!(wrong.line().await.command, "464");
    // The live stream to the server, whose hello carries the server
    // token: opened, cut, refused, then opened again.
    server.push.until("stream opened", 1, |p| p.opened()).await;
    server.push.refuse(true);
    server.push.cut();
    server
        .push
        .until("reopening refused", 2, |p| p.refused())
        .await;
    server.push.refuse(false);
    server
        .push
        .until("stream reopened", 2, |p| p.opened())
        .await;
    // A barrier, not a sleep: one more message through the reopened
    // stream, waited for in the store. The sync loop has then run with
    // the token in hand, over the stream and the database, which is
    // what this canary is about -- and it ran because there was work,
    // not because half a second passed.
    irc.send("PRIVMSG #canary :after the stream reopened").await;
    common::until_store("the message after the reopening", &alice.store, |store| {
        store
            .state()
            .messages()
            .values()
            .any(|m| m.body == "after the stream reopened")
    })
    .await;
    // Bead mimid-vc8m.5: a name no user has, by SCRAM (whose salt is a
    // fake one, made with the server secret) and by PLAIN, and the valid
    // password under another username.
    let mut unknown = Irc::connect(irc_addr).await;
    unknown.send("AUTHENTICATE SCRAM-SHA-256").await;
    unknown.until_command("AUTHENTICATE").await;
    let unknown_bare = "n=carol,r=canaryunknownnonce";
    unknown
        .send(&format!(
            "AUTHENTICATE {}",
            b64(format!("n,,{unknown_bare}").as_bytes())
        ))
        .await;
    let fake_first = {
        use base64::Engine;
        let text = unknown
            .until_command("AUTHENTICATE")
            .await
            .text()
            .to_owned();
        scram_parts.push(text.clone());
        String::from_utf8(
            base64::engine::general_purpose::STANDARD
                .decode(text)
                .unwrap(),
        )
        .unwrap()
    };
    let fake_salt = fake_first
        .split(',')
        .find_map(|f| f.strip_prefix("s="))
        .unwrap()
        .to_owned();
    let fake_nonce = fake_first.split(',').next().unwrap().to_owned();
    let fake_without_proof = format!("c=biws,{fake_nonce}");
    let carol = format!("carol.{secret}");
    let (fake_proof, _) = scram_client(&carol, unknown_bare, &fake_first, &fake_without_proof);
    unknown
        .send(&format!(
            "AUTHENTICATE {}",
            b64(format!("{fake_without_proof},p={fake_proof}").as_bytes())
        ))
        .await;
    unknown.until_command("904").await;
    for (authcid, presented) in [("carol", carol.as_str()), ("bob", password.as_str())] {
        let mut plain = Irc::connect(irc_addr).await;
        plain.send("AUTHENTICATE PLAIN").await;
        plain.until_command("AUTHENTICATE").await;
        let failed_plain = b64(format!("\0{authcid}\0{presented}").as_bytes());
        encoded_credentials.push(failed_plain.clone());
        plain.send(&format!("AUTHENTICATE {failed_plain}")).await;
        plain.until_command("904").await;
    }
    let addr = alice.addr;
    let database = alice_config.state_dir.join(mimid_agent_core::DATABASE_FILE);
    alice.stop().await;

    let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(log.contains("mimid-agent listening"), "{log}");
    assert!(log.contains(&addr.to_string()), "{log}");
    assert!(log.contains(&irc_addr.to_string()), "{log}");
    assert!(log.contains("mimid-agent stopped"), "{log}");
    // The accepted logins are in it too (§7.2; bead mimid-hehk.186),
    // with the credential's name and nothing secret beside it: the app
    // password's first, over JMAP, at INFO; its IRC logins after that at
    // DEBUG, the first use being counted across the front ends.
    assert!(
        log.lines().any(|line| line.contains(" INFO ")
            && line.contains("JMAP login")
            && line.contains("front_end=\"jmap\"")
            && line.contains("credential=canary")),
        "no accepted JMAP login at INFO: {log}"
    );
    for mechanism in ["PASS", "PLAIN", "SCRAM-SHA-256"] {
        assert!(
            log.lines().any(|line| line.contains("DEBUG")
                && line.contains("IRC login ")
                && line.contains(&format!("mechanism=\"{mechanism}\""))
                && line.contains("credential=canary")),
            "no accepted IRC {mechanism} login: {log}"
        );
    }
    // The refused reconnections failed syncs, and were logged as such.
    assert!(log.contains("sync with the server failed"), "{log}");
    assert!(!log.contains(&token), "the local token is in the log");
    assert!(!log.contains(&ticket), "a WebSocket ticket is in the log");
    assert!(!log.contains(push_path), "a push endpoint is in the log");
    for part in register_keys.split(';') {
        let value = part.split_once('=').unwrap().1.trim_end_matches('=');
        assert!(!log.contains(value), "a push key is in the log");
    }
    for spelling in [
        &password,
        &loud,
        &password.replace('-', ""),
        &loud.replace('-', ""),
        &secret,
        &secret.replace('-', ""),
        &carol,
    ] {
        assert!(
            !log.contains(spelling.as_str()),
            "the app password is in the log"
        );
    }
    assert!(!log.contains("PBKDF2"), "{log}");
    let server_secret: Vec<u8> = rusqlite::Connection::open(&database)
        .unwrap()
        .query_row(
            "SELECT value FROM credential_secrets WHERE key = 'fake_salt_key'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(server_secret.len(), 32);
    {
        use base64::Engine;
        let hex: String = server_secret.iter().map(|b| format!("{b:02x}")).collect();
        for form in [
            hex.clone(),
            hex.to_uppercase(),
            base64::engine::general_purpose::STANDARD.encode(&server_secret),
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&server_secret),
            format!("{server_secret:?}"),
        ] {
            assert!(!log.contains(&form), "the server secret is in the log");
        }
    }
    assert!(!log.contains(&fake_salt), "a fake salt is in the log");
    for part in &scram_parts {
        assert!(
            !log.contains(part.as_str()),
            "a SCRAM value is in the log: {part}"
        );
    }
    for encoded in &encoded_credentials {
        assert!(
            !log.contains(encoded),
            "an encoded credential is in the log: {encoded}"
        );
    }
    for scram in ["r=", "s=", "p=", "v="] {
        assert!(
            !log.lines().any(|l| l.contains(&format!(",{scram}"))),
            "a SCRAM message is in the log"
        );
    }
    assert!(
        !log.contains(&server.tokens[ALICE]),
        "the server token is in the log"
    );
}
