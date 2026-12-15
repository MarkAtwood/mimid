//! Tailnet identity (docs/design/frontend-auth.md §4.6, decision A7; bead
//! mimid-e13m.12): a connection from a matching tailnet node registers on
//! IRC with no credential, is told so in CAP and ISUPPORT, and loses its
//! session when the node stops matching.
//!
//! The tests drive a **fake tailscaled**: a Unix socket answering the two
//! LocalAPI paths the agent asks for, with the JSON shapes §4.6 cites.
//! Nothing here reaches a real tailnet, so the tests are offline like
//! every other (AGENTS.md).

#![forbid(unsafe_code)]

mod common;

use std::path::Path;

use common::irc::Irc;
use common::tailscaled::{FakeTailscaled, alices_phone, status};
use common::{ALICE, BOB, Running, config, server};
use serde_json::json;

/// alice's configuration with IRC and tailnet identity against `fake`.
fn with_tailnet(
    dir: &Path,
    server: &common::Server,
    fake: &FakeTailscaled,
    recheck_s: u64,
) -> mimid_agent::Config {
    let mut config = config(server, ALICE, dir, "from-allowed");
    config.irc = Some(mimid_agent::config::IrcSetting {
        listen: "127.0.0.1:0".parse().unwrap(),
        ..mimid_agent::config::IrcSetting::default()
    });
    config.tailnet = mimid_agent::tailnet::TailnetSetting {
        identity: true,
        socket: fake.socket.clone(),
        recheck_s,
        ..mimid_agent::tailnet::TailnetSetting::default()
    };
    config
}

/// Oracle: docs/design/frontend-auth.md §4.6: a connection from the
/// owner's own node registers with no credential at all, and the agent
/// does not ask for one — no `soju.im/account-required` in CAP LS and no
/// `draft/ACCOUNTREQUIRED` in ISUPPORT, which is what makes Goguma label
/// its password field optional instead of demanding one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_matching_node_registers_with_no_credential() {
    let dir = tempfile::tempdir().unwrap();
    let fake = FakeTailscaled::start(dir.path(), status(), Some(alices_phone())).await;
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_tailnet(dir.path(), &server, &fake, 3600)).await;
    let addr = alice.irc.unwrap();

    let mut irc = Irc::connect(addr).await;
    irc.send("CAP LS 302").await;
    let caps = irc.until_command("CAP").await.raw.clone();
    assert!(
        !caps.contains("account-required"),
        "a matched node is not told an account is required: {caps}"
    );
    assert!(caps.contains("sasl=PLAIN"), "{caps}");
    irc.send("CAP END").await;
    // No PASS and no SASL: the node is the login.
    irc.send("NICK alice").await;
    irc.send("USER alice 0 * :x").await;
    let welcome = irc.until_command("001").await;
    assert!(welcome.raw.contains("Welcome"), "{}", welcome.raw);
    let mut isupport = String::new();
    for _ in 0..4 {
        let line = irc.until_command("005").await;
        isupport.push_str(&line.raw);
        if line.raw.contains("CLIENTTAGDENY") {
            break;
        }
    }
    assert!(
        !isupport.contains("ACCOUNTREQUIRED"),
        "a matched node is not told an account is required: {isupport}"
    );

    // `/msg *mimid tailnet` says which node and rule let it in.
    irc.send("PRIVMSG *mimid :tailnet").await;
    let notice = irc.until_command("NOTICE").await;
    assert!(
        notice.raw.contains("pixel-8.tailnet.ts.net") && notice.raw.contains("alice@github"),
        "{}",
        notice.raw
    );

    // Bead mimid-hehk.118: a Web Push subscription ends with the
    // credential that registered it, so a session with none cannot make
    // one (docs/design/frontend-auth.md §3.7).
    let keys = common::webpush::ClientKeys::new();
    irc.send(&format!(
        "WEBPUSH REGISTER https://push.example/x {}",
        keys.register_keys()
    ))
    .await;
    let fail = irc.until_command("FAIL").await;
    assert_eq!(
        fail.params[..3],
        ["WEBPUSH", "INVALID_PARAMS", "REGISTER"],
        "{}",
        fail.raw
    );
    assert!(
        alice
            .pushes
            .as_ref()
            .unwrap()
            .list("irc")
            .unwrap()
            .is_empty(),
        "nothing was kept"
    );
    alice.stop().await;
}

/// Oracle: §4.6: "any PASS or SASL PLAIN succeeds" from a matched node,
/// so a client that kept an old password in its settings still gets in
/// rather than being refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_matching_node_may_send_any_credential() {
    let dir = tempfile::tempdir().unwrap();
    let fake = FakeTailscaled::start(dir.path(), status(), Some(alices_phone())).await;
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_tailnet(dir.path(), &server, &fake, 3600)).await;
    let addr = alice.irc.unwrap();

    // A wrong PASS: accepted, because the node is what authorizes.
    let mut irc = Irc::connect(addr).await;
    irc.send("PASS :aaaa-aaaa-aaaa-aaaa").await;
    irc.send("NICK alice").await;
    irc.send("USER alice 0 * :x").await;
    irc.until_command("001").await;

    // A wrong SASL PLAIN: 903, not 904, so the client finishes SASL.
    let mut sasl = Irc::connect(addr).await;
    sasl.send("CAP REQ :sasl").await;
    sasl.send("AUTHENTICATE PLAIN").await;
    sasl.until_command("AUTHENTICATE").await;
    sasl.send(&format!(
        "AUTHENTICATE {}",
        common::b64(b"\0alice\0aaaa-aaaa-aaaa-aaaa")
    ))
    .await;
    sasl.until_command("903").await;
    sasl.send("CAP END").await;
    sasl.send("NICK alice").await;
    sasl.send("USER alice 0 * :x").await;
    sasl.until_command("001").await;

    // A right credential still works, and then it is an ordinary
    // session: `tailnet` says the node matched but did not log it in.
    let (_, password) = alice
        .store_credentials()
        .await
        .add("phone", "cli")
        .await
        .unwrap();
    let mut with_password = Irc::connect(addr).await;
    with_password
        .send(&format!("PASS :{}", password.shown()))
        .await;
    with_password.send("NICK alice").await;
    with_password.send("USER alice 0 * :x").await;
    with_password.until_command("001").await;
    with_password.send("PRIVMSG *mimid :tailnet").await;
    let notice = with_password.until_command("NOTICE").await;
    assert!(
        notice.raw.contains("logged in with a credential"),
        "{}",
        notice.raw
    );
    alice.stop().await;
}

/// Oracle: §4.6: the node is asked about again every `recheck_s`, and a
/// session let in by a node that no longer matches closes. This is the
/// only revocation tailnet identity has: removing the node in the admin
/// console.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_closes_when_its_node_stops_matching() {
    let dir = tempfile::tempdir().unwrap();
    let fake = FakeTailscaled::start(dir.path(), status(), Some(alices_phone())).await;
    let server = server(dir.path(), &[ALICE, BOB]).await;
    // The least recheck the configuration allows, so the test waits
    // seconds rather than minutes.
    let recheck = mimid_agent::tailnet::MIN_RECHECK_SECS;
    let alice = Running::start(&with_tailnet(dir.path(), &server, &fake, recheck)).await;

    let mut irc = Irc::connect(alice.irc.unwrap()).await;
    irc.send("NICK alice").await;
    irc.send("USER alice 0 * :x").await;
    irc.until_command("001").await;
    let before = fake.whois_calls();
    assert!(before >= 1, "the connection was identified once");

    // The node leaves the tailnet.
    fake.set_whois(None);
    // The close is the event: `closes` is an await on the connection,
    // and the front end closes it at the recheck that finds the node
    // gone. No deadline, so a front end that never rechecks hangs the
    // test rather than failing it on a loaded machine.
    eprintln!("waiting for the connection to close after the node leaves");
    assert!(irc.closes().await, "the connection closed");
    assert!(
        fake.whois_calls() > before,
        "the node was asked about again: {} then {}",
        before,
        fake.whois_calls()
    );
    alice.stop().await;
}

/// Oracle: §4.6: a node tailscaled knows nothing about falls back to the
/// password rules, and a failed WhoIs never lets a connection in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unknown_node_falls_back_to_the_password() {
    let dir = tempfile::tempdir().unwrap();
    // tailscaled answers `status`, so the daemon starts, but knows no
    // node for the peer.
    let fake = FakeTailscaled::start(dir.path(), status(), None).await;
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_tailnet(dir.path(), &server, &fake, 3600)).await;
    let addr = alice.irc.unwrap();

    // No credential: refused, with the account-required answer, as with
    // tailnet identity off.
    let mut irc = Irc::connect(addr).await;
    irc.send("CAP REQ :sasl").await;
    irc.send("CAP END").await;
    irc.send("NICK alice").await;
    irc.send("USER alice 0 * :x").await;
    let refused = irc.until_command("FAIL").await;
    assert!(refused.raw.contains("ACCOUNT_REQUIRED"), "{}", refused.raw);
    assert!(irc.closes().await);

    // The token still works.
    let (mut good, _) = Irc::register(addr, &alice.token(), "alice", &[]).await;
    good.send("PRIVMSG *mimid :tailnet").await;
    let notice = good.until_command("NOTICE").await;
    assert!(notice.raw.contains("matches no node"), "{}", notice.raw);
    alice.stop().await;
}

/// Oracle: §4.6: identity on with a tailscaled that cannot be reached is
/// a start failure, not a silent fall back to the password rules, so an
/// operator never believes identity is on when it is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn identity_without_tailscaled_refuses_to_start() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut config = config(&server, ALICE, dir.path(), "from-allowed");
    config.irc = Some(mimid_agent::config::IrcSetting {
        listen: "127.0.0.1:0".parse().unwrap(),
        ..mimid_agent::config::IrcSetting::default()
    });
    config.tailnet = mimid_agent::tailnet::TailnetSetting {
        identity: true,
        socket: dir.path().join("not-a-socket"),
        ..mimid_agent::tailnet::TailnetSetting::default()
    };
    let failed = mimid_agent::Daemon::start(&config).await;
    assert!(
        matches!(failed, Err(mimid_agent::StartError::Tls(_))),
        "{:?}",
        failed.map(|_| ())
    );
}

/// Oracle: §4.6 and bead mimid-e13m.18: `/msg *mimid tailnet` lists every
/// node with its open sessions, not just the asking connection's, and
/// `tailnet deny <node>` refuses a node from now on and closes what it
/// has open. The denial outlives a restart, because the real revocation
/// is in the admin console and this is the agent's own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_denied_node_loses_its_sessions_and_stays_denied() {
    let dir = tempfile::tempdir().unwrap();
    let fake = FakeTailscaled::start(dir.path(), status(), Some(alices_phone())).await;
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let config = with_tailnet(dir.path(), &server, &fake, 3600);
    let alice = Running::start(&config).await;
    let addr = alice.irc.unwrap();

    // Two connections from the node, so the listing has something to
    // count and the deny has more than one session to close.
    let mut first = Irc::connect(addr).await;
    first.send("NICK alice").await;
    first.send("USER alice 0 * :x").await;
    first.until_command("001").await;
    let mut second = Irc::connect(addr).await;
    second.send("NICK alice").await;
    second.send("USER alice 0 * :x").await;
    second.until_command("001").await;

    // The listing names the node and counts both sessions.
    first.send("PRIVMSG *mimid :tailnet").await;
    let mut listing = String::new();
    for _ in 0..6 {
        listing.push_str(&first.until_command("NOTICE").await.raw);
        if listing.contains("no node is denied") {
            break;
        }
    }
    assert!(
        listing.contains("pixel-8.tailnet.ts.net") && listing.contains("2 session(s)"),
        "{listing}"
    );

    // Denied by its first label: the answer names the node found, and
    // both sessions close, including the one that asked.
    first.send("PRIVMSG *mimid :tailnet deny pixel-8").await;
    let said = first
        .until("the deny answer", |m| {
            m.command == "NOTICE" && (m.text().starts_with("denied") || m.text().contains("failed"))
        })
        .await;
    assert!(
        said.text().starts_with("denied pixel-8.tailnet.ts.net:"),
        "{}",
        said.text()
    );
    // Each close is the event, so awaiting it is the assertion.
    assert!(second.closes().await, "the other session closed");
    assert!(first.closes().await, "the asking session closed");

    // A new connection from the denied node is refused: the node no
    // longer matches, so the password rules apply and it has none.
    let mut again = Irc::connect(addr).await;
    again.send("CAP REQ :sasl").await;
    again.send("CAP END").await;
    again.send("NICK alice").await;
    again.send("USER alice 0 * :x").await;
    let refused = again.until_command("FAIL").await;
    assert!(refused.raw.contains("ACCOUNT_REQUIRED"), "{}", refused.raw);
    alice.stop().await;

    // The denial is written, so a restart keeps it.
    let denied =
        std::fs::read_to_string(config.state_dir.join(mimid_agent::tailnet::DENIED_FILE)).unwrap();
    assert!(denied.contains("nPIXEL pixel-8.tailnet.ts.net"), "{denied}");
    let restarted = Running::start(&config).await;
    let mut after = Irc::connect(restarted.irc.unwrap()).await;
    after.send("NICK alice").await;
    after.send("USER alice 0 * :x").await;
    assert!(after.closes().await, "still refused after a restart");
    restarted.stop().await;
}

/// Oracle: §4.6 and the `[tailnet]` table: the setting is checked before
/// anything starts — a bad tag, too small a recheck, and identity with no
/// IRC front end to apply it to.
#[test]
fn the_tailnet_table_is_checked() {
    let base = r#"
        server_url = "http://127.0.0.1:1"
        user_uri = "mimi://a.example/u/alice"
        token_file = "/nonexistent"
        state_dir = "/nonexistent"
        listen = "127.0.0.1:0"
    "#;
    let irc = "[irc]\nlisten = \"127.0.0.1:6667\"\n";
    for bad in [
        // A node name in the tags list, which would never match.
        format!("{irc}[tailnet]\nidentity = true\ntags = [\"phone\"]\n"),
        // A node's first label, which never matches a MagicDNS name
        // (bead mimid-hehk.156).
        format!("{irc}[tailnet]\nidentity = true\nnodes = [\"pixel-8\"]\n"),
        // A recheck that would ask tailscaled constantly.
        format!("{irc}[tailnet]\nidentity = true\nrecheck_s = 1\n"),
        // Identity with nothing to apply it to: JMAP keeps its
        // credential, so without [irc] it does nothing.
        "[tailnet]\nidentity = true\n".to_owned(),
    ] {
        let refused = mimid_agent::Config::parse(&format!("{base}\n{bad}"));
        assert!(
            matches!(refused, Err(mimid_agent::ConfigError::Tailnet(_))),
            "{bad:?} gave {refused:?}"
        );
    }
    // Off by default, and off needs no [irc].
    let off = mimid_agent::Config::parse(base).unwrap();
    assert!(!off.tailnet.identity);
    assert_eq!(
        off.tailnet.recheck_s,
        mimid_agent::tailnet::DEFAULT_RECHECK_SECS
    );
    let on = mimid_agent::Config::parse(&format!(
        "{base}\n{irc}[tailnet]\nidentity = true\n\
         owners = [\"alice@github\"]\ntags = [\"tag:chat\"]\n"
    ))
    .expect("identity with [irc] is accepted");
    assert!(on.tailnet.identity);
    assert_eq!(on.tailnet.owners, ["alice@github"]);
}

/// Oracle: §4.6: a tagged own node has no owner to default to, so
/// identity stays off until `owners` is set, and so does a node whose id
/// tailscaled does not give (the own-node exclusion compares it).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tagged_or_nameless_own_node_refuses_to_start() {
    let dir = tempfile::tempdir().unwrap();
    for status in [
        // Tagged: no owner.
        json!({"Self": {"ID": "nSELF", "UserID": 0, "Tags": ["tag:server"]}, "User": {}}),
        // No id: the own-node exclusion could not work.
        json!({"Self": {"UserID": 7}, "User": {"7": {"LoginName": "alice@github"}}}),
        // No owner at all.
        json!({"Self": {"ID": "nSELF", "UserID": 7}, "User": {}}),
    ] {
        let fake_dir = tempfile::tempdir_in(dir.path()).unwrap();
        let fake = FakeTailscaled::start(fake_dir.path(), status.clone(), None).await;
        let setting = mimid_agent::tailnet::TailnetSetting {
            identity: true,
            socket: fake.socket.clone(),
            ..mimid_agent::tailnet::TailnetSetting::default()
        };
        assert!(
            mimid_agent::tailnet::Tailnet::start(&setting, fake_dir.path())
                .await
                .is_err(),
            "{status} should refuse to start"
        );
    }
    // With `owners` set, a tagged own node is fine: the operator said
    // whose devices to let in.
    let fake_dir = tempfile::tempdir_in(dir.path()).unwrap();
    let fake = FakeTailscaled::start(
        fake_dir.path(),
        json!({"Self": {"ID": "nSELF", "Tags": ["tag:server"]}, "User": {}}),
        None,
    )
    .await;
    let setting = mimid_agent::tailnet::TailnetSetting {
        identity: true,
        owners: vec!["alice@github".to_owned()],
        socket: fake.socket.clone(),
        ..mimid_agent::tailnet::TailnetSetting::default()
    };
    assert!(
        mimid_agent::tailnet::Tailnet::start(&setting, fake_dir.path())
            .await
            .is_ok()
    );
}

/// `status()` with `peers` peers of about a kilobyte of JSON each, the
/// size bead mimid-hehk.146 estimates from tailscale's `PeerStatus`.
fn status_with_peers(peers: usize) -> serde_json::Value {
    let mut status = status();
    let peer_map: serde_json::Map<String, serde_json::Value> = (0..peers)
        .map(|i| {
            (
                format!("nodekey:{i:064x}"),
                json!({
                    "ID": format!("n{i}"),
                    "PublicKey": format!("nodekey:{i:064x}"),
                    "HostName": format!("device-{i}"),
                    "DNSName": format!("device-{i}.tailnet.ts.net."),
                    "OS": "linux",
                    "UserID": 7,
                    "TailscaleIPs": [format!("100.64.{}.{}", i / 256, i % 256)],
                    "Addrs": ["192.0.2.1:41641", "[2001:db8::1]:41641"],
                    "CurAddr": "",
                    "Relay": "fra",
                    "Online": true,
                    "Capabilities": vec!["https://tailscale.com/cap/file-sharing"; 8],
                }),
            )
        })
        .collect();
    status["Peer"] = serde_json::Value::Object(peer_map);
    status
}

/// Oracle: bead mimid-hehk.146: a whole `status` past the 64 KiB a
/// certificate is allowed, as on a tailnet of some dozens of devices, and
/// within [`mimid_agent::tailnet::MAX_STATUS_ANSWER`], starts identity
/// with the owner it names.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_status_past_the_certificate_limit_starts() {
    let dir = tempfile::tempdir().unwrap();
    let status = status_with_peers(300);
    let size = status.to_string().len();
    assert!(
        size > mimid_agent::tls::MAX_CERT_ANSWER && size < mimid_agent::tailnet::MAX_STATUS_ANSWER,
        "{size}"
    );
    let fake = FakeTailscaled::start(dir.path(), status, Some(alices_phone())).await;
    let setting = mimid_agent::tailnet::TailnetSetting {
        identity: true,
        socket: fake.socket.clone(),
        ..mimid_agent::tailnet::TailnetSetting::default()
    };
    let tailnet = mimid_agent::tailnet::Tailnet::start(&setting, dir.path())
        .await
        .expect("a status within MAX_STATUS_ANSWER starts");
    let matched = tailnet
        .identify("100.64.1.9:41000".parse().unwrap())
        .await
        .expect("the owner read from the large status matches");
    assert_eq!(matched.matched, "alice@github");
}

/// Oracle: bead mimid-hehk.146: a whole `status` past
/// [`mimid_agent::tailnet::MAX_STATUS_ANSWER`] is refused, fail closed,
/// with a text that names the way on; and with `owners` set the agent
/// asks for this node's status alone, so the same tailnet starts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_status_past_its_limit_is_refused_unless_owners_are_set() {
    let dir = tempfile::tempdir().unwrap();
    let status = status_with_peers(mimid_agent::tailnet::MAX_STATUS_ANSWER / 500);
    let size = status.to_string().len();
    assert!(size > mimid_agent::tailnet::MAX_STATUS_ANSWER, "{size}");
    let fake = FakeTailscaled::start(dir.path(), status, None).await;
    let mut setting = mimid_agent::tailnet::TailnetSetting {
        identity: true,
        socket: fake.socket.clone(),
        ..mimid_agent::tailnet::TailnetSetting::default()
    };
    let refused = mimid_agent::tailnet::Tailnet::start(&setting, dir.path())
        .await
        .expect_err("a status past MAX_STATUS_ANSWER is refused");
    assert!(
        refused.to_string().contains("set [tailnet] owners"),
        "{refused}"
    );

    setting.owners = vec!["alice@github".to_owned()];
    mimid_agent::tailnet::Tailnet::start(&setting, dir.path())
        .await
        .expect("with owners set only this node's status is asked for");
}

/// Oracle: bead mimid-hehk.146 and §4.6 ("tailscaled not answering falls
/// back to the password rules"): a `whois` that tailscaled accepts and
/// never answers gives up within [`mimid_agent::tailnet::WHOIS_TIMEOUT`],
/// which is what an IRC connection awaits before its first line is read.
/// The clock is paused, so the bound is measured, not waited for.
#[tokio::test(start_paused = true)]
async fn a_stalled_whois_gives_up_within_its_bound() {
    let dir = tempfile::tempdir().unwrap();
    let fake = FakeTailscaled::start(dir.path(), status(), Some(alices_phone())).await;
    let setting = mimid_agent::tailnet::TailnetSetting {
        identity: true,
        socket: fake.socket.clone(),
        ..mimid_agent::tailnet::TailnetSetting::default()
    };
    let tailnet = mimid_agent::tailnet::Tailnet::start(&setting, dir.path())
        .await
        .unwrap();
    fake.stall_whois();
    let asked = tokio::time::Instant::now();
    let matched = tailnet.identify("100.64.1.9:41000".parse().unwrap()).await;
    let waited = asked.elapsed();
    assert_eq!(matched, None, "no answer is the password rules");
    assert_eq!(fake.whois_calls(), 1, "tailscaled was asked");
    assert!(
        waited <= mimid_agent::tailnet::WHOIS_TIMEOUT,
        "a login waited {waited:?} for a stalled whois"
    );
}

/// A started [`mimid_agent::tailnet::Tailnet`] on `fake` with its deny
/// list in `dir`.
async fn tailnet_on(fake: &FakeTailscaled, dir: &Path) -> mimid_agent::tailnet::Tailnet {
    let setting = mimid_agent::tailnet::TailnetSetting {
        identity: true,
        socket: fake.socket.clone(),
        ..mimid_agent::tailnet::TailnetSetting::default()
    };
    mimid_agent::tailnet::Tailnet::start(&setting, dir)
        .await
        .expect("identity starts")
}

/// Oracle: bead mimid-hehk.156 (and the closed duplicate mimid-hehk.73).
/// `tailnet deny` finds the node by its full MagicDNS name or a first
/// label no other node shares, whatever the case and trailing dot, and
/// denies its StableID: renaming the node does not let it back in, now
/// or after a restart. A name that is no one node's is refused, not
/// stored, and said so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_denied_node_is_found_by_name_and_stays_denied_when_renamed() {
    let dir = tempfile::tempdir().unwrap();
    let mut status = status();
    // Another tailnet's node shared in, whose first label is the phone's.
    status["Peer"]["nodekey:shared"] =
        json!({"ID": "nSHARED", "DNSName": "pixel-8.bobs-tailnet.ts.net."});
    status["Peer"]["nodekey:laptop"] =
        json!({"ID": "nLAPTOP", "DNSName": "laptop.tailnet.ts.net."});
    let fake = FakeTailscaled::start(dir.path(), status, Some(alices_phone())).await;
    let tailnet = tailnet_on(&fake, dir.path()).await;
    let phone = "100.64.1.9:41000".parse().unwrap();
    assert!(tailnet.identify(phone).await.is_some(), "let in before");

    // Nothing has that name: refused and not stored.
    let refused = tailnet.deny("pixel-9").await.expect_err("no such node");
    assert!(refused.to_string().contains("no node"), "{refused}");
    // Two nodes share the first label: refused, both named.
    let refused = tailnet.deny("pixel-8").await.expect_err("ambiguous");
    assert!(
        refused.to_string().contains("pixel-8.tailnet.ts.net")
            && refused.to_string().contains("pixel-8.bobs-tailnet.ts.net"),
        "{refused}"
    );
    assert!(tailnet.denied().is_empty(), "{:?}", tailnet.denied());
    assert!(tailnet.identify(phone).await.is_some(), "still let in");

    // The full name, in another case and with its dot.
    let (name, new) = tailnet.deny("PIXEL-8.Tailnet.TS.net.").await.unwrap();
    assert_eq!((name.as_str(), new), ("pixel-8.tailnet.ts.net", true));
    assert_eq!(tailnet.identify(phone).await, None, "denied");
    let (_, new) = tailnet.deny("pixel-8.tailnet.ts.net").await.unwrap();
    assert!(!new, "denied already");
    // A first label no other node shares finds its node too.
    let (name, _) = tailnet.deny("Laptop").await.unwrap();
    assert_eq!(name, "laptop.tailnet.ts.net");

    // Renamed by whoever holds it: the same StableID, so still refused.
    let mut renamed = alices_phone();
    renamed["Node"]["Name"] = json!("not-a-phone.tailnet.ts.net.");
    fake.set_whois(Some(renamed));
    assert_eq!(tailnet.identify(phone).await, None, "renamed, still denied");
    drop(tailnet);
    let restarted = tailnet_on(&fake, dir.path()).await;
    assert_eq!(
        restarted.identify(phone).await,
        None,
        "renamed, still denied after a restart"
    );
}

/// Oracle: bead mimid-hehk.251: a deny list that is there and cannot be
/// read, as a directory or as text that is not UTF-8, stops identity
/// from starting instead of being read as empty, which would let every
/// denied node in. An absent list is the first start, and empty.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreadable_deny_list_refuses_to_start() {
    let dir = tempfile::tempdir().unwrap();
    let fake = FakeTailscaled::start(dir.path(), status(), Some(alices_phone())).await;
    let setting = mimid_agent::tailnet::TailnetSetting {
        identity: true,
        socket: fake.socket.clone(),
        ..mimid_agent::tailnet::TailnetSetting::default()
    };
    let list = dir.path().join(mimid_agent::tailnet::DENIED_FILE);
    std::fs::create_dir(&list).unwrap();
    let refused = mimid_agent::tailnet::Tailnet::start(&setting, dir.path()).await;
    assert!(refused.is_err(), "a directory: {:?}", refused.map(|_| ()));
    std::fs::remove_dir(&list).unwrap();
    std::fs::write(&list, b"nPIXEL pixel-8\xff.tailnet.ts.net\n").unwrap();
    let refused = mimid_agent::tailnet::Tailnet::start(&setting, dir.path()).await;
    assert!(refused.is_err(), "not UTF-8: {:?}", refused.map(|_| ()));
    std::fs::remove_file(&list).unwrap();
    assert!(tailnet_on(&fake, dir.path()).await.denied().is_empty());
}

/// Oracle: bead mimid-hehk.251: the deny list is replaced whole through
/// a temporary file beside it, so a write that fails leaves the list as
/// it was, and a restart still refuses the node denied before. The
/// temporary file's name is taken by a directory, so the write fails
/// before anything reaches the list; an in-place write would have
/// truncated the list first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_deny_write_keeps_the_old_list() {
    let dir = tempfile::tempdir().unwrap();
    let mut status = status();
    status["Peer"]["nodekey:laptop"] =
        json!({"ID": "nLAPTOP", "DNSName": "laptop.tailnet.ts.net."});
    let fake = FakeTailscaled::start(dir.path(), status, Some(alices_phone())).await;
    let tailnet = tailnet_on(&fake, dir.path()).await;
    tailnet.deny("pixel-8").await.unwrap();
    let list = dir.path().join(mimid_agent::tailnet::DENIED_FILE);
    let before = std::fs::read(&list).unwrap();

    std::fs::create_dir(
        dir.path()
            .join(format!("{}.tmp", mimid_agent::tailnet::DENIED_FILE)),
    )
    .unwrap();
    assert!(tailnet.deny("laptop").await.is_err(), "the write failed");
    assert_eq!(std::fs::read(&list).unwrap(), before, "the old list stands");
    assert_eq!(tailnet.denied().len(), 1, "{:?}", tailnet.denied());

    drop(tailnet);
    let restarted = tailnet_on(&fake, dir.path()).await;
    let phone = "100.64.1.9:41000".parse().unwrap();
    assert_eq!(restarted.identify(phone).await, None, "still denied");
}
