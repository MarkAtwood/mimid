//! A Web Push subscription lasts no longer than the credential that
//! registered it (bugs mimid-hehk.118 and mimid-hehk.127): revoking an app
//! password, or replacing the agent token, ends the pushes to the devices
//! it subscribed, over IRC's `soju.im/webpush` and over JMAP's
//! `PushSubscription`, and leaves another credential's subscriptions alone.
//!
//! Two daemons, alice and bob, on one in-process server; bob subscribes,
//! alice sends. The push services are fakes on loopback
//! (tests/common/webpush.rs). Nothing leaves the machine.
//!
//! Oracles:
//!
//! - RFC 8620 §7.2: "The push subscription is tied to the credentials
//!   used to authenticate the API request that created it. Should these
//!   credentials expire or be revoked, the push subscription MUST be
//!   destroyed by the JMAP server. Only subscriptions created by these
//!   credentials are returned when the client fetches existing
//!   subscriptions."
//! - docs/design/frontend-auth.md §3.7: a revocation ends what the
//!   credential opened, push subscriptions among it; §3.4 for the token.
//!
//! How "no push" is made observable: the agent drops a revoked
//! credential's subscriptions before it sends a round's pushes, so once a
//! push of a message reaches the subscription that stays, the other's row
//! must already be gone from the store, and its service must have had
//! nothing of that message.

mod common;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use common::irc::{Irc, Msg};
use common::webpush::{ClientKeys, FakePushService};
use common::{ALICE, BOB, Running, config, config_toml, server};
use mimid_agent::Config;
use mimid_agent::config::IrcSetting;
use mimid_agent_irc::name_store::NameStore;
use mimid_agent_irc::names_db::{DATABASE_FILE, DbNames};
use mimid_agent_irc::{IrcFrontEnd, IrcOptions};
use mimid_agent_store::push::PushSubscriptions;
use mimid_frontend::flow;
use serde_json::{Value, json};
use tokio::sync::mpsc::error::TryRecvError;
use tokio::sync::watch;
use tokio::task::JoinHandle;

const ALICE_MASK: &str = "alice-a-cr3p!alice@a.example";
const CORE: &str = "urn:ietf:params:jmap:core";
const CHAT: &str = "urn:ietf:params:jmap:chat";
const PUSH: &str = "urn:ietf:params:jmap:chat:push";

/// `config` with `[irc]` on a free loopback port.
fn with_irc(mut config: Config) -> Config {
    config.irc = Some(IrcSetting {
        listen: "127.0.0.1:0".parse().unwrap(),
        ..IrcSetting::default()
    });
    config
}

/// Logs in to `daemon`'s IRC front end with `password` and registers
/// `endpoint` for Web Push with `keys`; returns the connection.
async fn irc_subscribe(daemon: &Running, password: &str, endpoint: &str, keys: &ClientKeys) -> Irc {
    irc_subscribe_at(daemon.irc.unwrap(), password, endpoint, keys).await
}

/// [`irc_subscribe`] to the IRC front end at `addr`.
async fn irc_subscribe_at(
    addr: SocketAddr,
    password: &str,
    endpoint: &str,
    keys: &ClientKeys,
) -> Irc {
    let (mut irc, _) = Irc::register(addr, password, "bob", &[]).await;
    irc.send(&format!(
        "WEBPUSH REGISTER {endpoint} {}",
        keys.register_keys()
    ))
    .await;
    assert_eq!(
        irc.until_command("WEBPUSH").await.params,
        ["REGISTER", endpoint]
    );
    irc
}

/// The IRC line a push to `keys` carries.
fn irc_line(keys: &ClientKeys, pushed: &common::webpush::Pushed) -> Msg {
    Msg::parse(&String::from_utf8(keys.decrypt(&pushed.body)).unwrap())
}

/// alice's IRC connection, which sends bob query messages.
async fn alice_irc(alice: &Running) -> Irc {
    Irc::register(
        alice.irc.unwrap(),
        alice.token().trim(),
        "someone",
        &["echo-message"],
    )
    .await
    .0
}

/// alice sends bob `text` in a query, and sees it echoed.
async fn query(a: &mut Irc, text: &str) {
    a.send(&format!("PRIVMSG bob@a.example :{text}")).await;
    a.until(&format!("the echo of {text}"), |m| {
        m.command == "PRIVMSG" && m.source == ALICE_MASK && m.text() == text
    })
    .await;
}

/// The endpoints of bob's subscriptions of `front_end`, in the daemon's
/// own handle on the table.
fn endpoints(bob: &Running, front_end: &str) -> Vec<String> {
    bob.pushes
        .as_ref()
        .expect("push is on by default")
        .list(front_end)
        .unwrap()
        .into_iter()
        .map(|s| s.endpoint)
        .collect()
}

/// The regression test of bug mimid-hehk.118: an IRC client's
/// subscription made with an app password gets no push after that
/// password is revoked, and its row is dropped; one made with another
/// password still gets every push.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoking_a_password_ends_the_irc_pushes_it_registered() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "any"))).await;
    let (_, phone) = bob.credentials.add("phone", "test").await.unwrap();
    let (_, laptop) = bob.credentials.add("laptop", "test").await.unwrap();
    let mut lost = FakePushService::start(201).await;
    let mut kept = FakePushService::start(201).await;
    let lost_endpoint = format!("http://{}/push/lost-phone", lost.addr);
    let kept_endpoint = format!("http://{}/push/laptop", kept.addr);
    let lost_keys = ClientKeys::new();
    let kept_keys = ClientKeys::new();
    drop(irc_subscribe(&bob, phone.shown(), &lost_endpoint, &lost_keys).await);
    drop(irc_subscribe(&bob, laptop.shown(), &kept_endpoint, &kept_keys).await);

    // Both are pushed while both passwords stand.
    let mut a = alice_irc(&alice).await;
    query(&mut a, "before").await;
    assert_eq!(irc_line(&lost_keys, &lost.next().await).text(), "before");
    assert_eq!(irc_line(&kept_keys, &kept.next().await).text(), "before");

    bob.credentials.revoke("phone", "test").await.unwrap();
    query(&mut a, "after").await;
    assert_eq!(irc_line(&kept_keys, &kept.next().await).text(), "after");
    assert_eq!(
        endpoints(&bob, "irc"),
        std::slice::from_ref(&kept_endpoint),
        "the revoked password's subscription must be dropped"
    );
    query(&mut a, "again").await;
    assert_eq!(irc_line(&kept_keys, &kept.next().await).text(), "again");
    assert!(
        matches!(lost.received.try_recv(), Err(TryRecvError::Empty)),
        "nothing may be pushed to the revoked password's device"
    );

    alice.stop().await;
    bob.stop().await;
}

/// A password revoked by the CLI while the agent is down has its
/// subscriptions dropped when the agent starts again, before any push
/// (bug mimid-hehk.118): the check reads the credential table, not a
/// signal the agent could have missed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_password_revoked_while_the_agent_is_down_pushes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob_config = with_irc(config(&server, BOB, dir.path(), "any"));
    let bob = Running::start(&bob_config).await;
    let (_, phone) = bob.credentials.add("phone", "test").await.unwrap();
    let (_, laptop) = bob.credentials.add("laptop", "test").await.unwrap();
    let mut lost = FakePushService::start(201).await;
    let mut kept = FakePushService::start(201).await;
    let lost_endpoint = format!("http://{}/push/lost-phone", lost.addr);
    let kept_endpoint = format!("http://{}/push/laptop", kept.addr);
    let lost_keys = ClientKeys::new();
    let kept_keys = ClientKeys::new();
    drop(irc_subscribe(&bob, phone.shown(), &lost_endpoint, &lost_keys).await);
    drop(irc_subscribe(&bob, laptop.shown(), &kept_endpoint, &kept_keys).await);
    bob.stop().await;

    // The CLI's revocation, with no daemon running.
    let config = bob_config.clone();
    tokio::task::spawn_blocking(move || {
        mimid_agent::cli::app_password(
            &config,
            &["revoke".to_owned(), "phone".to_owned()],
            &mut Vec::new(),
        )
    })
    .await
    .unwrap()
    .unwrap();

    let bob = Running::start(&bob_config).await;
    let mut a = alice_irc(&alice).await;
    query(&mut a, "after").await;
    assert_eq!(irc_line(&kept_keys, &kept.next().await).text(), "after");
    assert_eq!(
        endpoints(&bob, "irc"),
        std::slice::from_ref(&kept_endpoint),
        "the subscription of a password revoked while the agent was down must be dropped"
    );
    assert!(
        matches!(lost.received.try_recv(), Err(TryRecvError::Empty)),
        "nothing may be pushed to the revoked password's device"
    );

    alice.stop().await;
    bob.stop().await;
}

/// `rotate-token` ends the pushes to a subscription the old agent token
/// registered (bug mimid-hehk.118; frontend-auth.md §3.4: a replaced
/// token's sessions end as a revoked password's do).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rotating_the_token_ends_the_pushes_it_registered() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "any"))).await;
    let (_, laptop) = bob.credentials.add("laptop", "test").await.unwrap();
    let mut lost = FakePushService::start(201).await;
    let mut kept = FakePushService::start(201).await;
    let lost_endpoint = format!("http://{}/push/old-token", lost.addr);
    let kept_endpoint = format!("http://{}/push/laptop", kept.addr);
    let lost_keys = ClientKeys::new();
    let kept_keys = ClientKeys::new();
    drop(irc_subscribe(&bob, bob.token().trim(), &lost_endpoint, &lost_keys).await);
    drop(irc_subscribe(&bob, laptop.shown(), &kept_endpoint, &kept_keys).await);

    let mut a = alice_irc(&alice).await;
    query(&mut a, "before").await;
    assert_eq!(irc_line(&lost_keys, &lost.next().await).text(), "before");
    assert_eq!(irc_line(&kept_keys, &kept.next().await).text(), "before");

    // On the blocking pool: the write waits for the write gate by
    // blocking, as the CLI's does.
    let logins = std::sync::Arc::clone(bob.credentials.logins());
    tokio::task::spawn_blocking(move || logins.set_operator_token(b"a-new-agent-token"))
        .await
        .unwrap()
        .unwrap();
    query(&mut a, "after").await;
    assert_eq!(irc_line(&kept_keys, &kept.next().await).text(), "after");
    assert_eq!(
        endpoints(&bob, "irc"),
        std::slice::from_ref(&kept_endpoint),
        "the old token's subscription must be dropped"
    );
    assert!(
        matches!(lost.received.try_recv(), Err(TryRecvError::Empty)),
        "nothing may be pushed to the old token's device"
    );

    alice.stop().await;
    bob.stop().await;
}

/// Creates a `chatPush` subscription over JMAP as `client`, then points
/// its row at `service` (the fake speaks plain HTTP, which `url` may not
/// name), everything else kept. Returns its JMAP id.
async fn jmap_subscribe(
    bob: &Running,
    client: &common::Client,
    device: &str,
    service: &FakePushService,
    keys: &ClientKeys,
) -> String {
    let url = format!("https://127.0.0.1:1/{device}");
    let (status, answer) = client
        .post(&json!({
            "using": [CORE, CHAT, PUSH],
            "methodCalls": [["PushSubscription/set", {"create": {"s": {
                "deviceClientId": device,
                "url": url,
                "keys": keys.jmap_keys(),
                "chatPush": {client.account.clone(): {}},
            }}}, "c0"]],
        }))
        .await;
    assert_eq!(status, 200, "{answer}");
    let id = answer["methodResponses"][0][1]["created"]["s"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("{answer}"))
        .to_owned();
    let pushes = bob.pushes.as_ref().expect("JMAP push is on by default");
    let mut row = pushes
        .list("jmap")
        .unwrap()
        .into_iter()
        .find(|s| s.endpoint == url)
        .expect("the row just made");
    pushes.unregister("jmap", &row.endpoint).await.unwrap();
    row.endpoint = format!("http://{}/{device}", service.addr);
    pushes.register(&row).await.unwrap();
    id
}

/// The ids `PushSubscription/get` lists to `client`.
async fn listed(client: &common::Client) -> Vec<String> {
    let (status, answer) = client
        .post(&json!({
            "using": [CORE, CHAT, PUSH],
            "methodCalls": [["PushSubscription/get", {}, "c0"]],
        }))
        .await;
    assert_eq!(status, 200, "{answer}");
    answer["methodResponses"][0][1]["list"]
        .as_array()
        .unwrap_or_else(|| panic!("{answer}"))
        .iter()
        .map(|s| s["id"].as_str().unwrap().to_owned())
        .collect()
}

/// The `bodySnippet`s of the next `ChatMessagePush` to `service` that is
/// about `chat` (the system Chat's notices are passed over).
async fn snippets(service: &mut FakePushService, keys: &ClientKeys, chat: &str) -> Vec<String> {
    loop {
        let pushed = service.next().await;
        let payload: Value = serde_json::from_slice(&keys.decrypt(&pushed.body)).unwrap();
        if payload["@type"] != "ChatMessagePush" {
            continue;
        }
        let entries = payload["messages"].as_array().unwrap();
        if entries.iter().any(|m| m["chatId"] == json!(chat)) {
            return entries
                .iter()
                .map(|m| m["bodySnippet"].as_str().unwrap_or_default().to_owned())
                .collect();
        }
    }
}

/// The regression test of bug mimid-hehk.127: a JMAP subscription made
/// with an app password is listed only to that password, gets no push
/// after the password is revoked, and its row is dropped; another
/// password's subscription is unaffected (RFC 8620 §7.2).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoking_a_password_ends_the_jmap_pushes_it_registered() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&config(&server, ALICE, dir.path(), "any")).await;
    let bob = Running::start(&config(&server, BOB, dir.path(), "any")).await;
    let (_, phone) = bob.credentials.add("phone", "test").await.unwrap();
    let (_, laptop) = bob.credentials.add("laptop", "test").await.unwrap();
    let by_phone = common::Client::connect(&bob.base(), phone.shown()).await;
    let by_laptop = common::Client::connect(&bob.base(), laptop.shown()).await;
    let mut lost = FakePushService::start(201).await;
    let mut kept = FakePushService::start(201).await;
    let lost_keys = ClientKeys::new();
    let kept_keys = ClientKeys::new();
    let phone_id = jmap_subscribe(&bob, &by_phone, "phone", &lost, &lost_keys).await;
    let laptop_id = jmap_subscribe(&bob, &by_laptop, "laptop", &kept, &kept_keys).await;

    // §7.2.1: each password sees its own subscription only.
    assert_eq!(listed(&by_phone).await, std::slice::from_ref(&phone_id));
    assert_eq!(listed(&by_laptop).await, std::slice::from_ref(&laptop_id));

    let a = alice.client().await;
    let contact = a.create("ChatContact", json!({"identity": BOB})).await;
    let chat_a = a
        .create(
            "Chat",
            json!({"kind": "group", "name": "pushed", "memberIds": [contact["id"]]}),
        )
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let chat_b = common::until_probe("bob's Chat of the room", &bob.store, || async {
        by_laptop
            .get("Chat", None)
            .await
            .into_iter()
            .find(|c| c["kind"] == json!("group"))
            .map(|c| c["id"].as_str().unwrap().to_owned())
    })
    .await;
    let send = |body: &'static str| {
        let (a, chat_a) = (&a, &chat_a);
        async move {
            a.create(
                "Message",
                json!({"chatId": chat_a, "body": body, "sentAt": "2026-12-04T12:00:00Z"}),
            )
            .await;
        }
    };

    send("before").await;
    assert_eq!(snippets(&mut lost, &lost_keys, &chat_b).await, ["before"]);
    assert_eq!(snippets(&mut kept, &kept_keys, &chat_b).await, ["before"]);

    bob.credentials.revoke("phone", "test").await.unwrap();
    send("after").await;
    assert_eq!(snippets(&mut kept, &kept_keys, &chat_b).await, ["after"]);
    assert_eq!(
        endpoints(&bob, "jmap"),
        [format!("http://{}/laptop", kept.addr)],
        "the revoked password's subscription must be destroyed"
    );
    while let Ok(pushed) = lost.received.try_recv() {
        let payload: Value = serde_json::from_slice(&lost_keys.decrypt(&pushed.body)).unwrap();
        assert!(
            !payload.to_string().contains("after"),
            "nothing of a later message may be pushed to the revoked password's device: {payload}"
        );
    }
    assert_eq!(listed(&by_laptop).await, [laptop_id]);

    alice.stop().await;
    bob.stop().await;
}

// ---- Out of the agent's process (bead mimid-hehk.255; decision
// mimid-1wgh.382) ----

/// bob's daemon with no `[irc]` and its front-end socket on.
fn bob_with_socket(server: &common::Server, dir: &Path) -> Config {
    Config::parse(&config_toml(
        server,
        BOB,
        dir,
        "any",
        "[frontend]\nenabled = true\n",
    ))
    .unwrap()
}

/// The IRC front end outside bob's agent, as the `mimid-irc` program
/// runs it: connected to the agent's socket with the agent token, its
/// names and push subscriptions in its own `irc.sqlite` in `dir`, Web
/// Push on, serving on a free loopback port until stopped.
struct Remote {
    addr: SocketAddr,
    push: Arc<PushSubscriptions>,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl Remote {
    async fn start(config: &Config, token: &str, dir: &Path, instance: &str) -> Self {
        let names = DbNames::open_async(&dir.join(DATABASE_FILE)).await.unwrap();
        let push = names.push_subscriptions().expect("irc.sqlite keeps them");
        let irc = IrcFrontEnd::connect(
            mimid_frontend_client::Config::new(
                config.state_dir.join(flow::SOCKET_NAME),
                "irc",
                instance,
                token.as_bytes().to_vec(),
            ),
            IrcOptions::new("127.0.0.1:0".parse().unwrap(), "mimid.invalid"),
            None,
            Box::new(names),
        )
        .await
        .unwrap();
        irc.enable_web_push(Arc::clone(&push)).await.unwrap();
        let addr = irc.local_addr();
        let (stop, stopped) = watch::channel(false);
        let task = tokio::spawn(irc.serve(stopped));
        Self {
            addr,
            push,
            stop,
            task,
        }
    }

    /// The endpoints of the subscriptions it keeps.
    fn endpoints(&self) -> Vec<String> {
        self.push
            .list("irc")
            .unwrap()
            .into_iter()
            .map(|s| s.endpoint)
            .collect()
    }

    async fn stop(self) {
        self.stop.send_replace(true);
        self.task.await.unwrap();
    }
}

/// The regression test of bug mimid-hehk.255: out of the agent's process
/// (`mimid-irc`), a password revoked while the front end was not running
/// has its subscription dropped when it starts again, before anything is
/// pushed, and another password's subscription is kept and pushed to.
/// Before decision mimid-1wgh.382 the new connection knew of no
/// revocation, since the agent pushes those only for credentials it was
/// told of on it, and the lost phone went on getting pushes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn out_of_process_a_password_revoked_while_the_front_end_was_stopped_pushes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let irc_dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob_config = bob_with_socket(&server, dir.path());
    let bob = Running::start(&bob_config).await;
    let token = bob.token();
    let (_, phone) = bob.credentials.add("phone", "test").await.unwrap();
    let (_, laptop) = bob.credentials.add("laptop", "test").await.unwrap();
    let mut lost = FakePushService::start(201).await;
    let mut kept = FakePushService::start(201).await;
    let lost_endpoint = format!("http://{}/push/lost-phone", lost.addr);
    let kept_endpoint = format!("http://{}/push/laptop", kept.addr);
    let lost_keys = ClientKeys::new();
    let kept_keys = ClientKeys::new();

    let remote = Remote::start(&bob_config, token.trim(), irc_dir.path(), "first").await;
    drop(irc_subscribe_at(remote.addr, phone.shown(), &lost_endpoint, &lost_keys).await);
    drop(irc_subscribe_at(remote.addr, laptop.shown(), &kept_endpoint, &kept_keys).await);
    let mut a = alice_irc(&alice).await;
    query(&mut a, "before").await;
    assert_eq!(irc_line(&lost_keys, &lost.next().await).text(), "before");
    assert_eq!(irc_line(&kept_keys, &kept.next().await).text(), "before");
    remote.stop().await;

    // Revoked while no front end is connected: nothing tells one later.
    bob.credentials.revoke("phone", "test").await.unwrap();

    let remote = Remote::start(&bob_config, token.trim(), irc_dir.path(), "second").await;
    query(&mut a, "after").await;
    assert_eq!(irc_line(&kept_keys, &kept.next().await).text(), "after");
    assert_eq!(
        remote.endpoints(),
        std::slice::from_ref(&kept_endpoint),
        "the subscription of a password revoked while the front end was stopped must be dropped"
    );
    assert!(
        matches!(lost.received.try_recv(), Err(TryRecvError::Empty)),
        "nothing may be pushed to the revoked password's device"
    );

    remote.stop().await;
    alice.stop().await;
    bob.stop().await;
}

/// Bug mimid-hehk.255 at a reconnection: the front end keeps running
/// while the agent is down, a password is revoked by the CLI meanwhile,
/// and when the client connects to the agent again the subscription is
/// dropped before anything that connection brings is pushed; the other
/// password's is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn out_of_process_a_password_revoked_while_the_agent_was_down_pushes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let irc_dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob_config = bob_with_socket(&server, dir.path());
    let bob = Running::start(&bob_config).await;
    let token = bob.token();
    let (_, phone) = bob.credentials.add("phone", "test").await.unwrap();
    let (_, laptop) = bob.credentials.add("laptop", "test").await.unwrap();
    let mut lost = FakePushService::start(201).await;
    let mut kept = FakePushService::start(201).await;
    let lost_endpoint = format!("http://{}/push/lost-phone", lost.addr);
    let kept_endpoint = format!("http://{}/push/laptop", kept.addr);
    let lost_keys = ClientKeys::new();
    let kept_keys = ClientKeys::new();

    let remote = Remote::start(&bob_config, token.trim(), irc_dir.path(), "kept").await;
    drop(irc_subscribe_at(remote.addr, phone.shown(), &lost_endpoint, &lost_keys).await);
    // The laptop stays connected, to be told when the agent is back.
    let mut watcher =
        irc_subscribe_at(remote.addr, laptop.shown(), &kept_endpoint, &kept_keys).await;
    let mut a = alice_irc(&alice).await;
    query(&mut a, "before").await;
    assert_eq!(irc_line(&lost_keys, &lost.next().await).text(), "before");
    assert_eq!(irc_line(&kept_keys, &kept.next().await).text(), "before");

    bob.stop().await;
    watcher
        .until("the agent-gone NOTICE", |m| {
            m.command == "NOTICE" && m.text().starts_with("mimid: the agent is not running")
        })
        .await;
    let cli = bob_config.clone();
    tokio::task::spawn_blocking(move || {
        mimid_agent::cli::app_password(
            &cli,
            &["revoke".to_owned(), "phone".to_owned()],
            &mut Vec::new(),
        )
    })
    .await
    .unwrap()
    .unwrap();
    let bob = Running::start(&bob_config).await;
    watcher
        .until("the agent-back NOTICE", |m| {
            m.command == "NOTICE" && m.text() == "mimid: the agent is back"
        })
        .await;

    query(&mut a, "after").await;
    assert_eq!(irc_line(&kept_keys, &kept.next().await).text(), "after");
    assert_eq!(
        remote.endpoints(),
        std::slice::from_ref(&kept_endpoint),
        "the subscription of a password revoked while the agent was down must be dropped"
    );
    assert!(
        matches!(lost.received.try_recv(), Err(TryRecvError::Empty)),
        "nothing may be pushed to the revoked password's device"
    );

    drop(watcher);
    remote.stop().await;
    alice.stop().await;
    bob.stop().await;
}
