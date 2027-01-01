//! The front end's client (mimid-frontend-client; bead mimid-wmdj.1.4)
//! against the agent's real socket server (bead mimid-wmdj.1.3) on a
//! temporary state directory: the mirror, the agent stopped and started
//! again (decision mimid-1wgh.267, D7), the feed outrun (`TooOld`), the
//! credential checks over the socket, and the store's API through the
//! client against the same calls on the daemon's `Store`.
//!
//! Oracles: the daemon's own `Store` and `Credentials`, read in process,
//! are what the client must agree with; the SCRAM client is RFC 5802's
//! formulas written out in tests/common (`scram_client`), not the agent's
//! code; D7's text is the constant the decision's note names, and the
//! refusal is checked by what reaches the store afterwards, not by the
//! client's word.
//!
//! Every wait is on a signal (the client's change ticks, its status
//! watch), bounded by a timeout that fails the test (bead mimid-67e0).

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{ALICE, Running, config_toml, scram_client, server};
use mimid_agent::Config;
use mimid_agent_store::action::{ActionError, SendOptions};
use mimid_agent_store::api::{
    AGENT_DOWN, ApiFuture, Authenticator, BlobAccessError, RemoteError, StoreApi,
};
use mimid_agent_store::credentials::scram::ScramError;
use mimid_agent_store::credentials::tickets::TicketError;
use mimid_agent_store::record::MessageExpiry;
use mimid_agent_store::{Change, Direction, Point, State, Store};
use mimid_frontend::flow;
use mimid_frontend_client::{ChangeHook, Client, Config as ClientConfig, Status};
use tokio::sync::broadcast;

/// The hang bound for any wait here: a wait that should end on a signal
/// fails after this long, while a loaded machine is not held to a short
/// deadline.
const WAIT: Duration = Duration::from_secs(60);

fn socket_config(server: &common::Server, dir: &Path) -> Config {
    Config::parse(&config_toml(
        server,
        ALICE,
        dir,
        "never",
        "[frontend]\nenabled = true\n",
    ))
    .unwrap()
}

fn socket_path(config: &Config) -> PathBuf {
    config.state_dir.join(flow::SOCKET_NAME)
}

/// What the hook saw: every change, in order, and the reloads.
#[derive(Default)]
struct Seen {
    changes: Mutex<Vec<Change>>,
    reloads: AtomicUsize,
    /// Changes the hook was given whose record the mirror did not yet
    /// hold: there must be none, since the hook runs after the mirror
    /// applied the batch.
    not_applied: Mutex<Vec<Change>>,
}

impl ChangeHook for Seen {
    fn on_changes<'a>(&'a self, client: &'a Client, changes: &'a [Change]) -> ApiFuture<'a, ()> {
        {
            let state = client.state();
            for change in changes {
                let missing = match change {
                    Change::MessageAdded(k) | Change::MessageChanged(k) => {
                        !state.messages().contains_key(k)
                    }
                    Change::RoomAdded(k) => !state.rooms().contains_key(k),
                    Change::PersonAdded(k) => !state.people().contains_key(k),
                    _ => false,
                };
                if missing {
                    self.not_applied.lock().unwrap().push(change.clone());
                }
            }
        }
        self.changes.lock().unwrap().extend(changes.iter().cloned());
        Box::pin(std::future::ready(()))
    }

    fn on_reload<'a>(
        &'a self,
        _client: &'a Client,
        _loaded: &'a mimid_frontend_client::LoadedKeys,
    ) -> ApiFuture<'a, ()> {
        self.reloads.fetch_add(1, Ordering::SeqCst);
        Box::pin(std::future::ready(()))
    }
}

async fn connect(path: &Path, credential: &str, hook: &Arc<Seen>) -> Client {
    let hook: Arc<dyn ChangeHook> = hook.clone();
    Client::connect(
        ClientConfig::new(path, "test", "one", credential.as_bytes().to_vec()),
        Some(hook),
    )
    .await
    .unwrap()
}

/// The records of `state` as the socket carries them: the record maps,
/// the system Chat and the invites, every `ext` emptied (decision
/// mimid-1wgh.261). What else `State` holds is the agent's own (its
/// tombstones, queues and indexes) and never leaves it.
#[derive(Debug, PartialEq)]
struct Records {
    user: String,
    rooms: Vec<mimid_agent_store::record::Room>,
    system_chat: Option<mimid_agent_store::record::SystemChat>,
    people: Vec<mimid_agent_store::record::Person>,
    clients: Vec<mimid_agent_store::record::Client>,
    messages: Vec<mimid_agent_store::record::Message>,
    bans: Vec<mimid_agent_store::record::Ban>,
    read_positions: Vec<mimid_agent_store::record::ReadPosition>,
    invites: Vec<mimid_agent_store::record::Invite>,
}

fn records(state: &State) -> Records {
    let mut invites = state.invites.clone();
    invites.sort_by_key(|i| i.number);
    Records {
        user: state.user.clone(),
        rooms: state
            .rooms()
            .values()
            .cloned()
            .map(|mut r| {
                r.ext.clear();
                r
            })
            .collect(),
        system_chat: state.system_chat.clone().map(|mut c| {
            c.ext.clear();
            c.contact_ext.clear();
            c
        }),
        people: state
            .people()
            .values()
            .cloned()
            .map(|mut p| {
                p.ext.clear();
                p
            })
            .collect(),
        // A device's `lastSeen` moving alone is not published (the
        // store's `Change::ClientChanged`), so the mirror's lags by design.
        clients: state
            .clients()
            .values()
            .cloned()
            .map(|mut c| {
                c.ext.clear();
                c.last_seen = 0;
                c
            })
            .collect(),
        messages: state
            .messages()
            .values()
            .cloned()
            .map(|mut m| {
                m.ext.clear();
                m
            })
            .collect(),
        bans: state
            .bans()
            .values()
            .cloned()
            .map(|mut b| {
                b.ext.clear();
                b
            })
            .collect(),
        read_positions: state
            .read_positions()
            .values()
            .cloned()
            .map(|mut r| {
                r.ext.clear();
                r
            })
            .collect(),
        invites,
    }
}

/// Which maps of two snapshots differ, for a failure message.
fn differs(a: &Records, b: &Records) -> Vec<&'static str> {
    let mut out = Vec::new();
    if a.rooms != b.rooms {
        out.push("rooms");
    }
    if a.system_chat != b.system_chat {
        out.push("system_chat");
    }
    if a.people != b.people {
        out.push("people");
    }
    if a.clients != b.clients {
        out.push("clients");
    }
    if a.messages != b.messages {
        out.push("messages");
    }
    if a.bans != b.bans {
        out.push("bans");
    }
    if a.read_positions != b.read_positions {
        out.push("read_positions");
    }
    if a.invites != b.invites {
        out.push("invites");
    }
    out
}

/// Waits until the client's mirror holds what the store holds, less
/// `ext`, on the client's change ticks. At each tick, every change a
/// subscriber can read is one the hook was given first.
async fn settled(client: &Client, store: &Store, seen: &Seen) {
    let mut ticks = client.subscribe();
    let mut read = client.last_seq();
    let wait = async {
        loop {
            let (mirror, agent) = (records(&client.state()), records(&store.state()));
            if mirror == agent {
                return;
            }
            match ticks.recv().await {
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => panic!("the client stopped"),
            }
            if let Ok(changes) = client.changes_since(read) {
                let hooked = seen.changes.lock().unwrap();
                for (seq, change) in changes {
                    assert!(
                        hooked.contains(&change),
                        "{change:?} reached a subscriber before the hook"
                    );
                    read = seq;
                }
            } else {
                read = client.last_seq();
            }
        }
    };
    if tokio::time::timeout(WAIT, wait).await.is_err() {
        let (mirror, agent) = (records(&client.state()), records(&store.state()));
        panic!(
            "the mirror never matched the store; differing: {:?}",
            differs(&mirror, &agent)
        );
    }
    assert!(
        seen.not_applied.lock().unwrap().is_empty(),
        "the hook ran before the mirror held: {:?}",
        seen.not_applied.lock().unwrap()
    );
}

/// Waits until the client's status is one `pick` takes.
async fn until_status(client: &Client, what: &str, pick: impl Fn(&Status) -> bool) -> Status {
    let mut status = client.status();
    match tokio::time::timeout(WAIT, status.wait_for(|s| pick(s))).await {
        Ok(Ok(s)) => *s,
        _ => panic!("the client's status never became {what}"),
    }
}

fn is_agent_down<T: std::fmt::Debug>(result: Result<T, ActionError>) {
    match result {
        Err(error @ ActionError::Remote(RemoteError::AgentDown)) => {
            assert_eq!(error.to_string(), AGENT_DOWN);
        }
        other => panic!("not refused as D7 has it: {other:?}"),
    }
}

/// After `Load` the mirror is the store's records less `ext`, and after
/// a run of actions through the client, and the store's own, it is again;
/// the hook sees each change, after the mirror holds it and before any
/// subscriber does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_mirror_is_the_stores_records_less_ext() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = socket_config(&server, dir.path());
    let alice = Running::start(&config).await;
    let store = &alice.store;

    // Records before the client connects, ext and all.
    let before = store
        .create_room(store.new_key(), "before", &[])
        .await
        .unwrap();
    store
        .send_message(
            store.new_key(),
            &before.key,
            "made before the load",
            &[],
            &SendOptions::new(),
        )
        .await
        .unwrap();
    store.add_person(
        store.new_key(),
        "mimi://a.example/u/carol",
        Some("Carol".to_owned()),
    );
    store
        .state()
        .room_mut(&before.key)
        .unwrap()
        .ext
        .insert("irc".to_owned(), serde_json::json!({"channel": "#before"}));
    store.save().await.unwrap();

    let seen = Arc::new(Seen::default());
    let client = connect(&socket_path(&config), &alice.token(), &seen).await;
    assert_eq!(client.user(), ALICE);
    assert_eq!(client.boot(), Some(store.boot()));
    assert_eq!(seen.reloads.load(Ordering::SeqCst), 1, "the first load");
    assert!(
        client.state().rooms()[&before.key].ext.is_empty(),
        "no ext crosses the socket"
    );
    settled(&client, store, &seen).await;

    // A run of actions through the client.
    let room = client
        .create_room(client.new_key(), "lobby", &[])
        .await
        .unwrap();
    assert!(
        client.state().rooms().contains_key(&room.key),
        "the room made is in the mirror when the answer comes"
    );
    let sent = client
        .send_message(
            client.new_key(),
            &room.key,
            "hello through the client",
            &[],
            &SendOptions::new(),
        )
        .await
        .unwrap();
    client
        .react(client.new_key(), &sent.key, None, "+1")
        .await
        .unwrap();
    client.set_subject(&room.key, "the subject").await.unwrap();
    client
        .set_read_position(
            client.new_key(),
            room.key.clone(),
            Some(sent.key.clone()),
            Some(1),
        )
        .await
        .unwrap();
    let doomed = client
        .send_with(
            client.new_key(),
            &room.key,
            "to retract",
            &[],
            MessageExpiry::default(),
        )
        .await
        .unwrap();
    client.retract(&doomed.key).await.unwrap();
    // And one of the store's own, which the client hears of by the feed.
    store.add_person(store.new_key(), "mimi://a.example/u/dave", None);
    store.save().await.unwrap();

    settled(&client, store, &seen).await;
    let hooked = seen.changes.lock().unwrap().clone();
    assert!(hooked.contains(&Change::MessageAdded(sent.key.clone())));
    assert!(hooked.contains(&Change::RoomAdded(room.key.clone())));
    // History and the counts come from the mirror and agree with the
    // store's.
    let page = |page: mimid_agent_store::Page| {
        let more = page.more;
        let messages: Vec<_> = page
            .messages
            .into_iter()
            .map(|mut m| {
                m.ext.clear();
                m
            })
            .collect();
        (messages, more)
    };
    let mirror_page = page(
        client
            .history(&room.key, &Point::Edge, Direction::Before, 10)
            .unwrap(),
    );
    assert_eq!(mirror_page.0.len(), 2);
    assert_eq!(
        mirror_page,
        page(
            store
                .history(&room.key, &Point::Edge, Direction::Before, 10)
                .unwrap()
        )
    );
    assert_eq!(
        StoreApi::record_counts(&client).messages,
        store.record_counts().messages
    );
    drop(client);
    alice.stop().await;
}

/// With the agent stopped, reads are answered from the mirror, every
/// write is refused at once with D7's text, and nothing the front end
/// asked for while it was down reaches the store when it is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_stopped_reads_answer_writes_are_refused_and_nothing_is_queued() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = socket_config(&server, dir.path());
    let alice = Running::start(&config).await;
    let seen = Arc::new(Seen::default());
    let client = connect(&socket_path(&config), &alice.token(), &seen).await;

    let room = client
        .create_room(client.new_key(), "kept", &[])
        .await
        .unwrap();
    let sent = client
        .send_message(
            client.new_key(),
            &room.key,
            "before the stop",
            &[],
            &SendOptions::new(),
        )
        .await
        .unwrap();
    settled(&client, &alice.store, &seen).await;
    let mirror_before = records(&client.state());
    let token = alice.token();

    alice.stop().await;
    until_status(&client, "Down", |s| *s == Status::Down).await;

    // Reads.
    assert_eq!(records(&client.state()), mirror_before);
    let page = client
        .history(&room.key, &Point::Edge, Direction::Before, 10)
        .unwrap();
    assert!(page.messages.iter().any(|m| m.key == sent.key));
    assert_eq!(client.direct_room("mimi://a.example/u/nobody"), None);
    assert!(StoreApi::record_counts(&client).messages >= 1);

    // Writes, each refused at once.
    let lost_room = client.new_key();
    let lost_message = client.new_key();
    let refused = tokio::time::timeout(WAIT, async {
        is_agent_down(
            client
                .create_room(lost_room.clone(), "while down", &[])
                .await,
        );
        is_agent_down(
            client
                .send_message(
                    lost_message.clone(),
                    &room.key,
                    "sent while down",
                    &[],
                    &SendOptions::new(),
                )
                .await,
        );
        is_agent_down(client.mark_read(&sent.key, 1).await);
        is_agent_down(client.set_subject(&room.key, "while down").await);
        match client.blob_put(b"while down").await {
            Err(BlobAccessError::Remote(RemoteError::AgentDown)) => {}
            other => panic!("{other:?}"),
        }
        assert!(client.check_plain(token.as_bytes(), None).await.is_none());
        assert!(matches!(
            client.scram_start(b"n,,n=user,r=abcdefghijklmnop").await,
            Err(ScramError::Unavailable)
        ));
        // A keepalive is answered rather than held for the agent.
        client.ping().await;
    })
    .await;
    assert!(refused.is_ok(), "a write waited for the agent");
    assert_eq!(
        records(&client.state()),
        mirror_before,
        "the mirror is unchanged"
    );

    // The agent back: what was refused was not kept anywhere to send.
    let again = Running::start(&config).await;
    until_status(&client, "Up", |s| matches!(s, Status::Up { .. })).await;
    settled(&client, &again.store, &seen).await;
    {
        let state = again.store.state();
        assert!(!state.rooms().contains_key(&lost_room));
        assert!(!state.messages().contains_key(&lost_message));
        assert!(
            state
                .messages()
                .values()
                .all(|m| m.body != "sent while down")
        );
        assert!(
            state
                .rooms()
                .values()
                .all(|r| r.subject.as_deref() != Some("while down"))
        );
    }
    drop(client);
    again.stop().await;
}

/// A new run of the agent (a new `boot`) makes the client load its
/// mirror again: the hook is told, a subscriber's number from before is
/// too old, and the mirror is the new run's records.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_boot_reloads_the_mirror() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = socket_config(&server, dir.path());
    let alice = Running::start(&config).await;
    let seen = Arc::new(Seen::default());
    let client = connect(&socket_path(&config), &alice.token(), &seen).await;
    let first_boot = client.boot().unwrap();
    client
        .create_room(client.new_key(), "one", &[])
        .await
        .unwrap();
    settled(&client, &alice.store, &seen).await;
    let old_seq = client.last_seq();
    assert_eq!(seen.reloads.load(Ordering::SeqCst), 1);

    alice.stop().await;
    until_status(&client, "Down", |s| *s == Status::Down).await;
    let again = Running::start(&config).await;
    // Made while the client was away: only a reload can bring it.
    let made_away = again.store.new_key();
    again
        .store
        .add_person(made_away.clone(), "mimi://a.example/u/erin", None);
    again.store.save().await.unwrap();

    let up = until_status(
        &client,
        "Up on a new boot",
        |s| matches!(s, Status::Up { boot } if *boot != first_boot),
    )
    .await;
    assert_eq!(
        up,
        Status::Up {
            boot: again.store.boot()
        }
    );
    assert_eq!(seen.reloads.load(Ordering::SeqCst), 2, "loaded again");
    assert!(
        client.changes_since(old_seq).is_err(),
        "a number from before the reload is too old"
    );
    settled(&client, &again.store, &seen).await;
    assert!(client.state().people().contains_key(&made_away));
    drop(client);
    again.stop().await;
}

/// More changes in one save than the agent's log keeps: the agent says
/// `TooOld` to the client's subscription, and the client loads again on
/// the same connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn too_old_reloads_the_mirror() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = socket_config(&server, dir.path());
    let alice = Running::start(&config).await;
    let store = &alice.store;
    let seen = Arc::new(Seen::default());
    let client = connect(&socket_path(&config), &alice.token(), &seen).await;
    let boot = client.boot();
    let mut ticks = client.subscribe();
    let before = client.last_seq();

    // The agent's lock keeps the sync, which saves under it, from
    // publishing part of them first.
    {
        let _agent = store.agent().lock().await;
        for n in 0..=mimid_agent_store::feed::MAX_LOGGED_CHANGES {
            store.add_person(store.new_key(), &format!("mimi://a.example/u/p{n}"), None);
        }
        store.save().await.unwrap();
    }
    let reloaded = tokio::time::timeout(WAIT, async {
        while client.changes_since(before).is_ok() {
            let _ = ticks.recv().await;
        }
    })
    .await;
    assert!(reloaded.is_ok(), "the client never reloaded");
    assert_eq!(seen.reloads.load(Ordering::SeqCst), 2);
    assert_eq!(client.boot(), boot, "the same run, the same connection");
    settled(&client, store, &seen).await;
    assert!(client.state().people().len() > mimid_agent_store::feed::MAX_LOGGED_CHANGES);
    drop(client);
    alice.stop().await;
}

/// The credential checks over the socket: a right and a wrong app
/// password, a SCRAM-SHA-256 exchange with an RFC 5802 client and a
/// wrong proof, a revocation the agent pushes, and a login the agent
/// answered that mints no WebSocket ticket (decision mimid-1wgh.284).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_authenticator_checks_at_the_agent() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = socket_config(&server, dir.path());
    let alice = Running::start(&config).await;
    let seen = Arc::new(Seen::default());
    let client = connect(&socket_path(&config), &alice.token(), &seen).await;
    let (user, password) = alice.credentials.add("user", "test").await.unwrap();
    let password = password.shown().to_owned();

    let login = client.check_plain(password.as_bytes(), None).await.unwrap();
    assert_eq!((login.id, login.name.as_str()), (user.id, "user"));
    assert!(login.is_from_agent());
    assert!(client.is_active(login.id));
    assert!(client.check_plain(b"wrong-password", None).await.is_none());
    assert!(matches!(
        alice.credentials.mint_ticket(&login),
        Err(TicketError::NotChecked)
    ));

    // SCRAM, once right and once with a wrong proof.
    // The SCRAM username is the password's user's name (bead
    // mimid-vc8m.5): the salt is picked by it.
    let user_name = password.split_once('.').unwrap().0.to_owned();
    let bare = format!("n={user_name},r=rOprNGfwEbeRWgbNEkqO");
    let bare = bare.as_str();
    let exchange = client
        .scram_start(format!("n,,{bare}").as_bytes())
        .await
        .unwrap();
    let server_first = exchange.message().to_owned();
    assert!(
        server_first.starts_with("r=rOprNGfwEbeRWgbNEkqO"),
        "{server_first}"
    );
    let nonce = server_first.split(',').next().unwrap();
    let without_proof = format!("c=biws,{nonce}");
    let (proof, expected) = scram_client(&password, bare, &server_first, &without_proof);
    let (scram_login, server_final) = client
        .scram_finish(&exchange, format!("{without_proof},p={proof}").as_bytes())
        .await
        .unwrap();
    assert_eq!(server_final, expected);
    assert_eq!(scram_login.id, user.id);
    assert!(scram_login.is_from_agent());

    let exchange = client
        .scram_start(format!("n,,{bare}").as_bytes())
        .await
        .unwrap();
    let nonce = exchange.message().split(',').next().unwrap().to_owned();
    let (wrong, _) = scram_client(
        "not-the-password",
        bare,
        exchange.message(),
        &format!("c=biws,{nonce}"),
    );
    assert!(matches!(
        client
            .scram_finish(&exchange, format!("c=biws,{nonce},p={wrong}").as_bytes())
            .await,
        Err(ScramError::Proof)
    ));

    // A revocation, pushed by the agent, ticks the watch.
    let mut changes = client.changes();
    alice.credentials.revoke("user", "test").await.unwrap();
    tokio::time::timeout(WAIT, changes.changed())
        .await
        .expect("the revocation is told")
        .unwrap();
    assert!(!client.is_active(user.id));
    drop(client);
    alice.stop().await;
}

/// One scenario's results, as JSON, with what differs between two runs
/// by nature replaced: keys and room URIs by their order of appearance,
/// times by 0, MIMI message IDs and sender message IDs by a mark.
#[derive(Default)]
struct Normal {
    names: Vec<String>,
}

impl Normal {
    fn name(&mut self, text: &str) -> String {
        let at = match self.names.iter().position(|n| n == text) {
            Some(at) => at,
            None => {
                self.names.push(text.to_owned());
                self.names.len() - 1
            }
        };
        format!("<{at}>")
    }

    fn value(&mut self, value: serde_json::Value) -> serde_json::Value {
        use serde_json::Value as J;
        const TIMES: &[&str] = &[
            "acceptedAt",
            "receivedAt",
            "editedAt",
            "readAt",
            "at",
            "seq",
            "createdAt",
        ];
        const IDS: &[&str] = &[
            "mimiId",
            "aliases",
            "senderMsgId",
            "inReplyTo",
            "inReplyToId",
        ];
        const NAMED: &[&str] = &["key", "room", "uri", "message"];
        match value {
            J::Object(members) => J::Object(
                members
                    .into_iter()
                    .filter(|(k, _)| k != "ext" && k != "contactExt")
                    .map(|(k, v)| {
                        let v = if TIMES.contains(&k.as_str()) {
                            J::from(0)
                        } else if IDS.contains(&k.as_str()) {
                            J::String("<id>".to_owned())
                        } else if NAMED.contains(&k.as_str()) {
                            match v {
                                J::String(s) => J::String(self.name(&s)),
                                other => self.value(other),
                            }
                        } else {
                            self.value(v)
                        };
                        (k, v)
                    })
                    .collect(),
            ),
            J::Array(items) => J::Array(items.into_iter().map(|v| self.value(v)).collect()),
            other => other,
        }
    }

    fn of<T: serde::Serialize>(&mut self, record: &T) -> serde_json::Value {
        self.value(serde_json::to_value(record).unwrap())
    }
}

/// What one step came to: its normalised result, or its error's text.
fn step<T>(
    normal: &mut Normal,
    result: Result<T, impl std::fmt::Display>,
    ok: impl FnOnce(&mut Normal, T) -> serde_json::Value,
) -> serde_json::Value {
    match result {
        Ok(value) => ok(normal, value),
        Err(error) => serde_json::json!({ "error": error.to_string() }),
    }
}

/// The scenario of the parity test, through `api`; `settle`, given the
/// key of the room the scenario made, waits until `api`'s reads have
/// caught up with its writes.
async fn scenario(api: &dyn StoreApi, settle: impl AsyncFnOnce(&str)) -> Vec<serde_json::Value> {
    let mut n = Normal::default();
    let mut out = Vec::new();
    let room = api.create_room(api.new_key(), "parity", &[]).await.unwrap();
    out.push(n.of(&room));
    let first = api
        .send_message(api.new_key(), &room.key, "first", &[], &SendOptions::new())
        .await
        .unwrap();
    out.push(n.of(&first));
    let r = api.react(api.new_key(), &first.key, None, "+1").await;
    out.push(step(&mut n, r, |n, (m, o)| {
        serde_json::json!([n.of(&m), format!("{o:?}")])
    }));
    let r = api.set_subject(&room.key, "parity subject").await;
    out.push(step(&mut n, r, |_, o| serde_json::json!(format!("{o:?}"))));
    let r = api
        .set_read_position(
            api.new_key(),
            room.key.clone(),
            Some(first.key.clone()),
            Some(1),
        )
        .await;
    out.push(step(&mut n, r, |n, p| n.of(&p)));
    let r = api.mark_read(&first.key, 1).await;
    out.push(step(&mut n, r, |_, b| serde_json::json!(b)));
    let second = api
        .send_with(
            api.new_key(),
            &room.key,
            "second",
            &[],
            MessageExpiry::default(),
        )
        .await
        .unwrap();
    out.push(n.of(&second));
    let r = api.retract(&second.key).await;
    out.push(step(&mut n, r, |n, (m, o)| {
        serde_json::json!([n.of(&m), format!("{o:?}")])
    }));
    // Refusals carry the store's own text.
    let r = api.retract("01NOSUCHMESSAGEXXXXXXXXXXX").await;
    out.push(step(&mut n, r, |n, (m, _)| n.of(&m)));
    let r = api.unban("01NOSUCHBANXXXXXXXXXXXXXXX").await;
    out.push(step(&mut n, r, |_, b| serde_json::json!(b.is_some())));
    // Over the socket, three chunks each way.
    let content: Vec<u8> = (0..2 * mimid_frontend::BLOB_CHUNK_LEN + 7)
        .map(|i| (i % 251) as u8)
        .collect();
    let put = api.blob_put(&content).await.unwrap();
    out.push(serde_json::json!([put.id.as_str(), put.size]));
    let r = api.blob_get(put.id.as_str()).await;
    out.push(step(&mut n, r, |_, c| {
        serde_json::json!(c.as_deref() == Some(&content[..]))
    }));
    let r = api.blob_info(put.id.as_str()).await;
    out.push(step(&mut n, r, |_, i| {
        serde_json::json!(i == Some(put.clone()))
    }));
    let r = api
        .blob_get("s0000000000000000000000000000000000000000000000000000000000000000")
        .await;
    out.push(step(&mut n, r, |_, c| serde_json::json!(c.is_some())));
    settle(&room.key).await;
    let page = api
        .history(&room.key, &Point::Edge, Direction::Before, 10)
        .unwrap();
    out.push(serde_json::json!(
        page.messages.iter().map(|m| n.of(m)).collect::<Vec<_>>()
    ));
    let state = api.state();
    out.push(n.of(&state.rooms()[&room.key]));
    out
}

/// The same scenario through the daemon's `Store` and through the
/// client gives the same records, outcomes and refusals, once what
/// differs by nature (keys, URIs, times, message IDs) is set aside.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_store_api_through_the_client_is_the_stores() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = socket_config(&server, dir.path());
    let alice = Running::start(&config).await;
    let store: &Store = &alice.store;
    let seen = Arc::new(Seen::default());
    let client = connect(&socket_path(&config), &alice.token(), &seen).await;

    let direct = scenario(store, async |room: &str| {
        store.save().await.unwrap();
        subject_read_back(store, room).await;
    })
    .await;
    let remote = scenario(&client, async |room: &str| {
        subject_read_back(store, room).await;
        settled(&client, store, &seen).await;
    })
    .await;
    assert_eq!(direct.len(), remote.len());
    for (n, (a, b)) in direct.iter().zip(&remote).enumerate() {
        assert_eq!(a, b, "step {n} differs: Store {a} against the client {b}");
    }
    // The steps that should succeed did, and the refusal is the store's.
    for (n, result) in direct.iter().enumerate().take(8) {
        assert!(result.get("error").is_none(), "step {n} failed: {result}");
    }
    assert!(
        direct[8]["error"]
            .as_str()
            .is_some_and(|e| e.starts_with("no message")),
        "{}",
        direct[8]
    );
    let unique: BTreeSet<String> = direct.iter().map(ToString::to_string).collect();
    assert!(unique.len() > 5, "the scenario did something");
    drop(client);
    alice.stop().await;
}

/// A blob the agent cannot read is not one it no longer keeps: the
/// front-end client sees the agent's `serverFail` instead of `Ok(None)`
/// (decision mimid-1wgh.276 item 2), while a missing or malformed id is
/// still `Ok(None)`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_blob_read_failure_is_not_a_missing_blob() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = socket_config(&server, dir.path());
    let alice = Running::start(&config).await;
    let seen = Arc::new(Seen::default());
    let client = connect(&socket_path(&config), &alice.token(), &seen).await;

    let put = client.blob_put(b"the blob's content").await.unwrap();
    let id = put.id.as_str().to_owned();
    let path = config.state_dir.join(mimid_agent::BLOBS_DIR).join(&id);

    // Unsafe: the bytes no longer hash to their id, which is a read
    // failure and not a missing blob.
    std::fs::write(&path, b"corrupted").unwrap();
    let error = client.blob_get(&id).await.unwrap_err();
    assert!(
        matches!(&error, BlobAccessError::Remote(RemoteError::Refused { code, .. }) if code == "serverFail"),
        "BlobGet: {error:?}"
    );

    // I/O: a symlink loop is one both metadata and open fail on, even
    // for a privileged test process. BlobInfo does not read the content,
    // so the corrupt file above cannot exercise its error arm.
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(&id, &path).unwrap();
    for result in [
        client.blob_get(&id).await,
        client
            .blob_info(&id)
            .await
            .map(|info| info.map(|_| Vec::new())),
    ] {
        let error = result.unwrap_err();
        assert!(
            matches!(&error, BlobAccessError::Remote(RemoteError::Refused { code, .. }) if code == "serverFail"),
            "{error:?}"
        );
    }

    // Missing and malformed ids are still `Ok(None)`.
    for missing in [
        "s0000000000000000000000000000000000000000000000000000000000000000",
        "not-a-blob-id",
    ] {
        assert_eq!(client.blob_get(missing).await.unwrap(), None);
        assert_eq!(client.blob_info(missing).await.unwrap(), None);
    }
    std::fs::remove_file(&path).unwrap();
    assert_eq!(client.blob_get(&id).await.unwrap(), None);
    assert_eq!(client.blob_info(&id).await.unwrap(), None);

    drop(client);
    alice.stop().await;
}

/// Waits, on the store's change feed, until the sync has read the
/// scenario's subject back into room `key`'s record.
///
/// `Store::set_subject` returns once the hub took the Commit, and the
/// record changes only at the sync that reads it back
/// (`Store::set_subject`'s rustdoc), so neither a save nor the mirror
/// matching the store means the subject is there yet: a mirror can match
/// a store that has not read it back either (bead mimid-hehk.332).
async fn subject_read_back(store: &Store, key: &str) {
    common::until_store("the subject read back", store, |store| {
        store
            .state()
            .rooms()
            .get(key)
            .is_some_and(|r| r.subject.as_deref() == Some("parity subject"))
    })
    .await;
}

/// Waits, on the client's change ticks, until `pick` holds of the
/// client and the store.
async fn until_mirror(
    client: &Client,
    store: &Store,
    what: &str,
    pick: impl Fn(&Client, &Store) -> bool,
) {
    let mut ticks = client.subscribe();
    let wait = async {
        while !pick(client, store) {
            match ticks.recv().await {
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => panic!("the client stopped"),
            }
        }
    };
    if tokio::time::timeout(WAIT, wait).await.is_err() {
        panic!("never: {what}");
    }
}

/// The catalogue and a room's access through the client (bead
/// mimid-7n7n.41.12; decision mimid-1wgh.345): the mirror's catalogue is
/// the store's, entry for entry, as rooms are met, looked up and
/// forgotten; a room is created with its access and has it changed; the
/// self room cannot be named by URI; a refusal is the store's.
///
/// Oracles: the daemon's own `Store`, read in process (its catalogue
/// entries, its room records), as for the other tests here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_catalogue_through_the_client_is_the_stores() {
    use mimid_agent_store::action::{Outcome, RoomAccess};
    use mimid_agent_store::catalogue::NewSighting;
    use mimid_agent_store::record::{DetailsRecord, SightingKind};
    const CLUB: &str = "mimi://b.example/r/club";

    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = socket_config(&server, dir.path());
    let alice = Running::start(&config).await;
    let store: &Store = &alice.store;
    let seen = Arc::new(Seen::default());
    let client = connect(&socket_path(&config), &alice.token(), &seen).await;
    let same = |client: &Client, store: &Store| {
        client.state().catalogue_entries() == store.state().catalogue_entries()
    };

    // A room met in a message, at the agent.
    store
        .record_sighting(NewSighting {
            uri: CLUB.to_owned(),
            kind: SightingKind::Message,
            at: 1_700_000_000,
            by: Some("mimi://b.example/u/bob".to_owned()),
            message: Some("M1".to_owned()),
            name: Some("Club".to_owned()),
        })
        .unwrap();
    store.save().await.unwrap();
    until_mirror(&client, store, "the sighting in the mirror", |c, s| {
        c.state().catalogue_entry(CLUB).is_some() && same(c, s)
    })
    .await;

    // A room made discoverable and open: its record says so, and it is
    // met as a member (§3.1) once the sync has read it.
    let key = client.new_key();
    let room = client
        .create_room_with(
            key,
            "Lounge",
            RoomAccess {
                discoverable: true,
                open_join: true,
            },
            &[],
        )
        .await
        .unwrap();
    until_mirror(
        &client,
        store,
        "the lounge as a joined catalogue room",
        |c, s| {
            c.state()
                .catalogue_entry(&room.uri)
                .is_some_and(|e| e.joined)
                && same(c, s)
        },
    )
    .await;
    {
        let state = store.state();
        let made = &state.rooms()[&room.key];
        assert!(made.discoverable && made.open_join, "{made:?}");
    }

    // A look-up answers the entry as the store holds it after: here the
    // details its sync wrote, since a look-up of the same epoch changes
    // nothing (`Catalogue::write_details`).
    let looked = client.lookup_room(&room.uri, false).await.unwrap();
    let Some(details) = &looked.details else {
        panic!("no details: {looked:?}");
    };
    assert_eq!(
        Some(details),
        store
            .catalogue_room(&room.uri)
            .and_then(|e| e.details)
            .as_ref()
    );
    assert!(matches!(&details.record, DetailsRecord::Room(f) if f.discoverable && f.open_join));
    until_mirror(&client, store, "the look-up in the mirror", |c, s| {
        c.state()
            .catalogue_entry(&room.uri)
            .is_some_and(|e| e.details.is_some())
            && same(c, s)
    })
    .await;

    // Its access changed: private and invite only, in one Commit, read
    // back into both records.
    let done = client
        .set_room_access(&room.key, Some(false), Some(false))
        .await
        .unwrap();
    assert_eq!(done, Outcome::Accepted);
    until_mirror(&client, store, "the access read back", |c, s| {
        let shut = |state: &State| {
            state
                .rooms()
                .get(&room.key)
                .is_some_and(|r| !r.discoverable && !r.open_join)
        };
        shut(&c.state()) && shut(&s.state())
    })
    .await;

    // Forgotten: true once, then false; gone from the mirror.
    assert!(client.forget_catalogue_room(CLUB).await.unwrap());
    assert!(!client.forget_catalogue_room(CLUB).await.unwrap());
    until_mirror(&client, store, "the club gone from the mirror", |c, s| {
        c.state().catalogue_entry(CLUB).is_none() && same(c, s)
    })
    .await;

    // The store's refusal, by its code and text.
    match client.join_catalogue_room("not a room").await {
        Err(ActionError::Remote(RemoteError::Refused { code, text, .. })) => {
            assert_eq!(code, "invalidArguments");
            assert!(text.contains("is not a room URI"), "{text}");
        }
        other => panic!("{other:?}"),
    }
    // The self room is not found by URI, as by key (decision
    // mimid-1wgh.276), and nothing was asked of its hub.
    let self_rooms = store.agent().lock().await.self_rooms();
    let self_room = self_rooms.first().expect("alice has a self room");
    match client.lookup_room(self_room, true).await {
        Err(ActionError::Remote(RemoteError::Refused { code, .. })) => {
            assert_eq!(code, "notFound");
        }
        other => panic!("{other:?}"),
    }
    assert!(store.catalogue_room(self_room).is_none());

    drop(client);
    alice.stop().await;
}
