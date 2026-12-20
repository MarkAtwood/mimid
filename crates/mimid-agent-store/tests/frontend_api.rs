//! The store groundwork for front ends outside the agent's process
//! (bead mimid-wmdj.1.2; docs/design/agent-frontend-protocol.md §3,
//! §3.1): the boot id (decision mimid-1wgh.263, D3), the projection of
//! the records (decision mimid-1wgh.261, D1), the traits a front end
//! calls ([`StoreApi`], [`Authenticator`]), and the `*mimid` service over
//! the socket (decision mimid-1wgh.265, D5).
//!
//! Oracles: the decisions' text; for the traits, mimid-agent-irc's own
//! source, whose calls into the store and the credential table are
//! listed here from the text and compared with the traits' methods.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex};

use mimid_agent_core::{Agent, AgentConfig, HostOptions};
use mimid_agent_store::api::{Authenticator, StoreApi};
use mimid_agent_store::blobs::BlobStore;
use mimid_agent_store::credentials::Credentials;
use mimid_agent_store::projection::{self, Kind, Projected};
use mimid_agent_store::{Change, Frontend, InvitePolicy, Stale, State, Store};
use mimid_server::config::{BaseUrl, Domain};
use mimid_server::directory::directory;
use mimid_server::follower::Follower;
use mimid_server::follower::key_packages::KeyPackages;
use mimid_server::follower::relay::Relay;
use mimid_server::http::router;
use mimid_server::hub::fanout::Fanout;
use mimid_server::hub::{Clock, Hub, SystemClock};
use mimid_server::peer::PeerClient;
use mimid_server::stream::{self, StreamOptions};

const ALICE: &str = "mimi://a.example/u/alice";
const BOB: &str = "mimi://a.example/u/bob";
const ROOM: &str = "mimi://a.example/r/service-scope";

/// A running server: its base URL and a token per user.
struct Server {
    base: String,
    tokens: BTreeMap<&'static str, String>,
    store: mimid_server::store::Store,
}

/// a.example's stack as mimid-server's `main.rs` wires it, on
/// `127.0.0.1:0`, with an account for each of `users` (as
/// mimid-agent-core's tests/common does).
async fn server(dir: &Path, users: &[&'static str]) -> Server {
    let domain = Domain::try_from("a.example".to_owned()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_text = format!("http://{}", listener.local_addr().unwrap());
    let base = BaseUrl::try_from(base_text.clone()).unwrap();
    let store = mimid_server::store::Store::open_without_fsync(&dir.join("mimid.sqlite"), &domain)
        .await
        .unwrap();
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let peers = || PeerClient::new(&domain, BTreeMap::new()).unwrap();
    let key_packages = Arc::new(KeyPackages::new(
        store.clone(),
        domain.clone(),
        Arc::clone(&clock),
    ));
    let follower = Arc::new(
        Follower::new(domain.clone(), store.clone(), Arc::clone(&clock))
            .with_peers(peers())
            .with_key_packages(Arc::clone(&key_packages)),
    );
    let fanout = Fanout::new(
        store.clone(),
        domain.clone(),
        peers(),
        Arc::clone(&follower),
        Arc::clone(&clock),
    )
    .spawn();
    let hub = Arc::new(
        Hub::open(store.clone(), domain.clone(), Arc::clone(&clock))
            .await
            .unwrap()
            .with_fanout(fanout)
            .with_peers(peers())
            .with_local_key_material(Arc::clone(&key_packages) as _),
    );
    follower
        .set_relay(Relay::new(Arc::clone(&hub), peers()))
        .unwrap();
    let mut tokens = BTreeMap::new();
    for user in users {
        let account = store.create_account(&domain, user, 1).await.unwrap();
        let token = store.issue_token(&account, 2).await.unwrap();
        tokens.insert(*user, token.expose_secret());
    }
    let stream_routes = stream::router(
        &base,
        store.clone(),
        Arc::clone(&hub),
        Arc::clone(&follower),
        StreamOptions::default(),
    )
    .unwrap();
    let app = router(directory(&base), hub, follower).merge(stream_routes);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Server {
        base: base_text,
        tokens,
        store,
    }
}

/// alice's agent, its state under `dir`/`name`.
async fn agent(server: &Server, dir: &Path, name: &str) -> Agent {
    Agent::open(AgentConfig {
        server_url: server.base.clone(),
        token: server.tokens[ALICE].clone(),
        user_uri: ALICE.to_owned(),
        state_dir: dir.join(name),
        full_tree_hubs: Vec::new(),
        did_webvh: Default::default(),
        world_access: Default::default(),
        server_roots: Vec::new(),
    })
    .await
    .unwrap()
}

/// A store over alice's agent under `dir`/`name`, its records in the
/// agent's database.
async fn open(server: &Server, dir: &Path, name: &str) -> Store {
    let store = Store::new(agent(server, dir, name).await, InvitePolicy::Any);
    store.open_database().await.unwrap();
    store
}

/// A front end whose `named_blobs` stops until a task on the runtime
/// releases it: an operation that runs `named_blobs` on a runtime worker
/// cannot let that task run, and one on the blocking pool can.
struct BlockingGate {
    entered: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    release: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}

impl BlockingGate {
    fn new() -> Self {
        Self {
            entered: Mutex::new(None),
            release: Mutex::new(None),
        }
    }

    /// Arms the gate, returning the receiver that says it was entered
    /// and the sender that lets it finish.
    fn arm(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        *self.entered.lock().unwrap() = Some(entered_tx);
        *self.release.lock().unwrap() = Some(release_rx);
        (entered_rx, release_tx)
    }
}

impl Frontend for BlockingGate {
    fn before_save<'a>(
        &'a self,
        _store: &'a Store,
        _changes: &'a [Change],
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<(), mimid_agent_store::FrontendError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(std::future::ready(Ok(())))
    }

    fn named_blobs(&self, _state: &State) -> BTreeSet<String> {
        if let Some(entered) = self.entered.lock().unwrap().take() {
            let _ = entered.send(());
        }
        if let Some(release) = self.release.lock().unwrap().take() {
            let _ = release.recv();
        }
        BTreeSet::new()
    }
}

/// Runs `operation` while a task on the runtime must make progress for
/// it to finish: the operation has entered the blocking gate, and only
/// that task can release it.
async fn off_the_worker<F, Fut>(gate: &Arc<BlockingGate>, operation: F) -> Fut::Output
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future + Send + 'static,
    Fut::Output: Send + 'static,
{
    let (entered, release) = gate.arm();
    let ticker = tokio::spawn(async move {
        entered.await.unwrap();
        release.send(()).unwrap();
    });
    let call = tokio::spawn(async move { operation().await });
    ticker.await.unwrap();
    call.await.unwrap()
}

/// Publishes `n` changes and returns the last sequence number: read
/// positions, which need no room and send nothing.
async fn publish(store: &Store, n: usize) -> u64 {
    for _ in 0..n {
        let key = store.new_key();
        let _position = store.set_read_position(key, "R".to_owned(), None, Some(1));
    }
    store.save().await.unwrap();
    store.last_seq()
}

#[tokio::test]
async fn each_start_of_the_store_has_its_own_boot() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let first = open(&server, dir.path(), "one").await;
    let second = open(&server, dir.path(), "two").await;
    assert_ne!(first.boot(), second.boot());
    assert_eq!(first.boot(), first.boot(), "one run, one boot");
    assert_ne!(first.boot(), [0; mimid_agent_store::feed::BOOT_LEN]);
}

/// D3's reason, shown, then D3's rule: a subscriber's number is another
/// run's after a restart, and without the boot nothing says so.
#[tokio::test]
async fn a_restart_is_told_by_the_boot_not_by_the_sequence_number() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;

    // A subscriber applied the first run's changes up to 3.
    let first = open(&server, dir.path(), "alice").await;
    let seen = publish(&first, 3).await;
    assert_eq!(seen, 3);
    let saved_boot = first.boot();
    first.close().await.unwrap();
    drop(first);

    // The store starts again and publishes more than 3 changes.
    let second = open(&server, dir.path(), "alice").await;
    assert_eq!(publish(&second, 5).await, 5);
    // Without the boot: changes 4 and 5 of the new run, taken for the
    // continuation of the old; 1 to 3 of the new run are lost to the
    // subscriber, and nothing says so.
    let silent = second.changes_since(seen).unwrap();
    assert_eq!(
        silent.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
        [4, 5],
        "the sequence number alone resumes into another run"
    );
    // With it: refused, so the subscriber reloads.
    assert_eq!(second.resume(&saved_boot, seen), Err(Stale::Restarted));
    // The same run resumes as before.
    assert_eq!(second.resume(&second.boot(), 3).unwrap().len(), 2);
    let saved_second = second.boot();
    second.close().await.unwrap();
    drop(second);

    // A run with fewer changes than the subscriber saw answers nothing,
    // as if the subscriber were up to date.
    let third = open(&server, dir.path(), "alice").await;
    assert_eq!(publish(&third, 2).await, 2);
    assert_eq!(third.changes_since(seen), Ok(Vec::new()));
    assert_eq!(third.resume(&saved_second, 5), Err(Stale::Restarted));
    assert_ne!(third.boot(), saved_second);
}

/// Every key named `name` anywhere in `value`.
fn has_key(value: &serde_json::Value, name: &str) -> bool {
    match value {
        serde_json::Value::Object(map) => {
            map.contains_key(name) || map.values().any(|v| has_key(v, name))
        }
        serde_json::Value::Array(items) => items.iter().any(|v| has_key(v, name)),
        _ => false,
    }
}

/// Whether `value` holds a float anywhere (D1 refuses one).
fn has_float(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Number(n) => n.is_f64(),
        serde_json::Value::Object(map) => map.values().any(has_float),
        serde_json::Value::Array(items) => items.iter().any(has_float),
        _ => false,
    }
}

/// D1: no `ext`, and nothing of the self room, even with records of it
/// injected that the sync would never make.
#[tokio::test]
async fn the_projection_has_no_ext_and_no_self_room() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let mut agent = agent(&server, dir.path(), "alice").await;
    agent.set_self_room_enabled(true);
    let self_room = agent.host_room(&HostOptions::self_room()).await.unwrap();
    assert_eq!(agent.self_room().as_deref(), Some(self_room.as_str()));
    let store = Store::new(agent, InvitePolicy::Any);
    store.open_database().await.unwrap();

    // An ordinary room with a message, and ext on both.
    let room_key = store.new_key();
    store.create_room(room_key.clone(), "r", &[]).await.unwrap();
    let message_key = store.new_key();
    store
        .send(message_key.clone(), &room_key, "hello", &[])
        .await
        .unwrap();
    let ext = serde_json::json!({"nick": "alice", "channel": "#r"});
    let self_key = "SELF-ROOM".to_owned();
    let self_message = "SELF-MESSAGE".to_owned();
    let self_read = "SELF-READ".to_owned();
    {
        let mut state = store.state();
        let room = state.rooms.get_mut(&room_key).unwrap();
        room.ext.insert("irc".to_owned(), ext.clone());
        let message = state.messages.get_mut(&message_key).unwrap();
        message.ext.insert("irc".to_owned(), ext.clone());
        // The self room's records, injected.
        let mut hidden_room = state.rooms[&room_key].clone();
        hidden_room.key = self_key.clone();
        hidden_room.uri = self_room.clone();
        state.rooms.insert(self_key.clone(), hidden_room);
        let mut hidden_message = state.messages[&message_key].clone();
        hidden_message.key = self_message.clone();
        hidden_message.room = self_key.clone();
        state.messages.insert(self_message.clone(), hidden_message);
    }
    let _position = store.set_read_position(self_read.clone(), self_key.clone(), None, Some(1));
    store
        .state()
        .read_positions
        .get_mut(&self_read)
        .unwrap()
        .ext
        .insert("irc".to_owned(), ext.clone());

    let hidden = store.hidden_rooms().await;
    assert!(hidden.contains(&self_room));
    let state = store.state();
    let records = projection::records(&state, &hidden);
    let keys: BTreeSet<&str> = records.iter().map(|r| r.key.as_str()).collect();
    assert!(keys.contains(room_key.as_str()));
    assert!(keys.contains(message_key.as_str()));
    for key in [&self_key, &self_message, &self_read] {
        assert!(!keys.contains(key.as_str()), "{key} projected");
    }
    for record in &records {
        assert!(!has_key(&record.value, "ext"), "ext in {:?}", record.kind);
        assert!(!has_key(&record.value, "contactExt"));
        assert!(!has_float(&record.value));
        assert!(
            !record.value.to_string().contains(&self_room),
            "the self room's URI in {:?}",
            record.kind
        );
    }
    // What the in-process records keep is untouched.
    assert_eq!(state.rooms[&room_key].ext["irc"], ext);

    // The changes of the self room's records are sent as nothing.
    for change in [
        Change::RoomAdded(self_key.clone()),
        Change::MessageAdded(self_message.clone()),
        Change::ReadPositionMoved(self_read.clone()),
    ] {
        assert_eq!(
            projection::change(&state, &change, &hidden),
            Projected::Hidden,
            "{change:?}"
        );
    }
    let Projected::Record(message) =
        projection::change(&state, &Change::MessageAdded(message_key.clone()), &hidden)
    else {
        panic!("the ordinary message is sent");
    };
    assert_eq!(message.kind, Kind::Message);
    assert_eq!(message.value["body"], "hello");
    assert!(!has_key(&message.value, "ext"));
}

/// D5: over the socket, a user is a URI or name@domain, never a nick.
#[tokio::test]
async fn the_socket_service_takes_uris_and_refuses_nicks() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let store = Arc::new(open(&server, dir.path(), "alice").await);
    let run = |text: &'static str| {
        mimid_agent_store::service::run_for_socket(Arc::clone(&store), None, "test", "test 1", text)
    };
    let lines = run("allow bob").await;
    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains("is no user"), "{lines:?}");
    let lines = run("identity bob@a.example").await;
    assert!(!lines.iter().any(|l| l.contains("is no user")), "{lines:?}");
    let lines = run("identity mimi://a.example/u/bob").await;
    assert!(!lines.iter().any(|l| l.contains("is no user")), "{lines:?}");
    // The front end's own commands are its to answer.
    let lines = run("xdcc list").await;
    assert!(lines[0].contains("front end"), "{lines:?}");
    // The room commands are the agent's (bead mimid-1wgh.138.14).
    let lines = run("rooms").await;
    assert_eq!(lines, ["no rooms; create <name> hosts one"]);
    // password add is taken, and needs the credential table.
    let lines = run("password add phone").await;
    assert_eq!(lines, ["this front end was given no credential table"]);
}

/// `allow` and `deny` take an optional room URI over the socket, and the
/// records the service writes keep that scope (decision mimid-1wgh.369).
#[tokio::test]
async fn the_socket_service_scopes_allow_and_deny_to_a_room() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let store = Arc::new(open(&server, dir.path(), "alice").await);
    let run = |text: &'static str| {
        mimid_agent_store::service::run_for_socket(Arc::clone(&store), None, "test", "test 1", text)
    };
    let scope = |records: &[mimid_agent_core::ConsentRecord], room: Option<&str>| {
        records
            .iter()
            .find(|record| {
                record.requester == BOB && record.target == ALICE && record.room.as_deref() == room
            })
            .map(|record| record.decision.clone())
    };

    let lines = run("allow bob@a.example mimi://a.example/r/service-scope").await;
    assert!(
        lines[0].contains("for mimi://a.example/r/service-scope"),
        "{lines:?}"
    );
    let records = store.consents_now().await.unwrap();
    assert_eq!(
        scope(&records, Some(ROOM)).expect("room grant").as_deref(),
        Some("grant")
    );
    assert!(scope(&records, None).is_none());

    let lines = run("deny bob@a.example mimi://a.example/r/service-scope").await;
    assert!(
        lines[0].contains("for mimi://a.example/r/service-scope"),
        "{lines:?}"
    );
    let records = store.consents_now().await.unwrap();
    assert_eq!(
        scope(&records, Some(ROOM))
            .expect("room refusal")
            .as_deref(),
        Some("revoke")
    );

    // No outstanding request now: the one-argument form keeps the
    // any-room behaviour, and leaves the room-scoped refusal alone.
    let lines = run("allow bob@a.example").await;
    assert!(!lines[0].contains("for mimi://"), "{lines:?}");
    let records = store.consents_now().await.unwrap();
    assert_eq!(
        scope(&records, None).expect("any-room grant").as_deref(),
        Some("grant")
    );
    assert_eq!(
        scope(&records, Some(ROOM))
            .expect("room refusal")
            .as_deref(),
        Some("revoke")
    );

    // The service's pull-only listing keeps both scopes visible.
    let lines = run("consents").await;
    assert!(
        lines
            .iter()
            .any(|line| line.contains("you allowed them") && !line.contains("for room ")),
        "{lines:#?}"
    );
    assert!(
        lines.iter().any(|line| line.contains("for room ")
            && line.contains(" only")
            && line.contains("you denied them")),
        "{lines:#?}"
    );
    assert!(
        lines.iter().any(|line| line.contains("pull-only")),
        "{lines:#?}"
    );
}

/// `consent policy` reads and sets the account's own keyMaterial policy
/// through the live stream, and `consents` shows the mode (decision
/// mimid-1wgh.369). The operation names no user, so it reaches only the
/// caller's account.
#[tokio::test]
async fn the_socket_service_reads_and_sets_consent_policy() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let store = Arc::new(open(&server, dir.path(), "alice").await);
    let run = |text: &'static str| {
        mimid_agent_store::service::run_for_socket(Arc::clone(&store), None, "test", "test 1", text)
    };
    use mimid_server::store::ConsentMode;

    let lines = run("consent policy").await;
    assert!(lines[0].contains("consent policy: explicit"), "{lines:?}");
    let lines = run("consent policy implicit").await;
    assert!(lines[0].contains("consent policy: implicit"), "{lines:?}");
    assert_eq!(
        server.store.consent_mode(ALICE).await.unwrap(),
        Some(ConsentMode::Implicit)
    );
    assert_eq!(
        server.store.consent_mode(BOB).await.unwrap(),
        Some(ConsentMode::Explicit),
        "the service names no other user"
    );
    let lines = run("consent policy").await;
    assert!(lines[0].contains("consent policy: implicit"), "{lines:?}");
    let lines = run("consents").await;
    assert!(
        lines
            .iter()
            .any(|line| line.contains("consent policy: implicit")),
        "{lines:?}"
    );
    assert!(
        lines.iter().any(|line| line.contains("pull-only")),
        "{lines:?}"
    );
}

/// Bead mimid-1wgh.138.3: `msgid` turns either id of a message back
/// into the message: the ULID a client shows (IRC's `msgid` tag, JMAP's
/// `senderMsgId`) and the hex message ID a trace carries. Over the
/// socket, as `mimid-irc` reaches it, so the room is named by URI.
///
/// Oracles: the record itself (its `senderMsgId`, message ID, room URI
/// and acceptance time, as the store kept them); for an id nothing
/// holds, the ULID's own time and random octets, decoded here by the
/// `ulid` crate rather than by the code under test.
#[tokio::test]
async fn the_socket_service_turns_a_msgid_back_into_its_message() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let store = Arc::new(open(&server, dir.path(), "alice").await);
    let room_key = store.new_key();
    store.create_room(room_key.clone(), "r", &[]).await.unwrap();
    let sent = store
        .send(store.new_key(), &room_key, "hello", &[])
        .await
        .unwrap();
    let (edited, _) = store
        .edit(&sent.key, "hello again", sent.body_type)
        .await
        .unwrap();
    let id = hex::encode(sent.mimi_id.expect("a sent message has its ID").0);
    let version = hex::encode(edited.aliases.last().expect("the edit's version").0);
    let uri = store.state().rooms[&room_key].uri.clone();
    let accepted = mimid_agent_store::service::shown_time(sent.accepted_at);
    let run = |text: String| {
        let store = Arc::clone(&store);
        async move {
            mimid_agent_store::service::run_for_socket(store, None, "test", "test 1", &text).await
        }
    };

    // The ULID a client shows, in either case, and the hex ID.
    let expected = vec![
        format!("msgid {} is message {id}", sent.sender_msg_id),
        format!("  room: {uri}"),
        format!("  from: {ALICE}"),
        format!("  accepted by the hub: {accepted}"),
    ];
    for asked in [
        sent.sender_msg_id.clone(),
        sent.sender_msg_id.to_ascii_lowercase(),
        id.clone(),
        id.to_ascii_uppercase(),
    ] {
        assert_eq!(run(format!("msgid {asked}")).await, expected, "{asked}");
    }

    // The msgid an IRC client was shown for the edit: the version's
    // reference octets under the edit's time. It finds the message, and
    // says which version it was; so does the version's hex ID.
    let mut random = [0u8; 16];
    random[6..].copy_from_slice(&edited.aliases.last().unwrap().0[1..11]);
    let edit_msgid =
        ulid::Ulid::from_parts(edited.edited_at.unwrap(), u128::from_be_bytes(random)).to_string();
    for asked in [edit_msgid, version.clone()] {
        let lines = run(format!("msgid {asked}")).await;
        assert_eq!(lines[0], expected[0], "{asked}: {lines:?}");
        assert_eq!(
            lines[1],
            format!("  an edit: version {version} of it"),
            "{lines:?}"
        );
        assert_eq!(lines[2..], expected[1..], "{asked}: {lines:?}");
    }

    // A ULID nothing here holds: what the ULID itself says, and no more.
    let unknown = ulid::Ulid::from_parts(1_700_000_000_001, 0x0102_0304_0506_0708_090a_u128);
    let lines = run(format!("msgid {unknown}")).await;
    let text = lines.join("\n");
    assert!(
        lines[0].starts_with(&format!("no message here has msgid {unknown}")),
        "{text}"
    );
    assert!(text.contains("expired"), "{text}");
    assert!(text.contains("2023-11-14T22:13:20.001Z"), "{text}");
    assert!(text.contains("0102030405060708090a"), "{text}");
    assert!(text.contains("not the whole ID"), "{text}");

    // A hex ID nothing here holds.
    let lines = run(format!("msgid {}", "ab".repeat(32))).await;
    assert!(
        lines[0].starts_with(&format!("no message here has ID {}", "ab".repeat(32))),
        "{lines:?}"
    );

    // Neither form, hostile text included, is named back as data.
    for bad in [
        "01ARZ3NDEKTSV4RRFFQ69G5FA",
        "zz",
        "\u{202e}abc",
        &"0".repeat(65),
    ] {
        let lines = run(format!("msgid {bad}")).await;
        assert_eq!(lines.len(), 1, "{bad}: {lines:?}");
        assert!(lines[0].contains("neither a msgid"), "{lines:?}");
        assert!(lines[0].contains(&format!("{bad:?}")), "{lines:?}");
    }
    assert_eq!(
        run("msgid".to_owned()).await,
        [mimid_agent_store::service::MSGID_USAGE]
    );
}

/// D5: `password add` over the socket answers the password, and the
/// credential is recorded as made by the label given.
#[tokio::test]
async fn the_socket_service_makes_an_app_password() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let store = Arc::new(open(&server, dir.path(), "alice").await);
    let credentials = Arc::new(
        mimid_agent_core::write_gate::WriteGate::of(store.database_path())
            .with_turn(|| Credentials::open(store.database_path(), store.tenant()))
            .await
            .unwrap(),
    );
    let lines = mimid_agent_store::service::run_for_socket(
        Arc::clone(&store),
        Some(Arc::clone(&credentials)),
        "frontend irc (agent-token)",
        "test 1",
        "password add phone",
    )
    .await;
    assert_eq!(lines.len(), 1, "{lines:?}");
    let shown = lines[0].rsplit(' ').next().unwrap();
    assert!(shown.starts_with("alice."), "names its user: {shown}");
    let login = credentials
        .logins()
        .check_plain(shown.as_bytes(), Some(b"alice"))
        .unwrap();
    assert_eq!(login.name, "phone");
    let info = credentials
        .list()
        .into_iter()
        .find(|i| i.name == "phone")
        .unwrap();
    assert_eq!(info.created_by, "frontend irc (agent-token)");
}

/// `Store` and `Logins` as the traits, through `dyn`, answer as the
/// inherent methods do.
#[tokio::test]
async fn the_traits_answer_as_the_store_and_the_table() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let store = Arc::new(open(&server, dir.path(), "alice").await);
    let api: Arc<dyn StoreApi> = store.clone();
    assert_eq!(api.user(), ALICE);
    api.ping().await;
    let position = api
        .set_read_position(api.new_key(), "R".to_owned(), None, Some(1))
        .await
        .unwrap();
    api.save().await.unwrap();
    assert_eq!(api.last_seq(), 1);
    assert_eq!(
        api.changes_since(0).unwrap(),
        [(1, Change::ReadPositionMoved(position.key))]
    );
    assert!(matches!(
        api.blob_put(b"x").await,
        Err(mimid_agent_store::api::BlobAccessError::NoBlobStore)
    ));

    let credentials = Arc::new(
        mimid_agent_core::write_gate::WriteGate::of(store.database_path())
            .with_turn(|| Credentials::open(store.database_path(), store.tenant()))
            .await
            .unwrap(),
    );
    let logins = credentials.logins();
    logins
        .write_gate()
        .with_turn(|| logins.set_operator_token(b"the-agent-token"))
        .await
        .unwrap();
    let auth: Arc<dyn Authenticator> = credentials.logins().clone();
    let login = auth.check_plain(b"the-agent-token", None).await.unwrap();
    assert!(auth.is_active(login.id));
    assert!(auth.check_plain(b"wrong", None).await.is_none());
    // The agent token names no user: a username with it is not compared
    // (bead mimid-vc8m.5).
    assert!(
        auth.check_plain(b"the-agent-token", Some(b"bob"))
            .await
            .is_some()
    );
    // SCRAM through the trait: the first step's message carries the
    // client's nonce, and a finish with a bad proof is refused.
    let exchange = auth
        .scram_start(b"n,,n=user,r=abcdefghijklmnop")
        .await
        .unwrap();
    assert!(exchange.message().starts_with("r=abcdefghijklmnop"));
    let proof = format!(
        "c=biws,r={},p=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        exchange.message()[2..].split(',').next().unwrap()
    );
    assert!(
        auth.scram_finish(&exchange, proof.as_bytes())
            .await
            .is_err()
    );
    // An exchange another authenticator made is refused, not misread.
    let foreign = mimid_agent_store::api::ScramExchange::new("r=x".to_owned(), 7u32);
    assert!(matches!(
        auth.scram_finish(&foreign, proof.as_bytes()).await,
        Err(mimid_agent_store::credentials::scram::ScramError::Malformed)
    ));
}

/// Bead mimid-hehk.149: the blob methods run their file I/O, hashing
/// and quota work on the blocking pool, not on a runtime worker.
#[tokio::test]
async fn blob_calls_leave_the_runtime_worker_free() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let blobs = BlobStore::open(dir.path().join("blobs")).unwrap();
    let store = Arc::new(open(&server, dir.path(), "alice").await.with_blobs(blobs));
    let gate = Arc::new(BlockingGate::new());
    store.add_frontend(gate.clone());

    let content = vec![0x5a; 1024 * 1024];
    let size = content.len() as u64;
    let put = off_the_worker(&gate, {
        let store = Arc::clone(&store);
        move || async move { store.blob_put(&content).await.unwrap() }
    })
    .await;
    assert_eq!(put.size, size);

    // A missing blob is not in this user's uploads, so the read check
    // walks the front ends: the gate is entered there.
    let missing = format!("s{}", "0".repeat(64));
    let got = off_the_worker(&gate, {
        let store = Arc::clone(&store);
        let id = missing.clone();
        move || async move { store.blob_get(&id).await.unwrap() }
    })
    .await;
    assert_eq!(got, None);

    let info = off_the_worker(&gate, {
        let store = Arc::clone(&store);
        let id = missing.clone();
        move || async move { store.blob_info(&id).await.unwrap() }
    })
    .await;
    assert_eq!(info, None);
}

/// The source of mimid-agent-irc, its files joined with line ends
/// removed, so a call split over lines reads as one.
fn irc_source() -> String {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../mimid-agent-irc/src");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "rs"))
        .collect();
    files.sort();
    assert!(files.len() > 10, "mimid-agent-irc's source at {dir:?}");
    files
        .iter()
        .map(|p| std::fs::read_to_string(p).unwrap().replace('\n', " "))
        .collect()
}

/// The method names called on `receiver` in `source`: `receiver.name(`
/// or `receiver().name(`, with any whitespace between. With `field`,
/// only `.receiver.name(`: a field, not a local binding of the same name
/// (IRC's `credentials` watch receiver) or an accessor's result.
fn calls_on(source: &str, receiver: &str, field: bool) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let bytes = source.as_bytes();
    let mut at = 0;
    while let Some(found) = source[at..].find(receiver) {
        let start = at + found;
        at = start + receiver.len();
        // The receiver is a whole word.
        if start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_') {
            continue;
        }
        if field && (start == 0 || bytes[start - 1] != b'.') {
            continue;
        }
        let mut rest = &source[at..];
        if !field {
            rest = rest.strip_prefix("()").unwrap_or(rest);
        }
        let Some(after_dot) = rest.trim_start().strip_prefix('.') else {
            continue;
        };
        let after_dot = after_dot.trim_start();
        let name: String = after_dot
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !name.is_empty() && after_dot[name.len()..].trim_start().starts_with('(') {
            names.insert(name);
        }
    }
    names
}

/// The `fn` names declared in `trait_name`'s body in api.rs.
fn trait_methods(trait_name: &str) -> BTreeSet<String> {
    let api =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/api.rs")).unwrap();
    let start = api.find(&format!("pub trait {trait_name}")).unwrap();
    let end = start + api[start..].find("\n}\n").unwrap();
    api[start..end]
        .split("fn ")
        .skip(1)
        .map(|s| {
            s.chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect()
        })
        .collect()
}

/// Every call mimid-agent-irc makes on its store and its credential
/// table is a method of [`StoreApi`] or [`Authenticator`] (bead
/// mimid-wmdj.1.6, step 5b), but the one in-process registration named
/// here, and every method of the traits is one IRC calls. A new call in
/// IRC fails this until the trait has it.
#[test]
fn the_traits_cover_what_irc_calls() {
    let source = irc_source();
    let store_calls = calls_on(&source, "store", false);
    let store_api = trait_methods("StoreApi");
    // The reaches past the store that the traits replaced: none is left.
    for old in ["agent", "blobs"] {
        assert!(
            !store_calls.contains(old),
            "IRC calls store.{old} again; the trait has its replacement"
        );
    }
    // In-process only, on the `Store` itself: registering the front end
    // whose part of a save names in `ext` (plan step 5a). Outside the
    // agent's process the client's `ChangeHook` is that part. And the
    // store's `Tenant`, which a login in process must match (bead
    // mimid-vc8m.4); outside it no `Tenant` crosses the socket. And the
    // user's connection count, which the cap is taken from in process
    // (bead mimid-vc8m.10); outside it the agent does not see the
    // front end's clients. And the daemon's operator commands (bead
    // mimid-9pkw): out of process IRC sends the command to the agent,
    // where the service's `SocketCaller` runs it, so no `Operator` crosses
    // the socket.
    let in_process: BTreeSet<&str> = ["add_frontend", "connections", "operator", "tenant"]
        .into_iter()
        .collect();
    let missing: Vec<_> = store_calls
        .iter()
        .filter(|c| !store_api.contains(*c) && !in_process.contains(c.as_str()))
        .collect();
    assert!(
        missing.is_empty(),
        "IRC calls store.{missing:?}, not in StoreApi"
    );
    // What IRC's service commands called before the shared service took
    // them (bead mimid-1wgh.138.14): it runs them on the `Store` in
    // process and sends them to the agent outside it, but a Rust front
    // end over the socket still has them, and the front-end protocol
    // carries each.
    let shared_service: BTreeSet<&str> = [
        "attachment_link",
        "kick",
        "report",
        "send_call",
        "send_with",
        "set_message_expiry",
    ]
    .into_iter()
    .collect();
    let unused: Vec<_> = store_api
        .iter()
        .filter(|m| !store_calls.contains(*m) && !shared_service.contains(m.as_str()))
        .collect();
    assert!(
        unused.is_empty(),
        "StoreApi has {unused:?}, which IRC does not call"
    );

    let credential_calls = calls_on(&source, "credentials", true);
    let authenticator = trait_methods("Authenticator");
    // `password add` is no call on the field: in process IRC's service
    // runs it on the agent's own table, which only the in-process arm
    // holds, and outside it the command is the agent's (D5).
    let missing: Vec<_> = credential_calls
        .iter()
        .filter(|c| !authenticator.contains(*c))
        .collect();
    assert!(
        missing.is_empty(),
        "IRC calls credentials.{missing:?}, not in Authenticator"
    );
    let unused: Vec<_> = authenticator
        .iter()
        .filter(|m| !credential_calls.contains(*m))
        .collect();
    assert!(
        unused.is_empty(),
        "Authenticator has {unused:?}, which IRC does not call"
    );
}
