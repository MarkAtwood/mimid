//! What the agent's live stream to its server has to get right
//! (docs/design/binary-live-stream.md; bead mimid-e64f.5): no gap and no
//! duplicate across reconnects, a membership change while subscribed, a
//! wrong token, a lost position, and several devices of one user, each
//! with its own token, on the stream at once. The two-agent scenario
//! itself is two_agents.rs.
//!
//! Oracles:
//!
//! - MLS agreement after each Commit (RFC 9420 §8.7), and the plaintexts
//!   sent.
//! - For the membership change, a second subscription from the position
//!   the first started at: resuming from a position gives what came after
//!   it, in log order (note §6.5).
//! - For the devices, which token was revoked.

mod common;

use common::{ALICE, BOB, Server, assert_agreement, catch_up, poll_until, server_with};
use futures_util::{SinkExt, StreamExt};
use mimid_agent_core::{Agent, AgentConfig, AgentError, DidWebvhConfig, Event, HostOptions};
use mimid_live::{AckResult, ClientHello, ClientMessage, Op, OpKind, ProviderMessage, Request};
use mimid_server::stream::StreamOptions;
use tokio_tungstenite::tungstenite::Message;

async fn stream_server(dir: &std::path::Path) -> Server {
    server_with(dir, &[ALICE, BOB], StreamOptions::default()).await
}

/// `user`'s device with its state in `dir/<name>`, opened with `token`.
async fn device_with_token(
    server: &Server,
    user: &'static str,
    dir: &std::path::Path,
    name: &str,
    token: String,
) -> Result<Agent, AgentError> {
    Agent::open(AgentConfig {
        server_url: server.base.clone(),
        token,
        user_uri: user.to_owned(),
        state_dir: dir.join(name),
        full_tree_hubs: Vec::new(),
        did_webvh: DidWebvhConfig::default(),
        world_access: Default::default(),
        server_roots: Vec::new(),
    })
    .await
}

async fn device(server: &Server, user: &'static str, dir: &std::path::Path) -> Agent {
    let name = user.rsplit('/').next().unwrap();
    device_with_token(server, user, dir, name, server.tokens[user].clone())
        .await
        .unwrap()
}

fn texts(events: &[Event]) -> Vec<Option<String>> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::Message(m) => Some(m.text.clone()),
            _ => None,
        })
        .collect()
}

/// A wrong token: the stream refuses it at the hello.
#[tokio::test]
async fn a_wrong_token_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let server = stream_server(dir.path()).await;
    let opened = device_with_token(
        &server,
        ALICE,
        dir.path(),
        "alice",
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8".to_owned(),
    )
    .await;
    match opened {
        Err(AgentError::Method { kind, .. }) if kind == "unauthorized" => {}
        other => panic!("{:?}", other.map(|_| ())),
    }
    assert!(
        !dir.path()
            .join("alice")
            .join(mimid_agent_core::DATABASE_FILE)
            .exists()
    );
}

/// Polls `agent` until a message with `text` arrives.
async fn wait_for_text(agent: &mut Agent, server: &Server, text: &str) {
    poll_until(agent, server, |e| match e {
        Event::Message(m) if m.text.as_deref() == Some(text) => Some(()),
        _ => None,
    })
    .await;
}

/// Mark, 2026-12-01: one user runs several agents at once (laptop,
/// desktop, work desktop), each its own MLS client with its own token.
/// alice's two devices, each with a token of its own, are on the stream
/// at once; both receive bob's message in their shared room. Revoking
/// the second device's token closes that device's connection and refuses
/// it from then on, and the first device, whose token stands, goes on
/// receiving.
#[tokio::test]
async fn devices_of_one_user_with_their_own_tokens_are_on_the_stream_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let server = stream_server(dir.path()).await;
    let account = server.store.account_of_user(ALICE).await.unwrap().unwrap();
    let second = server
        .store
        .issue_named_token(&account, Some("laptop"), 3)
        .await
        .unwrap();
    let mut a1 = device(&server, ALICE, dir.path()).await;
    let mut bob = device(&server, BOB, dir.path()).await;
    a1.publish_key_packages(1).await.unwrap();
    bob.publish_key_packages(1).await.unwrap();
    let room = a1.host_room(&HostOptions::named("r")).await.unwrap();
    a1.invite(&room, BOB).await.unwrap();
    let number = poll_until(&mut bob, &server, |e| match e {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;
    bob.join(number).await.unwrap();
    // Records the room as accepted, so a2 joins it.
    a1.join_own_rooms().await.unwrap();
    let mut a2 = device_with_token(
        &server,
        ALICE,
        dir.path(),
        "a2",
        second.token.expose_secret(),
    )
    .await
    .unwrap();
    a2.poll().await.unwrap();
    let joined = a2.join_own_rooms().await.unwrap();
    assert_eq!(joined.joined, std::slice::from_ref(&room), "{joined:?}");
    catch_up(&mut a1, &a2, &server, &room).await;
    catch_up(&mut bob, &a2, &server, &room).await;
    assert_agreement(&room, &a1, &a2);

    bob.send_text(&room, "to both").await.unwrap();
    wait_for_text(&mut a1, &server, "to both").await;
    wait_for_text(&mut a2, &server, "to both").await;

    // The second device's token is revoked: its connection closes, and
    // its hello is refused from then on.
    server.store.revoke_token_id(&second.id, 4).await.unwrap();
    let mut changed = server.changed();
    loop {
        match a2.poll().await {
            Err(AgentError::Method { kind, .. }) if kind == "unauthorized" => break,
            // The connection the revocation closed, before the next one
            // is refused at its hello.
            Err(AgentError::Stream { .. }) => continue,
            Err(other) => panic!("{other}"),
            Ok(_) => {
                let stream = a2.stream_wake();
                common::look_again("a2's connection to close", &mut changed, Some(&stream)).await;
            }
        }
    }
    // The first device's token stands.
    bob.send_text(&room, "to the first").await.unwrap();
    wait_for_text(&mut a1, &server, "to the first").await;
}

/// Decision mimid-1wgh.183: after [`Agent::barrier`], one poll handles
/// every Message the provider stored before it, with no wait on the
/// stream; and before the agent has subscribed it sends nothing and
/// succeeds. Oracle: the plaintexts sent, in order.
#[tokio::test]
async fn after_a_barrier_one_poll_has_every_message_stored_before_it() {
    let dir = tempfile::tempdir().unwrap();
    let server = stream_server(dir.path()).await;
    let mut alice = device(&server, ALICE, dir.path()).await;
    let mut bob = device(&server, BOB, dir.path()).await;
    bob.barrier().await.unwrap();
    bob.publish_key_packages(1).await.unwrap();
    let room = alice.host_room(&HostOptions::named("r")).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    let number = poll_until(&mut bob, &server, |e| match e {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;
    bob.join(number).await.unwrap();
    catch_up(&mut bob, &alice, &server, &room).await;

    for text in ["one", "two", "three"] {
        alice.send_text(&room, text).await.unwrap();
    }
    bob.barrier().await.unwrap();
    assert_eq!(
        texts(&bob.poll().await.unwrap()),
        ["one", "two", "three"].map(|t| Some(t.to_owned())),
    );
}

/// The number of MLSMessages `agent` holds for rooms it has not joined,
/// from its state row.
fn held(agent: &Agent) -> u64 {
    let database = rusqlite::Connection::open(agent.database_path()).unwrap();
    let record: String = database
        .query_row("SELECT record FROM agent_state", [], |row| row.get(0))
        .unwrap();
    mimid_agent_core::describe_state(&record).unwrap()["held"]
        .as_u64()
        .unwrap()
}

/// Bead mimid-1wgh.177.1.38: a new device of an account with history
/// starts at the account's current position (`fromNow`, §6.2), so its
/// first poll is replayed none of the account's stored messages, which
/// it could not open and would hold; and what is stored after reaches
/// it. Oracle: the plaintexts sent, and the count of held messages in
/// the device's state row.
#[tokio::test]
async fn a_new_device_is_not_replayed_the_account_s_history() {
    let dir = tempfile::tempdir().unwrap();
    let server = stream_server(dir.path()).await;
    let account = server.store.account_of_user(ALICE).await.unwrap().unwrap();
    let second = server
        .store
        .issue_named_token(&account, Some("laptop"), 3)
        .await
        .unwrap();
    let mut a1 = device(&server, ALICE, dir.path()).await;
    let room = a1.host_room(&HostOptions::named("r")).await.unwrap();
    for text in ["old one", "old two"] {
        a1.send_text(&room, text).await.unwrap();
    }
    a1.join_own_rooms().await.unwrap();

    let mut a2 = device_with_token(
        &server,
        ALICE,
        dir.path(),
        "a2",
        second.token.expose_secret(),
    )
    .await
    .unwrap();
    assert!(a2.poll().await.unwrap().is_empty());
    assert_eq!(held(&a2), 0, "nothing of the history was replayed");

    let joined = a2.join_own_rooms().await.unwrap();
    assert_eq!(joined.joined, std::slice::from_ref(&room), "{joined:?}");
    catch_up(&mut a1, &a2, &server, &room).await;
    a1.send_text(&room, "new").await.unwrap();
    wait_for_text(&mut a2, &server, "new").await;
}

/// Messages sent while the stream agent is closed arrive once when it
/// opens again, and a crash before the position is saved gets the same
/// Messages again, once.
#[tokio::test]
async fn no_gap_and_no_duplicate_across_reconnects() {
    let dir = tempfile::tempdir().unwrap();
    let server = stream_server(dir.path()).await;
    let mut alice = device(&server, ALICE, dir.path()).await;
    let mut bob = device(&server, BOB, dir.path()).await;
    bob.publish_key_packages(1).await.unwrap();
    let room = alice.host_room(&HostOptions::named("r")).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    let number = poll_until(&mut bob, &server, |e| match e {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;
    bob.join(number).await.unwrap();
    bob.poll().await.unwrap();

    drop(bob);
    for text in ["one", "two", "three"] {
        alice.send_text(&room, text).await.unwrap();
    }
    let mut bob = device(&server, BOB, dir.path()).await;
    let mut got = Vec::new();
    let mut changed = server.changed();
    while got.len() < 3 {
        let events = bob.poll().await.unwrap();
        let progressed = !events.is_empty();
        got.extend(texts(&events));
        if got.len() >= 3 {
            break;
        }
        if progressed {
            continue;
        }
        let stream = bob.stream_wake();
        common::look_again("all three messages", &mut changed, Some(&stream)).await;
    }
    assert_eq!(
        got,
        ["one", "two", "three"].map(|t| Some(t.to_owned())),
        "each once, in order"
    );

    // Received, not acknowledged, connection gone: the next agent on the
    // same state resubscribes from the saved position and gets it again,
    // once.
    alice.send_text(&room, "four").await.unwrap();
    let mut changed = server.changed();
    loop {
        let (events, receipt) = bob.receive().await.unwrap();
        if texts(&events).contains(&Some("four".to_owned())) {
            drop(receipt);
            break;
        }
        let progressed = !events.is_empty();
        bob.acknowledge(receipt).await.unwrap();
        if progressed {
            continue;
        }
        let stream = bob.stream_wake();
        common::look_again("the fourth message", &mut changed, Some(&stream)).await;
    }
    drop(bob);
    let mut bob = device(&server, BOB, dir.path()).await;
    assert_eq!(texts(&bob.poll().await.unwrap()), [Some("four".to_owned())]);
    alice.send_text(&room, "five").await.unwrap();
    let mut later = Vec::new();
    let mut changed = server.changed();
    while later.is_empty() {
        let events = bob.poll().await.unwrap();
        let progressed = !events.is_empty();
        later.extend(texts(&events));
        if !later.is_empty() {
            break;
        }
        if progressed {
            continue;
        }
        let stream = bob.stream_wake();
        common::look_again("the message after the restart", &mut changed, Some(&stream)).await;
    }
    assert_eq!(later, [Some("five".to_owned())]);
}

type Socket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// The socket is the event: `next` is an await on the connection, so
/// the reactor wakes this when a frame arrives. No deadline, so a
/// provider that never answers hangs the test rather than failing it on
/// a loaded machine.
async fn next(socket: &mut Socket, kind: Option<OpKind>) -> ProviderMessage {
    loop {
        let frame = socket.next().await.expect("open").unwrap();
        if let Message::Binary(bytes) = frame {
            return ProviderMessage::decode(&bytes, |_| kind).unwrap();
        }
    }
}

/// A second subscription from `since` for `token`'s account: the ids of
/// the Messages it delivers before its `Ack`, and the state the `Ack`
/// gives.
async fn resumed(server: &Server, token: &str, since: &str) -> (Vec<String>, String) {
    let url = format!(
        "{}{}",
        server.base.replacen("http", "ws", 1),
        mimid_live::PATH
    );
    let (mut socket, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    let hello = ClientMessage::Hello(ClientHello {
        versions: vec![mimid_live::VERSION],
        token: token.to_owned(),
        keepalive: None,
        extra: Vec::new(),
    });
    socket
        .send(Message::Binary(hello.encode().into()))
        .await
        .unwrap();
    assert!(matches!(
        next(&mut socket, None).await,
        ProviderMessage::Hello(_)
    ));
    let subscribe = ClientMessage::Request(Request {
        v: mimid_live::VERSION,
        id: 1,
        op: Op::Subscribe {
            since: Some(since.to_owned()),
            after: None,
            from_now: None,
        },
        extra: Vec::new(),
    });
    socket
        .send(Message::Binary(subscribe.encode().into()))
        .await
        .unwrap();
    let mut created = Vec::new();
    loop {
        match next(&mut socket, Some(OpKind::Subscribe)).await {
            ProviderMessage::Deliver(d) => created.push(d.message_id),
            ProviderMessage::Ack(ack) => match ack.result {
                AckResult::Subscribe { state } => return (created, state),
                other => panic!("{other:?}"),
            },
            ProviderMessage::Changed(_) | ProviderMessage::Position(_) => {}
            other => panic!("{other:?}"),
        }
    }
}

/// Bob subscribes before he is in any room. Alice invites him: the
/// Welcome, which makes a membership and so Messages visible, arrives
/// over the open subscription, and each position the stream gives is one
/// a new subscription resumes from and agrees with (findings F1).
#[tokio::test]
async fn a_membership_change_while_subscribed() {
    let dir = tempfile::tempdir().unwrap();
    let server = stream_server(dir.path()).await;
    let mut alice = device(&server, ALICE, dir.path()).await;
    let mut bob = device(&server, BOB, dir.path()).await;
    bob.publish_key_packages(1).await.unwrap();
    drop(bob);

    let url = format!(
        "{}{}",
        server.base.replacen("http", "ws", 1),
        mimid_live::PATH
    );
    let (mut socket, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    let hello = ClientMessage::Hello(ClientHello {
        versions: vec![mimid_live::VERSION],
        token: server.tokens[BOB].clone(),
        keepalive: Some(mimid_live::Keepalive::default()),
        extra: Vec::new(),
    });
    socket
        .send(Message::Binary(hello.encode().into()))
        .await
        .unwrap();
    assert!(matches!(
        next(&mut socket, None).await,
        ProviderMessage::Hello(_)
    ));
    let subscribe = ClientMessage::Request(Request {
        v: mimid_live::VERSION,
        id: 1,
        op: Op::Subscribe {
            since: None,
            after: None,
            from_now: None,
        },
        extra: Vec::new(),
    });
    socket
        .send(Message::Binary(subscribe.encode().into()))
        .await
        .unwrap();
    let start = match next(&mut socket, Some(OpKind::Subscribe)).await {
        ProviderMessage::Ack(ack) => match ack.result {
            AckResult::Subscribe { state } => state,
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    };

    let room = alice.host_room(&HostOptions::named("r")).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    alice.send_text(&room, "welcome").await.unwrap();

    // Delivers and Positions until bob has seen the Welcome and the
    // message, two Messages, and a Position after the last of them.
    let mut delivered = Vec::new();
    let mut position = None;
    while delivered.len() < 2 || position.is_none() {
        match next(&mut socket, None).await {
            ProviderMessage::Deliver(d) => {
                delivered.push(d.message_id);
                position = None;
            }
            ProviderMessage::Position(p) => position = Some(p.state),
            ProviderMessage::Changed(_) => {}
            other => panic!("{other:?}"),
        }
    }
    let position = position.unwrap();
    // A new subscription from where the first started gives exactly what
    // it delivered, in the same order, and one from its last position has
    // nothing past it.
    let token = &server.tokens[BOB];
    let (created, state) = resumed(&server, token, &start).await;
    assert_eq!(created, delivered);
    assert_eq!(state, position);
    assert_eq!(
        resumed(&server, token, &position).await,
        (Vec::new(), position.clone())
    );
}

/// Findings log F12: an agent whose saved Message state the provider
/// cannot follow (here written ahead of the account's, as a database
/// restored from elsewhere would be) gets `cannotResume`, and then reads only the
/// Messages after the last one it handled in each Chat: what it handled
/// does not come again, the new message comes once, and MLS reports no
/// Problem (`poll_until` fails on one).
#[tokio::test]
async fn a_lost_message_state_resumes_after_the_last_handled_message() {
    {
        let dir = tempfile::tempdir().unwrap();
        let server = stream_server(dir.path()).await;
        let mut alice = device(&server, ALICE, dir.path()).await;
        let mut bob = device(&server, BOB, dir.path()).await;
        bob.publish_key_packages(1).await.unwrap();
        let room = alice.host_room(&HostOptions::named("r")).await.unwrap();
        alice.invite(&room, BOB).await.unwrap();
        let number = poll_until(&mut bob, &server, |e| match e {
            Event::InviteArrived { number } => Some(*number),
            _ => None,
        })
        .await;
        bob.join(number).await.unwrap();
        alice.send_text(&room, "before").await.unwrap();
        poll_until(&mut bob, &server, |e| match e {
            Event::Message(m) if m.text.as_deref() == Some("before") => Some(()),
            _ => None,
        })
        .await;

        drop(bob);
        let database = rusqlite::Connection::open(
            dir.path().join("bob").join(mimid_agent_core::DATABASE_FILE),
        )
        .unwrap();
        let changed = database
            .execute(
                "UPDATE agent_state SET record = json_set(record, '$.message_state', '99999.99')",
                [],
            )
            .unwrap();
        assert_eq!(changed, 1);
        drop(database);
        alice.send_text(&room, "after").await.unwrap();
        let mut bob = device(&server, BOB, dir.path()).await;
        let mut got = Vec::new();
        let mut woken = server.changed();
        while got.is_empty() {
            let events = bob.poll().await.unwrap();
            for event in &events {
                if let Event::Problem { description, .. } = event {
                    panic!("{description}");
                }
            }
            let progressed = !events.is_empty();
            got.extend(texts(&events));
            if !got.is_empty() {
                break;
            }
            if progressed {
                continue;
            }
            let stream = bob.stream_wake();
            common::look_again("the message after the gap", &mut woken, Some(&stream)).await;
        }
        assert_eq!(got, [Some("after".to_owned())]);
    }
}
