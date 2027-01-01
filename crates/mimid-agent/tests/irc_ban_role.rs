//! The service's `ban`, `unban` and `role` over IRC (bead
//! mimid-1wgh.138.9), through `/msg *mimid` and the raw verb `MIMID`,
//! against two daemons on one in-process mimid server (a.example), whose
//! hub decides every Commit by the room's policy; and the same from the
//! IRC front end outside the agent's process.
//!
//! Oracles: room-policy-04 §8.1.3 (`canBan`: role 1 "banned" and every
//! client removed; `canUnban`; `canChangeUserRole` by the holder's
//! `authorized_role_changes`), applied by hand to the roles this test
//! writes; a ban carries no reason or expiry on the wire, so both are
//! read back from the moderator's own ban record.

#![forbid(unsafe_code)]

mod common;

use std::net::SocketAddr;

use common::irc::{Irc, Msg};
use common::{ALICE, BOB, Running, config, config_toml, server};
use mimi_room_policy::{Capability, Role, RoleData, SingleSourceRoleChangeTargets};
use mimid_agent::Config;
use mimid_agent::config::IrcSetting;
use mimid_agent_core::HostOptions;
use mimid_agent_irc::names_db::{DATABASE_FILE, DbNames};
use mimid_agent_irc::{IrcFrontEnd, IrcOptions};
use mimid_agent_store::Store;
use mimid_agent_store::record::{Ban, RoomStatus};
use mimid_frontend::flow;
use tokio::sync::watch;

const ALICE_MASK: &str = "alice-a-cr3p!alice@a.example";
const ALICE_NICK: &str = "alice-a-cr3p";
const BOB_MASK: &str = "bob-a-s5ov!bob@a.example";
const BOB_NICK: &str = "bob-a-s5ov";
const SERVICE: &str = "*mimid!mimid@mimid.invalid";

const BANNED: u32 = 1;
const MEMBER: u32 = 2;
/// The creator's role, named "moderator".
const MODERATOR: u32 = 3;
/// A role that may read and not post, named "reader": neither an admin
/// nor a member as IRC's `+o` and `-o` know them.
const READER: u32 = 4;

fn with_irc(mut config: Config) -> Config {
    config.irc = Some(IrcSetting {
        listen: "127.0.0.1:0".parse().unwrap(),
        ..IrcSetting::default()
    });
    config
}

fn role(index: u32, name: &str, caps: Vec<Capability>, changes: &[(u32, &[u32])]) -> Role {
    Role {
        role_index: index,
        role_name: name.to_owned(),
        role_description: String::new(),
        role_capabilities: caps,
        minimum_participants_constraint: 0,
        maximum_participants_constraint: None,
        minimum_active_participants_constraint: 0,
        maximum_active_participants_constraint: None,
        authorized_role_changes: changes
            .iter()
            .map(|(from, to)| SingleSourceRoleChangeTargets {
                from_role_index: *from,
                target_role_indexes: to.to_vec(),
            })
            .collect(),
    }
}

/// 1 "banned", 2 "member", 3 "moderator" (ban, unban, role changes) and
/// 4 "reader" (no `canSendMessage`).
fn roles() -> RoleData {
    let reader = vec![
        Capability::CAN_ADD_OWN_CLIENT,
        Capability::CAN_REMOVE_SELF,
        Capability::CAN_RECEIVE_MESSAGE,
    ];
    let mut member = reader.clone();
    member.push(Capability::CAN_SEND_MESSAGE);
    let mut moderator = member.clone();
    moderator.extend([
        Capability::CAN_ADD_PARTICIPANT,
        Capability::CAN_REMOVE_PARTICIPANT,
        Capability::CAN_KICK,
        Capability::CAN_BAN,
        Capability::CAN_UN_BAN,
        Capability::CAN_CHANGE_USER_ROLE,
    ]);
    RoleData {
        roles: vec![
            role(BANNED, "banned", vec![], &[]),
            role(MEMBER, "member", member, &[(MEMBER, &[0])]),
            role(
                MODERATOR,
                "moderator",
                moderator,
                &[
                    (0, &[MEMBER]),
                    (MEMBER, &[0, BANNED, READER]),
                    (READER, &[0, BANNED, MEMBER]),
                    (BANNED, &[MEMBER]),
                ],
            ),
            role(READER, "reader", reader, &[(READER, &[0])]),
        ],
    }
}

/// `user`'s role in room `uri` as `store`'s record has it.
fn role_in(store: &Store, uri: &str, user: &str) -> Option<u32> {
    store
        .state()
        .rooms()
        .values()
        .find(|r| r.uri == uri)
        .and_then(|r| r.participants.iter().find(|p| p.user == user)?.role)
}

/// `store`'s ban record of `user` in room `uri`.
fn ban_of(store: &Store, uri: &str, user: &str) -> Option<Ban> {
    let state = store.state();
    let key = state.rooms().values().find(|r| r.uri == uri)?.key.clone();
    state
        .bans()
        .values()
        .find(|b| b.room == key && b.user == user)
        .cloned()
}

/// The next NOTICE from the service.
async fn notice(irc: &mut Irc) -> Msg {
    irc.until("a NOTICE from the service", |m| {
        m.command == "NOTICE" && m.source == SERVICE
    })
    .await
}

/// The service's NOTICEs up to and including the first that `last`
/// matches.
async fn notices_until(irc: &mut Irc, last: impl Fn(&str) -> bool) -> Vec<String> {
    let mut lines = Vec::new();
    loop {
        let line = notice(irc).await.text().to_owned();
        let done = last(&line);
        lines.push(line);
        if done {
            return lines;
        }
    }
}

/// alice hosts `#ranked` with [`roles`] and adds bob, whose IRC client
/// `b` sees his JOIN; the room's URI.
async fn ranked(alice: &Running, bob: &Running, a: &mut Irc, b: &mut Irc) -> String {
    let options = HostOptions {
        roles: Some(roles()),
        ..HostOptions::named("ranked")
    };
    let room = {
        let mut agent = alice.store.agent().lock().await;
        let room = agent.host_room(&options).await.unwrap();
        agent.invite(&room, BOB).await.unwrap();
        room
    };
    alice.store.sync().await.unwrap();
    a.until("alice's JOIN #ranked", |m| {
        m.command == "JOIN" && m.source == ALICE_MASK
    })
    .await;
    b.until("bob's JOIN #ranked", |m| {
        m.command == "JOIN" && m.source == BOB_MASK
    })
    .await;
    common::until_store("bob a member at alice's", &alice.store, |s| {
        role_in(s, &room, BOB) == Some(MEMBER)
    })
    .await;
    common::until_store("bob a member at bob's", &bob.store, |s| {
        role_in(s, &room, BOB) == Some(MEMBER)
    })
    .await;
    room
}

/// Milliseconds since the UNIX epoch.
fn now_ms() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ban_unban_and_role_through_the_service() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "any"))).await;
    let (mut a, _) = Irc::register(alice.irc.unwrap(), &alice.token(), "alice", &[]).await;
    let (mut b, _) = Irc::register(bob.irc.unwrap(), &bob.token(), "bob", &[]).await;
    let room = ranked(&alice, &bob, &mut a, &mut b).await;

    // The room's roles, by index and name, with who holds each.
    a.send("PRIVMSG *mimid :role #ranked").await;
    let listed = notices_until(&mut a, |l| l.contains("\"reader\"")).await;
    let all = listed.join("\n");
    assert!(
        all.contains("1 \"banned\"")
            && all.contains(&format!("2 \"member\": {BOB_NICK}"))
            && all.contains(&format!("3 \"moderator\": {ALICE_NICK}")),
        "{all}"
    );

    // A role neither admin nor member, by name, through MIMID: the hub
    // takes it, both records show it.
    a.send(&format!("MIMID role #ranked {BOB_NICK} reader"))
        .await;
    let set = notice(&mut a).await;
    assert!(
        set.text().contains("role 4 \"reader\"") && set.text().contains("The other members see it"),
        "{}",
        set.raw
    );
    common::until_store("bob a reader at alice's", &alice.store, |s| {
        role_in(s, &room, BOB) == Some(READER)
    })
    .await;
    common::until_store("bob a reader at bob's", &bob.store, |s| {
        role_in(s, &room, BOB) == Some(READER)
    })
    .await;

    // By index, back to member.
    a.send(&format!("PRIVMSG *mimid :role #ranked {BOB_NICK} 2"))
        .await;
    let set = notice(&mut a).await;
    assert!(set.text().contains("role 2 \"member\""), "{}", set.raw);
    common::until_store("bob a member again at bob's", &bob.store, |s| {
        role_in(s, &room, BOB) == Some(MEMBER)
    })
    .await;

    // bob's role holds no canChangeUserRole: the hub refuses, and the
    // answer says so; alice keeps her role.
    b.send(&format!("MIMID role #ranked {ALICE_NICK} reader"))
        .await;
    let refused = notice(&mut b).await;
    assert!(
        refused.text().contains("refused") && refused.text().contains("nothing changed"),
        "{}",
        refused.raw
    );
    assert_eq!(role_in(&bob.store, &room, ALICE), Some(MODERATOR));
    assert_eq!(role_in(&alice.store, &room, ALICE), Some(MODERATOR));

    // Bad input: no such role, role 1, a ban with no user.
    a.send(&format!("MIMID role #ranked {BOB_NICK} owner"))
        .await;
    let no_role = notice(&mut a).await;
    assert!(
        no_role.text().contains("no role named \"owner\""),
        "{}",
        no_role.raw
    );
    a.send(&format!("MIMID role #ranked {BOB_NICK} 1")).await;
    let banned_role = notice(&mut a).await;
    assert!(banned_role.text().contains("ban"), "{}", banned_role.raw);
    a.send("MIMID ban #ranked").await;
    let usage = notice(&mut a).await;
    assert!(usage.text().starts_with("usage: ban"), "{}", usage.raw);

    // A ban with an expiry and a reason: role 1 at both, and the terms
    // in alice's record only.
    let before = now_ms();
    a.send(&format!(
        "PRIVMSG *mimid :ban #ranked {BOB_NICK} 7d spamming links"
    ))
    .await;
    let banned = notice(&mut a).await;
    let after = now_ms();
    assert!(
        banned.text().contains("The other members see it"),
        "{}",
        banned.raw
    );
    let terms = notice(&mut a).await;
    assert!(
        terms.text().starts_with("kept here only")
            && terms.text().contains("reason \"spamming links\""),
        "{}",
        terms.raw
    );
    common::until_store("bob banned at alice's", &alice.store, |s| {
        role_in(s, &room, BOB) == Some(BANNED)
    })
    .await;
    // bob's devices are out of the group: his record of the room leaves.
    common::until_store("bob's room left at bob's", &bob.store, |s| {
        s.state()
            .rooms()
            .values()
            .any(|r| r.uri == room && r.status != RoomStatus::Active)
    })
    .await;
    let ban = ban_of(&alice.store, &room, BOB).unwrap();
    assert_eq!(ban.reason.as_deref(), Some("spamming links"));
    let week = 7 * 86_400 * 1000;
    let expires = ban.expires_at.unwrap();
    assert!(
        (before + week..=after + week).contains(&expires),
        "{expires}"
    );

    // Banning again changes the terms given, here and nowhere else.
    a.send(&format!("MIMID ban #ranked {BOB_NICK} 2h")).await;
    let again = notice(&mut a).await;
    assert!(
        again.text().contains("banned already") && again.text().contains("nothing was sent"),
        "{}",
        again.raw
    );
    let ban = ban_of(&alice.store, &room, BOB).unwrap();
    assert_eq!(ban.reason.as_deref(), Some("spamming links"));
    assert!(ban.expires_at.unwrap() < expires);

    // unban: the member role again, the record gone.
    a.send(&format!("MIMID unban #ranked {BOB_NICK}")).await;
    let unbanned = notice(&mut a).await;
    assert!(
        unbanned.text().contains("\"member\"")
            && unbanned.text().contains("The other members see it"),
        "{}",
        unbanned.raw
    );
    common::until_store("bob unbanned at alice's", &alice.store, |s| {
        role_in(s, &room, BOB) == Some(MEMBER)
    })
    .await;
    assert!(ban_of(&alice.store, &room, BOB).is_none());
    a.send(&format!("MIMID unban #ranked {BOB_NICK}")).await;
    let not_banned = notice(&mut a).await;
    assert!(
        not_banned.text().contains("is not banned"),
        "{}",
        not_banned.raw
    );

    alice.stop().await;
    bob.stop().await;
}

async fn register_at(addr: SocketAddr, token: &str) -> Irc {
    Irc::register(addr, token.trim(), "someone", &["message-tags"])
        .await
        .0
}

/// The same verbs from alice's IRC front end outside her agent, over its
/// front-end socket: the front end sends the channel as its room's URI
/// and a nick as its user's URI, and the agent runs them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ban_unban_and_role_outside_the_agents_process() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice_config = Config::parse(&config_toml(
        &server,
        ALICE,
        dir.path(),
        "any",
        "[frontend]\nenabled = true\n",
    ))
    .unwrap();
    let alice = Running::start(&with_irc(alice_config.clone())).await;
    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "any"))).await;
    let names = DbNames::open_async(&dir.path().join(DATABASE_FILE))
        .await
        .unwrap();
    let front_end = IrcFrontEnd::connect(
        mimid_frontend_client::Config::new(
            alice_config.state_dir.join(flow::SOCKET_NAME),
            "irc",
            "ban-role",
            alice.token().trim().as_bytes().to_vec(),
        ),
        IrcOptions::new("127.0.0.1:0".parse().unwrap(), "mimid.invalid"),
        None,
        Box::new(names),
    )
    .await
    .unwrap();
    let addr = front_end.local_addr();
    let (stop, stopped) = watch::channel(false);
    let serving = tokio::spawn(front_end.serve(stopped));
    let mut a = register_at(addr, &alice.token()).await;
    let (mut b, _) = Irc::register(bob.irc.unwrap(), &bob.token(), "bob", &[]).await;
    let room = ranked(&alice, &bob, &mut a, &mut b).await;

    // The listing comes from the agent, which names users by URI.
    a.send("MIMID role #ranked").await;
    let listed = notices_until(&mut a, |l| l.contains("\"reader\"")).await;
    let all = listed.join("\n");
    assert!(all.contains(&format!("2 \"member\": {BOB}")), "{all}");

    a.send(&format!("MIMID role #ranked {BOB_NICK} reader"))
        .await;
    let set = notice(&mut a).await;
    assert!(set.text().contains("role 4 \"reader\""), "{}", set.raw);
    common::until_store("bob a reader at bob's", &bob.store, |s| {
        role_in(s, &room, BOB) == Some(READER)
    })
    .await;

    a.send(&format!(
        "PRIVMSG *mimid :ban #ranked {BOB_NICK} 12h flooding"
    ))
    .await;
    let banned = notice(&mut a).await;
    assert!(banned.text().starts_with("banned "), "{}", banned.raw);
    let terms = notice(&mut a).await;
    assert!(terms.text().contains("kept here only"), "{}", terms.raw);
    common::until_store("bob banned at alice's", &alice.store, |s| {
        role_in(s, &room, BOB) == Some(BANNED)
    })
    .await;
    let ban = ban_of(&alice.store, &room, BOB).unwrap();
    assert_eq!(ban.reason.as_deref(), Some("flooding"));
    assert!(ban.expires_at.is_some());

    a.send(&format!("MIMID unban #ranked {BOB_NICK}")).await;
    let unbanned = notice(&mut a).await;
    assert!(unbanned.text().contains("\"member\""), "{}", unbanned.raw);
    common::until_store("bob unbanned at alice's", &alice.store, |s| {
        role_in(s, &room, BOB) == Some(MEMBER)
    })
    .await;

    stop.send_replace(true);
    serving.await.unwrap();
    alice.stop().await;
    bob.stop().await;
}
