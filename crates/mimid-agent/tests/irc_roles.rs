//! Authority over IRC in a room whose roles are not named the way mimid
//! names its own (bug mimid-7n7n.13; decision mimid-1wgh.203): `@` goes
//! to a role by its room-policy-04 §8.1 capabilities, a ban is role 1
//! (§8.1.3), and a user whose role lacks `canSendMessage` (§8.3) is told
//! at once that they cannot post.
//!
//! Oracle: room-policy-04 §8.1.2, §8.1.3 and §8.3, applied by hand to the
//! roles this test writes; the hub's room policy decides every Commit.

#![forbid(unsafe_code)]

mod common;

use common::irc::Irc;
use common::{ALICE, BOB, Running, config, server};
use mimi_room_policy::{Capability, Role, RoleData, SingleSourceRoleChangeTargets};
use mimid_agent::Config;
use mimid_agent::config::IrcSetting;
use mimid_agent_core::HostOptions;

const ALICE_MASK: &str = "alice-a!alice@a.example";
const ALICE_NICK: &str = "alice-a";
const BOB_MASK: &str = "bob-a!bob@a.example";
const BOB_NICK: &str = "bob-a";

const BANNED: u32 = 1;
/// "member": the role the agent gives the users it adds
/// (draft-atwood-jmap-chat-mimi-00 §Moderation).
const MEMBER: u32 = 2;
/// The creator's role (`HostOptions::roles`), named "moderator".
const MODERATOR: u32 = 3;
/// A role that may read and not post, named "reader".
const READER: u32 = 4;
/// A role named "admin" that holds no moderation capability.
const FIGUREHEAD: u32 = 5;

fn with_irc(mut config: Config) -> Config {
    config.irc = Some(IrcSetting {
        listen: "127.0.0.1:0".parse().unwrap(),
        ..IrcSetting::default()
    });
    config
}

/// Roles 1 "banned", 2 "member", 3 "moderator" (kick, remove, ban,
/// unban, role changes), 4 "reader" (no `canSendMessage`) and 5 "admin"
/// (a member's capabilities only).
fn roles() -> RoleData {
    let role = |role_index: u32,
                name: &str,
                role_capabilities: Vec<Capability>,
                changes: &[(u32, &[u32])]| Role {
        role_index,
        role_name: name.to_owned(),
        role_description: String::new(),
        role_capabilities,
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
    };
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
    let others: &[u32] = &[0, BANNED, MEMBER, READER, FIGUREHEAD];
    RoleData {
        roles: vec![
            role(BANNED, "banned", vec![], &[]),
            role(MEMBER, "member", member.clone(), &[(MEMBER, &[0])]),
            role(
                MODERATOR,
                "moderator",
                moderator,
                &[
                    (0, &[MEMBER, READER, FIGUREHEAD]),
                    (MEMBER, others),
                    (READER, others),
                    (FIGUREHEAD, others),
                    (BANNED, &[MEMBER]),
                ],
            ),
            role(READER, "reader", reader, &[(READER, &[0])]),
            role(FIGUREHEAD, "admin", member, &[(FIGUREHEAD, &[0])]),
        ],
    }
}

/// Waits for the JOIN of `channel` by `mask` and the NAMES that follow;
/// the nicks listed, with their prefixes.
async fn joined(irc: &mut Irc, mask: &str, channel: &str) -> Vec<String> {
    irc.until(&format!("JOIN {channel}"), |m| {
        m.command == "JOIN" && m.source == mask && m.params[0] == channel
    })
    .await;
    names_until_366(irc, channel).await
}

async fn names_until_366(irc: &mut Irc, channel: &str) -> Vec<String> {
    let mut names = Vec::new();
    loop {
        let m = irc.line().await;
        match m.command.as_str() {
            "353" if m.params[2] == channel => {
                names.extend(m.text().split(' ').map(str::to_owned));
            }
            "366" if m.params[1] == channel => return names,
            // Changes that come in between: JOIN, PART, MODE.
            _ => {}
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authority_follows_capabilities_not_role_names() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "any"))).await;
    let (mut a, _) = Irc::register(alice.irc.unwrap(), &alice.token(), "alice", &[]).await;
    let (mut b, _) = Irc::register(bob.irc.unwrap(), &bob.token(), "bob", &[]).await;

    let options = HostOptions {
        roles: Some(roles()),
        ..HostOptions::named("ranked")
    };
    let room = {
        let mut agent = alice.store.agent().lock().await;
        agent.host_room(&options).await.unwrap()
    };
    alice.store.sync().await.unwrap();
    // The creator holds "moderator": kick, ban and role changes, so op.
    let names = joined(&mut a, ALICE_MASK, "#ranked").await;
    assert_eq!(names, [format!("@{ALICE_NICK}")]);

    // bob is added as a member, then made a reader.
    {
        let mut agent = alice.store.agent().lock().await;
        agent.invite(&room, BOB).await.unwrap();
        agent.change_role(&room, BOB, READER).await.unwrap();
    }
    alice.store.sync().await.unwrap();
    let mut names = joined(&mut b, BOB_MASK, "#ranked").await;
    names.sort();
    assert_eq!(names, [format!("@{ALICE_NICK}"), BOB_NICK.to_owned()]);
    let reader_role = |store: &mimid_agent_store::Store| {
        store
            .state()
            .rooms
            .values()
            .find(|r| r.uri == room)
            .and_then(|r| r.participants.iter().find(|p| p.user == BOB)?.role)
    };
    for _ in 0..50 {
        if reader_role(&bob.store) == Some(READER) {
            break;
        }
        bob.store.sync().await.unwrap();
    }
    assert_eq!(reader_role(&bob.store), Some(READER));

    // The record says so, and IRC answers at once with 404.
    {
        let state = bob.store.state();
        let record = state.rooms.values().find(|r| r.uri == room).unwrap();
        assert!(!record.may_send(BOB));
        assert!(record.may_send(ALICE));
    }
    b.send("PRIVMSG #ranked :hello").await;
    let refused = b.until_command("404").await;
    assert_eq!(refused.params[1], "#ranked");
    assert_eq!(
        refused.text(),
        "Cannot send to channel: your role in this room may not send messages (canSendMessage)"
    );
    // Refused before the outbox: nothing of bob's was stored to send.
    assert!(
        !bob.store
            .state()
            .messages
            .values()
            .any(|m| m.body == "hello"),
        "the refused message was kept"
    );

    // A role named "admin" without moderation capabilities is not op.
    {
        let mut agent = alice.store.agent().lock().await;
        agent.change_role(&room, BOB, FIGUREHEAD).await.unwrap();
    }
    alice.store.sync().await.unwrap();
    a.send("NAMES #ranked").await;
    let mut names = names_until_366(&mut a, "#ranked").await;
    names.sort();
    assert_eq!(names, [format!("@{ALICE_NICK}"), BOB_NICK.to_owned()]);

    // A ban is role 1 "banned": bob leaves the channel's members and
    // the ban list has him.
    a.send(&format!("MODE #ranked +b {BOB_NICK}")).await;
    a.until("the +b", |m| {
        m.command == "MODE" && m.params.get(1).map(String::as_str) == Some("+b")
    })
    .await;
    a.send("NAMES #ranked").await;
    let names = names_until_366(&mut a, "#ranked").await;
    assert_eq!(names, [format!("@{ALICE_NICK}")]);
    a.send("MODE #ranked b").await;
    let listed = a.until_command("367").await;
    assert!(
        listed.params[2].starts_with(&format!("{BOB_NICK}!")),
        "{}",
        listed.raw
    );

    alice.stop().await;
    bob.stop().await;
}
