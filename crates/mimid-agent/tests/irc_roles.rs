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
use common::{ALICE, BOB, Client, Running, config, server};
use mimi_room_policy::{Capability, Role, RoleData, SingleSourceRoleChangeTargets};
use mimid_agent::Config;
use mimid_agent::config::IrcSetting;
use mimid_agent_core::HostOptions;
use mimid_agent_store::Store;
use serde_json::{Value, json};

const ALICE_MASK: &str = "alice-a-cr3p!alice@a.example";
const ALICE_NICK: &str = "alice-a-cr3p";
const BOB_MASK: &str = "bob-a-s5ov!bob@a.example";
const BOB_NICK: &str = "bob-a-s5ov";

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

/// A role with no participant constraints that may make `changes`, each
/// (from, to).
fn role(
    role_index: u32,
    name: &str,
    role_capabilities: Vec<Capability>,
    changes: &[(u32, &[u32])],
) -> Role {
    Role {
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
    }
}

/// What a reader may do: no `canSendMessage`.
fn reader() -> Vec<Capability> {
    vec![
        Capability::CAN_ADD_OWN_CLIENT,
        Capability::CAN_REMOVE_SELF,
        Capability::CAN_RECEIVE_MESSAGE,
    ]
}

/// What a member may do: a reader's capabilities and `canSendMessage`.
fn member() -> Vec<Capability> {
    let mut member = reader();
    member.push(Capability::CAN_SEND_MESSAGE);
    member
}

/// Roles 1 "banned", 2 "member", 3 "moderator" (kick, remove, ban,
/// unban, role changes), 4 "reader" (no `canSendMessage`) and 5 "admin"
/// (a member's capabilities only).
fn roles() -> RoleData {
    let reader = reader();
    let member = member();
    let mut moderator = member.clone();
    moderator.extend([
        Capability::CAN_ADD_PARTICIPANT,
        Capability::CAN_REMOVE_PARTICIPANT,
        Capability::CAN_KICK,
        Capability::CAN_BAN,
        Capability::CAN_UN_BAN,
        Capability::CAN_CHANGE_USER_ROLE,
    ]);
    let others: &[u32] = &[0, BANNED, MEMBER, MODERATOR, READER, FIGUREHEAD];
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
                    (MODERATOR, &[MEMBER]),
                    (BANNED, &[MEMBER]),
                ],
            ),
            role(READER, "reader", reader, &[(READER, &[0])]),
            role(FIGUREHEAD, "admin", member, &[(FIGUREHEAD, &[0])]),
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

/// The JMAP Chat id of room `uri` and the ChatContact id of bob, as
/// `running`'s JMAP endpoint `c` shows them once they are made.
async fn jmap_ids(running: &Running, c: &Client, uri: &str) -> (String, Value) {
    let chat = common::until_probe("the room's Chat", &running.store, || async {
        c.get("Chat", None)
            .await
            .into_iter()
            .find(|chat| common::bound_to(&running.store, chat, uri))
    })
    .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let contact = common::until_probe("the ChatContact for bob", &running.store, || async {
        c.get("ChatContact", None)
            .await
            .into_iter()
            .find(|contact| contact["identity"] == json!(BOB))
    })
    .await["id"]
        .clone();
    (chat, contact)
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
            .rooms()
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
        let record = state.rooms().values().find(|r| r.uri == room).unwrap();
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
            .messages()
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

    // Bug mimid-7n7n.29: +o gives the role that shows as op, the one
    // holding moderation capabilities ("moderator"), not the powerless
    // one named "admin"; -o gives "member".
    for (mode, want) in [("+o", MODERATOR), ("-o", MEMBER)] {
        a.send(&format!("MODE #ranked {mode} {BOB_NICK}")).await;
        let answer = a
            .until(&format!("the answer to {mode}"), |m| {
                (m.command == "MODE" && m.params.get(1).map(String::as_str) == Some(mode))
                    || m.command == "NOTICE"
                    || m.command == "696"
            })
            .await;
        assert_eq!(answer.command, "MODE", "{}", answer.raw);
        common::until_store(&format!("bob in role {want}"), &alice.store, |s| {
            role_in(s, &room, BOB) == Some(want)
        })
        .await;
        a.send("NAMES #ranked").await;
        let mut names = names_until_366(&mut a, "#ranked").await;
        names.sort();
        let bob_shown = if want == MODERATOR {
            format!("@{BOB_NICK}")
        } else {
            BOB_NICK.to_owned()
        };
        assert_eq!(names, [format!("@{ALICE_NICK}"), bob_shown]);
    }

    // JMAP's updateMemberRoles chooses the same way.
    let c = alice.client().await;
    let (chat, bob_contact) = jmap_ids(&alice, &c, &room).await;
    for (role, want) in [("admin", MODERATOR), ("member", MEMBER)] {
        let answer = c
            .call(
                "Chat/set",
                json!({"update": {&chat: {"updateMemberRoles": [{"id": bob_contact, "role": role}]}}}),
            )
            .await;
        assert!(answer["updated"].get(&chat).is_some(), "{answer}");
        common::until_store(&format!("bob in role {want}"), &alice.store, |s| {
            role_in(s, &room, BOB) == Some(want)
        })
        .await;
    }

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

/// Bug mimid-7n7n.29: a role change for which no role but 0 and 1
/// qualifies is refused with the reason and sends nothing: `+o` where
/// none holds a moderation capability, `-o` and JMAP's
/// `updateMemberRoles` to "member" where none holds `canSendMessage`
/// without one. (JMAP's change to "admin" cannot meet that refusal: the
/// owner must show as an admin to ask, and their role then qualifies.)
/// In mimid's own rooms `+o` and `-o` give "admin" and "member" as
/// before.
///
/// Oracle: decision mimid-1wgh.203 part 3 applied by hand to the roles
/// this test writes, and to the default roles (agent-core
/// `default_roles`: 2 "member", 3 "admin" with every moderation
/// capability).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_role_change_no_role_fits_is_refused_with_the_reason() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "any"))).await;
    let (mut a, _) = Irc::register(alice.irc.unwrap(), &alice.token(), "alice", &[]).await;

    // "flat": 1 "banned", 2 "member" and 3 "admin", the creator's, which
    // may add members and holds no moderation capability.
    let mut adder = member();
    adder.push(Capability::CAN_ADD_PARTICIPANT);
    let flat = RoleData {
        roles: vec![
            role(BANNED, "banned", vec![], &[]),
            role(MEMBER, "member", member(), &[(MEMBER, &[0])]),
            role(MODERATOR, "admin", adder.clone(), &[(0, &[MEMBER])]),
        ],
    };
    // "mute": 1 "banned", 2 "member" without canSendMessage, and 3
    // "admin", the creator's, which may change roles between 2 and 3.
    let mut changer = adder;
    changer.push(Capability::CAN_CHANGE_USER_ROLE);
    let mute = RoleData {
        roles: vec![
            role(BANNED, "banned", vec![], &[]),
            role(MEMBER, "member", reader(), &[(MEMBER, &[0])]),
            role(
                MODERATOR,
                "admin",
                changer,
                &[
                    (0, &[MEMBER]),
                    (MEMBER, &[MODERATOR]),
                    (MODERATOR, &[MEMBER]),
                ],
            ),
        ],
    };
    let mut rooms = Vec::new();
    for (name, roles) in [("flat", Some(flat)), ("mute", Some(mute)), ("plain", None)] {
        let options = HostOptions {
            roles,
            ..HostOptions::named(name)
        };
        let room = {
            let mut agent = alice.store.agent().lock().await;
            let room = agent.host_room(&options).await.unwrap();
            agent.invite(&room, BOB).await.unwrap();
            room
        };
        alice.store.sync().await.unwrap();
        let channel = format!("#{name}");
        let mut names = joined(&mut a, ALICE_MASK, &channel).await;
        names.sort();
        let alice_shown = if name == "flat" {
            ALICE_NICK.to_owned()
        } else {
            format!("@{ALICE_NICK}")
        };
        assert_eq!(names, [alice_shown, BOB_NICK.to_owned()]);
        rooms.push(room);
    }

    // +o in #flat: 696 with the reason, and bob keeps "member".
    a.send(&format!("MODE #flat +o {BOB_NICK}")).await;
    let refused = a
        .until("the answer to +o", |m| {
            m.command == "MODE" || m.command == "NOTICE" || m.command == "696"
        })
        .await;
    assert_eq!(refused.command, "696", "{}", refused.raw);
    assert_eq!(refused.params[1..4], ["#flat", "o", BOB_NICK]);
    assert_eq!(
        refused.text(),
        format!(
            "Cannot +o {BOB_NICK}: no role in the room holds a moderation capability \
             (canKick, canRemoveParticipant, canBan, canUnban or canChangeUserRole), so no \
             role would make the user an admin"
        )
    );
    assert_eq!(role_in(&alice.store, &rooms[0], BOB), Some(MEMBER));

    // "mute": JMAP makes bob "admin"; back to member is refused, over
    // JMAP forbidden on members and over IRC 696, with the reason.
    let no_sender = "no role in the room holds canSendMessage without a moderation \
                     capability, so no role would make the user a member who may post";
    let c = alice.client().await;
    let (chat, bob_contact) = jmap_ids(&alice, &c, &rooms[1]).await;
    let update = |role: &str| json!({"update": {&chat: {"updateMemberRoles": [{"id": bob_contact, "role": role}]}}});
    let answer = c.call("Chat/set", update("admin")).await;
    assert!(answer["updated"].get(&chat).is_some(), "{answer}");
    common::until_store("bob in role 3 of #mute", &alice.store, |s| {
        role_in(s, &rooms[1], BOB) == Some(MODERATOR)
    })
    .await;
    let answer = c.call("Chat/set", update("member")).await;
    let error = &answer["notUpdated"][&chat];
    assert_eq!(error["type"], json!("forbidden"), "{answer}");
    assert_eq!(error["description"], json!(no_sender), "{answer}");
    assert_eq!(error["properties"], json!(["members"]), "{answer}");
    a.send(&format!("MODE #mute -o {BOB_NICK}")).await;
    let refused = a
        .until("the answer to -o", |m| {
            (m.command == "MODE" && m.params.get(1).map(String::as_str) == Some("-o"))
                || m.command == "NOTICE"
                || m.command == "696"
        })
        .await;
    assert_eq!(refused.command, "696", "{}", refused.raw);
    assert_eq!(refused.params[1..4], ["#mute", "o", BOB_NICK]);
    assert_eq!(refused.text(), format!("Cannot -o {BOB_NICK}: {no_sender}"));
    assert_eq!(role_in(&alice.store, &rooms[1], BOB), Some(MODERATOR));

    // mimid's own room: +o gives "admin" (3), -o "member" (2).
    for (mode, want) in [("+o", MODERATOR), ("-o", MEMBER)] {
        a.send(&format!("MODE #plain {mode} {BOB_NICK}")).await;
        let answer = a
            .until(&format!("the answer to {mode}"), |m| {
                (m.command == "MODE" && m.params.get(1).map(String::as_str) == Some(mode))
                    || m.command == "NOTICE"
                    || m.command == "696"
            })
            .await;
        assert_eq!(answer.command, "MODE", "{}", answer.raw);
        assert_eq!(answer.params[0], "#plain", "{}", answer.raw);
        common::until_store(&format!("bob in role {want}"), &alice.store, |s| {
            role_in(s, &rooms[2], BOB) == Some(want)
        })
        .await;
    }

    alice.stop().await;
    bob.stop().await;
}
