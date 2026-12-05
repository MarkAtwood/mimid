//! The room catalogue in the JMAP system Chat (docs/design/room-catalogue.md
//! §6.2; §8 "Front ends", JMAP; bead mimid-7n7n.41.10): `catalogue`,
//! `lookup`, `join`, `forget-room`, `create` and `access` written as
//! Messages in the system Chat are answered there, by one notice each,
//! and never sent to any room. alice of a.example hosts the rooms; bob of
//! b.example meets them and asks over JMAP.
//!
//! Oracles: the shared module's words, which the IRC test
//! (tests/irc_catalogue.rs) pins for the same commands; decision
//! mimid-1wgh.344 for what the system Chat reads and says differently
//! (rooms by URI, Chat id or number, named by URI and quoted name;
//! `create` with a free-text name; the warning once per system Chat);
//! what alice set when she made each room; and the count of GroupInfo
//! requests bob's agent sent (feature `fail-points`), which is how "no
//! look-up" is shown rather than taken on the front end's word.
//!
//! Every wait is on the change feed, never on a clock (bead mimid-67e0).

#![forbid(unsafe_code)]

mod common;

use common::{ALICE, BOB_B, Client, Running, config, two_providers, until_store};
use mimid_agent_store::Store;
use mimid_agent_store::action::RoomAccess;
use mimid_agent_store::catalogue::NewSighting;
use mimid_agent_store::record::{
    CatalogueDetails, DetailsRecord, DetailsSource, RoomFacts, RoomStatus, SightingKind,
};
use mimid_agent_store::service::SYSTEM_CHAT_CREATE_HELP;
use mimid_agent_store::service::catalogue::LOOKUP_WARNING;
use mimid_live::OpKind;

/// A room no hub serves, whose details bob's catalogue is given by hand,
/// with hostile text in them.
const HOSTILE: &str = "mimi://c.example/r/hostile";

/// How many GroupInfo requests `store`'s agent has sent.
fn group_info_requests(store: &Store) -> u64 {
    store.provider().requests(OpKind::FetchGroupInfo)
}

/// Now, in seconds.
fn now_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Today, `YYYY-MM-DD`, as the answers say it.
fn today() -> String {
    mimid_agent_store::service::catalogue::day(now_s())
}

/// Whether `c` is a character an answer must never carry raw: a control
/// character other than the LF that separates its lines, a bidi control
/// or a zero-width one.
fn unsafe_char(c: char) -> bool {
    (c.is_control() && c != '\n')
        || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// The system Chat as bob's JMAP client writes in it.
struct SystemChat<'a> {
    client: &'a Client,
    chat: String,
    /// Every command written, to look for in the rooms at the end.
    asked: Vec<String>,
}

impl SystemChat<'_> {
    /// Writes `text` as a Message in the system Chat; the lines of the one
    /// notice that answers it, which carries no unsafe character raw.
    async fn ask(&mut self, text: &str) -> Vec<String> {
        let before: Vec<String> = self.ids().await;
        let created = self
            .client
            .create(
                "Message",
                serde_json::json!({"chatId": self.chat, "body": text,
                                   "sentAt": "2026-12-05T12:00:00Z"}),
            )
            .await;
        let request = created["id"].as_str().expect("an id").to_owned();
        self.asked.push(text.to_owned());
        let new: Vec<serde_json::Value> = self
            .client
            .messages(&self.chat)
            .await
            .into_iter()
            .filter(|m| {
                let id = m["id"].as_str().unwrap();
                id != request && !before.iter().any(|b| b == id)
            })
            .collect();
        assert_eq!(new.len(), 1, "one answer to {text:?}: {new:#?}");
        let answer = &new[0];
        assert_ne!(
            answer["senderId"],
            self.client.account.as_str(),
            "the server's"
        );
        let body = answer["body"].as_str().unwrap();
        assert!(
            !body.chars().any(unsafe_char),
            "{text:?} answered with a raw control, bidi or zero-width character: {body:?}"
        );
        body.split('\n').map(str::to_owned).collect()
    }

    async fn ids(&self) -> Vec<String> {
        self.client
            .messages(&self.chat)
            .await
            .iter()
            .map(|m| m["id"].as_str().unwrap().to_owned())
            .collect()
    }
}

/// The number the `catalogue` answer `lines` gave room `uri`.
fn number(lines: &[String], uri: &str) -> String {
    lines
        .iter()
        .find(|l| l.contains(uri))
        .and_then(|l| l.split_whitespace().next())
        .unwrap_or_else(|| panic!("{uri} in {lines:#?}"))
        .to_owned()
}

/// The key of `store`'s active room `uri`, which is its Chat's id.
fn active_room(store: &Store, uri: &str) -> Option<String> {
    store
        .state()
        .rooms
        .values()
        .find(|r| r.uri == uri && r.status == RoomStatus::Active)
        .map(|r| r.key.clone())
}

/// §8 "Front ends", JMAP, in one scenario across two providers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_catalogue_in_the_system_chat_across_two_providers() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = two_providers(dir.path(), &[ALICE], &[BOB_B]).await;
    let alice = Running::start(&config(&a, ALICE, dir.path(), "any")).await;
    let bob = Running::start(&config(&b, BOB_B, dir.path(), "any")).await;

    // alice's rooms: one open and not discoverable, one neither.
    let open = alice
        .store
        .create_room_with(
            alice.store.new_key(),
            "Openhouse",
            RoomAccess {
                discoverable: false,
                open_join: true,
            },
            &[],
        )
        .await
        .unwrap();
    alice
        .store
        .set_subject(&open.key, "drop in any time")
        .await
        .unwrap();
    let shut = alice
        .store
        .create_room_with(alice.store.new_key(), "Shut", RoomAccess::default(), &[])
        .await
        .unwrap();

    // bob was shown both in a message from alice, and declined an invite
    // to a third, whose details carry hostile text.
    for (uri, name) in [(&open.uri, "Openhouse"), (&shut.uri, "Shut")] {
        bob.store
            .record_sighting(NewSighting {
                uri: uri.clone(),
                kind: SightingKind::Message,
                at: now_s(),
                by: Some(ALICE.to_owned()),
                message: Some("M-test".to_owned()),
                name: Some(name.to_owned()),
            })
            .unwrap();
    }
    bob.store
        .record_sighting(NewSighting {
            uri: HOSTILE.to_owned(),
            kind: SightingKind::Declined,
            at: now_s(),
            by: Some(ALICE.to_owned()),
            message: None,
            name: Some("x\u{202e}\r\n:evil".to_owned()),
        })
        .unwrap();
    bob.store
        .record_catalogue_details(CatalogueDetails {
            uri: HOSTILE.to_owned(),
            epoch: 3,
            fetched_at: now_s(),
            source: DetailsSource::Fetched,
            record: DetailsRecord::Room(RoomFacts {
                room_name: Some("Hostile\u{200b}Room\r\n".to_owned()),
                room_subject: Some("line one\r\nline two\0 \u{202e}txt.exe\u{200b}".to_owned()),
                users: 4,
                leaves: 4,
                ..RoomFacts::default()
            }),
        })
        .unwrap();
    bob.store.save().await.unwrap();

    // A notice makes bob's system Chat.
    bob.store.tell_reachability(false).await;
    let client = bob.client().await;
    let mut system = SystemChat {
        client: &client,
        chat: bob.store.system_chat().unwrap().key,
        asked: Vec::new(),
    };
    let asked = group_info_requests(&bob.store);
    let date = today();

    // help lists the catalogue's commands, create in this Chat's form,
    // and no IRC channel.
    let help = system.ask("help").await;
    let text = help.join("\n");
    for entry in [
        "  catalogue [<text>]",
        "  lookup <room> [again]",
        "  join <room>",
        "  forget-room <room>",
        "  access <room>",
        SYSTEM_CHAT_CREATE_HELP[0],
        "A <room> is a room URI (mimi://domain/r/id), the id of its Chat, or the number",
    ] {
        assert!(text.contains(entry), "{entry}: {text}");
    }
    assert!(!text.contains('#'), "{text}");

    // The listing, numbered, from what is stored; rooms named by URI and
    // quoted name; the hostile text escaped, so the answer is four lines.
    let lines = system.ask("catalogue").await;
    assert_eq!(group_info_requests(&bob.store), asked, "no look-up yet");
    assert_eq!(lines.len(), 4, "{lines:#?}");
    let n_open = number(&lines, &open.uri);
    assert!(
        lines.contains(&format!(
            "{n_open}  {} \"Openhouse\"  link from alice@a.example {date}; no details",
            open.uri
        )),
        "{lines:#?}"
    );
    assert!(
        lines.iter().any(|l| l.contains(&format!(
            r#"{HOSTILE} "Hostile\u{{200b}}Room\r\n"  invite from alice@a.example declined {date}; "Hostile\u{{200b}}Room\r\n", 4 user(s), private, invite only"#
        ))),
        "{lines:#?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l == r#"    "line one\r\nline two\0 \u{202e}txt.exe\u{200b}""#),
        "{lines:#?}"
    );
    let filtered = system.ask("catalogue HOUSE").await;
    assert_eq!(filtered.len(), 1, "{filtered:#?}");
    assert!(
        filtered[0].starts_with(&format!("{n_open}  ")),
        "{filtered:#?}"
    );

    // lookup by number: the warning first, once in this Chat.
    let said = system.ask(&format!("lookup {n_open}")).await;
    assert_eq!(group_info_requests(&bob.store), asked + 1);
    assert_eq!(
        said,
        [
            LOOKUP_WARNING.to_owned(),
            format!(
                "{} \"Openhouse\": \"Openhouse\", 1 user(s), private, open, as of {date}",
                open.uri
            ),
            "    \"drop in any time\"".to_owned(),
        ]
    );
    // By URI: refused, kept, and not asked again without `again`.
    let said = system.ask(&format!("lookup {}", shut.uri)).await;
    assert_eq!(
        said,
        [format!(
            "{} \"Shut\": closed when looked up on {date} (notAuthorized)",
            shut.uri
        )],
        "no second warning"
    );
    let said = system.ask(&format!("lookup {}", shut.uri)).await;
    assert_eq!(
        said,
        [format!(
            "{0} \"Shut\" was closed when last looked up, so it was not asked again; lookup \
             {0} again asks its hub once more",
            shut.uri
        )]
    );
    assert_eq!(
        group_info_requests(&bob.store),
        asked + 2,
        "not asked again"
    );
    // An IRC channel names nothing here, and hostile words stay quoted.
    let said = system.ask("lookup #Shut").await;
    assert_eq!(
        said,
        [
            "\"#Shut\" names no room here; give a room URI (mimi://<domain>/r/<id>), the id of \
          its Chat, or the number the last catalogue listing printed"
        ]
    );
    let said = system.ask("access \u{202e}evil\u{200b} public").await;
    assert_eq!(said.len(), 1, "{said:#?}");
    assert!(
        said[0].starts_with(r#""\u{202e}evil\u{200b}" names no room here"#),
        "{said:#?}"
    );
    let said = system.ask("catalogue \u{202e}\u{200b}").await;
    assert_eq!(said, ["no catalogue room matches that"]);
    assert_eq!(group_info_requests(&bob.store), asked + 2, "no look-up");

    // join by number makes the room's Chat.
    let said = system.ask(&format!("join {n_open}")).await;
    assert_eq!(
        said,
        [format!(
            "joining {}: its members, its hub and your provider now see that you joined; the \
             room follows at the next sync",
            open.uri
        )]
    );
    until_store("bob in Openhouse", &bob.store, |s| {
        active_room(s, &open.uri).is_some()
    })
    .await;
    let chat_id = active_room(&bob.store, &open.uri).unwrap();
    let chats = client.get("Chat", Some(vec![chat_id.as_str()])).await;
    assert_eq!(chats.len(), 1, "the room's Chat: {chats:#?}");
    assert_eq!(chats[0]["name"], "Openhouse", "{chats:#?}");
    let after_join = group_info_requests(&bob.store);

    // access by Chat id, shown; a member may not change it.
    let said = system.ask(&format!("access {chat_id}")).await;
    assert_eq!(
        said,
        [format!(
            "{} \"Openhouse\": private (not discoverable), open (anyone with its URI may \
             join); as it was made",
            open.uri
        )]
    );
    let said = system.ask(&format!("access {chat_id} discoverable")).await;
    assert!(
        said[0].contains("may not change its access") && said[0].ends_with("nothing was sent"),
        "{said:#?}"
    );
    // alice changes it; bob's room record, which his Chat is shown from,
    // and his access answer follow.
    until_store("bob in alice's record of Openhouse", &alice.store, |s| {
        s.state()
            .rooms
            .get(&open.key)
            .is_some_and(|r| r.participants.iter().any(|p| p.user == BOB_B))
    })
    .await;
    alice
        .store
        .set_room_access(&open.key, Some(true), None)
        .await
        .unwrap();
    until_store("Openhouse discoverable at bob", &bob.store, |s| {
        s.state()
            .rooms
            .get(&chat_id)
            .is_some_and(|r| r.discoverable && r.open_join && r.access_set.is_some())
    })
    .await;
    let said = system.ask(&format!("access {}", open.uri)).await;
    assert_eq!(said.len(), 1, "{said:#?}");
    assert!(
        said[0].starts_with(&format!(
            "{} \"Openhouse\": discoverable, open (anyone with its URI may join); changed by \
             alice@a.example at ",
            open.uri
        )),
        "{said:#?}"
    );

    // create with a free-text name and flags; then its access changed.
    let said = system.ask("create Book  club public").await;
    assert_eq!(said.len(), 1, "{said:#?}");
    let made = said[0]
        .strip_prefix("hosted \"Book  club\" at ")
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_else(|| panic!("{said:#?}"))
        .to_owned();
    assert_eq!(
        said[0],
        format!(
            "hosted \"Book  club\" at {made} \"Book  club\": discoverable, open (anyone with \
             its URI may join)"
        )
    );
    let book = active_room(&bob.store, &made).expect("the room is bob's");
    let record = bob.store.state().rooms.get(&book).cloned().unwrap();
    assert!(record.discoverable && record.open_join, "{record:#?}");
    let chats = client.get("Chat", Some(vec![book.as_str()])).await;
    assert_eq!(chats[0]["name"], "Book  club", "{chats:#?}");
    let said = system.ask(&format!("access {book} private invite")).await;
    assert_eq!(
        said,
        [format!(
            "{made} \"Book  club\" is now private (not discoverable), invite only; every \
             member sees it at their next sync"
        )]
    );
    until_store("Book club private at bob", &bob.store, |s| {
        s.state()
            .rooms
            .get(&book)
            .is_some_and(|r| !r.discoverable && !r.open_join)
    })
    .await;
    // A leading # is part of the name here; no flag, no access.
    let said = system.ask("create #quiet").await;
    assert!(
        said[0].starts_with("hosted \"#quiet\" at mimi://b.example/r/")
            && said[0].ends_with(": private (not discoverable), invite only"),
        "{said:#?}"
    );
    let said = system.ask("create public").await;
    assert!(said[0].starts_with("hosted \"public\" at "), "{said:#?}");
    let said = system.ask("create").await;
    assert_eq!(
        said,
        [
            "usage: create <name> [discoverable] [open] [public]; the name is every word before \
          those; public is both"
        ]
    );

    // forget-room by the number a new listing printed.
    let lines = system.ask("catalogue").await;
    let n_shut = number(&lines, &shut.uri);
    let said = system.ask(&format!("forget-room {n_shut}")).await;
    assert_eq!(said.len(), 1, "{said:#?}");
    assert!(
        said[0].starts_with(&format!("forgot {}", shut.uri)),
        "{said:#?}"
    );
    assert!(bob.store.catalogue_room(&shut.uri).is_none());

    // Nothing after the join looked anything up.
    assert_eq!(group_info_requests(&bob.store), after_join);

    // No command reached a room: at bob only the system Chat holds them,
    // and alice, who saw bob join and the access she set read back, has
    // none of them.
    bob.store.save().await.unwrap();
    for text in &system.asked {
        for message in bob.store.state().messages.values() {
            if message.body == *text {
                assert_eq!(message.room, system.chat, "{text:?} left the system Chat");
            }
        }
        assert!(
            !alice
                .store
                .state()
                .messages
                .values()
                .any(|m| m.body == *text),
            "{text:?} reached alice"
        );
    }

    bob.stop().await;
    alice.stop().await;
}

/// Decision mimid-1wgh.344 items 4 and 5: the numbers and the warning are
/// the system Chat's, so a second client of the account uses the numbers
/// the first one's listing printed and is not warned again; a new system
/// Chat starts with neither.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_numbers_and_the_warning_are_the_system_chats() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = two_providers(dir.path(), &[ALICE], &[BOB_B]).await;
    let alice = Running::start(&config(&a, ALICE, dir.path(), "any")).await;
    let bob = Running::start(&config(&b, BOB_B, dir.path(), "any")).await;
    let room = alice
        .store
        .create_room_with(alice.store.new_key(), "Room", RoomAccess::default(), &[])
        .await
        .unwrap();
    bob.store
        .record_sighting(NewSighting {
            uri: room.uri.clone(),
            kind: SightingKind::Message,
            at: now_s(),
            by: Some(ALICE.to_owned()),
            message: None,
            name: Some("Room".to_owned()),
        })
        .unwrap();
    bob.store.tell_reachability(false).await;

    let laptop = bob.client().await;
    let phone = bob.client().await;
    let chat = bob.store.system_chat().unwrap().key;
    let mut on_laptop = SystemChat {
        client: &laptop,
        chat: chat.clone(),
        asked: Vec::new(),
    };
    let mut on_phone = SystemChat {
        client: &phone,
        chat: chat.clone(),
        asked: Vec::new(),
    };
    let lines = on_laptop.ask("catalogue").await;
    assert_eq!(number(&lines, &room.uri), "1");
    let said = on_phone.ask("lookup 1").await;
    assert_eq!(said[0], LOOKUP_WARNING);
    let said = on_laptop.ask("lookup 1 again").await;
    assert_eq!(said.len(), 1, "warned once in the Chat: {said:#?}");
    assert!(said[0].contains("closed when looked up"), "{said:#?}");

    // A new system Chat: no numbers, and the warning again.
    let answer = laptop
        .call("Chat/set", serde_json::json!({"destroy": [chat]}))
        .await;
    assert_eq!(answer["destroyed"][0], chat.as_str(), "{answer}");
    bob.store.tell_reachability(true).await;
    let chat = bob.store.system_chat().unwrap().key;
    let mut again = SystemChat {
        client: &laptop,
        chat,
        asked: Vec::new(),
    };
    let said = again.ask("lookup 1").await;
    assert_eq!(
        said,
        [
            "1 is no number of a catalogue listing here; run catalogue, or give the room URI \
          (mimi://<domain>/r/<id>)"
        ]
    );
    let said = again.ask(&format!("lookup {} again", room.uri)).await;
    assert_eq!(said[0], LOOKUP_WARNING);

    bob.stop().await;
    alice.stop().await;
}
