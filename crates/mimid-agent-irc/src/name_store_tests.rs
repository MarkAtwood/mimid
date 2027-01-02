//! The suite both name stores pass (bead mimid-wmdj.1.5): each test runs
//! once over [`ExtNames`] and once over [`DbNames`].
//!
//! A restart is what each store's next run is given:
//!
//! - in process, the records as the agent's database gives them back,
//!   `ext` and all: the state is saved to a `mimid.sqlite` through
//!   [`Database`] and loaded again, so a name only in memory is lost;
//! - out of process, the records as the agent sends them, without any
//!   `ext` (decision mimid-1wgh.261, D1), and the IRC process's own
//!   `irc.sqlite` opened again, so a name that leaned on `ext` is lost.
//!
//! The oracles are the rules of [`crate::names`] as the in-process front
//! end has kept them, which `names.rs`'s own tests pin; this suite checks
//! that a store keeps what those rules decide, across a restart, and
//! keeps it to its own instance.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use mimid_agent_store::State;
use mimid_agent_store::credentials::CredentialId;
use mimid_agent_store::db::Database;
use mimid_agent_store::push::{PushSubscriptions, Subscription};
use mimid_agent_store::record::{Person, Room, RoomStatus};
use serde_json::{Value, json};

use super::{ExtNames, NameStore};
use crate::names::{Names, is_nick};
use crate::names_db::{DATABASE_FILE, DbNames};

const ME: &str = "mimi://a.example/u/alice";
const CAROL: &str = "mimi://b.example/u/carol";
const DAVE: &str = "mimi://c.example/u/dave";

/// The agent's database file in a test's state directory.
const AGENT_FILE: &str = "mimid.sqlite";

/// Runs `future` to its end on a runtime of its own: the tests here are
/// synchronous.
fn now<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(future)
}

/// The row of the user of the agent database at `path`, made if missing,
/// as the agent makes it before the store opens.
fn user_at(path: &Path) -> mimid_agent_core::Tenant {
    let connection = rusqlite::Connection::open(path).unwrap();
    mimid_agent_core::users::ensure(&connection, "mimi://a.example/u/bob", "token").unwrap()
}

/// Which store.
#[derive(Debug, Clone, Copy)]
enum Kind {
    Ext,
    Db,
}

const KINDS: [Kind; 2] = [Kind::Ext, Kind::Db];

impl Kind {
    /// Opens this kind's store over state directory `dir`.
    fn open(self, dir: &Path) -> Box<dyn NameStore> {
        match self {
            Self::Ext => Box::new(ExtNames::new(Some(Arc::new(
                PushSubscriptions::open(&dir.join(AGENT_FILE), &user_at(&dir.join(AGENT_FILE)))
                    .unwrap(),
            )))),
            Self::Db => Box::new(DbNames::open(&dir.join(DATABASE_FILE)).unwrap()),
        }
    }

    /// The records this kind's next run is given (module documentation).
    fn restart(self, dir: &Path, state: &State) -> State {
        match self {
            Self::Ext => {
                let path = dir.join(AGENT_FILE);
                // Loaded first, so the save also drops what is gone:
                // `state` did not come from this Database, so the save
                // reconciles every row rather than the keys `state`
                // has marked, which say nothing about this file.
                let mut database = Database::open(&path, &user_at(&path)).unwrap();
                database.load(&state.user).unwrap();
                database.save(&mut state.clone()).unwrap();
                drop(database);
                Database::open(&path, &user_at(&path))
                    .unwrap()
                    .load(&state.user)
                    .unwrap()
                    .expect("a store")
            }
            Self::Db => without_ext(state),
        }
    }

    /// The other instance a test sets beside this one (decision
    /// mimid-1wgh.266): in process there is one instance, so its
    /// neighbour is an IRC process with its own database; out of
    /// process, another IRC process with another.
    fn neighbour(self, dir: &Path) -> Box<dyn NameStore> {
        Box::new(DbNames::open(&dir.join("neighbour").join(DATABASE_FILE)).unwrap())
    }
}

/// `state` as the agent sends it to a front end out of process: no
/// record's `ext`, and not the store's.
fn without_ext(state: &State) -> State {
    let mut state = state.clone();
    state.ext.clear();
    state.each_person_mut(|person| person.ext.clear());
    state.each_room_mut(|room| room.ext.clear());
    state
}

fn person(key: &str, user: &str) -> Person {
    serde_json::from_value(json!({ "key": key, "user": user, "firstSeen": 0 })).unwrap()
}

fn room(key: &str, uri: &str, name: &str) -> Room {
    serde_json::from_value(json!({
        "key": key, "uri": uri, "name": name, "status": "active",
    }))
    .unwrap()
}

/// A one-to-one room with `ME` and `peer`.
fn direct(key: &str, uri: &str, peer: &str) -> Room {
    serde_json::from_value(json!({
        "key": key, "uri": uri, "status": "active", "direct": true,
        "participants": [{ "user": ME }, { "user": peer }],
    }))
    .unwrap()
}

/// A state with `people` and `rooms`.
fn state_with(people: Vec<Person>, rooms: Vec<Room>) -> State {
    let mut state = State::new(ME);
    for p in people {
        state.insert_person(p);
    }
    for r in rooms {
        state.insert_room(r);
    }
    state
}

/// Names over `store`, loaded from `state`.
fn loaded(store: Box<dyn NameStore>, state: &mut State) -> Names {
    let mut names = Names::with_store(ME, store);
    names.load(state);
    names
}

/// A nick given lazily, and one kept from before the rule that would
/// make it now, are both what the next run reads back, with the time
/// each was given.
#[test]
fn a_nick_survives_a_restart() {
    for kind in KINDS {
        let dir = tempfile::tempdir().unwrap();
        let mut state = state_with(vec![person("P1", CAROL), person("P2", DAVE)], vec![]);
        // carol's nick is one an older rule gave: not what the rule
        // makes now, so only a kept one can bring it back.
        let mut kept = kind.open(dir.path());
        let carol = state.person_mut("P1").unwrap();
        kept.give_nick(carol, "carol-old", 1_000).unwrap();
        let names = loaded(kept, &mut state);
        let dave = names
            .identities()
            .into_iter()
            .find(|i| i.uri == DAVE)
            .unwrap();
        let dave_since = names.since(&state.people()["P2"]).expect("dated");
        drop(names);

        let mut state = kind.restart(dir.path(), &state);
        let mut names = loaded(kind.open(dir.path()), &mut state);
        assert_eq!(names.nick(CAROL), "carol-old", "{kind:?}");
        assert_eq!(names.since(&state.people()["P1"]), Some(1_000), "{kind:?}");
        assert_eq!(names.nick(DAVE), dave.nick, "{kind:?}");
        assert_eq!(
            names.since(&state.people()["P2"]),
            Some(dave_since),
            "{kind:?}: the time it was given, not this run's"
        );
        assert!(names.had(&state.people()["P1"]).is_empty(), "{kind:?}");
    }
}

/// The user's own nick is read back from the store (decision
/// mimid-1wgh.285), not made again by the rule.
#[test]
fn the_users_own_nick_is_read_back() {
    for kind in KINDS {
        let dir = tempfile::tempdir().unwrap();
        let mut state = state_with(vec![person("P0", ME)], vec![]);
        let mut kept = kind.open(dir.path());
        kept.give_nick(state.person_mut("P0").unwrap(), "alice-a", 7)
            .unwrap();
        let names = loaded(kept, &mut state);
        assert_eq!(names.own().nick, "alice-a", "{kind:?}");
        drop(names);

        let mut state = kind.restart(dir.path(), &state);
        let names = loaded(kind.open(dir.path()), &mut state);
        assert_eq!(names.own().nick, "alice-a", "{kind:?}");
        assert_eq!(names.user_of("ALICE-A"), Some(ME), "{kind:?}");
    }
}

/// Two people whose kept nicks are one under the casemapping: the first
/// in key order keeps it, the other is given another and the one they
/// had goes to their history, and both stand after a restart.
#[test]
fn a_kept_nick_two_people_claim_goes_to_the_first() {
    for kind in KINDS {
        let dir = tempfile::tempdir().unwrap();
        let mut state = state_with(vec![person("P1", CAROL), person("P2", DAVE)], vec![]);
        let mut kept = kind.open(dir.path());
        kept.give_nick(state.person_mut("P1").unwrap(), "same", 1)
            .unwrap();
        kept.give_nick(state.person_mut("P2").unwrap(), "SAME", 2)
            .unwrap();
        let mut names = loaded(kept, &mut state);
        assert_eq!(names.nick(CAROL), "same", "{kind:?}");
        let dave = names.nick(DAVE);
        assert!(is_nick(&dave) && dave != "SAME", "{kind:?}: {dave}");
        let had = names.had(&state.people()["P2"]);
        assert_eq!(had.len(), 1, "{kind:?}: {had:?}");
        assert_eq!((had[0].nick.as_str(), had[0].from), ("SAME", Some(2)));
        drop(names);

        let mut state = kind.restart(dir.path(), &state);
        let mut names = loaded(kind.open(dir.path()), &mut state);
        assert_eq!(names.nick(CAROL), "same", "{kind:?}");
        assert_eq!(names.nick(DAVE), dave, "{kind:?}");
        let had = names.had(&state.people()["P2"]);
        assert_eq!(had.len(), 1, "{kind:?}: history kept, nothing added");
        assert_eq!(had[0].nick, "SAME", "{kind:?}");
    }
}

/// A channel name, and its collision suffix, stand after a restart even
/// when the room's name has changed since; a room left gives its name
/// up in the store too.
#[test]
fn channel_names_survive_a_restart() {
    for kind in KINDS {
        let dir = tempfile::tempdir().unwrap();
        let mut state = state_with(
            vec![],
            vec![
                room("R1", "mimi://a.example/r/one", "lobby"),
                room("R2", "mimi://a.example/r/two", "Lobby"),
                room("R3", "mimi://a.example/r/three", "gone"),
            ],
        );
        let names = loaded(kind.open(dir.path()), &mut state);
        assert_eq!(names.channel("R1"), Some("#lobby"), "{kind:?}");
        let second = names.channel("R2").unwrap().to_owned();
        assert!(second.starts_with("#Lobby-"), "{kind:?}: {second}");
        assert_eq!(names.channel("R3"), Some("#gone"), "{kind:?}");
        drop(names);

        let mut state = kind.restart(dir.path(), &state);
        state.room_mut("R1").unwrap().name = Some("renamed".into());
        state.room_mut("R3").unwrap().status = RoomStatus::Left;
        let names = loaded(kind.open(dir.path()), &mut state);
        assert_eq!(names.channel("R1"), Some("#lobby"), "{kind:?}");
        assert_eq!(names.channel("R2"), Some(second.as_str()), "{kind:?}");
        assert_eq!(names.channel("R3"), None, "{kind:?}");
        drop(names);

        let mut state = kind.restart(dir.path(), &state);
        state.room_mut("R3").unwrap().status = RoomStatus::Active;
        let names = loaded(kind.open(dir.path()), &mut state);
        assert_eq!(
            names.channel("R3"),
            Some("#gone"),
            "{kind:?}: given again by the rule, nothing kept"
        );
    }
}

/// A closed query is kept until the next start, and a forgotten room's
/// slot is emptied.
#[test]
fn a_closed_query_survives_a_restart() {
    for kind in KINDS {
        let dir = tempfile::tempdir().unwrap();
        let mut state = state_with(vec![], vec![direct("D1", "mimi://a.example/r/d", CAROL)]);
        let mut names = loaded(kind.open(dir.path()), &mut state);
        assert_eq!(names.channel("D1"), None, "{kind:?}: a query");
        names.set_hidden_at(state.room_mut("D1").unwrap(), 42);
        drop(names);

        let mut state = kind.restart(dir.path(), &state);
        let mut names = loaded(kind.open(dir.path()), &mut state);
        assert_eq!(names.hidden_at(&state.rooms()["D1"]), Some(42), "{kind:?}");
        names.room_forgotten("D1");
        let forgotten = state.take_room("D1").unwrap();
        drop(names);

        // Out of process the record may come back under its key, and
        // finds nothing kept; in process the record took its ext with it.
        let mut state = kind.restart(dir.path(), &state);
        let mut back = forgotten;
        back.ext.clear();
        state.insert_room(back);
        let names = loaded(kind.open(dir.path()), &mut state);
        assert_eq!(names.hidden_at(&state.rooms()["D1"]), None, "{kind:?}");
    }
}

/// A forgotten person's nick and history are dropped from the store.
#[test]
fn a_forgotten_persons_names_are_dropped() {
    for kind in KINDS {
        let dir = tempfile::tempdir().unwrap();
        let mut state = state_with(vec![person("P1", CAROL)], vec![]);
        let mut kept = kind.open(dir.path());
        kept.give_nick(state.person_mut("P1").unwrap(), "carol-old", 1)
            .unwrap();
        let mut names = loaded(kept, &mut state);
        names.person_forgotten("P1");
        let mut gone = state.take_person("P1").unwrap();
        drop(names);

        let mut state = kind.restart(dir.path(), &state);
        gone.ext.clear();
        state.insert_person(gone);
        let kept = kind.open(dir.path());
        assert_eq!(kept.nick(&state.people()["P1"]), None, "{kind:?}");
        assert!(kept.had(&state.people()["P1"]).is_empty(), "{kind:?}");
    }
}

/// The system Chat marks: per login, only ever rising, read back after
/// a restart; a login never seen is at 0.
#[test]
fn system_shown_marks_survive_a_restart() {
    for kind in KINDS {
        let dir = tempfile::tempdir().unwrap();
        let mut state = State::new(ME);
        let mut names = loaded(kind.open(dir.path()), &mut state);
        names.note_system_shown(&mut state, "credential:1", 5);
        names.note_system_shown(&mut state, "credential:1", 3);
        names.note_system_shown(&mut state, "credential:7", 9);
        assert_eq!(names.system_shown(&state, "credential:1"), 5, "{kind:?}");
        drop(names);

        let mut state = kind.restart(dir.path(), &state);
        let names = loaded(kind.open(dir.path()), &mut state);
        assert_eq!(names.system_shown(&state, "credential:1"), 5, "{kind:?}");
        assert_eq!(names.system_shown(&state, "credential:7"), 9, "{kind:?}");
        assert_eq!(names.system_shown(&state, "credential:2"), 0, "{kind:?}");
    }
}

/// The push subscriptions and the VAPID key are kept where the store
/// keeps them, and read back after a restart; the key is made once.
#[test]
fn push_subscriptions_survive_a_restart() {
    for kind in KINDS {
        let dir = tempfile::tempdir().unwrap();
        let mut state = State::new(ME);
        let names = loaded(kind.open(dir.path()), &mut state);
        let push = names.push_subscriptions().expect("push tables");
        let keys = BTreeMap::from([("auth".to_owned(), "a".to_owned())]);
        now(push.register(&Subscription::new(
            "irc",
            "https://push.example/1",
            keys,
            Value::Null,
            CredentialId(1),
        )))
        .unwrap();
        let key = now(push.key("irc-vapid", || Ok(vec![1, 2, 3]))).unwrap();
        drop((names, push));

        let mut state = kind.restart(dir.path(), &state);
        let names = loaded(kind.open(dir.path()), &mut state);
        let push = names.push_subscriptions().unwrap();
        let listed = push.list("irc").unwrap();
        assert_eq!(listed.len(), 1, "{kind:?}");
        assert_eq!(listed[0].endpoint, "https://push.example/1");
        let again = now(push.key("irc-vapid", || Err("made again".to_owned()))).unwrap();
        assert_eq!(again, key, "{kind:?}");
    }
}

/// Two instances over the same records name independently (decision
/// mimid-1wgh.266, D6): what one keeps, the other neither reads nor
/// overwrites, nicks, channels, marks and push subscriptions alike.
#[test]
fn two_instances_name_independently() {
    for kind in KINDS {
        let dir = tempfile::tempdir().unwrap();
        let mut state = state_with(
            vec![person("P1", CAROL)],
            vec![room("R1", "mimi://a.example/r/one", "lobby")],
        );
        let mut kept = kind.open(dir.path());
        kept.give_nick(state.person_mut("P1").unwrap(), "carol-one", 1)
            .unwrap();
        let mut first = loaded(kept, &mut state);
        first.note_system_shown(&mut state, "credential:1", 5);
        now(first
            .push_subscriptions()
            .unwrap()
            .register(&Subscription::new(
                "irc",
                "https://push.example/first",
                BTreeMap::new(),
                Value::Null,
                CredentialId(1),
            )))
        .unwrap();

        // The neighbour gets the records as the agent sends them to a
        // front end out of process, which is what it is.
        let mut theirs = without_ext(&state);
        theirs.room_mut("R1").unwrap().name = Some("hall".into());
        let mut second = loaded(kind.neighbour(dir.path()), &mut theirs);
        let carol = second.nick(CAROL);
        assert_ne!(carol, "carol-one", "{kind:?}: not the first's nick");
        assert!(carol.starts_with("carol-b-"), "{kind:?}: {carol}");
        assert_eq!(second.channel("R1"), Some("#hall"), "{kind:?}");
        assert_eq!(second.system_shown(&theirs, "credential:1"), 0, "{kind:?}");
        assert!(
            second
                .push_subscriptions()
                .unwrap()
                .list("irc")
                .unwrap()
                .is_empty(),
            "{kind:?}"
        );
        second.note_system_shown(&mut theirs, "credential:1", 9);
        drop(second);

        // The first, restarted, has what it kept and nothing of the
        // neighbour's.
        drop(first);
        let mut state = kind.restart(dir.path(), &state);
        let mut first = loaded(kind.open(dir.path()), &mut state);
        assert_eq!(first.nick(CAROL), "carol-one", "{kind:?}");
        assert_eq!(first.channel("R1"), Some("#lobby"), "{kind:?}");
        assert_eq!(first.system_shown(&state, "credential:1"), 5, "{kind:?}");
        let listed = first.push_subscriptions().unwrap().list("irc").unwrap();
        assert_eq!(listed.len(), 1, "{kind:?}");
        assert_eq!(listed[0].endpoint, "https://push.example/first");
    }
}
