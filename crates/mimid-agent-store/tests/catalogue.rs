//! The room catalogue's tables (docs/design/room-catalogue.md §4; bead
//! mimid-7n7n.41.3): what is written reads back; every bound at and past
//! its value; eviction never takes a room the user is in; deleting,
//! expiring or forgetting a message or its room leaves its sightings
//! (decision mimid-1wgh.312); the same sightings in any order leave the
//! same rooms; a database of schema version 14 gains the tables.
//!
//! Oracles: the note's §4 and §8 "Store" and the decisions it cites.
//! The tables are the store's own format, with no outside source; what
//! they must do is give back what they were given, within the bounds.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use mimid_agent_store::State;
use mimid_agent_store::catalogue::{
    Added, MAX_CATALOGUE_NAME, MAX_CATALOGUE_ROOMS, MAX_CATALOGUE_TARGET_ROLES, MAX_CATALOGUE_TEXT,
    MAX_SIGHTINGS_PER_ROOM, NewSighting, Refused,
};
use mimid_agent_store::content::BodyType;
use mimid_agent_store::db::{Database, SCHEMA_VERSION};
use mimid_agent_store::record::{
    CatalogueDetails, DetailsRecord, DetailsSource, LookupRefusal, Message, Octets, Room,
    RoomFacts, RoomStatus, Sender, SightingKind,
};

const BOB: &str = "mimi://a.example/u/bob";
const ALICE: &str = "mimi://a.example/u/alice";

fn room_uri(n: usize) -> String {
    format!("mimi://hub.example/r/room{n}")
}

fn linked(uri: &str, at: u64, message: &str) -> NewSighting {
    NewSighting {
        uri: uri.to_owned(),
        kind: SightingKind::Message,
        at,
        by: Some(ALICE.to_owned()),
        message: Some(message.to_owned()),
        name: None,
    }
}

fn add(state: &mut State, new: NewSighting) -> Result<Added, Refused> {
    state.add_sighting(new)
}

fn facts(name: &str) -> RoomFacts {
    RoomFacts {
        room_name: Some(name.to_owned()),
        users: 3,
        leaves: 4,
        discoverable: true,
        open_join: true,
        open_join_targets: vec![2],
        room_policy: true,
        ..RoomFacts::default()
    }
}

fn details(uri: &str, epoch: u64, record: DetailsRecord) -> CatalogueDetails {
    CatalogueDetails {
        uri: uri.to_owned(),
        epoch,
        fetched_at: 1_700_000_100,
        source: DetailsSource::Fetched,
        record,
    }
}

fn room(key: &str, uri: &str, status: RoomStatus) -> Room {
    Room {
        key: key.to_owned(),
        uri: uri.to_owned(),
        name: None,
        subject: None,
        subject_set: None,
        status,
        participants: Vec::new(),
        role_names: BTreeMap::new(),
        role_capabilities: BTreeMap::new(),
        message_expiry_seconds: None,
        direct: false,
        parent: None,
        call: false,
        discoverable: false,
        open_join: false,
        access_set: None,
        ext: BTreeMap::new(),
    }
}

fn message(key: &str, room: &str, body: &str) -> Message {
    Message {
        key: key.to_owned(),
        room: room.to_owned(),
        seq: 1,
        sender: Sender::User(ALICE.to_owned()),
        mimi_id: Some(Octets([7; 32])),
        aliases: Vec::new(),
        accepted_at: 1_700_000_000_000,
        received_at: 1_700_000_000_000,
        sender_msg_id: ulid::Ulid::from_parts(1_700_000_000_000, 7).to_string(),
        body: body.to_owned(),
        body_type: BodyType::Plain,
        in_reply_to: None,
        in_reply_to_id: None,
        topic_id: None,
        attachments: Vec::new(),
        extensions: Vec::new(),
        reactions: Vec::new(),
        calls: Vec::new(),
        edit_history: Vec::new(),
        edited_at: None,
        deleted: None,
        kept_frank: None,
        sender_client: None,
        sender_trust: None,
        notice: None,
        expiry: Default::default(),
        read_at: None,
        delivery: Default::default(),
        ext: BTreeMap::new(),
    }
}

/// The catalogue as (room, first, last, sightings without ids, details).
type Shape = Vec<(String, u64, u64, Vec<String>, Option<CatalogueDetails>)>;

fn shape(state: &State) -> Shape {
    state
        .catalogue_entries()
        .into_iter()
        .map(|e| {
            let sightings = e
                .sightings
                .iter()
                .map(|s| {
                    format!(
                        "{:?} {} {:?} {:?} {:?}",
                        s.kind, s.at, s.by, s.message, s.name
                    )
                })
                .collect();
            (
                e.room.uri,
                e.room.first_met,
                e.room.last_met,
                sightings,
                e.details,
            )
        })
        .collect()
}

/// A catalogue with a room of every kind of row: three sightings, a
/// details row, a front end's extension, a second room with a refusal.
fn populated() -> State {
    let mut state = State::new(BOB);
    let one = room_uri(1);
    add(&mut state, linked(&one, 100, "M1")).unwrap();
    add(
        &mut state,
        NewSighting {
            uri: "MIMI://HUB.EXAMPLE/r/room1".to_owned(),
            kind: SightingKind::Declined,
            at: 200,
            by: Some(ALICE.to_owned()),
            message: None,
            name: Some("Room \u{202E}one".to_owned()),
        },
    )
    .unwrap();
    add(
        &mut state,
        NewSighting {
            uri: one.clone(),
            kind: SightingKind::Member,
            at: 300,
            by: None,
            message: None,
            name: Some("Room one".to_owned()),
        },
    )
    .unwrap();
    state
        .catalogue
        .write_details(details(&one, 9, DetailsRecord::Room(facts("Room one"))))
        .unwrap();
    assert!(
        state
            .catalogue
            .set_ext(&one, "irc", serde_json::json!({"channel": "#room1"}))
    );
    let two = room_uri(2);
    add(&mut state, linked(&two, 50, "M2")).unwrap();
    state
        .catalogue
        .write_details(details(
            &two,
            0,
            DetailsRecord::Refused {
                refusal: LookupRefusal::NotAuthorized,
            },
        ))
        .unwrap();
    state
}

#[test]
fn the_catalogue_reads_back_as_written() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let state = populated();
    let mut db = Database::open(&path).unwrap();
    db.save(&state).unwrap();
    drop(db);
    let mut db = Database::open(&path).unwrap();
    let loaded = db.load(BOB).unwrap().unwrap();
    assert_eq!(loaded.catalogue, state.catalogue);
    assert_eq!(shape(&loaded).len(), 2);
    // A save of what was loaded writes nothing.
    assert_eq!(db.save(&loaded).unwrap(), 0);

    // Each table holds what §4.1 says, in its columns.
    let sql = rusqlite::Connection::open(&path).unwrap();
    let kinds: Vec<(String, i64, Option<String>, Option<String>)> = sql
        .prepare("SELECT uri, kind, by, message FROM catalogue_sightings ORDER BY at")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(
        kinds,
        vec![
            (
                room_uri(2),
                2,
                Some(ALICE.to_owned()),
                Some("M2".to_owned())
            ),
            (
                room_uri(1),
                2,
                Some(ALICE.to_owned()),
                Some("M1".to_owned())
            ),
            (room_uri(1), 3, Some(ALICE.to_owned()), None),
            (room_uri(1), 1, None, None),
        ]
    );
    let rooms: Vec<(String, i64, i64)> = sql
        .prepare("SELECT uri, first_met, last_met FROM catalogue_rooms ORDER BY uri")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(rooms, vec![(room_uri(1), 100, 300), (room_uri(2), 50, 50)]);
    let details: Vec<(String, i64, i64)> = sql
        .prepare("SELECT uri, epoch, source FROM catalogue_details ORDER BY uri")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(details, vec![(room_uri(1), 9, 2), (room_uri(2), 0, 2)]);
}

#[test]
fn a_forgotten_or_evicted_room_leaves_no_row() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let mut state = populated();
    let mut db = Database::open(&path).unwrap();
    db.save(&state).unwrap();
    assert_eq!(state.catalogue.forget(&room_uri(1)), Some(room_uri(1)));
    assert_eq!(state.catalogue.forget(&room_uri(1)), None);
    db.save(&state).unwrap();
    let sql = rusqlite::Connection::open(&path).unwrap();
    for table in [
        "catalogue_rooms",
        "catalogue_sightings",
        "catalogue_details",
    ] {
        let n: i64 = sql
            .query_row(
                &format!("SELECT count(*) FROM {table} WHERE uri = ?1"),
                [room_uri(1)],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 0, "{table}");
    }
    let mut db = Database::open(&path).unwrap();
    assert_eq!(db.load(BOB).unwrap().unwrap().catalogue, state.catalogue);
}

#[test]
fn a_sighting_must_name_a_room() {
    let mut state = State::new(BOB);
    for uri in [
        "mimi://a.example/u/alice",
        "mimi://a.example/r/x?code=1",
        "mimi://a.example/r/x#f",
        "mimi://a.example/r/",
        "https://a.example/r/x",
        "mimi://a.example/r/x y",
        "mimi://a.example/r/x\u{200B}",
        "",
    ] {
        assert_eq!(
            add(&mut state, linked(uri, 1, "M")),
            Err(Refused::NotARoomUri),
            "{uri:?}"
        );
    }
    assert!(state.catalogue.is_empty());
    // A repeated sighting is not added again.
    assert!(matches!(
        add(&mut state, linked(&room_uri(1), 1, "M")),
        Ok(Added::NewRoom { .. })
    ));
    assert_eq!(
        add(&mut state, linked(&room_uri(1), 1, "M")),
        Ok(Added::Unchanged)
    );
    assert_eq!(state.catalogue_entries()[0].sightings.len(), 1);
}

#[test]
fn max_sightings_per_room_keeps_the_first() {
    let mut state = State::new(BOB);
    let uri = room_uri(1);
    for n in 0..MAX_SIGHTINGS_PER_ROOM as u64 {
        add(&mut state, linked(&uri, 1000 + n, &format!("M{n}"))).unwrap();
    }
    let at = &state.catalogue_entries()[0];
    assert_eq!(at.sightings.len(), MAX_SIGHTINGS_PER_ROOM);
    assert_eq!((at.room.first_met, at.room.last_met), (1000, 1015));

    // Past it: the first stays, the earliest of the others goes.
    assert_eq!(
        add(&mut state, linked(&uri, 2000, "late")),
        Ok(Added::Sighting { uri: uri.clone() })
    );
    let past = &state.catalogue_entries()[0];
    assert_eq!(past.sightings.len(), MAX_SIGHTINGS_PER_ROOM);
    assert_eq!(past.sightings[0].message.as_deref(), Some("M0"));
    assert_eq!(past.sightings[1].message.as_deref(), Some("M2"));
    assert_eq!(past.sightings[15].message.as_deref(), Some("late"));
    assert_eq!((past.room.first_met, past.room.last_met), (1000, 2000));

    // One earlier than every other but the first is no change.
    assert_eq!(
        add(&mut state, linked(&uri, 1001, "early")),
        Ok(Added::Unchanged)
    );
    // One earlier than the first becomes the first.
    add(&mut state, linked(&uri, 10, "earliest")).unwrap();
    let e = &state.catalogue_entries()[0];
    assert_eq!(e.sightings.len(), MAX_SIGHTINGS_PER_ROOM);
    assert_eq!(e.sightings[0].message.as_deref(), Some("earliest"));
    assert_eq!(e.room.first_met, 10);
}

#[test]
fn max_catalogue_rooms_evicts_the_oldest_room_the_user_is_not_in() {
    let mut state = State::new(BOB);
    // Room 0, the oldest, is one the user is in; room 1, the next, one
    // they are leaving; room 2 one they left.
    state.insert_room(room("K0", &room_uri(0), RoomStatus::Active));
    state.insert_room(room(
        "K1",
        "MIMI://Hub.Example/r/room1",
        RoomStatus::Leaving,
    ));
    state.insert_room(room("K2", &room_uri(2), RoomStatus::Left));
    for n in 0..MAX_CATALOGUE_ROOMS {
        let added = add(&mut state, linked(&room_uri(n), n as u64, "M")).unwrap();
        assert_eq!(
            added,
            Added::NewRoom {
                uri: room_uri(n),
                evicted: None
            }
        );
    }
    assert_eq!(state.catalogue.len(), MAX_CATALOGUE_ROOMS);
    // Past it: room 2 goes, not the older rooms 0 and 1.
    let added = add(&mut state, linked(&room_uri(5000), 9999, "M")).unwrap();
    assert_eq!(
        added,
        Added::NewRoom {
            uri: room_uri(5000),
            evicted: Some(room_uri(2))
        }
    );
    assert_eq!(state.catalogue.len(), MAX_CATALOGUE_ROOMS);
    let joined: Vec<bool> = [0, 1, 2, 3]
        .iter()
        .map(|n| state.catalogue_entry(&room_uri(*n)).map(|e| e.joined))
        .map(|j| j.unwrap_or(false))
        .collect();
    assert_eq!(joined, vec![true, true, false, false]);
    assert!(state.catalogue_entry(&room_uri(2)).is_none());
    assert!(state.catalogue_entry(&room_uri(3)).is_some());
    // A new sighting of an old room makes it the newest.
    add(&mut state, linked(&room_uri(3), 10_000, "again")).unwrap();
    let added = add(&mut state, linked(&room_uri(5001), 10_001, "M")).unwrap();
    assert_eq!(
        added,
        Added::NewRoom {
            uri: room_uri(5001),
            evicted: Some(room_uri(4))
        }
    );
}

#[test]
fn a_full_catalogue_of_joined_rooms_refuses_a_new_room() {
    let mut state = State::new(BOB);
    for n in 0..MAX_CATALOGUE_ROOMS {
        state.insert_room(room(&format!("K{n}"), &room_uri(n), RoomStatus::Active));
        add(&mut state, linked(&room_uri(n), n as u64, "M")).unwrap();
    }
    let before = state.catalogue.clone();
    assert_eq!(
        add(&mut state, linked(&room_uri(9999), 99_999, "M")),
        Err(Refused::Full)
    );
    assert_eq!(state.catalogue, before);
    // A room held still takes sightings.
    assert!(add(&mut state, linked(&room_uri(0), 99_999, "M")).is_ok());
}

#[test]
fn details_keep_the_latest_epoch_only() {
    let mut state = State::new(BOB);
    let uri = room_uri(1);
    assert_eq!(
        state
            .catalogue
            .write_details(details(&uri, 1, DetailsRecord::Room(facts("x")))),
        Err(Refused::NoSuchRoom)
    );
    add(&mut state, linked(&uri, 1, "M")).unwrap();
    let write = |state: &mut State, d| state.catalogue.write_details(d);
    assert_eq!(
        write(
            &mut state,
            details(&uri, 5, DetailsRecord::Room(facts("five")))
        ),
        Ok(true)
    );
    // The same epoch is immutable; an earlier one is older.
    assert_eq!(
        write(
            &mut state,
            details(&uri, 5, DetailsRecord::Room(facts("other")))
        ),
        Ok(false)
    );
    assert_eq!(
        write(
            &mut state,
            details(&uri, 4, DetailsRecord::Room(facts("four")))
        ),
        Ok(false)
    );
    assert_eq!(
        write(
            &mut state,
            details(&uri, 6, DetailsRecord::Room(facts("six")))
        ),
        Ok(true)
    );
    let held = state.catalogue_entry(&uri).unwrap().details.unwrap();
    assert_eq!(
        (held.epoch, held.record),
        (6, DetailsRecord::Room(facts("six")))
    );
    // A refusal is epoch 0, replaces, and is replaced.
    let refused = DetailsRecord::Refused {
        refusal: LookupRefusal::NoSuchRoom,
    };
    assert_eq!(
        write(&mut state, details(&uri, 3, refused.clone())),
        Err(Refused::RefusalEpoch)
    );
    assert_eq!(
        write(&mut state, details(&uri, 0, refused.clone())),
        Ok(true)
    );
    assert_eq!(
        write(&mut state, details(&uri, 0, refused.clone())),
        Ok(false)
    );
    assert_eq!(
        write(
            &mut state,
            details(&uri, 2, DetailsRecord::Room(facts("two")))
        ),
        Ok(true)
    );
}

#[test]
fn texts_are_cut_at_their_bounds() {
    let mut state = State::new(BOB);
    let uri = room_uri(1);
    // An 'é' straddling each bound: the cut is on a character boundary.
    let name_at = "n".repeat(MAX_CATALOGUE_NAME);
    let name_past = format!("{}é", "n".repeat(MAX_CATALOGUE_NAME - 1));
    let mut new = linked(&uri, 1, "M");
    new.name = Some(name_at.clone());
    add(&mut state, new).unwrap();
    let mut new = linked(&uri, 2, "M");
    new.name = Some(name_past);
    add(&mut state, new).unwrap();
    let names: Vec<String> = state
        .catalogue_entry(&uri)
        .unwrap()
        .sightings
        .into_iter()
        .map(|s| s.name.unwrap())
        .collect();
    assert_eq!(names, vec![name_at, "n".repeat(MAX_CATALOGUE_NAME - 1)]);

    let mut f = facts("x");
    f.room_name = Some(format!("{}é", "n".repeat(MAX_CATALOGUE_NAME - 1)));
    f.room_subject = Some("s".repeat(MAX_CATALOGUE_TEXT));
    f.description = Some(format!("{}é", "d".repeat(MAX_CATALOGUE_TEXT - 1)));
    f.open_join_targets = (0..=MAX_CATALOGUE_TARGET_ROLES as u32).collect();
    state
        .catalogue
        .write_details(details(&uri, 1, DetailsRecord::Room(f)))
        .unwrap();
    let DetailsRecord::Room(kept) = state.catalogue_entry(&uri).unwrap().details.unwrap().record
    else {
        panic!("not room facts");
    };
    assert_eq!(kept.room_name, Some("n".repeat(MAX_CATALOGUE_NAME - 1)));
    assert_eq!(kept.room_subject, Some("s".repeat(MAX_CATALOGUE_TEXT)));
    assert_eq!(kept.description, Some("d".repeat(MAX_CATALOGUE_TEXT - 1)));
    assert_eq!(
        kept.open_join_targets,
        (0..MAX_CATALOGUE_TARGET_ROLES as u32).collect::<Vec<_>>()
    );
}

/// Decision mimid-1wgh.312: the catalogue is strictly append-only. A
/// message deleted here, expired, retracted, or its whole room
/// forgotten, leaves the sightings it made exactly as they were, through
/// a save and a load.
#[test]
fn deleting_the_message_leaves_its_sightings() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let mut state = State::new(BOB);
    state.insert_room(room("R", "mimi://a.example/r/here", RoomStatus::Active));
    let texts = ["deleted", "expired", "retracted", "forgotten"];
    for (n, text) in texts.iter().enumerate() {
        let key = format!("M{n}");
        let linked_room = room_uri(n);
        state.insert_message(message(&key, "R", &format!("{text}: {linked_room}")));
        add(&mut state, linked(&linked_room, n as u64, &key)).unwrap();
    }
    let mut db = Database::open(&path).unwrap();
    db.save(&state).unwrap();
    let before = shape(&state);

    assert!(state.delete_message("M0").is_some());
    assert!(state.expire_message("M1").is_some());
    assert!(state.retract_message("M2", 5));
    assert!(state.remove_room("R").is_some());
    assert!(state.messages.is_empty());
    assert_eq!(shape(&state), before);
    db.save(&state).unwrap();
    let mut db = Database::open(&path).unwrap();
    let loaded = db.load(BOB).unwrap().unwrap();
    assert_eq!(shape(&loaded), before);
    assert_eq!(
        loaded.catalogue_entry(&room_uri(0)).unwrap().sightings[0]
            .message
            .as_deref(),
        Some("M0")
    );
}

/// §8 "Property: any order of the same sightings gives the same rooms
/// table", and the same sightings kept.
#[test]
fn any_order_of_the_same_sightings_gives_the_same_catalogue() {
    let mut sightings = Vec::new();
    // Three rooms; one past MAX_SIGHTINGS_PER_ROOM, with equal times.
    for n in 0..60u64 {
        sightings.push(linked(
            &room_uri((n % 3) as usize),
            (n * 7919) % 23,
            &format!("M{n}"),
        ));
    }
    let reference = {
        let mut state = State::new(BOB);
        for s in &sightings {
            add(&mut state, s.clone()).unwrap();
        }
        shape(&state)
    };
    // A fixed linear congruential shuffle: deterministic, offline.
    let mut seed: u64 = 0x2545_F491_4F6C_DD1D;
    for _ in 0..200 {
        let mut order = sightings.clone();
        for i in (1..order.len()).rev() {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let j = usize::try_from(seed >> 33).unwrap() % (i + 1);
            order.swap(i, j);
        }
        let mut state = State::new(BOB);
        for s in order {
            add(&mut state, s).unwrap();
        }
        assert_eq!(shape(&state), reference);
    }
    // Each room was met 20 times: the bound was passed in every order.
    assert_eq!(reference.len(), 3);
    for room in &reference {
        assert_eq!(room.3.len(), MAX_SIGHTINGS_PER_ROOM);
    }
}

/// A database of schema version 14 gains the three tables, empty, and
/// keeps every record it held.
#[test]
fn a_version_14_database_gains_the_catalogue_tables() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let mut state = State::new(BOB);
    state.insert_room(room("R", "mimi://a.example/r/here", RoomStatus::Active));
    {
        let mut db = Database::open(&path).unwrap();
        db.save(&state).unwrap();
    }
    // Back to version 14: the version row, and no catalogue tables.
    {
        let sql = rusqlite::Connection::open(&path).unwrap();
        sql.execute_batch(
            "DROP TABLE catalogue_rooms; DROP TABLE catalogue_sightings;
             DROP TABLE catalogue_details;
             UPDATE schema_version SET version = 14 WHERE part = 'store';",
        )
        .unwrap();
    }
    let mut db = Database::open(&path).unwrap();
    let loaded = db.load(BOB).unwrap().unwrap();
    assert_eq!(loaded.rooms, state.rooms);
    assert!(loaded.catalogue.is_empty());
    let sql = rusqlite::Connection::open(&path).unwrap();
    let version: i64 = sql
        .query_row(
            "SELECT version FROM schema_version WHERE part = 'store'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(version, SCHEMA_VERSION);
    assert_eq!(SCHEMA_VERSION, 15);
    // And the tables take rows.
    let mut loaded = loaded;
    add(&mut loaded, linked(&room_uri(1), 1, "M")).unwrap();
    db.save(&loaded).unwrap();
    let mut db = Database::open(&path).unwrap();
    assert_eq!(db.load(BOB).unwrap().unwrap().catalogue, loaded.catalogue);
}

/// Rows written by hand that break a rule are refused at load, not
/// repaired: strict decoding of the store's own file.
#[test]
fn rows_that_break_a_rule_are_refused_at_load() {
    let cases: [(&str, &str); 7] = [
        ("unknown kind", "UPDATE catalogue_sightings SET kind = 7"),
        ("kind zero", "UPDATE catalogue_sightings SET kind = 0"),
        (
            "unnormalized uri",
            "UPDATE catalogue_rooms SET uri = 'MIMI://hub.example/r/room1';
             UPDATE catalogue_sightings SET uri = 'MIMI://hub.example/r/room1'",
        ),
        (
            "orphan sighting",
            "UPDATE catalogue_sightings SET uri = 'mimi://hub.example/r/zz'",
        ),
        ("wrong last_met", "UPDATE catalogue_rooms SET last_met = 7"),
        ("bad source", "UPDATE catalogue_details SET source = 3"),
        ("refusal epoch", "UPDATE catalogue_details SET epoch = 4"),
    ];
    for (what, sql_text) in cases {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mimid.sqlite");
        let mut state = State::new(BOB);
        add(&mut state, linked(&room_uri(1), 1, "M")).unwrap();
        state
            .catalogue
            .write_details(details(
                &room_uri(1),
                0,
                DetailsRecord::Refused {
                    refusal: LookupRefusal::TooLarge,
                },
            ))
            .unwrap();
        Database::open(&path).unwrap().save(&state).unwrap();
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch(sql_text)
            .unwrap();
        let mut db = Database::open(&path).unwrap();
        assert!(db.load(BOB).is_err(), "{what}");
    }
    // Past MAX_SIGHTINGS_PER_ROOM by hand.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let mut state = State::new(BOB);
    for n in 0..MAX_SIGHTINGS_PER_ROOM as u64 {
        add(&mut state, linked(&room_uri(1), n, "M")).unwrap();
    }
    Database::open(&path).unwrap().save(&state).unwrap();
    let mut db = Database::open(&path).unwrap();
    assert!(db.load(BOB).is_ok(), "at the bound");
    drop(db);
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute(
            "INSERT INTO catalogue_sightings (id, uri, kind, at, by, message, name)
             VALUES (999, ?1, 2, 15, NULL, 'X', NULL)",
            [room_uri(1)],
        )
        .unwrap();
    let mut db = Database::open(&path).unwrap();
    assert!(db.load(BOB).is_err(), "past the bound");
}

/// The front-end protocol's record of a catalogue room (decision
/// mimid-1wgh.345 item 2): `Catalogue::record` leaves the front ends'
/// extensions out, its JSON form reads back with the store's own types,
/// and `Catalogue::put` of each room into an empty catalogue gives the
/// same catalogue. A record that breaks a rule is refused as a load
/// refuses its rows, and nothing changes; an extension held stays.
#[test]
fn a_catalogue_record_puts_back_what_it_was() {
    use mimid_agent_store::catalogue::CatalogueRecord;
    let state = populated();
    let mut mirror = State::new(BOB);
    for uri in state.catalogue.uris() {
        let record = state.catalogue.record(uri).unwrap();
        assert!(record.room.ext.is_empty(), "no front end's ext goes out");
        let json = serde_json::to_value(&record).unwrap();
        assert!(json["room"].get("ext").is_none());
        let back: CatalogueRecord = serde_json::from_value(json).unwrap();
        assert_eq!(back, record);
        mirror.catalogue.put(back).unwrap();
    }
    assert_eq!(shape(&mirror), shape(&state));

    // Held extensions stay over a put; a put again changes nothing else.
    let one = room_uri(1);
    assert!(
        mirror
            .catalogue
            .set_ext(&one, "irc", serde_json::json!({"channel": "#x"}))
    );
    mirror
        .catalogue
        .put(state.catalogue.record(&one).unwrap())
        .unwrap();
    assert_eq!(
        mirror.catalogue_entry(&one).unwrap().room.ext["irc"],
        serde_json::json!({"channel": "#x"})
    );
    assert_eq!(shape(&mirror), shape(&state));

    // Rows that break a rule: a URI not in normal form, a first_met that
    // is not the first sighting's, a sighting of another room.
    let good = state.catalogue.record(&one).unwrap();
    let mut spelled = good.clone();
    spelled.room.uri = "MIMI://HUB.EXAMPLE/r/room1".to_owned();
    let mut early = good.clone();
    early.room.first_met = 1;
    let mut other = good.clone();
    other.sightings[0].uri = room_uri(9);
    for bad in [spelled, early, other] {
        let before = shape(&mirror);
        assert!(mirror.catalogue.put(bad).is_err());
        assert_eq!(shape(&mirror), before);
    }
    // An unknown member is not this build's record.
    let mut json = serde_json::to_value(&good).unwrap();
    json["later"] = serde_json::json!(1);
    assert!(serde_json::from_value::<CatalogueRecord>(json).is_err());
}

/// A mirror never holds more rooms than the agent's catalogue may.
#[test]
fn a_put_past_max_catalogue_rooms_is_refused() {
    let mut state = State::new(BOB);
    for n in 0..MAX_CATALOGUE_ROOMS {
        add(&mut state, linked(&room_uri(n), 1, "M")).unwrap();
    }
    let mut extra = State::new(BOB);
    add(&mut extra, linked(&room_uri(MAX_CATALOGUE_ROOMS), 1, "M")).unwrap();
    let record = extra
        .catalogue
        .record(&room_uri(MAX_CATALOGUE_ROOMS))
        .unwrap();
    assert!(state.catalogue.put(record).is_err());
    assert_eq!(state.catalogue.len(), MAX_CATALOGUE_ROOMS);
    // A room it holds may still be put again.
    let held = state.catalogue.record(&room_uri(0)).unwrap();
    state.catalogue.put(held).unwrap();
}
