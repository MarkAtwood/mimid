use std::path::PathBuf;

use mimid_admin::{Command, Method, ViewKind};

fn args(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_owned()).collect()
}

fn parsed(words: &[&str]) -> Command {
    Command::parse(&args(words)).unwrap()
}

type Case<'a> = (Vec<&'a str>, Command, Method, String, Option<String>);

/// Every command: its parsed form, method, path (with the CLI's
/// percent-encoding) and exact JSON body, if any.
#[test]
fn every_command_parses_and_builds_its_request() {
    let user = "mimi://a.example/u/alice";
    let encoded_user = "mimi%3A%2F%2Fa.example%2Fu%2Falice";
    let room = "mimi://a.example/r/one";
    let encoded_room = "mimi%3A%2F%2Fa.example%2Fr%2Fone";
    let cases: Vec<Case> = vec![
        (
            vec!["hub-sender"],
            Command::HubSender,
            Method::Get,
            "/local/v1/hub-sender".to_owned(),
            None,
        ),
        (
            vec!["rooms"],
            Command::Rooms,
            Method::Get,
            "/local/v1/rooms".to_owned(),
            None,
        ),
        (
            vec!["room", room],
            Command::Room(room.to_owned()),
            Method::Get,
            format!("/local/v1/rooms/{encoded_room}"),
            None,
        ),
        (
            vec!["remove", room, user],
            Command::Remove {
                room: room.to_owned(),
                user: user.to_owned(),
                ban: false,
            },
            Method::Post,
            format!("/local/v1/rooms/{encoded_room}/remove"),
            Some(format!(r#"{{"ban":false,"user":"{user}"}}"#)),
        ),
        (
            vec!["ban", room, user],
            Command::Remove {
                room: room.to_owned(),
                user: user.to_owned(),
                ban: true,
            },
            Method::Post,
            format!("/local/v1/rooms/{encoded_room}/remove"),
            Some(format!(r#"{{"ban":true,"user":"{user}"}}"#)),
        ),
        (
            vec!["close-room", room],
            Command::CloseRoom(room.to_owned()),
            Method::Post,
            format!("/local/v1/rooms/{encoded_room}/close"),
            None,
        ),
        (
            vec!["drop-proposals", room],
            Command::DropProposals(room.to_owned()),
            Method::Post,
            format!("/local/v1/rooms/{encoded_room}/drop-proposals"),
            None,
        ),
        (
            vec!["users"],
            Command::Users,
            Method::Get,
            "/local/v1/users".to_owned(),
            None,
        ),
        (
            vec!["add-user", user],
            Command::AddUser(user.to_owned()),
            Method::Post,
            "/local/v1/users".to_owned(),
            Some(format!(r#"{{"user":"{user}"}}"#)),
        ),
        (
            vec!["token", user],
            Command::Token {
                user: user.to_owned(),
                name: None,
            },
            Method::Post,
            format!("/local/v1/users/{encoded_user}/tokens"),
            None,
        ),
        (
            vec!["token", user, "Pidgin at home"],
            Command::Token {
                user: user.to_owned(),
                name: Some("Pidgin at home".to_owned()),
            },
            Method::Post,
            format!("/local/v1/users/{encoded_user}/tokens"),
            Some(r#"{"name":"Pidgin at home"}"#.to_owned()),
        ),
        (
            vec!["tokens", user],
            Command::Tokens(user.to_owned()),
            Method::Get,
            format!("/local/v1/users/{encoded_user}/tokens"),
            None,
        ),
        (
            vec!["revoke-token", "00ff"],
            Command::RevokeToken("00ff".to_owned()),
            Method::Post,
            "/local/v1/tokens/00ff/revoke".to_owned(),
            None,
        ),
        (
            vec!["consent"],
            Command::Consent,
            Method::Get,
            "/local/v1/consent".to_owned(),
            None,
        ),
        (
            vec!["consent-policy", user],
            Command::ConsentPolicy {
                user: user.to_owned(),
                mode: None,
            },
            Method::Get,
            format!("/local/v1/users/{encoded_user}/consent-policy"),
            None,
        ),
        (
            vec!["consent-policy", user, "explicit"],
            Command::ConsentPolicy {
                user: user.to_owned(),
                mode: Some(mimid_admin::ConsentMode::Explicit),
            },
            Method::Post,
            format!("/local/v1/users/{encoded_user}/consent-policy"),
            Some(r#"{"consentMode":"explicit"}"#.to_owned()),
        ),
        (
            vec!["consent-policy", user, "implicit"],
            Command::ConsentPolicy {
                user: user.to_owned(),
                mode: Some(mimid_admin::ConsentMode::Implicit),
            },
            Method::Post,
            format!("/local/v1/users/{encoded_user}/consent-policy"),
            Some(r#"{"consentMode":"implicit"}"#.to_owned()),
        ),
        (
            vec!["provider-key"],
            Command::ProviderKey,
            Method::Get,
            "/local/v1/provider-key".to_owned(),
            None,
        ),
        (
            vec!["provider-key", "--private"],
            Command::ProviderKeyPrivate,
            Method::Get,
            "/local/v1/provider-key/private".to_owned(),
            None,
        ),
        (
            vec!["dump", "tables"],
            Command::DumpTables,
            Method::Get,
            "/local/v1/dump/tables".to_owned(),
            None,
        ),
        (
            vec!["dump", "room_event"],
            Command::DumpTable {
                table: "room_event".to_owned(),
                to: None,
            },
            Method::Get,
            "/local/v1/dump/tables/room_event".to_owned(),
            None,
        ),
        (
            vec!["dump", "hub_secret", "--to", "/tmp/k"],
            Command::DumpTable {
                table: "hub_secret".to_owned(),
                to: Some(PathBuf::from("/tmp/k")),
            },
            Method::Get,
            "/local/v1/dump/tables/hub_secret?file=true".to_owned(),
            None,
        ),
        (
            vec!["danger", "sql", "delete", "from", "room"],
            Command::DangerSql("delete from room".to_owned()),
            Method::Post,
            "/local/v1/danger/sql".to_owned(),
            Some(r#"{"statement":"delete from room"}"#.to_owned()),
        ),
        (
            vec!["views", "room", room],
            Command::Views(ViewKind::Room(room.to_owned())),
            Method::Get,
            format!("/local/v1/views/rooms/{encoded_room}"),
            None,
        ),
        (
            vec!["views", "retention"],
            Command::Views(ViewKind::Retention),
            Method::Get,
            "/local/v1/views/retention".to_owned(),
            None,
        ),
        (
            vec!["views", "followers"],
            Command::Views(ViewKind::Followers),
            Method::Get,
            "/local/v1/views/followers".to_owned(),
            None,
        ),
        (
            vec!["views", "outbox"],
            Command::Views(ViewKind::Outbox),
            Method::Get,
            "/local/v1/views/outbox".to_owned(),
            None,
        ),
        (
            vec!["views", "peers"],
            Command::Views(ViewKind::Peers),
            Method::Get,
            "/local/v1/views/peers".to_owned(),
            None,
        ),
        (
            vec!["user", user],
            Command::User(user.to_owned()),
            Method::Get,
            format!("/local/v1/users/{encoded_user}"),
            None,
        ),
        (
            vec!["set-name", user],
            Command::SetName {
                user: user.to_owned(),
                name: None,
            },
            Method::Post,
            format!("/local/v1/users/{encoded_user}/profile"),
            Some(r#"{"name":""}"#.to_owned()),
        ),
        (
            vec!["set-name", user, "Alice"],
            Command::SetName {
                user: user.to_owned(),
                name: Some("Alice".to_owned()),
            },
            Method::Post,
            format!("/local/v1/users/{encoded_user}/profile"),
            Some(r#"{"name":"Alice"}"#.to_owned()),
        ),
        (
            vec!["set-attr", user, "color"],
            Command::SetAttr {
                user: user.to_owned(),
                key: "color".to_owned(),
                value: None,
            },
            Method::Post,
            format!("/local/v1/users/{encoded_user}/profile"),
            Some(r#"{"attribute":["color",null]}"#.to_owned()),
        ),
        (
            vec!["set-attr", user, "color", "blue"],
            Command::SetAttr {
                user: user.to_owned(),
                key: "color".to_owned(),
                value: Some("blue".to_owned()),
            },
            Method::Post,
            format!("/local/v1/users/{encoded_user}/profile"),
            Some(r#"{"attribute":["color","blue"]}"#.to_owned()),
        ),
        (
            vec!["delete-user", user],
            Command::DeleteUser(user.to_owned()),
            Method::Delete,
            format!("/local/v1/users/{encoded_user}"),
            None,
        ),
        (
            vec!["peers"],
            Command::Peers,
            Method::Get,
            "/local/v1/peers".to_owned(),
            None,
        ),
        (
            vec!["peers", "forget", "b.example"],
            Command::PeersForget {
                peer: "b.example".to_owned(),
                kind: None,
            },
            Method::Post,
            "/local/v1/peers/forget".to_owned(),
            Some(r#"{"kind":null,"peer":"b.example"}"#.to_owned()),
        ),
        (
            vec!["peers", "forget", "b.example", "franks"],
            Command::PeersForget {
                peer: "b.example".to_owned(),
                kind: Some("franks".to_owned()),
            },
            Method::Post,
            "/local/v1/peers/forget".to_owned(),
            Some(r#"{"kind":"franks","peer":"b.example"}"#.to_owned()),
        ),
    ];

    for (words, command, method, path, body) in cases {
        let actual = parsed(&words);
        assert_eq!(actual, command, "parsing {words:?}");
        let request = actual.request();
        assert_eq!(request.method(), method, "{words:?}");
        assert_eq!(request.path(), path, "{words:?}");
        assert_eq!(request.body_json().unwrap(), body, "{words:?}");
        assert_eq!(request.response_kind(), actual.response_kind(), "{words:?}");
    }
}

#[test]
fn bad_command_lines_are_usage_errors() {
    for bad in [
        &[][..],
        &["room"][..],
        &["rooms", "extra"][..],
        &["remove", "room"][..],
        &["ban"][..],
        &["close-room"][..],
        &["close-room", "room", "extra"][..],
        &["drop-proposals"][..],
        &["drop-proposals", "room", "extra"][..],
        &["add-user"][..],
        &["token"][..],
        &["token", "u", "n", "extra"][..],
        &["tokens"][..],
        &["revoke-token"][..],
        &["revoke-token", "a", "b"][..],
        &["consent", "extra"][..],
        &["consent-policy"][..],
        &["consent-policy", "u", "maybe"][..],
        &["consent-policy", "u", "implicit", "extra"][..],
        &["provider-key", "private"][..],
        &["provider-key", "--public"][..],
        &["provider-key", "--private", "extra"][..],
        &["dump"][..],
        &["dump", "a", "--to"][..],
        &["dump", "a", "--file", "/tmp/k"][..],
        &["dump", "a", "b", "c", "d"][..],
        &["danger", "sql"][..],
        &["danger", "select", "1"][..],
        &["views"][..],
        &["views", "room"][..],
        &["views", "outbox", "b.example"][..],
        &["user"][..],
        &["set-name"][..],
        &["set-attr", "u"][..],
        &["delete-user"][..],
        &["peers", "b.example"][..],
        &["peers", "forget"][..],
        &["peers", "forget", "b.example", "franks", "extra"][..],
        &["unknown"][..],
    ] {
        assert!(
            matches!(
                Command::parse(&args(bad)),
                Err(mimid_admin::AdminError::Usage)
            ),
            "{bad:?}"
        );
    }
}

#[test]
fn a_path_segment_encodes_every_non_unreserved_octet() {
    let request = parsed(&["room", "mimi://a.example/r/o ne/✓"]).request();
    assert_eq!(
        request.path(),
        "/local/v1/rooms/mimi%3A%2F%2Fa.example%2Fr%2Fo%20ne%2F%E2%9C%93"
    );
}
