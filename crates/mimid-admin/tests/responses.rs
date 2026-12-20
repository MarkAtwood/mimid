use mimid_admin::{Answer, ResponseKind};

/// A valid answer for every command, in the shapes
/// `mimid-server/src/local.rs` writes.
fn answers() -> Vec<(&'static str, ResponseKind, &'static str)> {
    vec![
        (
            "HubSender",
            ResponseKind::HubSender,
            r#"{"identity":"mimi://a.example","signatureKey":"a2V5"}"#,
        ),
        (
            "Rooms",
            ResponseKind::Rooms,
            r#"{"rooms":[{"closedAt":null,"epoch":1,"groupId":"Z3JvdXA","members":[{"identity":"mimi://a.example/u/alice","leaf":0}],"participants":[{"role":0,"user":"mimi://a.example/u/alice"}],"roles":[{"index":0,"name":"member"}],"roomId":"mimi://a.example/r/one"}]}"#,
        ),
        (
            "Room",
            ResponseKind::Room,
            r#"{"closedAt":null,"epoch":1,"groupId":"Z3JvdXA","members":[{"identity":{"base64url":"AAEC"},"leaf":0}],"participants":null,"roles":null,"roomId":"mimi://a.example/r/one"}"#,
        ),
        ("Remove", ResponseKind::Remove, r#"{"result":"proposed"}"#),
        (
            "CloseRoom",
            ResponseKind::CloseRoom,
            r#"{"closedAt":12,"roomId":"mimi://a.example/r/one"}"#,
        ),
        (
            "DropProposals",
            ResponseKind::DropProposals,
            r#"{"dropped":0,"epoch":3,"roomId":"mimi://a.example/r/one"}"#,
        ),
        (
            "Users",
            ResponseKind::Users,
            r#"{"users":[{"accountId":"01ARYZ6S41041061050R6G8X7","consentMode":"explicit","createdAt":1,"user":"mimi://a.example/u/alice"}]}"#,
        ),
        (
            "AddUser",
            ResponseKind::AddUser,
            r#"{"accountId":"01ARYZ6S41041061050R6G8X7","user":"mimi://a.example/u/alice"}"#,
        ),
        (
            "Token",
            ResponseKind::Token,
            r#"{"id":"00ff","name":null,"token":"secret-token"}"#,
        ),
        (
            "Tokens",
            ResponseKind::Tokens,
            r#"{"tokens":[{"createdAt":1,"id":"00ff","lastUsedAt":null,"name":"Alice","revokedAt":null}]}"#,
        ),
        (
            "RevokeToken",
            ResponseKind::RevokeToken,
            r#"{"id":"00ff","result":"revoked"}"#,
        ),
        (
            "Consent",
            ResponseKind::Consent,
            r#"{"consent":[{"decision":null,"from":"b.example","receivedAt":10,"requester":"mimi://b.example/u/bob","room":null,"target":"mimi://a.example/u/alice"}]}"#,
        ),
        (
            "ProviderKey",
            ResponseKind::ProviderKey,
            r#"{"dnsName":"s._mimi.a.example","dnsTxt":"v=mimi1; k=...","publicKey":"cHVi","selector":"s"}"#,
        ),
        (
            "PrivateProviderKey",
            ResponseKind::PrivateProviderKey,
            r#"{"privateKeyHex":"0123456789abcdef","publicKey":"cHVi","selector":"s"}"#,
        ),
        (
            "DumpTables",
            ResponseKind::DumpTables,
            r#"{"tables":[{"keyMaterial":true,"rows":2,"table":"hub_secret"}]}"#,
        ),
        (
            "DumpTable",
            ResponseKind::DumpTable,
            r#"{"rows":[{"id":"x","value":null}],"table":"room_event"}"#,
        ),
        (
            "DangerSql",
            ResponseKind::DangerSql,
            r#"{"rooms":1,"rows":2,"warnings":["room: another provider holds it"]}"#,
        ),
        (
            "RoomView",
            ResponseKind::RoomView,
            r#"{"destinations":[{"contiguous":false,"domain":"b.example","runs":[{"firstSeq":1,"lastSeq":2}],"stored":2}],"events":[{"firstAcceptedAt":10,"firstSeq":1,"kind":"message","lastAcceptedAt":20,"lastSeq":2,"stored":2}],"fanoutSeqKept":{"first":1,"last":2},"nextFanoutSeq":3,"room":"mimi://a.example/r/one"}"#,
        ),
        (
            "Retention",
            ResponseKind::Retention,
            r#"{"followerLog":{"events":1,"newestHubTimestamp":20,"oldestHubTimestamp":10},"hubLog":{"events":2,"newestAcceptedAt":20,"oldestAcceptedAt":10}}"#,
        ),
        (
            "Followers",
            ResponseKind::Followers,
            r#"{"followers":[{"events":1,"firstSeen":1,"gapFrom":null,"gapUnfillable":false,"highestFanoutSeq":2,"hub":"b.example","newestHubTimestamp":20,"oldestHubTimestamp":10,"room":"mimi://b.example/r/one","swept":0}]}"#,
        ),
        (
            "Outbox",
            ResponseKind::Outbox,
            r#"{"destinations":[{"atCap":false,"domain":"b.example","lastShedAt":null,"nearFull":false,"oldestAgeMs":100,"oldestEnqueuedAt":1,"own":false,"queuedBytes":200,"queuedRows":1,"shedRows":0}],"limits":{"maxBytes":1000,"maxRows":10,"warnPercent":80},"now":101}"#,
        ),
        (
            "AdmissionPeers",
            ResponseKind::AdmissionPeers,
            r#"{"blocked":["bad.example"],"limits":{"boxedPeerConnections":2,"handshakeWindowMs":10000,"sourceBodies":64,"sourceConnections":256,"sourceHandshakes":128},"now":101,"peers":[{"blocked":true,"connectionCap":null,"connections":0,"domain":"bad.example","inPenalty":false,"penaltyEndsAt":null,"penaltyRemainingMs":0,"refusals":3,"violations":1}],"sources":[{"bodies":0,"connections":1,"refusals":3,"source":"192.0.2.1"}],"windowS":60}"#,
        ),
        (
            "User",
            ResponseKind::User,
            r#"{"attributes":{"color":"blue"},"displayName":"Alice","user":"mimi://a.example/u/alice"}"#,
        ),
        (
            "DeleteUser",
            ResponseKind::DeleteUser,
            r#"{"left":{"hostedRooms":1},"removed":{"blobOctets":10,"blobs":1,"clients":1,"keyPackageClaims":1,"keyPackages":1,"tokens":1},"user":"mimi://a.example/u/alice"}"#,
        ),
        (
            "Peers",
            ResponseKind::Peers,
            r#"{"peers":[{"franking":"learn","observations":[{"class":"wrong","count":1,"firstSeen":1,"kind":"unfranked","lastSeen":1}],"peer":"b.example","pinned":false}]}"#,
        ),
        ("ForgetPeer", ResponseKind::ForgetPeer, r#"{"removed":3}"#),
        (
            "ConsentPolicy",
            ResponseKind::ConsentPolicy,
            r#"{"consentMode":"implicit","user":"mimi://a.example/u/alice"}"#,
        ),
    ]
}

#[test]
fn every_response_decodes_and_rejects_an_added_field() {
    for (name, kind, json) in answers() {
        let answer = Answer::decode(kind, json.as_bytes())
            .unwrap_or_else(|error| panic!("{name} did not decode: {error}"));
        assert_eq!(answer.kind_name(), name);

        let mut value: serde_json::Value = serde_json::from_str(json).unwrap();
        value
            .as_object_mut()
            .unwrap_or_else(|| panic!("{name} is not an object"))
            .insert("unexpected".to_owned(), serde_json::Value::Null);
        let changed = serde_json::to_vec(&value).unwrap();
        assert!(
            Answer::decode(kind, &changed).is_err(),
            "{name} accepted an unknown field"
        );

        let trailing = format!("{json} trailing");
        assert!(
            Answer::decode(kind, trailing.as_bytes()).is_err(),
            "{name} accepted trailing bytes"
        );
    }
}

#[test]
fn response_decoding_rejects_wrong_types_and_duplicate_fields() {
    assert!(
        Answer::decode(
            ResponseKind::HubSender,
            br#"{"identity":"mimi://a.example","signatureKey":7}"#
        )
        .is_err()
    );
    assert!(Answer::decode(
        ResponseKind::HubSender,
        br#"{"identity":"mimi://a.example","identity":"mimi://b.example","signatureKey":"a2V5"}"#
    )
    .is_err());
    assert!(Answer::decode(
        ResponseKind::Room,
        br#"{"closedAt":null,"epoch":1,"groupId":"Z3JvdXA","members":[{"identity":"x","leaf":0,"extra":1}],"participants":null,"roles":null,"roomId":"mimi://a.example/r/one"}"#
    )
    .is_err());
    assert!(Answer::decode(
        ResponseKind::Consent,
        br#"{"consent":[{"decision":"maybe","from":"b.example","receivedAt":10,"requester":"r","room":null,"target":"t"}]}"#
    )
    .is_err());
    assert!(
        Answer::decode(
            ResponseKind::ConsentPolicy,
            br#"{"consentMode":"allow","user":"mimi://a.example/u/alice"}"#
        )
        .is_err()
    );
    assert!(Answer::decode(
        ResponseKind::ConsentPolicy,
        br#"{"consentMode":"implicit","consentMode":"explicit","user":"mimi://a.example/u/alice"}"#
    )
    .is_err());
}

#[test]
fn secret_answers_redact_debug() {
    let token = match Answer::decode(ResponseKind::Token, answers()[8].2.as_bytes()).unwrap() {
        Answer::Token(token) => token,
        other => panic!("wrong answer: {other:?}"),
    };
    let shown = format!("{token:?}");
    assert!(!shown.contains("secret-token"), "{shown}");
    assert!(shown.contains("redacted"), "{shown}");

    let private = match Answer::decode(ResponseKind::PrivateProviderKey, answers()[13].2.as_bytes())
        .unwrap()
    {
        Answer::PrivateProviderKey(private) => private,
        other => panic!("wrong answer: {other:?}"),
    };
    let shown = format!("{private:?}");
    assert!(!shown.contains("0123456789abcdef"), "{shown}");
    assert!(shown.contains("redacted"), "{shown}");
}
