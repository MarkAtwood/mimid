use mimid_admin::{
    AdminApi, AdminError, AdminResponse, Answer, Command, ResponseKind, Sensitivity, classify,
    handle,
};

/// A transport that returns one prepared answer, for the handler
/// tests: no socket, no listener.
struct Fake(AdminResponse);

impl AdminApi for Fake {
    async fn execute(&self, _command: &Command) -> Result<AdminResponse, AdminError> {
        Ok(self.0.clone())
    }
}

fn response(kind: ResponseKind, body: &str) -> AdminResponse {
    AdminResponse::new(
        body.to_owned(),
        Answer::decode(kind, body.as_bytes()).unwrap(),
    )
}

fn token_response() -> AdminResponse {
    response(
        ResponseKind::Token,
        r#"{"id":"00ff","name":null,"token":"secret-token"}"#,
    )
}

fn private_key_response() -> AdminResponse {
    response(
        ResponseKind::PrivateProviderKey,
        r#"{"privateKeyHex":"0123456789abcdef","publicKey":"cHVi","selector":"s"}"#,
    )
}

fn dump_response(table: &str, body: &str) -> AdminResponse {
    let answer = Answer::decode(ResponseKind::DumpTable, body.as_bytes()).unwrap();
    let Answer::DumpTable(dump) = &answer else {
        panic!("wrong answer");
    };
    assert_eq!(dump.table, table);
    AdminResponse::new(body.to_owned(), answer)
}

#[tokio::test]
async fn the_handler_returns_the_exact_answer_and_marks_tokens_secret() {
    let command = Command::Token {
        user: "mimi://a.example/u/alice".to_owned(),
        name: None,
    };
    let output = handle(&Fake(token_response()), &command).await.unwrap();

    assert_eq!(output.sensitivity(), Sensitivity::Secret);
    assert!(output.is_secret());
    assert!(output.secret);
    assert_eq!(output.body(), token_response().body());
    assert_eq!(output.answer().kind_name(), "Token");
    assert!(output.written_to().is_none());

    let shown = format!("{output:?}");
    assert!(!shown.contains("secret-token"), "{shown}");
    assert!(shown.contains("secret: true"), "{shown}");
    assert!(shown.contains("body_bytes"), "{shown}");

    assert_eq!(
        output.into_cli_text(),
        r#"{"id":"00ff","name":null,"token":"secret-token"}"#
    );
}

#[tokio::test]
async fn private_provider_keys_are_secret() {
    let output = handle(&Fake(private_key_response()), &Command::ProviderKeyPrivate)
        .await
        .unwrap();
    assert_eq!(output.sensitivity(), Sensitivity::Secret);
    let shown = format!("{output:?}");
    assert!(!shown.contains("0123456789abcdef"), "{shown}");
    assert_eq!(output.into_cli_text(), private_key_response().body());
}

#[tokio::test]
async fn key_material_table_dumps_are_secret() {
    for table in mimid_admin::KEY_MATERIAL_TABLES {
        let body = format!(r#"{{"rows":[{{"secret":"key material"}}],"table":"{table}"}}"#);
        let command = Command::DumpTable {
            table: table.to_owned(),
            to: None,
        };
        let output = handle(&Fake(dump_response(table, &body)), &command)
            .await
            .unwrap();
        assert_eq!(output.sensitivity(), Sensitivity::Secret, "{table}");
        assert!(output.is_secret(), "{table}");
        assert!(output.written_to().is_none());
    }
}

#[tokio::test]
async fn another_table_dump_is_public() {
    let command = Command::DumpTable {
        table: "account".to_owned(),
        to: None,
    };
    let body = r#"{"rows":[{"user":"mimi://a.example/u/alice"}],"table":"account"}"#;
    let output = handle(&Fake(dump_response("account", body)), &command)
        .await
        .unwrap();
    assert_eq!(output.sensitivity(), Sensitivity::Public);
    assert!(!output.is_secret());
    assert!(!output.secret);
    assert!(output.written_to().is_none());
    assert_eq!(output.into_cli_text(), body);
}

#[cfg(unix)]
#[tokio::test]
async fn the_handler_writes_a_dump_file_before_returning() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = std::env::temp_dir().join(format!(
        "mimid-admin-handler-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&dir).unwrap();
    let to = dir.join("hub_secret.json");
    let body = r#"{"rows":[{"secret":"key material"}],"table":"hub_secret"}"#;
    let command = Command::DumpTable {
        table: "hub_secret".to_owned(),
        to: Some(to.clone()),
    };

    let output = handle(&Fake(dump_response("hub_secret", body)), &command)
        .await
        .unwrap();
    assert!(output.is_secret());
    assert_eq!(output.written_to(), Some(to.as_path()));
    assert_eq!(
        output.into_cli_text(),
        format!("written to {}", to.display())
    );
    assert_eq!(std::fs::read(&to).unwrap(), body.as_bytes());
    let mode = std::fs::metadata(&to).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn commands_classify_their_output_before_running() {
    let secret = [
        Command::Token {
            user: "mimi://a.example/u/alice".to_owned(),
            name: None,
        },
        Command::ProviderKeyPrivate,
        Command::DumpTable {
            table: "hub_secret".to_owned(),
            to: None,
        },
        Command::DumpTable {
            table: "provider_signing_key".to_owned(),
            to: Some("/tmp/key".into()),
        },
    ];
    let public = [
        Command::Users,
        Command::ProviderKey,
        Command::Tokens("mimi://a.example/u/alice".to_owned()),
        Command::DumpTable {
            table: "account".to_owned(),
            to: None,
        },
        Command::DumpTables,
        Command::ConsentPolicy {
            user: "mimi://a.example/u/alice".to_owned(),
            mode: None,
        },
        Command::ConsentPolicy {
            user: "mimi://a.example/u/alice".to_owned(),
            mode: Some(mimid_admin::ConsentMode::Implicit),
        },
        // The answer is counts only; the statement's side effects are
        // the reason a system Chat refuses it.
        Command::DangerSql("select 1".to_owned()),
    ];
    for command in secret {
        assert!(command.output_is_secret(), "{}", command.name());
    }
    for command in public {
        assert!(!command.output_is_secret(), "{}", command.name());
    }
}

#[test]
fn a_system_chat_refuses_secret_output_and_danger_sql_before_running_them() {
    let refused = [
        Command::Token {
            user: "mimi://a.example/u/alice".to_owned(),
            name: None,
        },
        Command::ProviderKeyPrivate,
        Command::DumpTable {
            table: "hub_secret".to_owned(),
            to: None,
        },
        Command::DangerSql("DELETE FROM outbox WHERE 0".to_owned()),
    ];
    let allowed = [
        Command::Users,
        Command::ProviderKey,
        Command::Tokens("mimi://a.example/u/alice".to_owned()),
        Command::DumpTable {
            table: "account".to_owned(),
            to: None,
        },
        Command::DumpTables,
        Command::ConsentPolicy {
            user: "mimi://a.example/u/alice".to_owned(),
            mode: Some(mimid_admin::ConsentMode::Implicit),
        },
    ];
    for command in refused {
        assert!(!command.allowed_in_system_chat(), "{}", command.name());
    }
    for command in allowed {
        assert!(command.allowed_in_system_chat(), "{}", command.name());
    }
}

#[test]
fn ordinary_answers_are_public() {
    let cases = [
        (
            ResponseKind::HubSender,
            r#"{"identity":"mimi://a.example","signatureKey":"a2V5"}"#,
        ),
        (ResponseKind::Rooms, r#"{"rooms":[]}"#),
        (
            ResponseKind::Room,
            r#"{"closedAt":null,"epoch":1,"groupId":"Z3JvdXA","members":[],"participants":null,"roles":null,"roomId":"mimi://a.example/r/one"}"#,
        ),
        (ResponseKind::Remove, r#"{"result":"proposed"}"#),
        (
            ResponseKind::CloseRoom,
            r#"{"closedAt":12,"roomId":"mimi://a.example/r/one"}"#,
        ),
        (
            ResponseKind::DropProposals,
            r#"{"dropped":0,"epoch":3,"roomId":"mimi://a.example/r/one"}"#,
        ),
        (ResponseKind::Users, r#"{"users":[]}"#),
        (
            ResponseKind::AddUser,
            r#"{"accountId":"01ARYZ6S41041061050R6G8X7","user":"mimi://a.example/u/alice"}"#,
        ),
        (
            ResponseKind::Tokens,
            r#"{"tokens":[{"createdAt":1,"id":"00ff","lastUsedAt":null,"name":"Alice","revokedAt":null}]}"#,
        ),
        (
            ResponseKind::RevokeToken,
            r#"{"id":"00ff","result":"revoked"}"#,
        ),
        (ResponseKind::Consent, r#"{"consent":[]}"#),
        (
            ResponseKind::ProviderKey,
            r#"{"dnsName":"s._mimi.a.example","dnsTxt":"v=mimi1; k=...","publicKey":"cHVi","selector":"s"}"#,
        ),
        (
            ResponseKind::DumpTables,
            r#"{"tables":[{"keyMaterial":true,"rows":2,"table":"hub_secret"}]}"#,
        ),
        (
            ResponseKind::DumpTable,
            r#"{"rows":[{"user":"mimi://a.example/u/alice"}],"table":"account"}"#,
        ),
        (
            ResponseKind::RoomView,
            r#"{"destinations":[],"events":[],"fanoutSeqKept":{"first":null,"last":null},"nextFanoutSeq":3,"room":"mimi://a.example/r/one"}"#,
        ),
        (
            ResponseKind::Retention,
            r#"{"followerLog":{"events":1,"newestHubTimestamp":20,"oldestHubTimestamp":10},"hubLog":{"events":2,"newestAcceptedAt":20,"oldestAcceptedAt":10}}"#,
        ),
        (ResponseKind::Followers, r#"{"followers":[]}"#),
        (
            ResponseKind::Outbox,
            r#"{"destinations":[],"limits":{"maxBytes":1000,"maxRows":10,"warnPercent":80},"now":101}"#,
        ),
        (
            ResponseKind::AdmissionPeers,
            r#"{"blocked":[],"limits":{"boxedPeerConnections":2,"handshakeWindowMs":10000,"sourceBodies":64,"sourceConnections":256,"sourceHandshakes":128},"now":101,"peers":[],"sources":[],"windowS":60}"#,
        ),
        (
            ResponseKind::User,
            r#"{"attributes":{"color":"blue"},"displayName":"Alice","user":"mimi://a.example/u/alice"}"#,
        ),
        (
            ResponseKind::DeleteUser,
            r#"{"left":{"hostedRooms":1},"removed":{"blobOctets":10,"blobs":1,"clients":1,"keyPackageClaims":1,"keyPackages":1,"tokens":1},"user":"mimi://a.example/u/alice"}"#,
        ),
        (ResponseKind::Peers, r#"{"peers":[]}"#),
        (ResponseKind::ForgetPeer, r#"{"removed":3}"#),
        (
            ResponseKind::ConsentPolicy,
            r#"{"consentMode":"implicit","user":"mimi://a.example/u/alice"}"#,
        ),
    ];
    for (kind, body) in cases {
        let answer = Answer::decode(kind, body.as_bytes()).unwrap();
        assert_eq!(classify(&answer), Sensitivity::Public, "{kind:?}");
        assert!(!answer.is_secret(), "{kind:?}");
    }
}

#[test]
fn danger_sql_answers_are_public() {
    let answer = Answer::decode(
        ResponseKind::DangerSql,
        br#"{"rooms":1,"rows":2,"warnings":["room: another provider holds it"]}"#,
    )
    .unwrap();
    assert_eq!(classify(&answer), Sensitivity::Public);
    assert!(!answer.is_secret());
}

#[tokio::test]
async fn a_secret_answer_is_secret_even_if_the_command_was_wrong() {
    let output = handle(&Fake(token_response()), &Command::Users)
        .await
        .unwrap();
    assert!(output.is_secret());
    assert_eq!(output.sensitivity(), Sensitivity::Secret);
}

#[tokio::test]
async fn the_handler_passes_the_command_to_the_api() {
    struct Expect(Command);
    impl AdminApi for Expect {
        async fn execute(&self, command: &Command) -> Result<AdminResponse, AdminError> {
            assert_eq!(command, &self.0);
            Ok(AdminResponse::new(
                r#"{"result":"proposed"}"#.to_owned(),
                Answer::decode(ResponseKind::Remove, br#"{"result":"proposed"}"#).unwrap(),
            ))
        }
    }

    let command = Command::Remove {
        room: "mimi://a.example/r/one".to_owned(),
        user: "mimi://a.example/u/alice".to_owned(),
        ban: true,
    };
    let output = handle(&Expect(command.clone()), &command).await.unwrap();
    assert_eq!(output.sensitivity(), Sensitivity::Public);
}

#[tokio::test]
async fn debug_output_never_carries_a_danger_sql_statement() {
    let statement = "INSERT INTO token VALUES ('a-secret-verifier')";
    let command = Command::DangerSql(statement.to_owned());
    let output = handle(
        &Fake(response(
            ResponseKind::DangerSql,
            r#"{"rooms":0,"rows":1,"warnings":[]}"#,
        )),
        &command,
    )
    .await
    .unwrap();
    assert!(!output.is_secret(), "the answer holds counts only");
    let shown = format!("{output:?}");
    assert!(!shown.contains(statement), "{shown}");
    assert!(!shown.contains("a-secret-verifier"), "{shown}");
}
