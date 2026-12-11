//! `mimid-agent <config> users ...` against a real hub on loopback
//! (docs/design/multi-user-agent.md §6; bead mimid-vc8m.7.1).
//!
//! What is driven, through `mimid_agent::users::users` as `main` calls
//! it, with the hub's loopback admin API (`mimid_server::local::router`)
//! served beside its protocol listener:
//!
//! - `users add` makes the hub's account, a live-stream token and the
//!   first KeyPackages, and a daemon started afterwards runs the user and
//!   takes the printed app password; the same name again is refused
//!   before the hub is asked;
//! - `users list` reports each user's state and what its rows hold;
//! - `users disable` refuses the user's logins, as a credential check
//!   already open reads the table again, and `users enable` lets them in;
//! - `users password` replaces the enrolment password: the old one stops
//!   working, the new one works;
//! - a missing `[provider] admin`, an address nothing answers on, a hub
//!   that wants its `local_token` and is given none or the wrong one, and
//!   a name the hub has an account for already, are each refused, with no
//!   row written;
//! - while a daemon holds the state directory, every command that writes
//!   is refused.
//!
//! Oracles: the hub's own store (accounts, tokens, KeyPackages), the
//! credential checks (`Logins`) the daemon logs in with, and a real
//! daemon's Session.

#![forbid(unsafe_code)]

mod common;
#[path = "common/multi.rs"]
mod multi;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use common::{ALICE, BOB, Server, server};
use mimid_agent::Config;
use mimid_agent::users::{ENROLMENT_CREDENTIAL, HUB_TOKEN_NAME, UsersError, users};
use mimid_agent_core::write_gate::WriteGate;
use mimid_agent_store::credentials::Logins;
use multi::{Multi, database, session_status, state_dir, table_config};

/// A `local_token` the hub may require, at least 32 characters.
const HUB_TOKEN: &str = "a-local-token-of-at-least-32-characters";

/// Serves `server`'s loopback admin API on a port of its own, requiring
/// `token` if given; its address.
async fn serve_admin(server: &Server, token: Option<&str>) -> SocketAddr {
    let token = token.map(|t| mimid_server::local::LocalToken::try_from(t.to_owned()).unwrap());
    let app = mimid_server::local::router(Arc::clone(&server.hub), server.store.clone(), token);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

/// The configuration of an agent of its users table on `server`, with
/// `provider` as its `[provider]` table's body.
fn config(server: &Server, dir: &Path, provider: &str) -> Config {
    table_config(server, dir, &format!("[provider]\n{provider}"))
}

/// `users <words>`, as `main` runs it: what it printed.
async fn run(config: &Config, words: &[&str]) -> Result<String, UsersError> {
    let words: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
    let mut out = Vec::new();
    users(config, &words, &mut out).await?;
    Ok(String::from_utf8(out).unwrap())
}

/// The app password an answer shows, on its own indented line.
fn shown(out: &str) -> String {
    out.lines()
        .find_map(|line| line.strip_prefix("    "))
        .unwrap_or_else(|| panic!("no password shown: {out}"))
        .to_owned()
}

/// The credential checks of the database under `dir`, as the daemon
/// opens them.
async fn logins(dir: &Path) -> Logins {
    let path = database(dir);
    WriteGate::of(&path)
        .with_turn(|| Logins::open(&path))
        .await
        .unwrap()
}

/// `users list`'s row of `name`, its columns split on whitespace.
async fn listed(config: &Config, name: &str) -> Vec<String> {
    let out = run(config, &["list"]).await.unwrap();
    out.lines()
        .map(|line| {
            line.split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .find(|columns| columns.first().map(String::as_str) == Some(name))
        .unwrap_or_else(|| panic!("{name} not listed: {out}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn users_are_added_listed_disabled_enabled_and_given_passwords() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[]).await;
    let admin = serve_admin(&server, None).await;
    let config = config(&server, dir.path(), &format!("admin = \"{admin}\"\n"));
    assert_eq!(
        run(&config, &["list"]).await.unwrap().trim(),
        "no users yet: users add <name> enrols one"
    );

    // add: the hub's account, one token, the KeyPackages; a password.
    let out = run(&config, &["add", "alice"]).await.unwrap();
    assert!(out.contains(ALICE), "{out}");
    let password = shown(&out);
    assert!(password.starts_with("alice."), "{out}");
    assert!(server.store.account_of_user(ALICE).await.unwrap().is_some());
    let tokens = server.store.tokens_of_user(ALICE).await.unwrap().unwrap();
    assert_eq!(tokens.len(), 1);
    assert_eq!(tokens[0].name.as_deref(), Some(HUB_TOKEN_NAME));
    let key_packages = server.store.key_packages_of_user(ALICE).await.unwrap();
    assert_eq!(
        key_packages.iter().filter(|k| !k.last_resort).count(),
        usize::try_from(config.key_packages).unwrap()
    );
    // The same name again: refused from the table, the hub not asked.
    assert!(
        matches!(
            run(&config, &["add", "alice"]).await,
            Err(UsersError::Exists(name)) if name == "alice"
        ),
        "a name is enrolled once"
    );
    assert_eq!(
        server
            .store
            .tokens_of_user(ALICE)
            .await
            .unwrap()
            .unwrap()
            .len(),
        1,
        "no second token"
    );
    assert_eq!(
        listed(&config, "alice").await,
        ["alice", "enabled", "0", "0", "0"]
    );

    // A daemon of the table runs alice, and takes the printed password.
    let daemon = Multi::start(&config).await;
    assert_eq!(daemon.users, 1);
    assert_eq!(session_status(&daemon.base(), &password).await, 200);
    let room = daemon
        .alice
        .create_room(daemon.alice.new_key(), "a room", &[])
        .await
        .unwrap();
    daemon
        .alice
        .send(daemon.alice.new_key(), &room.key, "a message", &[])
        .await
        .unwrap();
    // While it holds the state directory, every write is refused.
    for words in [
        &["add", "bob"][..],
        &["disable", "alice"],
        &["enable", "alice"],
        &["password", "alice"],
    ] {
        assert!(
            matches!(run(&config, words).await, Err(UsersError::DaemonRunning(_))),
            "{words:?} under a running daemon"
        );
    }
    assert!(
        server.store.account_of_user(BOB).await.unwrap().is_none(),
        "refused before the hub was asked"
    );
    // list only reads, beside the daemon.
    assert_eq!(listed(&config, "alice").await[1], "enabled");
    daemon.stop().await;

    // list counts what alice's rows hold: the room, the message, and the
    // octets of a blob her records name.
    let path = database(dir.path());
    let (alice, _) = mimid_agent_core::users::named_at(&path, "alice")
        .unwrap()
        .unwrap();
    let hash = "ab".repeat(32);
    std::fs::write(
        state_dir(dir.path())
            .join(mimid_agent::BLOBS_DIR)
            .join(format!("s{hash}")),
        b"12345",
    )
    .unwrap();
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute(
            "INSERT INTO blob_refs (user_id, hash) VALUES (?1, ?2)",
            rusqlite::params![alice.user_id().get(), hash],
        )
        .unwrap();
    let row = listed(&config, "alice").await;
    assert_eq!(row[..2], ["alice", "enabled"]);
    assert!(row[2].parse::<u64>().unwrap() >= 1, "{row:?}");
    assert_eq!(row[3..], ["1", "5"]);

    // disable: a check already open reads the table again and refuses.
    let checks = logins(dir.path()).await;
    assert!(checks.check_plain(password.as_bytes(), None).is_some());
    run(&config, &["disable", "alice"]).await.unwrap();
    assert!(checks.check_plain(password.as_bytes(), None).is_none());
    assert_eq!(listed(&config, "alice").await[1], "disabled");
    run(&config, &["enable", "alice"]).await.unwrap();
    assert!(checks.check_plain(password.as_bytes(), None).is_some());
    assert_eq!(listed(&config, "alice").await[1], "enabled");

    // password: the new one works, the one before does not.
    let renewed = shown(&run(&config, &["password", "alice"]).await.unwrap());
    assert_ne!(renewed, password);
    assert!(checks.check_plain(password.as_bytes(), None).is_none());
    let login = checks.check_plain(renewed.as_bytes(), None).unwrap();
    assert_eq!(login.tenant(), Some(&alice));
    assert_eq!(login.name, ENROLMENT_CREDENTIAL);

    // A name with no row.
    for words in [
        &["disable", "carol"][..],
        &["enable", "carol"],
        &["password", "carol"],
    ] {
        assert!(
            matches!(
                run(&config, words).await,
                Err(UsersError::NoSuchUser(name)) if name == "carol"
            ),
            "{words:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_missing_or_wrong_admin_api_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    // bob has an account on the hub already, and no row here.
    let server = server(dir.path(), &[BOB]).await;
    let path = database(dir.path());
    let no_row = |name: &str| {
        assert!(
            mimid_agent_core::users::named_at(&path, name)
                .unwrap()
                .is_none(),
            "no row for {name}"
        );
    };

    // No [provider] admin.
    let bare = table_config(&server, dir.path(), "");
    assert!(matches!(
        run(&bare, &["add", "alice"]).await,
        Err(UsersError::NoAdmin)
    ));
    // An address nothing answers on.
    let closed = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    };
    let nothing = config(&server, dir.path(), &format!("admin = \"{closed}\"\n"));
    assert!(matches!(
        run(&nothing, &["add", "alice"]).await,
        Err(UsersError::AdminUnreachable { .. })
    ));
    // A hub that wants its local_token: none, then the wrong one.
    let guarded = serve_admin(&server, Some(HUB_TOKEN)).await;
    let tokenless = config(&server, dir.path(), &format!("admin = \"{guarded}\"\n"));
    assert!(matches!(
        run(&tokenless, &["add", "alice"]).await,
        Err(UsersError::AdminRefused { status: 401, .. })
    ));
    let wrong_file = dir.path().join("wrong-token");
    std::fs::write(&wrong_file, "not-the-hubs-local-token-but-long-enough\n").unwrap();
    let wrong = config(
        &server,
        dir.path(),
        &format!(
            "admin = \"{guarded}\"\nadmin_token_file = \"{}\"\n",
            wrong_file.display()
        ),
    );
    assert!(matches!(
        run(&wrong, &["add", "alice"]).await,
        Err(UsersError::AdminRefused { status: 401, .. })
    ));
    assert!(server.store.account_of_user(ALICE).await.unwrap().is_none());
    no_row("alice");

    // The right token, and a name the hub has an account for already.
    let right_file = dir.path().join("hub-token");
    std::fs::write(&right_file, format!("{HUB_TOKEN}\n")).unwrap();
    let right = config(
        &server,
        dir.path(),
        &format!(
            "admin = \"{guarded}\"\nadmin_token_file = \"{}\"\n",
            right_file.display()
        ),
    );
    assert!(matches!(
        run(&right, &["add", "bob"]).await,
        Err(UsersError::AdminRefused { status: 409, ref problem, .. }) if problem.ends_with("account-exists")
    ));
    no_row("bob");
    // A name that cannot be a user's is refused before the hub is asked.
    for name in ["", "a/b", "a\u{0}b", &"x".repeat(65)] {
        assert!(
            matches!(run(&right, &["add", name]).await, Err(UsersError::Name(_))),
            "{name:?}"
        );
    }
    // With the token, add goes through.
    let password = shown(&run(&right, &["add", "alice"]).await.unwrap());
    assert!(password.starts_with("alice."));
    assert!(server.store.account_of_user(ALICE).await.unwrap().is_some());
}

/// A configuration that names its one user has no users table to enrol
/// into.
#[tokio::test]
async fn a_configured_user_has_no_users_commands() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = common::config(&server, ALICE, dir.path(), "never");
    assert!(matches!(
        run(&config, &["list"]).await,
        Err(UsersError::ConfiguredUser)
    ));
}
