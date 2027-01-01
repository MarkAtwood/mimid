//! The service's consent and contact commands over IRC (bead
//! mimid-1wgh.138.10): `consents`, `consent request` and `consent
//! cancel`, which reach the provider, and `contacts`, `contact add`,
//! `rename`, `block`, `unblock` and `forget`, which do not, through
//! `/msg *mimid`, the raw verb `MIMID` and `SQUERY`, against two daemons
//! on one in-process mimid server (a.example), and from the IRC front end
//! outside the agent's process.
//!
//! Oracles: protocol-07 §5.7 (a request reaches the target's provider,
//! and a cancel of the same scope withdraws it) as mimid-server's
//! `stream_consent` tests pin it at the provider: the requester's create
//! makes the target's record with `requested`, and an update of
//! `requested` to false clears it there. The provider's records are read
//! straight from it (`ProviderHandle::consents`), not through the
//! command under test. The Store's documentation of `add_person`,
//! `rename_person`, `block_person` and `forget_person`, by hand: all
//! local, a block a mute that sends nothing, a block outliving a forget
//! (decision mimid-1wgh.251).

#![forbid(unsafe_code)]

mod common;

use std::net::SocketAddr;

use common::irc::Irc;
use common::{ALICE, BOB, Running, config, config_toml, server};
use mimid_agent::Config;
use mimid_agent::config::IrcSetting;
use mimid_agent_core::ConsentRecord;
use mimid_agent_irc::names_db::{DATABASE_FILE, DbNames};
use mimid_agent_irc::{IrcFrontEnd, IrcOptions};
use mimid_agent_store::Store;
use mimid_frontend::flow;
use tokio::sync::watch;

const ALICE_MASK: &str = "alice-a-cr3p!alice@a.example";
const ALICE_NICK: &str = "alice-a-cr3p";
const BOB_MASK: &str = "bob-a-s5ov!bob@a.example";
const BOB_NICK: &str = "bob-a-s5ov";
const SERVICE: &str = "*mimid!mimid@mimid.invalid";

fn with_irc(mut config: Config) -> Config {
    config.irc = Some(IrcSetting {
        listen: "127.0.0.1:0".parse().unwrap(),
        ..IrcSetting::default()
    });
    config
}

async fn register(daemon: &Running) -> Irc {
    register_at(daemon.irc.unwrap(), &daemon.token()).await
}

async fn register_at(addr: SocketAddr, token: &str) -> Irc {
    Irc::register(addr, token.trim(), "someone", &["message-tags"])
        .await
        .0
}

/// Every NOTICE line of the service's answer to `command`, joined by
/// newlines: those before the PONG of a PING sent after it. What came
/// before it is read first and dropped.
async fn answer(irc: &mut Irc, command: &str) -> String {
    irc.sync().await;
    irc.send(command).await;
    irc.sync()
        .await
        .into_iter()
        .filter(|m| m.command == "NOTICE" && m.source == SERVICE)
        .map(|m| m.text().to_owned())
        .collect::<Vec<_>>()
        .join("\n")
}

/// The account's Consent records as `store`'s provider holds them now,
/// asked of it directly.
async fn at_provider(store: &Store) -> Vec<ConsentRecord> {
    let mut records = store.provider().consents().await.unwrap();
    records.sort_by(|a, b| a.id.cmp(&b.id));
    records
}

/// The record at `store`'s provider of `requester` asking `target`, for
/// any room.
async fn record(store: &Store, requester: &str, target: &str) -> Option<ConsentRecord> {
    at_provider(store)
        .await
        .into_iter()
        .find(|r| r.requester == requester && r.target == target && r.room.is_none())
}

/// The contact `store` keeps for `user`: its name and whether blocked.
fn contact(store: &Store, user: &str) -> Option<(Option<String>, bool)> {
    store
        .state()
        .people()
        .values()
        .find(|p| p.user == user)
        .map(|p| (p.display_name.clone(), p.blocked))
}

/// alice hosts `channel` and invites bob, whose daemon joins it; both
/// clients see bob's JOIN.
async fn shared_channel(a: &mut Irc, b: &mut Irc, channel: &str) {
    a.send(&format!("JOIN {channel}")).await;
    a.until("alice's JOIN", |m| {
        m.command == "JOIN" && m.source == ALICE_MASK && m.params[0] == channel
    })
    .await;
    a.send(&format!("INVITE {BOB} {channel}")).await;
    a.until_command("341").await;
    b.until(&format!("bob's JOIN {channel}"), |m| {
        m.command == "JOIN" && m.source == BOB_MASK && m.params[0] == channel
    })
    .await;
}

/// alice asks bob for consent and withdraws it; each side's `consents`
/// says what its provider holds, and the provider holds bob's record of
/// the request, then of its withdrawal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn consent_request_and_cancel_reach_the_other_side() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "from-allowed"))).await;
    let mut a = register(&alice).await;
    let mut b = register(&bob).await;

    let said = answer(&mut b, "MIMID consents").await;
    assert!(said.starts_with("no consent records"), "{said}");
    assert_eq!(record(&bob.store, ALICE, BOB).await, None);

    let said = answer(&mut a, "PRIVMSG *mimid :consent request bob@a.example").await;
    assert!(said.starts_with("asked "), "{said}");
    assert!(said.contains(BOB), "{said}");
    assert!(said.contains("sent: your provider"), "{said}");
    let asked = record(&bob.store, ALICE, BOB).await.expect("bob's record");
    assert!(asked.requested, "{asked:?}");
    assert_eq!(asked.decision, None);

    // bob is shown it, by alice's nick and URI, with the lines to answer.
    let said = answer(&mut b, "MIMID consents").await;
    assert!(
        said.contains(&format!(
            "from {ALICE_NICK} ({ALICE}): asks for your consent to invite you; answer with \
             allow {ALICE_NICK} or deny {ALICE_NICK}"
        )),
        "{said}"
    );
    assert!(said.contains("your provider's records"), "{said}");
    let said = answer(&mut a, "SQUERY *mimid :consents").await;
    assert!(said.contains("you asked; no answer yet"), "{said}");

    // Withdrawn: bob's record held only the request, so the provider
    // holds none for him; alice's own is no longer a request.
    let said = answer(&mut a, &format!("MIMID consent cancel {BOB}")).await;
    assert!(
        said.starts_with("withdrew your consent request to"),
        "{said}"
    );
    assert!(
        said.contains("sent: your provider passes a cancel"),
        "{said}"
    );
    assert_eq!(record(&bob.store, ALICE, BOB).await, None);
    let own = record(&alice.store, ALICE, BOB).await.unwrap();
    assert!(!own.requested, "{own:?}");
    let said = answer(&mut b, "MIMID consents").await;
    assert!(said.starts_with("no consent records"), "{said}");
    let said = answer(&mut a, "MIMID consents").await;
    assert!(
        said.contains("you withdrew your request; no answer"),
        "{said}"
    );

    // bob answers a new request with allow, which both now see.
    answer(&mut a, &format!("MIMID consent request {BOB}")).await;
    let said = answer(&mut b, &format!("MIMID allow {ALICE_NICK}")).await;
    assert!(said.starts_with("allowed"), "{said}");
    let said = answer(&mut a, "MIMID consents").await;
    assert!(
        said.contains(&format!("to {BOB_NICK} ({BOB}): they allowed you")),
        "{said}"
    );

    // Nobody asked: refused, nothing sent; and not of oneself.
    let said = answer(&mut b, "MIMID consent cancel alice@a.example").await;
    assert!(said.contains("consent cancel"), "{said}");
    assert!(said.contains("failed"), "{said}");
    let said = answer(&mut a, &format!("MIMID consent request {ALICE}")).await;
    assert!(said.starts_with("that is you"), "{said}");
    let said = answer(&mut a, "MIMID consent ask bob").await;
    assert!(
        said.starts_with("usage: consents, consent request"),
        "{said}"
    );

    alice.stop().await;
    bob.stop().await;
}

/// bob adds, renames, blocks, unblocks and forgets alice as a contact:
/// the store's record follows each, and none reaches the provider, so
/// the Consent records stay as they were and alice can still invite bob
/// while he blocks her.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn contacts_are_local_and_block_is_not_deny() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob = Running::start(&with_irc(config(&server, BOB, dir.path(), "any"))).await;
    let mut a = register(&alice).await;
    let mut b = register(&bob).await;
    answer(&mut b, &format!("MIMID consent request {ALICE}")).await;
    let consents = at_provider(&bob.store).await;
    assert_eq!(consents.len(), 1, "{consents:?}");
    let alice_consents = at_provider(&alice.store).await;

    let said = answer(
        &mut b,
        "PRIVMSG *mimid :contact add alice@a.example Alice  A.",
    )
    .await;
    assert!(
        said.starts_with(&format!(
            "added {ALICE_NICK} ({ALICE}) as a contact named \"Alice  A.\""
        )),
        "{said}"
    );
    assert!(said.contains("consent is unchanged"), "{said}");
    assert_eq!(
        contact(&bob.store, ALICE),
        Some((Some("Alice  A.".to_owned()), false))
    );
    let said = answer(&mut b, &format!("MIMID contact add {ALICE}")).await;
    assert!(said.contains("is a contact already"), "{said}");

    let said = answer(
        &mut b,
        &format!("SQUERY *mimid :contact rename {ALICE_NICK} Ally"),
    )
    .await;
    assert!(
        said.starts_with(&format!("{ALICE_NICK} ({ALICE}) is named \"Ally\"")),
        "{said}"
    );
    assert_eq!(
        contact(&bob.store, ALICE),
        Some((Some("Ally".to_owned()), false))
    );
    let said = answer(&mut b, "MIMID contacts").await;
    assert!(
        said.contains(&format!("{ALICE_NICK} ({ALICE}) named \"Ally\"")),
        "{said}"
    );

    // A block: the record says so, the answer says it is not deny, and
    // the provider's records are what they were.
    let said = answer(&mut b, &format!("MIMID contact block {ALICE_NICK}")).await;
    assert!(said.starts_with("blocked"), "{said}");
    assert!(said.contains("local mute"), "{said}");
    assert!(said.contains("It is not deny"), "{said}");
    assert!(said.contains(&format!("deny {ALICE_NICK}")), "{said}");
    assert_eq!(
        contact(&bob.store, ALICE),
        Some((Some("Ally".to_owned()), true))
    );
    assert_eq!(at_provider(&bob.store).await, consents);
    assert_eq!(at_provider(&alice.store).await, alice_consents);
    let said = answer(&mut b, "MIMID contacts").await;
    assert!(said.contains("blocked here"), "{said}");

    let said = answer(&mut b, &format!("MIMID contact unblock {ALICE}")).await;
    assert!(said.starts_with("unblocked"), "{said}");
    assert_eq!(
        contact(&bob.store, ALICE),
        Some((Some("Ally".to_owned()), false))
    );
    let said = answer(&mut b, &format!("MIMID contact unblock {ALICE}")).await;
    assert!(said.contains("is not blocked here"), "{said}");

    // Forget, blocked: the record goes, the block stays, and a contact
    // added again is blocked.
    answer(&mut b, &format!("MIMID contact block {ALICE}")).await;
    let said = answer(&mut b, &format!("MIMID contact forget {ALICE}")).await;
    assert!(said.starts_with("forgot"), "{said}");
    assert!(said.contains("they stay blocked"), "{said}");
    assert_eq!(contact(&bob.store, ALICE), None);
    assert!(bob.store.state().is_blocked(ALICE));
    let said = answer(&mut b, "MIMID contacts").await;
    assert!(
        said.contains("1 user(s) blocked and then forgotten"),
        "{said}"
    );
    let said = answer(&mut b, &format!("MIMID contact add {ALICE}")).await;
    assert!(said.contains("blocked, as you blocked them"), "{said}");
    assert_eq!(contact(&bob.store, ALICE), Some((None, true)));
    assert_eq!(at_provider(&bob.store).await, consents);

    // alice can still fetch bob's KeyPackages: her invite adds him. This
    // is after the provider comparisons, because a first invite now
    // leaves its own room-scoped request.
    shared_channel(&mut a, &mut b, "#still").await;

    let said = answer(&mut b, "MIMID contact rename carol@a.example Carol").await;
    assert!(said.contains("is no contact here"), "{said}");
    let said = answer(&mut b, "MIMID contact forget carol@a.example").await;
    assert!(said.contains("nothing was forgotten"), "{said}");

    alice.stop().await;
    bob.stop().await;
}

/// The same from the IRC front end outside bob's agent, over its
/// front-end socket: a nick goes to the agent as the user's URI, a
/// contact's name as typed, and the agent answers with URIs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn consent_and_contacts_outside_the_agents_process() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_irc(config(&server, ALICE, dir.path(), "any"))).await;
    let bob_config = Config::parse(&config_toml(
        &server,
        BOB,
        dir.path(),
        "any",
        "[frontend]\nenabled = true\n",
    ))
    .unwrap();
    let bob = Running::start(&bob_config).await;
    let names = DbNames::open_async(&dir.path().join(DATABASE_FILE))
        .await
        .unwrap();
    let front_end = IrcFrontEnd::connect(
        mimid_frontend_client::Config::new(
            bob_config.state_dir.join(flow::SOCKET_NAME),
            "irc",
            "contacts",
            bob.token().trim().as_bytes().to_vec(),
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
    let mut a = register(&alice).await;
    let mut b = register_at(addr, &bob.token()).await;
    // bob's client learns alice's nick.
    shared_channel(&mut a, &mut b, "#here").await;

    let said = answer(&mut b, &format!("MIMID consent request {ALICE_NICK}")).await;
    assert!(said.starts_with(&format!("asked {ALICE}")), "{said}");
    let asked = record(&alice.store, BOB, ALICE).await.unwrap();
    assert!(asked.requested, "{asked:?}");
    let said = answer(&mut a, "MIMID consents").await;
    assert!(said.contains("asks for your consent"), "{said}");
    let said = answer(&mut b, "SQUERY *mimid :consents").await;
    assert!(said.contains(&format!("to {ALICE}: you asked")), "{said}");
    let said = answer(
        &mut b,
        &format!("PRIVMSG *mimid :consent cancel {ALICE_NICK}"),
    )
    .await;
    assert!(
        said.starts_with(&format!("withdrew your consent request to {ALICE}")),
        "{said}"
    );
    assert_eq!(record(&alice.store, BOB, ALICE).await, None);
    let consents = at_provider(&bob.store).await;

    let said = answer(
        &mut b,
        &format!("MIMID contact add {ALICE_NICK} Alice of A"),
    )
    .await;
    assert!(
        said.starts_with(&format!(
            "{ALICE} was a contact already, named \"Alice of A\" here now"
        )),
        "{said}"
    );
    assert_eq!(
        contact(&bob.store, ALICE),
        Some((Some("Alice of A".to_owned()), false))
    );
    answer(&mut b, &format!("MIMID contact rename {ALICE_NICK}")).await;
    assert_eq!(contact(&bob.store, ALICE), Some((None, false)));
    let said = answer(&mut b, &format!("MIMID contact block {ALICE_NICK}")).await;
    assert!(said.contains("It is not deny"), "{said}");
    assert_eq!(contact(&bob.store, ALICE), Some((None, true)));
    assert_eq!(at_provider(&bob.store).await, consents);
    let said = answer(&mut b, "MIMID contacts").await;
    assert!(said.contains(&format!("{ALICE}, blocked here")), "{said}");
    let said = answer(&mut b, &format!("MIMID contact forget {ALICE_NICK}")).await;
    assert!(said.starts_with(&format!("forgot {ALICE}")), "{said}");
    assert_eq!(contact(&bob.store, ALICE), None);
    let said = answer(&mut b, "MIMID contact block nobody-here").await;
    assert!(said.contains("is no nick here"), "{said}");

    stop.send_replace(true);
    serving.await.unwrap();
    alice.stop().await;
    bob.stop().await;
}
