//! `PublishKeyPackage`, `ListKeyPackages` and `DestroyKeyPackage`, and
//! the Client operations (docs/design/binary-live-stream.md §9, §10;
//! beads mimid-1wgh.12.3, mimid-e64f.22), over the live stream
//! with KeyPackages made by mls-rs.

#![allow(
    clippy::result_large_err,
    reason = "a refused request is the live stream's ErrorMessage, read at once"
)]

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/key_packages.rs"]
mod key_packages;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/live.rs"]
mod live;

use std::sync::Arc;

use common::{FixedClock, domain, open_hub, set_consent_decision};
use live::{Listener, Live, Op};
use mimid_live::{AckResult, ClientEntry, ErrorMessage, KeyPackageEntry, code};
use mimid_server::config::BaseUrl;
use mimid_server::follower::Follower;
use mimid_server::follower::key_packages::KeyPackages;
use mimid_server::store::{BearerToken, ConsentDecision, Store};
use mimid_server::stream::{self, StreamOptions};

use key_packages::{Ask, DAY, NO_REQUIREMENTS, client, key_package, now_ms, reference, request};

const ALICE: &str = "mimi://a.example/u/alice";

struct Fixture {
    _dir: tempfile::TempDir,
    base: String,
    key_packages: Arc<KeyPackages>,
    token: BearerToken,
    store: Store,
}

/// Binds `count` spare clients to `user`, so that a test holding more
/// live connections than an account with no bound client may (bead
/// mimid-hehk.299: two per bound client, plus two) keeps them all.
async fn bind_spare_clients(store: &Store, user: &str, count: usize) {
    for i in 0..count {
        let id = format!("{SPARE_CLIENT}{i}");
        store
            .bind_client(user, &id, id.as_bytes(), None)
            .await
            .unwrap();
    }
}

/// The client ID prefix of [`bind_spare_clients`].
const SPARE_CLIENT: &str = "mimi://a.example/d/spare-client-";

async fn fixture(max_key_packages: u64) -> Fixture {
    fixture_with(max_key_packages, Some(10)).await
}

async fn fixture_with(max_key_packages: u64, max_clients: Option<u64>) -> Fixture {
    fixture_from(max_key_packages, |k| k.with_max_clients(max_clients)).await
}

/// A fixture whose KeyPackages are `configure`d from the defaults.
async fn fixture_from(
    max_key_packages: u64,
    configure: impl FnOnce(KeyPackages) -> KeyPackages,
) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    let account = store.create_account(&domain(), ALICE, 1).await.unwrap();
    let token = store.issue_token(&account, 2).await.unwrap();
    let key_packages = Arc::new(configure(KeyPackages::new(
        store.clone(),
        domain(),
        Arc::new(FixedClock(now_ms())),
    )));
    let follower = Follower::new(domain(), store.clone(), Arc::new(FixedClock(now_ms())))
        .with_key_packages(Arc::clone(&key_packages));
    let mut options = StreamOptions::default();
    options.max_key_packages = max_key_packages;
    let listener = Listener::bind().await;
    let app = stream::router(
        &BaseUrl::try_from(listener.base.clone()).unwrap(),
        store.clone(),
        Arc::new(hub),
        Arc::new(follower),
        options,
    )
    .unwrap();
    Fixture {
        _dir: dir,
        base: listener.serve(app),
        key_packages,
        token,
        store,
    }
}

impl Fixture {
    async fn live(&self) -> Live {
        Live::open(&self.base, &self.token.expose_secret()).await
    }
}

/// `PublishKeyPackage` of `bytes`, claiming `last_resort` if given: the
/// stored ref and whether it is last resort, or the `Error`.
async fn publish(
    live: &mut Live,
    bytes: &[u8],
    last_resort: Option<bool>,
) -> Result<(Vec<u8>, bool), ErrorMessage> {
    match live
        .call(Op::PublishKeyPackage {
            key_package: bytes.to_vec(),
            last_resort,
        })
        .await?
    {
        AckResult::PublishKeyPackage {
            key_package_ref,
            last_resort,
        } => Ok((key_package_ref, last_resort)),
        other => panic!("{other:?}"),
    }
}

async fn list(live: &mut Live) -> (String, Vec<KeyPackageEntry>) {
    match live.ok(Op::ListKeyPackages).await {
        AckResult::ListKeyPackages {
            state,
            key_packages,
        } => (state, key_packages),
        other => panic!("{other:?}"),
    }
}

async fn clients(live: &mut Live) -> (String, Vec<ClientEntry>) {
    match live.ok(Op::ListClients).await {
        AckResult::ListClients { state, clients } => (state, clients),
        other => panic!("{other:?}"),
    }
}

/// The code and properties of a refusal.
fn refusal(answer: Result<(Vec<u8>, bool), ErrorMessage>) -> (String, Option<Vec<String>>) {
    let error = answer.unwrap_err();
    (error.code, error.properties)
}

fn named(property: &str) -> Option<Vec<String>> {
    Some(vec![property.to_owned()])
}

#[tokio::test]
async fn a_published_key_package_is_listed_as_uploaded() {
    let f = fixture(10).await;
    let mut live = f.live().await;
    let device = client(ALICE, DAY, &[]);
    let bytes = key_package(&device, false);
    let (before, empty) = list(&mut live).await;
    assert!(empty.is_empty());

    let published = publish(&mut live, &bytes, None).await.unwrap();
    assert_eq!(published, (reference(&bytes), false));

    let (after, listed) = list(&mut live).await;
    assert_ne!(after, before, "the state moved");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].key_package_ref, reference(&bytes));
    assert_eq!(listed[0].key_package, bytes);
    assert!(!listed[0].last_resort);
}

#[tokio::test]
async fn publications_that_break_the_rules_are_refused() {
    let f = fixture(10).await;
    let mut live = f.live().await;
    let device = client(ALICE, DAY, &[]);
    let bytes = key_package(&device, false);

    // lastResort must match the KeyPackage.
    assert_eq!(
        refusal(publish(&mut live, &bytes, Some(true)).await),
        ("invalidProperties".into(), named("lastResort"))
    );
    // Another user's credential, and octets that are no KeyPackage.
    let bob = key_package(&client("mimi://a.example/u/bob", DAY, &[]), false);
    for other in [bob, b"junk".to_vec()] {
        assert_eq!(
            refusal(publish(&mut live, &other, None).await),
            ("invalidProperties".into(), named("keyPackage"))
        );
    }

    // A duplicate.
    publish(&mut live, &bytes, None).await.unwrap();
    assert_eq!(
        refusal(publish(&mut live, &bytes, None).await),
        ("invalidProperties".into(), named("keyPackage"))
    );
}

#[tokio::test]
async fn the_quota_counts_after_a_last_resort_replacement() {
    let f = fixture(3).await;
    let mut live = f.live().await;
    assert_eq!(
        live.hello.max_key_packages, 3,
        "maxKeyPackages as configured"
    );
    let device = client(ALICE, DAY, &[]);
    for _ in 0..2 {
        publish(&mut live, &key_package(&device, false), None)
            .await
            .unwrap();
    }
    let first = key_package(&device, true);
    assert!(publish(&mut live, &first, Some(true)).await.unwrap().1);

    // A second last-resort KeyPackage replaces the first: still three.
    let second = key_package(&device, true);
    publish(&mut live, &second, None).await.unwrap();
    let (_, listed) = list(&mut live).await;
    assert_eq!(listed.len(), 3);
    assert!(
        listed
            .iter()
            .all(|kp| kp.key_package_ref != reference(&first))
    );

    let over = publish(&mut live, &key_package(&device, false), None).await;
    assert_eq!(refusal(over).0, "overQuota");
}

#[tokio::test]
async fn destroy_removes_and_an_unknown_ref_is_not_found() {
    let f = fixture(10).await;
    let mut live = f.live().await;
    let bytes = key_package(&client(ALICE, DAY, &[]), false);
    publish(&mut live, &bytes, None).await.unwrap();
    assert_eq!(
        live.ok(Op::DestroyKeyPackage {
            key_package_ref: reference(&bytes),
        })
        .await,
        AckResult::Done
    );
    assert!(list(&mut live).await.1.is_empty());
    let error = live
        .refused(Op::DestroyKeyPackage {
            key_package_ref: reference(&bytes),
        })
        .await;
    assert_eq!(error.code, code::NOT_FOUND);
}

/// Bead mimid-1wgh.12.40: a KeyPackage publication moves the KeyPackage
/// state, and so does a keyMaterial request that hands one out, so the
/// client can replenish: each is a `Changed` naming `KeyPackage` on a
/// subscribed connection.
#[tokio::test]
async fn key_package_changes_are_pushed() {
    let f = fixture(10).await;
    let device = client(ALICE, DAY, &[]);
    let mut watcher = f.live().await;
    watcher.subscribe(None).await;
    let mut live = f.live().await;

    let (before, _) = list(&mut live).await;
    publish(&mut live, &key_package(&device, false), None)
        .await
        .unwrap();
    watcher.changed("KeyPackage").await;
    let (published, _) = list(&mut live).await;
    assert_ne!(published, before);

    let ask = Ask {
        requesting_user: "mimi://c.example/u/carol",
        credential_identity: "mimi://c.example/u/carol",
        target_user: ALICE,
        room_id: "mimi://c.example/r/den",
        required_capabilities: NO_REQUIREMENTS,
    };
    set_consent_decision(
        &f.store,
        &domain(),
        ALICE,
        "mimi://c.example/u/carol",
        Some("mimi://c.example/r/den"),
        ConsentDecision::Grant,
        now_ms(),
    )
    .await;
    f.key_packages
        .serve_key_material(
            &mimid_server::config::Domain::try_from("c.example".to_owned()).unwrap(),
            ALICE,
            &request(&ask),
        )
        .await
        .unwrap();
    watcher.changed("KeyPackage").await;
    let (after, listed) = list(&mut live).await;
    assert!(listed.is_empty(), "the one-time KeyPackage was handed out");
    assert_ne!(after, published);
}

/// Unpadded lowercase RFC 4648 §6 base32, written here as the oracle of
/// Client ids.
fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let (mut out, mut buffer, mut bits) = (String::new(), 0u32, 0);
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buffer >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

/// The leaf signature key of `key_package`, as mls-rs reads it.
fn signature_key(key_package: &[u8]) -> Vec<u8> {
    let message =
        mls_rs::MlsMessage::from_bytes(&[&[0x00, 0x01, 0x00, 0x05][..], key_package].concat())
            .unwrap();
    message
        .into_key_package()
        .unwrap()
        .signing_identity()
        .signature_key
        .to_vec()
}

/// binary-live-stream.md §9.1, §10 (bead mimid-e64f.22): each signature
/// key a KeyPackage binds is one Client record; past maxClients a new
/// key is overQuota; `DestroyClient` unbinds the key with its
/// KeyPackages and frees the place, and moves the Client state.
/// Oracles: the draft's text; ids and keys computed here from mls-rs's
/// KeyPackages (the signature key is the TLS SignaturePublicKey, a
/// one-octet length 32 then the key, and the id the base32 of the SHA-256
/// of those same 33 octets: decision mimid-1wgh.7.8, amended by bead
/// mimid-1wgh.177.1.26).
#[tokio::test]
async fn clients_are_bound_listed_limited_and_destroyed() {
    use sha2::Digest;
    let f = fixture_with(10, Some(2)).await;
    let mut live = f.live().await;
    let devices = [
        client(ALICE, DAY, &[]),
        client(ALICE, DAY, &[]),
        client(ALICE, DAY, &[]),
    ];
    let packages: Vec<Vec<u8>> = devices.iter().map(|d| key_package(d, false)).collect();
    let keys: Vec<Vec<u8>> = packages.iter().map(|kp| signature_key(kp)).collect();
    let encoded = |key: &[u8]| [&[0x20][..], key].concat();
    let ids: Vec<String> = keys
        .iter()
        .map(|key| base32(&sha2::Sha256::digest(encoded(key))))
        .collect();
    let entries = |list: &[ClientEntry]| -> Vec<(String, Vec<u8>)> {
        list.iter()
            .map(|c| (c.client_id.clone(), c.signature_key.clone()))
            .collect()
    };

    assert!(clients(&mut live).await.1.is_empty());
    publish(&mut live, &packages[0], None).await.unwrap();
    let (one_state, one) = clients(&mut live).await;
    assert_eq!(entries(&one), [(ids[0].clone(), encoded(&keys[0]))]);
    // A second KeyPackage of the same key binds nothing new.
    publish(&mut live, &key_package(&devices[0], false), None)
        .await
        .unwrap();
    assert_eq!(clients(&mut live).await.0, one_state);
    publish(&mut live, &packages[1], None).await.unwrap();
    // maxClients is 2: a third key is overQuota.
    let over = publish(&mut live, &packages[2], None).await;
    assert_eq!(refusal(over).0, "overQuota");
    let (two_state, two) = clients(&mut live).await;
    assert_ne!(two_state, one_state);
    assert_eq!(two.len(), 2);

    assert_eq!(
        live.ok(Op::DestroyClient {
            client_id: ids[1].clone(),
        })
        .await,
        AckResult::Done
    );
    let error = live
        .refused(Op::DestroyClient {
            client_id: "nope".to_owned(),
        })
        .await;
    assert_eq!(error.code, code::NOT_FOUND);
    let (after_state, after) = clients(&mut live).await;
    assert_ne!(after_state, two_state);
    assert_eq!(entries(&after), [(ids[0].clone(), encoded(&keys[0]))]);
    // Its KeyPackage went with it; the first key's two stay.
    assert_eq!(list(&mut live).await.1.len(), 2);
    // The place is free: the third key binds now.
    publish(&mut live, &packages[2], None).await.unwrap();
    let (_, now) = clients(&mut live).await;
    let now: Vec<String> = now.into_iter().map(|c| c.client_id).collect();
    assert!(now.contains(&ids[2]) && !now.contains(&ids[1]), "{now:?}");
}

/// `ProviderHello` states maxClients, and leaves it out when the server
/// sets no limit (bead mimid-e64f.22).
#[tokio::test]
async fn the_hello_states_max_clients() {
    for (max, expected) in [(Some(2), Some(2)), (None, None)] {
        let f = fixture_with(10, max).await;
        assert_eq!(f.live().await.hello.max_clients, expected);
    }
}

/// Bead mimid-1wgh.177.1.6: `ProviderHello` states as `credentialTypes`
/// the types the upload check accepts, basic and did_webvh under the
/// server's code points: -01's interim private-use 0xF013 by default, and
/// the configured one otherwise.
#[tokio::test]
async fn the_hello_states_the_accepted_credential_types() {
    let f = fixture(10).await;
    assert_eq!(
        f.live().await.hello.credential_types,
        Some(vec![0x0001, 0xf013])
    );
    assert_eq!(f.key_packages.credential_types(), vec![0x0001, 0xf013]);
    let code_points = mimi_mls::mls_didwebvh::CodePoints::new(0xf008, 0xf014).unwrap();
    let f = fixture_from(10, |k| k.with_did_webvh(code_points)).await;
    assert_eq!(
        f.live().await.hello.credential_types,
        Some(vec![0x0001, 0xf008])
    );
}

/// Clean-room finding C4: `ProviderHello` states maxKeyPackageLifetime, a
/// KeyPackage whose lifetime is longer is refused with a description
/// naming that limit, and one within it is stored.
#[tokio::test]
async fn the_lifetime_limit_is_stated_and_named_in_refusals() {
    let f = fixture(10).await;
    let mut live = f.live().await;
    let limit = live
        .hello
        .max_key_package_lifetime
        .expect("maxKeyPackageLifetime is stated");
    assert_eq!(limit, 365 * DAY + 3600);

    let too_long = key_package(&client(ALICE, limit + DAY, &[]), false);
    let error = publish(&mut live, &too_long, None).await.unwrap_err();
    assert_eq!(
        (error.code.as_str(), error.properties.clone()),
        ("invalidProperties", named("keyPackage"))
    );
    let description = error.detail.unwrap();
    assert!(
        description.contains("maxKeyPackageLifetime") && description.contains(&limit.to_string()),
        "{description}"
    );

    let within = key_package(&client(ALICE, limit - DAY, &[]), false);
    publish(&mut live, &within, None)
        .await
        .expect("a lifetime within the limit is accepted");
}

/// Clean-room finding C5: every refusal of the KeyPackage and Client
/// operations says in its detail which check failed.
#[tokio::test]
async fn refusals_say_which_check_failed() {
    let f = fixture_with(1, Some(10)).await;
    let mut live = f.live().await;
    let device = client(ALICE, DAY, &[]);
    publish(&mut live, &key_package(&device, false), None)
        .await
        .unwrap();
    let over = publish(&mut live, &key_package(&device, false), None)
        .await
        .unwrap_err();
    let junk = publish(&mut live, b"junk", None).await.unwrap_err();
    let no_key_package = live
        .refused(Op::DestroyKeyPackage {
            key_package_ref: vec![0; 3],
        })
        .await;
    let no_client = live
        .refused(Op::DestroyClient {
            client_id: "nope".to_owned(),
        })
        .await;
    for (error, needle) in [
        (&over, "maxKeyPackages (1)"),
        (&junk, "KeyPackage"),
        (&no_key_package, "no KeyPackage"),
        (&no_client, "no Client record"),
    ] {
        let description = error.detail.as_deref().unwrap_or_default();
        assert!(description.contains(needle), "{error:?}");
    }
}

/// docs/design/binary-live-stream.md §7, the KeyPackage and Client
/// bullets (bead mimid-1wgh.177.1.40.4): a KeyPackage published,
/// replaced, destroyed or handed out, and a signature key bound or
/// unbound, each reach a subscribed connection of the account as a
/// `Changed` naming the kinds that moved, with nothing asked on that
/// connection. The agent lists its KeyPackages and Clients only on such
/// a notice, so a change that sends none is never seen: a client whose
/// last KeyPackage went unnoticed is never asked to publish more.
///
/// The hand-out of a last-resort KeyPackage counts too (§9.4: "A
/// KeyPackage handed out moves the KeyPackage state"), although the
/// provider keeps the record: it is not handed out again (§9.4 rule 4),
/// so the client has nothing left to give until it publishes more.
///
/// Each step has a watcher of its own, subscribed after the step before
/// has finished, so a late notice of one step cannot stand in for a
/// missing notice of the next. Waits have no deadline: a provider that
/// sends no notice hangs the test. The one-time hand-out is
/// [`key_package_changes_are_pushed`]'s.
#[tokio::test]
async fn every_key_package_and_client_change_section_7_names_is_pushed() {
    let f = fixture(10).await;
    // `live` and five watchers.
    bind_spare_clients(&f.store, ALICE, 2).await;
    let mut live = f.live().await;
    let watch = || async {
        let mut watcher = f.live().await;
        watcher.subscribe(None).await;
        watcher
    };
    let device = client(ALICE, DAY, &[]);

    // The first KeyPackage of a key: published, and the key bound.
    let mut watcher = watch().await;
    let one_time = key_package(&device, false);
    publish(&mut live, &one_time, None).await.unwrap();
    watcher.changed_all(&["KeyPackage", "Client"]).await;

    // Destroyed.
    let mut watcher = watch().await;
    assert_eq!(
        live.ok(Op::DestroyKeyPackage {
            key_package_ref: reference(&one_time),
        })
        .await,
        AckResult::Done
    );
    watcher.changed("KeyPackage").await;

    // A last-resort KeyPackage, then another that replaces it.
    publish(&mut live, &key_package(&device, true), None)
        .await
        .unwrap();
    let mut watcher = watch().await;
    let last_resort = key_package(&device, true);
    publish(&mut live, &last_resort, None).await.unwrap();
    watcher.changed("KeyPackage").await;
    let (_, listed) = list(&mut live).await;
    assert_eq!(listed.len(), 1, "the second replaced the first");

    // The last-resort KeyPackage handed out: the record stays, and the
    // state moves.
    let (before, _) = list(&mut live).await;
    let mut watcher = watch().await;
    let ask = Ask {
        requesting_user: "mimi://c.example/u/carol",
        credential_identity: "mimi://c.example/u/carol",
        target_user: ALICE,
        room_id: "mimi://c.example/r/den",
        required_capabilities: NO_REQUIREMENTS,
    };
    set_consent_decision(
        &f.store,
        &domain(),
        ALICE,
        "mimi://c.example/u/carol",
        Some("mimi://c.example/r/den"),
        ConsentDecision::Grant,
        now_ms(),
    )
    .await;
    f.key_packages
        .serve_key_material(
            &mimid_server::config::Domain::try_from("c.example".to_owned()).unwrap(),
            ALICE,
            &request(&ask),
        )
        .await
        .unwrap();
    watcher.changed("KeyPackage").await;
    let (after, listed) = list(&mut live).await;
    assert_eq!(listed.len(), 1, "the last-resort KeyPackage is kept");
    assert_ne!(after, before);

    // The key unbound, with its KeyPackage.
    let (_, records) = clients(&mut live).await;
    let records: Vec<_> = records
        .into_iter()
        // A record's id is its client URI's last segment.
        .filter(|record| !record.client_id.starts_with("spare-client-"))
        .collect();
    assert_eq!(records.len(), 1);
    let mut watcher = watch().await;
    assert_eq!(
        live.ok(Op::DestroyClient {
            client_id: records[0].client_id.clone(),
        })
        .await,
        AckResult::Done
    );
    watcher.changed_all(&["KeyPackage", "Client"]).await;
}
