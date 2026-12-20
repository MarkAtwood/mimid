//! The live stream's Consent operations, `ListConsent`, `CreateConsent`,
//! `UpdateConsent` and `DestroyConsent` (docs/design/binary-live-stream.md
//! §11; bead mimid-1wgh.12.43), between two local users and toward a
//! provider this server cannot reach: a request reaches the target's
//! record, the target's decision reaches the requester's record and
//! decides `FetchKeyMaterial`, and bad creates and updates get the
//! draft's refusals.

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/key_packages.rs"]
mod key_packages;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/live.rs"]
mod live;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/update.rs"]
mod update;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{OriginalUri, State};
use axum::http::StatusCode;
use axum::routing::{any, get};
use common::{ROOM_ID, domain};
use mimi_mls::tls_codec::Deserialize;
use mimi_protocol::{ConsentEntry, ConsentOperation, KeyMaterialResponse, KeyMaterialUserCode};
use mimid_live::{AckResult, ConsentEntry as Record, ErrorMessage};
use mimid_server::config::{BaseUrl, Domain};
use mimid_server::follower::Follower;
use mimid_server::follower::key_packages::KeyPackages;
use mimid_server::follower::relay::{LocalUser, Relay};
use mimid_server::hub::{Clock, Hub, SystemClock};
use mimid_server::peer::PeerClient;
use mimid_server::store::{BearerToken, ConsentPatch, Store};
use mimid_server::stream::{self, StreamOptions};

use key_packages::{
    Ask, DAY, NO_REQUIREMENTS, ROOM_REQUIRES, client, key_package_listing, request,
};
use live::{Listener, Live, Op};

const ALICE: &str = "mimi://a.example/u/alice";
const BOB: &str = "mimi://a.example/u/bob";
/// A user of a provider this server cannot reach.
const CAROL: &str = "mimi://c.example/u/carol";

struct Fixture {
    _dir: tempfile::TempDir,
    base: String,
    alice: BearerToken,
    bob: BearerToken,
    follower: Arc<Follower>,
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

async fn fixture() -> Fixture {
    fixture_with(BTreeMap::new()).await
}

/// A fixture whose configured peers are `peers`.
async fn fixture_with(peers: BTreeMap<Domain, BaseUrl>) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open_without_fsync(&dir.path().join("mimid.sqlite"), &domain())
        .await
        .unwrap();
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let peers = || PeerClient::new(&domain(), peers.clone()).unwrap();
    let key_packages = Arc::new(KeyPackages::new(
        store.clone(),
        domain(),
        Arc::clone(&clock),
    ));
    let follower = Arc::new(
        Follower::new(domain(), store.clone(), Arc::clone(&clock))
            .with_peers(peers())
            .with_key_packages(Arc::clone(&key_packages)),
    );
    let hub = Arc::new(
        Hub::open(store.clone(), domain(), Arc::clone(&clock))
            .await
            .unwrap()
            .with_peers(peers())
            .with_local_key_material(Arc::clone(&key_packages) as _),
    );
    follower
        .set_relay(Relay::new(Arc::clone(&hub), peers()))
        .unwrap();

    // alice's room, hosted here, with her Chat bound to it.
    let _room = update::member_room(&hub, ROOM_ID, b"consent-group").await;
    let since = store.follower_next_seq().await.unwrap();
    assert!(
        store
            .add_follower_member(ROOM_ID, &domain(), ALICE, since, 1)
            .await
            .unwrap()
    );
    let mut tokens = Vec::new();
    for user in [ALICE, BOB] {
        let account = store.create_account(&domain(), user, 1).await.unwrap();
        tokens.push(store.issue_token(&account, 2).await.unwrap());
    }
    // One client of bob's with three one-time KeyPackages: each allowed
    // fetch takes one.
    let bob_client = client(BOB, DAY, &[]);
    for _ in 0..3 {
        key_packages
            .upload_key_package(
                &LocalUser::authenticated(&domain(), BOB).unwrap(),
                &key_package_listing(&bob_client, &ROOM_REQUIRES),
            )
            .await
            .unwrap();
    }
    let listener = Listener::bind().await;
    let app = stream::router(
        &BaseUrl::try_from(listener.base.clone()).unwrap(),
        store.clone(),
        hub,
        Arc::clone(&follower),
        StreamOptions::default(),
    )
    .unwrap();
    let base = listener.serve(app);
    let bob = tokens.pop().unwrap();
    let alice = tokens.pop().unwrap();
    Fixture {
        _dir: dir,
        base,
        alice,
        bob,
        follower,
        store,
    }
}

/// A `CreateConsent` of the any-room scope from `requester` to `target`.
fn create(requester: &str, target: &str) -> Op {
    Op::CreateConsent {
        requester_uri: requester.to_owned(),
        target_uri: target.to_owned(),
        room: None,
        requested: None,
        decision: None,
    }
}

/// A `CreateConsent` of `requester`'s scope toward `target`, deciding.
fn decide(requester: &str, target: &str, room: Option<&str>, decision: &str) -> Op {
    Op::CreateConsent {
        requester_uri: requester.to_owned(),
        target_uri: target.to_owned(),
        room: room.map(str::to_owned),
        requested: None,
        decision: Some(decision.to_owned()),
    }
}

impl Fixture {
    async fn open(&self, token: &BearerToken) -> Live {
        Live::open(&self.base, &token.expose_secret()).await
    }

    /// The created record.
    async fn created(&self, token: &BearerToken, op: Op) -> Record {
        match self.open(token).await.ok(op).await {
            AckResult::CreateConsent { record } => record,
            other => panic!("{other:?}"),
        }
    }

    /// The refusal of `op`.
    async fn refused(&self, token: &BearerToken, op: Op) -> ErrorMessage {
        self.open(token).await.refused(op).await
    }

    async fn records(&self, token: &BearerToken) -> Vec<Record> {
        match self.open(token).await.ok(Op::ListConsent).await {
            AckResult::ListConsent { records, .. } => records,
            other => panic!("{other:?}"),
        }
    }

    async fn update(
        &self,
        token: &BearerToken,
        id: &str,
        requested: Option<bool>,
        decision: Option<&str>,
    ) {
        let op = Op::UpdateConsent {
            consent_id: id.to_owned(),
            requested,
            decision: decision.map(|d| Some(d.to_owned())),
        };
        assert_eq!(self.open(token).await.ok(op).await, AckResult::Done);
    }

    /// alice's `FetchKeyMaterial` for bob in ROOM_ID: the userStatus.
    async fn fetch_bob(&self) -> KeyMaterialUserCode {
        let ask = Ask {
            requesting_user: ALICE,
            credential_identity: ALICE,
            target_user: BOB,
            room_id: ROOM_ID,
            required_capabilities: NO_REQUIREMENTS,
        };
        let op = Op::FetchKeyMaterial {
            room: ROOM_ID.to_owned(),
            request: request(&ask),
        };
        match self.open(&self.alice).await.ok(op).await {
            AckResult::FetchKeyMaterial { response } => {
                KeyMaterialResponse::tls_deserialize_exact(response.as_slice())
                    .unwrap()
                    .user_status
            }
            other => panic!("{other:?}"),
        }
    }
}

/// The properties a refusal names.
fn properties(error: &ErrorMessage) -> Vec<&str> {
    error
        .properties
        .iter()
        .flatten()
        .map(String::as_str)
        .collect()
}

#[tokio::test]
async fn a_request_and_a_decision_reach_the_other_local_user() {
    let f = fixture().await;
    // bob follows his states: the request moves his Consent state.
    let mut bob_live = f.open(&f.bob).await;
    bob_live.subscribe(None).await;

    // alice asks bob.
    let created = f.created(&f.alice, create(ALICE, BOB)).await;
    assert!(created.requested, "{created:?}");
    assert_eq!(created.decision, None);
    assert_eq!(created.room, None);
    let alice_id = created.consent_id;

    // bob sees the request, as a change of his Consent state.
    bob_live.changed("Consent").await;
    let bob_records = f.records(&f.bob).await;
    assert_eq!(bob_records.len(), 1);
    assert_eq!(bob_records[0].requester_uri, ALICE);
    assert_eq!(bob_records[0].target_uri, BOB);
    assert!(bob_records[0].requested);
    let bob_id = bob_records[0].consent_id.clone();

    // No decision yet: bob's account is explicit by default, so the
    // fetch is refused until he grants (decision mimid-1wgh.369).
    assert_eq!(f.fetch_bob().await, KeyMaterialUserCode::NoConsent);

    // bob refuses: alice's record shows it, and the fetch is refused.
    f.update(&f.bob, &bob_id, None, Some("revoke")).await;
    let bob_record = &f.records(&f.bob).await[0];
    assert!(!bob_record.requested, "{bob_record:?}");
    let alice_record = &f.records(&f.alice).await[0];
    assert_eq!(alice_record.consent_id, alice_id);
    assert_eq!(alice_record.decision.as_deref(), Some("revoke"));
    assert!(!alice_record.requested);
    assert_eq!(f.fetch_bob().await, KeyMaterialUserCode::NoConsent);

    // A grant for this room comes before the refusal for any room.
    let granted = f
        .created(&f.bob, decide(ALICE, BOB, Some(ROOM_ID), "grant"))
        .await;
    assert_eq!(granted.decision.as_deref(), Some("grant"), "{granted:?}");
    assert_eq!(f.fetch_bob().await, KeyMaterialUserCode::Success);
    let grants = f
        .records(&f.bob)
        .await
        .into_iter()
        .filter(|r| r.decision.as_deref() == Some("grant"))
        .count();
    assert_eq!(grants, 1);

    // A refusal for this room alone is noConsentForThisRoom.
    f.update(&f.bob, &granted.consent_id, None, Some("revoke"))
        .await;
    assert_eq!(
        f.fetch_bob().await,
        KeyMaterialUserCode::NoConsentForThisRoom
    );
}

/// A consent id is the caller's own record or it is `notFound`: bob
/// naming alice's id must not change her record or either account's
/// state (bead mimid-hehk.243; AGENTS.md: each check has a test showing
/// a wrong identity is rejected).
#[tokio::test]
async fn another_accounts_consent_id_is_not_found_and_changes_nothing() {
    let f = fixture().await;
    let alice_record = f.created(&f.alice, create(ALICE, BOB)).await;
    let alice_records = f.records(&f.alice).await;
    let alice_state = f.store.consent_state(ALICE).await.unwrap();
    let bob_records = f.records(&f.bob).await;
    let bob_state = f.store.consent_state(BOB).await.unwrap();
    let id = &alice_record.consent_id;
    assert_eq!(alice_records.len(), 1);
    assert_eq!(&alice_records[0].consent_id, id);

    let update = f
        .refused(
            &f.bob,
            Op::UpdateConsent {
                consent_id: id.clone(),
                requested: Some(false),
                decision: None,
            },
        )
        .await;
    assert_eq!(update.code, "notFound", "{update:?}");
    let destroy = f
        .refused(
            &f.bob,
            Op::DestroyConsent {
                consent_id: id.clone(),
            },
        )
        .await;
    assert_eq!(destroy.code, "notFound", "{destroy:?}");

    // Alice's record and both accounts' states are exactly as they were.
    assert_eq!(f.records(&f.alice).await, alice_records);
    assert_eq!(f.store.consent_state(ALICE).await.unwrap(), alice_state);
    assert_eq!(f.records(&f.bob).await, bob_records);
    assert_eq!(f.store.consent_state(BOB).await.unwrap(), bob_state);
}

/// The store's reads and writes of a consent id are scoped to its owner
/// too: the stream operations check the same condition again in their
/// queries, and `destroy` is not reached through the read's check.
#[tokio::test]
async fn store_consent_lookups_and_writes_are_scoped_to_the_owner() {
    let f = fixture().await;
    let alice_record = f.created(&f.alice, create(ALICE, BOB)).await;
    let alice_records = f.records(&f.alice).await;
    let alice_state = f.store.consent_state(ALICE).await.unwrap();
    let id = &alice_record.consent_id;
    let patch = ConsentPatch {
        requested: Some(false),
        decision: None,
    };

    assert!(f.store.consent_record(BOB, id).await.unwrap().is_none());
    assert!(
        f.store
            .patch_consent_record(BOB, id, patch, 1)
            .await
            .unwrap()
            .is_none()
    );
    assert!(!f.store.destroy_consent_record(BOB, id, 2).await.unwrap());

    // The owner's record is untouched and still readable.
    assert_eq!(f.records(&f.alice).await, alice_records);
    assert_eq!(f.store.consent_state(ALICE).await.unwrap(), alice_state);
    assert!(f.store.consent_record(ALICE, id).await.unwrap().is_some());
}

#[tokio::test]
async fn withdrawing_a_request_clears_it_for_the_target() {
    let f = fixture().await;
    let id = f.created(&f.alice, create(ALICE, BOB)).await.consent_id;
    assert_eq!(f.records(&f.bob).await.len(), 1);

    f.update(&f.alice, &id, Some(false), None).await;
    assert!(!f.records(&f.alice).await[0].requested);
    // bob's record held only the request, so it is gone.
    assert!(f.records(&f.bob).await.is_empty());

    // Asking again, then destroying, cancels too.
    f.update(&f.alice, &id, Some(true), None).await;
    assert_eq!(f.records(&f.bob).await.len(), 1);
    let op = Op::DestroyConsent {
        consent_id: id.clone(),
    };
    assert_eq!(f.open(&f.alice).await.ok(op).await, AckResult::Done);
    assert!(f.records(&f.alice).await.is_empty());
    assert!(f.records(&f.bob).await.is_empty());
}

#[tokio::test]
async fn bad_creates_and_updates_get_the_drafts_refusals() {
    let f = fixture().await;
    let invalid = |error: &ErrorMessage, names: &[&str]| {
        assert_eq!(error.code, "invalidProperties", "{error:?}");
        assert_eq!(properties(error), names, "{error:?}");
    };

    // Neither is alice.
    invalid(
        &f.refused(&f.alice, create(BOB, CAROL)).await,
        &["requesterUri", "targetUri"],
    );
    // Both are alice.
    invalid(
        &f.refused(&f.alice, create(ALICE, ALICE)).await,
        &["requesterUri", "targetUri"],
    );
    // An unknown local user.
    invalid(
        &f.refused(&f.alice, create(ALICE, "mimi://a.example/u/nobody"))
            .await,
        &["targetUri"],
    );
    // Not a user URI.
    invalid(
        &f.refused(&f.alice, create(ALICE, ROOM_ID)).await,
        &["targetUri"],
    );
    // As requester, decision is not alice's to set.
    invalid(
        &f.refused(&f.alice, decide(ALICE, BOB, None, "grant")).await,
        &["decision"],
    );
    // As target, a create needs a decision.
    invalid(
        &f.refused(&f.alice, create(BOB, ALICE)).await,
        &["decision"],
    );
    // A provider this server cannot reach.
    let far = f.refused(&f.alice, create(ALICE, CAROL)).await;
    assert_eq!(far.code, "consentNotSent", "{far:?}");
    assert!(far.detail.is_some(), "{far:?}");
    assert!(f.records(&f.alice).await.is_empty());

    // A second create for one scope names the first.
    let id = f.created(&f.alice, create(ALICE, BOB)).await.consent_id;
    let again = f.refused(&f.alice, create(ALICE, BOB)).await;
    assert_eq!(again.code, "alreadyExists", "{again:?}");
    assert_eq!(again.existing_id.as_deref(), Some(id.as_str()));

    // As requester only `requested` changes; unknown ids are notFound.
    let mut live = f.open(&f.alice).await;
    let decides = live
        .refused(Op::UpdateConsent {
            consent_id: id.clone(),
            requested: None,
            decision: Some(Some("grant".to_owned())),
        })
        .await;
    invalid(&decides, &["decision"]);
    let nope = live
        .refused(Op::UpdateConsent {
            consent_id: "nope".to_owned(),
            requested: Some(false),
            decision: None,
        })
        .await;
    assert_eq!(nope.code, "notFound", "{nope:?}");
    let nope = live
        .refused(Op::DestroyConsent {
            consent_id: "nope".to_owned(),
        })
        .await;
    assert_eq!(nope.code, "notFound", "{nope:?}");
}

/// What a peer saw: the path and the body of each consent request.
type Seen = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

/// Starts a peer for c.example that answers every consent request with
/// `status`; returns the peers map naming it and its log.
async fn peer(status: StatusCode) -> (BTreeMap<Domain, BaseUrl>, Seen) {
    async fn record(
        State((seen, status)): State<(Seen, StatusCode)>,
        OriginalUri(uri): OriginalUri,
        body: Bytes,
    ) -> StatusCode {
        seen.lock()
            .unwrap()
            .push((uri.path().to_owned(), body.to_vec()));
        status
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let directory = format!(
        "{{\"requestConsent\": \"{base}/v1/requestConsent/{{targetDomain}}\", \
          \"updateConsent\": \"{base}/v1/updateConsent/{{requesterDomain}}\"}}"
    );
    let seen: Seen = Arc::default();
    let app = Router::new()
        .route(
            "/.well-known/mimi-protocol-directory",
            get(move || async move { directory }),
        )
        .fallback(any(record))
        .with_state((Arc::clone(&seen), status));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let peers = BTreeMap::from([(
        Domain::try_from("c.example".to_owned()).unwrap(),
        BaseUrl::try_from(base).unwrap(),
    )]);
    (peers, seen)
}

#[tokio::test]
async fn entries_for_another_provider_go_to_its_consent_endpoints() {
    let (peers, seen) = peer(StatusCode::ACCEPTED).await;
    let f = fixture_with(peers).await;

    // alice asks carol: a requestConsent `request` to c.example.
    let asked = f
        .created(
            &f.alice,
            Op::CreateConsent {
                requester_uri: ALICE.to_owned(),
                target_uri: CAROL.to_owned(),
                room: Some(ROOM_ID.to_owned()),
                requested: None,
                decision: None,
            },
        )
        .await;
    assert!(asked.requested, "{asked:?}");
    // bob grants carol in advance: an updateConsent `grant`.
    let granted = f.created(&f.bob, decide(CAROL, BOB, None, "grant")).await;
    assert_eq!(granted.decision.as_deref(), Some("grant"), "{granted:?}");

    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].0, "/v1/requestConsent/c.example");
    let entry = ConsentEntry::tls_deserialize_exact(seen[0].1.as_slice()).unwrap();
    assert_eq!(entry.consent_operation, ConsentOperation::Request);
    assert_eq!(entry.requester_uri.as_str(), ALICE);
    assert_eq!(entry.target_uri.as_str(), CAROL);
    assert_eq!(entry.room_id.as_ref().map(|r| r.as_str()), Some(ROOM_ID));
    assert_eq!(seen[1].0, "/v1/updateConsent/c.example");
    let entry = ConsentEntry::tls_deserialize_exact(seen[1].1.as_slice()).unwrap();
    assert_eq!(entry.consent_operation, ConsentOperation::Grant);
    assert_eq!(entry.requester_uri.as_str(), CAROL);
    assert_eq!(entry.target_uri.as_str(), BOB);
    assert_eq!(entry.room_id, None);
    assert!(entry.client_key_packages.is_empty());
}

#[tokio::test]
async fn a_peer_that_does_not_know_the_user_is_invalid_properties() {
    let (peers, _seen) = peer(StatusCode::NOT_FOUND).await;
    let f = fixture_with(peers).await;
    let refused = f.refused(&f.alice, create(ALICE, CAROL)).await;
    assert_eq!(refused.code, "invalidProperties", "{refused:?}");
    assert_eq!(properties(&refused), ["targetUri"]);
    assert!(f.records(&f.alice).await.is_empty());
}

/// docs/design/binary-live-stream.md §7, the Consent bullet (bead
/// mimid-1wgh.177.1.40.4): a Consent record created, changed or destroyed
/// by the account's own requests on another connection, and one created
/// or changed by a request or decision from another provider (§11.7),
/// each reach a subscribed connection of the account as a `Changed`
/// naming Consent, with nothing asked on that connection. The agent lists
/// its Consent records only on such a notice, so a change that sends
/// none is never seen.
///
/// The other user is carol of c.example, so that no record of a local
/// user moves with alice's and wakes her connection by chance. Each step
/// has a watcher of its own, subscribed after the step before has
/// finished. Waits have no deadline: a provider that sends no notice
/// hangs the test.
#[tokio::test]
async fn every_consent_change_section_7_names_is_pushed() {
    let (peers, _seen) = peer(StatusCode::ACCEPTED).await;
    let f = fixture_with(peers).await;
    // `live` and five watchers.
    bind_spare_clients(&f.store, ALICE, 2).await;
    let mut live = f.open(&f.alice).await;
    let watch = || async {
        let mut watcher = f.open(&f.alice).await;
        watcher.subscribe(None).await;
        watcher
    };

    // Created: alice asks carol.
    let mut watcher = watch().await;
    let AckResult::CreateConsent { record } = live.ok(create(ALICE, CAROL)).await else {
        panic!("not created");
    };
    watcher.changed("Consent").await;

    // Changed: alice withdraws the request.
    let mut watcher = watch().await;
    let withdraw = Op::UpdateConsent {
        consent_id: record.consent_id.clone(),
        requested: Some(false),
        decision: None,
    };
    assert_eq!(live.ok(withdraw).await, AckResult::Done);
    watcher.changed("Consent").await;

    // Destroyed.
    let mut watcher = watch().await;
    let destroy = Op::DestroyConsent {
        consent_id: record.consent_id,
    };
    assert_eq!(live.ok(destroy).await, AckResult::Done);
    watcher.changed("Consent").await;

    // From c.example: carol asks alice, then grants alice.
    let c_example = Domain::try_from("c.example".to_owned()).unwrap();
    let entry = |operation, requester: &str, target: &str| {
        use mimi_mls::tls_codec::Serialize;
        ConsentEntry {
            consent_operation: operation,
            requester_uri: mimi_protocol::IdentifierUri::new(requester).unwrap(),
            target_uri: mimi_protocol::IdentifierUri::new(target).unwrap(),
            room_id: None,
            client_key_packages: vec![],
            consent_extensions: mimi_mls::wire::AppDataDictionary::new(&[]).unwrap(),
        }
        .tls_serialize_detached()
        .unwrap()
    };
    let mut watcher = watch().await;
    f.follower
        .request_consent(
            "a.example",
            &c_example,
            &entry(ConsentOperation::Request, CAROL, ALICE),
        )
        .await
        .unwrap();
    watcher.changed("Consent").await;
    let mut watcher = watch().await;
    f.follower
        .update_consent(
            "a.example",
            &c_example,
            &entry(ConsentOperation::Grant, ALICE, CAROL),
        )
        .await
        .unwrap();
    watcher.changed("Consent").await;
}

/// The policy operations name no user: each acts on the authenticated
/// account, so Alice's `SetConsentPolicy` cannot change Bob's policy
/// (decision mimid-1wgh.369).
#[tokio::test]
async fn consent_policy_operations_are_bound_to_the_caller() {
    use mimid_live::Op;
    use mimid_server::store::ConsentMode;

    let f = fixture().await;
    assert_eq!(
        f.store.consent_mode(ALICE).await.unwrap(),
        Some(ConsentMode::Explicit),
        "new accounts are explicit"
    );
    assert_eq!(
        f.store.consent_mode(BOB).await.unwrap(),
        Some(ConsentMode::Explicit)
    );

    let mut alice = f.open(&f.alice).await;
    assert_eq!(
        alice.ok(Op::GetConsentPolicy).await,
        AckResult::GetConsentPolicy {
            consent_mode: "explicit".to_owned()
        }
    );
    assert_eq!(
        alice
            .ok(Op::SetConsentPolicy {
                consent_mode: "implicit".to_owned()
            })
            .await,
        AckResult::Done
    );
    assert_eq!(
        alice.ok(Op::GetConsentPolicy).await,
        AckResult::GetConsentPolicy {
            consent_mode: "implicit".to_owned()
        }
    );
    assert_eq!(
        f.store.consent_mode(ALICE).await.unwrap(),
        Some(ConsentMode::Implicit)
    );
    assert_eq!(
        f.store.consent_mode(BOB).await.unwrap(),
        Some(ConsentMode::Explicit),
        "the operation has no user field, so Bob is untouched"
    );
}
