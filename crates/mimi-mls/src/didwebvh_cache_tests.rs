//! The process-wide cache of verified `did_webvh` logs (bead
//! mimid-1wgh.4.81.41): one log is verified once however many rooms,
//! members, observers and joins see it.
//!
//! Oracles: the logs are written by `mls_didwebvh::controller`; how many
//! times each was verified is counted by [`super::verifications`], keyed
//! by the credential bytes each test builds itself, and every log here has
//! a name no other test uses, so tests running in parallel do not share a
//! count.

use mls_didwebvh::controller::{DidLog, Parameters, UpdateKey};
use mls_didwebvh::{CodePoints, DidWebvhCredential, PublicKey, verify_credential};
use openmls::prelude::{Credential, CredentialType};

use super::verifications;
use crate::member::{ComponentOp, Member};
use crate::observer::{Observer, ObserverStart};
use crate::{ErrorSource, Identity, KeyPackageKind, Store};

const CP: CodePoints = CodePoints::DEFAULT;

fn no_components(
    component_id: u16,
    _current: Option<&[u8]>,
    _op: ComponentOp<'_>,
) -> Result<Option<Vec<u8>>, ErrorSource> {
    Err(format!("unexpected AppDataUpdate for {component_id:#06x}").into())
}

fn key(identity: &Identity) -> PublicKey {
    identity
        .signature_public_key()
        .try_into()
        .expect("Ed25519 key")
}

/// A log named `name` listing `devices`, signed by an update key from
/// `seed`.
pub(super) fn log(name: &str, seed: u8, devices: &[PublicKey]) -> DidLog {
    let signer = UpdateKey::from_seed(&[seed; 32]);
    DidLog::create(
        "example.com",
        name,
        "2026-11-20T09:00:00Z",
        &Parameters {
            update_keys: Some(vec![signer.multikey()]),
            next_key_hashes: None,
        },
        &signer,
        devices,
    )
    .expect("log")
}

/// A device whose identity carries the one-device log `name`, and that
/// log's credential content.
fn did_device(name: &str, seed: u8) -> (Identity, Vec<u8>) {
    let mut identity =
        Identity::generate(b"unset", Store::open_in_memory().expect("store")).expect("identity");
    let credential: DidWebvhCredential = log(name, seed, &[key(&identity)])
        .credential()
        .expect("credential");
    let content = credential.encode().expect("encode");
    identity
        .set_did_webvh_credential(CP, credential)
        .expect("set credential");
    (identity, content)
}

/// Alice creates two rooms and adds Bob to both; Bob joins both by
/// Welcome; a hub observes both; Carol joins both by external Commit, and
/// Alice processes each. Before the shared cache each room, each Welcome
/// and each external join verified every log again.
#[test]
fn one_log_in_two_rooms_is_verified_once() {
    let (alice, alice_log) = did_device("cache-rooms-alice", 71);
    let (bob, bob_log) = did_device("cache-rooms-bob", 72);
    let (carol, carol_log) = did_device("cache-rooms-carol", 73);

    for room in [&b"cache-room-1"[..], b"cache-room-2"] {
        let mut a = Member::create(&alice, room, &[], &[]).expect("create");
        let bob_kp = bob.key_package(KeyPackageKind::OneTime).expect("bob kp");
        let bundle = a
            .commit(&alice, &[&bob_kp], &[], &[], no_components)
            .expect("add bob");
        a.merge_pending_commit(&alice).expect("merge");
        let tree = a.ratchet_tree().expect("tree");
        let welcome = bundle.welcome.expect("Welcome");
        Member::join_welcome(&bob, &welcome, Some(&tree)).expect("bob joins");

        let hub_store = Store::open_in_memory().expect("store");
        let ObserverStart { mut observer, .. } =
            Observer::from_group_info(&hub_store, &bundle.group_info, Some(&tree)).expect("hub");
        observer.enforce_did_webvh(CP).expect("hub checks");

        let joined =
            Member::join_external(&carol, &bundle.group_info, Some(&tree)).expect("carol joins");
        a.process(&alice, &joined.commit_bundle.commit, no_components)
            .expect("alice accepts carol");
    }

    for (who, content) in [
        ("alice", &alice_log),
        ("bob", &bob_log),
        ("carol", &carol_log),
    ] {
        assert_eq!(
            verifications::of(content),
            1,
            "{who}'s log was verified more than once"
        );
    }
}

/// The paths that built a fresh cache for each call (a Welcome's check of
/// its tree, the Welcome's signer, an external join's checks) find a log
/// that another room already verified.
#[test]
fn welcome_and_external_join_hit_the_shared_cache() {
    let (alice, alice_log) = did_device("cache-paths-alice", 81);
    let (bob, bob_log) = did_device("cache-paths-bob", 82);
    let (carol, carol_log) = did_device("cache-paths-carol", 83);
    for identity in [&alice, &bob, &carol] {
        super::shared()
            .verify(CP, &identity.credential_with_key().credential)
            .expect("verifies")
            .expect("did_webvh");
    }

    let mut a = Member::create(&alice, b"cache-paths-room", &[], &[]).expect("create");
    let bob_kp = bob.key_package(KeyPackageKind::OneTime).expect("bob kp");
    let bundle = a
        .commit(&alice, &[&bob_kp], &[], &[], no_components)
        .expect("add bob");
    a.merge_pending_commit(&alice).expect("merge");
    let tree = a.ratchet_tree().expect("tree");
    Member::join_welcome(&bob, &bundle.welcome.expect("Welcome"), Some(&tree)).expect("bob joins");
    Member::join_external(&carol, &bundle.group_info, Some(&tree)).expect("carol joins");

    for (who, content) in [
        ("alice", &alice_log),
        ("bob", &bob_log),
        ("carol", &carol_log),
    ] {
        assert_eq!(
            verifications::of(content),
            1,
            "{who}'s log was verified again"
        );
    }
}

fn typed(content: Vec<u8>) -> Credential {
    Credential::new(CredentialType::from(CP.credential_type()), content)
}

/// A full cache evicts its least recently used log, one at a time, and
/// never holds more than its capacity.
#[test]
fn the_bound_holds_and_evicts_the_least_recently_used() {
    let cache = super::LogCache::new(3);
    let credentials: Vec<Credential> = (0..5u8)
        .map(|n| {
            let credential = log(&format!("cache-bound-{n}"), 90 + n, &[[n; 32]])
                .credential()
                .expect("credential");
            typed(credential.encode().expect("encode"))
        })
        .collect();
    let verify = |n: usize| {
        cache
            .verify(CP, &credentials[n])
            .expect("verifies")
            .expect("did_webvh");
    };
    let held = |n: usize| cache.contains(credentials[n].serialized_content());
    verify(0);
    verify(1);
    verify(2);
    assert_eq!(cache.len(), 3);
    // 0 is used again, so 1 is now the least recently used.
    verify(0);
    verify(3);
    assert_eq!(cache.len(), 3);
    assert!(held(0) && !held(1) && held(2) && held(3));
    verify(4);
    assert_eq!(cache.len(), 3);
    assert!(held(0) && !held(2) && held(3) && held(4));
    assert_eq!(super::cache::LOG_CACHE_CAPACITY, 256);
}

/// A miss, a hit and a refusal each give what verifying without a cache
/// gives.
#[test]
fn cached_results_equal_uncached_verification() {
    let good = log("cache-equal-good", 101, &[[7; 32]])
        .credential()
        .expect("credential");
    let content = good.encode().expect("encode");
    let uncached = verify_credential(&good).expect("verifies");
    let cache = super::LogCache::new(2);
    for _ in 0..2 {
        let cached = cache
            .verify(CP, &typed(content.clone()))
            .expect("verifies")
            .expect("did_webvh");
        assert_eq!(*cached, uncached);
    }

    // The same log with one octet of its first timestamp changed is refused,
    // the same way each time.
    let mut tampered_log = good.did_log().to_vec();
    let at = tampered_log
        .iter()
        .position(|&b| b == b'Z')
        .expect("a timestamp");
    tampered_log[at - 1] ^= 1;
    let tampered =
        DidWebvhCredential::new(tampered_log, good.witness_file().to_vec()).expect("in limits");
    let uncached = verify_credential(&tampered).expect_err("refused");
    let content = tampered.encode().expect("encode");
    for _ in 0..2 {
        let cached = cache
            .verify(CP, &typed(content.clone()))
            .expect_err("refused");
        assert!(
            matches!(&cached, super::DidWebvhError::Log(e) if *e == uncached),
            "{cached:?} != {uncached:?}"
        );
    }
    assert_eq!(cache.len(), 1, "a refusal is not cached");

    // Another credential type is not a did_webvh credential.
    let basic = Credential::new(CredentialType::Basic, b"alice".to_vec());
    assert!(cache.verify(CP, &basic).expect("not ours").is_none());
}
