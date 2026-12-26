//! The process-wide cache of verified `did_webvh` logs (bead
//! mimid-1wgh.4.81.41): one log is verified once however many rooms,
//! members, observers and joins see it; and a log that grew resumes from
//! the prefix of the log it grew from (bead mimid-1wgh.4.81.40).
//!
//! Oracles: the logs are written by `mls_didwebvh::controller`; how many
//! times each was verified is counted by [`super::verifications`], keyed
//! by the credential bytes each test builds itself, and every log here has
//! a name no other test uses, so tests running in parallel do not share a
//! count.

use mimid_telemetry::refusals::Refusal;
use mls_didwebvh::controller::{DidLog, Parameters, UpdateKey};
use mls_didwebvh::{
    CodePoints, DidWebvhCredential, PublicKey, Resumption, VerifiedLog, verify_credential,
    verify_credential_from,
};
use openmls::prelude::{Credential, CredentialType};

use super::cache::LOG_CACHE_FALLBACK_SHARE;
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
/// never holds more than its share: here, before any figure for the
/// memory available, its fallback share, which three of these logs fill.
#[test]
fn the_bound_holds_and_evicts_the_least_recently_used() {
    let credentials: Vec<Credential> = (0..5u8)
        .map(|n| {
            let credential = log(&format!("cache-bound-{n}"), 90 + n, &[[n; 32]])
                .credential()
                .expect("credential");
            typed(credential.encode().expect("encode"))
        })
        .collect();
    // What each log weighs, read from a cache with room for all.
    let probe = super::LogCache::new(usize::MAX, 0);
    let weights: Vec<usize> = credentials
        .iter()
        .map(|c| {
            probe.verify(CP, c).expect("verifies").expect("did_webvh");
            probe.weight(c.serialized_content()).expect("cached")
        })
        .collect();
    assert!(weights.iter().all(|&w| w == weights[0]), "{weights:?}");
    let cache = super::LogCache::new(3 * weights[0], 0);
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
    let cache = super::LogCache::new(LOG_CACHE_FALLBACK_SHARE, 2);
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

/// The credential of each version of a log named `name`: `[0]` holds one
/// entry, `[n]` holds `n + 1`, each later entry listing another device.
fn versions(name: &str, seed: u8, entries: usize) -> Vec<DidWebvhCredential> {
    let signer = UpdateKey::from_seed(&[seed; 32]);
    let mut log = log(name, seed, &[[seed; 32]]);
    let mut out = vec![log.credential().expect("credential")];
    for n in 1..entries {
        let device = u8::try_from(n).expect("small");
        log.append(
            &format!("2026-11-20T09:00:{n:02}Z"),
            &Parameters::default(),
            &signer,
            &[[device; 32]],
        )
        .expect("append");
        out.push(log.credential().expect("credential"));
    }
    out
}

fn verify_in(
    cache: &super::LogCache,
    credential: &DidWebvhCredential,
) -> (Vec<u8>, Result<VerifiedLog, super::DidWebvhError>) {
    let content = credential.encode().expect("encode");
    let result = cache
        .verify(CP, &typed(content.clone()))
        .map(|log| VerifiedLog::clone(&log.expect("did_webvh")));
    (content, result)
}

/// Bead mimid-1wgh.4.81.40: a log that grew by one entry resumes from the
/// prefix of the log it grew from, and gives what verifying it in full
/// gives. That only the new entry is parsed and stepped is mls-didwebvh's
/// `a_log_extended_by_one_entry_checks_only_that_entry` and crate-jmap's
/// `resuming_steps_only_the_new_entries`.
#[test]
fn a_log_extended_by_one_entry_resumes_from_its_prefix() {
    let cache = super::LogCache::new(LOG_CACHE_FALLBACK_SHARE, 4);
    let logs = versions("cache-grow", 111, 3);
    let (first, _) = verify_in(&cache, &logs[1]);
    assert_eq!(verifications::resumptions(&first), [Resumption::Full]);
    let (grown, result) = verify_in(&cache, &logs[2]);
    assert_eq!(
        verifications::resumptions(&grown),
        [Resumption::Resumed { entries: 2 }]
    );
    assert_eq!(
        result.expect("verifies"),
        verify_credential(&logs[2]).expect("verifies")
    );
    assert_eq!(cache.prefixes(), 2);
}

/// A log whose earlier entry was changed under an unchanged last entry
/// finds the cached prefix by its key, is refused by it, and is verified
/// in full and refused with the full verifier's error; the rewrite is
/// counted as `did_webvh_log_rewritten`.
#[test]
fn a_modified_earlier_entry_is_verified_in_full_and_refused() {
    let cache = super::LogCache::new(LOG_CACHE_FALLBACK_SHARE, 4);
    let logs = versions("cache-rewrite", 112, 3);
    verify_in(&cache, &logs[2]).1.expect("verifies");
    let text = String::from_utf8(logs[2].did_log().to_vec()).expect("UTF-8");
    let lines: Vec<&str> = text.lines().collect();
    let altered = lines[1].replacen("09:00:01Z", "09:00:02Z", 1);
    assert_ne!(altered, lines[1]);
    let rewritten = DidWebvhCredential::new(
        format!("{}\n{altered}\n{}\n", lines[0], lines[2]).into_bytes(),
        Vec::new(),
    )
    .expect("within limits");

    let before = Refusal::DidWebvhLogRewritten.total();
    let (content, result) = verify_in(&cache, &rewritten);
    assert_eq!(
        verifications::resumptions(&content),
        [Resumption::PrefixMismatch]
    );
    let full = verify_credential(&rewritten).expect_err("refused");
    assert!(
        matches!(&result, Err(super::DidWebvhError::Log(e)) if *e == full),
        "{result:?}"
    );
    assert!(Refusal::DidWebvhLogRewritten.total() > before);
}

/// A truncated log, and a log of the same length whose last entry
/// differs, match no cached prefix and are verified in full.
#[test]
fn a_truncated_log_or_another_last_entry_is_verified_in_full() {
    let cache = super::LogCache::new(LOG_CACHE_FALLBACK_SHARE, 4);
    let logs = versions("cache-fork", 113, 3);
    verify_in(&cache, &logs[2]).1.expect("verifies");

    let (truncated, result) = verify_in(&cache, &logs[1]);
    assert_eq!(verifications::resumptions(&truncated), [Resumption::Full]);
    assert_eq!(
        result.expect("verifies"),
        verify_credential(&logs[1]).expect("verifies")
    );

    // The same first two entries, and a third listing another device.
    let signer = UpdateKey::from_seed(&[113; 32]);
    let mut other = log("cache-fork", 113, &[[113; 32]]);
    other
        .append(
            "2026-11-20T09:00:01Z",
            &Parameters::default(),
            &signer,
            &[[1; 32]],
        )
        .expect("append");
    assert_eq!(other.did_log(), logs[1].did_log());
    other
        .append(
            "2026-11-20T09:00:02Z",
            &Parameters::default(),
            &signer,
            &[[0xee; 32]],
        )
        .expect("append");
    let other = other.credential().expect("credential");
    assert_ne!(other.did_log(), logs[2].did_log());
    // A cache holding only the three-entry log, since the two-entry one
    // verified above is a prefix of this log too.
    let cache = super::LogCache::new(LOG_CACHE_FALLBACK_SHARE, 4);
    verify_in(&cache, &logs[2]).1.expect("verifies");
    let (content, result) = verify_in(&cache, &other);
    assert_eq!(verifications::resumptions(&content), [Resumption::Full]);
    assert_eq!(
        result.expect("verifies"),
        verify_credential(&other).expect("verifies")
    );
}

/// The prefix cache holds at most its capacity.
#[test]
fn the_prefix_bound_holds() {
    let cache = super::LogCache::new(LOG_CACHE_FALLBACK_SHARE, 2);
    for n in 0..4u8 {
        verify_in(
            &cache,
            &versions(&format!("cache-prefix-bound-{n}"), 120 + n, 1)[0],
        )
        .1
        .expect("verifies");
        assert!(cache.prefixes() <= 2);
    }
    assert_eq!(cache.prefixes(), 2);
    assert_eq!(super::cache::PREFIX_CACHE_CAPACITY, 64);
}

/// `count` did_webvh credentials of one-entry logs named `{name}-{n}`.
fn credentials(name: &str, count: usize) -> Vec<Credential> {
    (0..count)
        .map(|n| {
            let credential = log(&format!("{name}-{n}"), 130, &[[1; 32]])
                .credential()
                .expect("credential");
            typed(credential.encode().expect("encode"))
        })
        .collect()
}

/// Bead mimid-hehk.321: the cache holds what fits its share of the
/// available memory, each log weighed by what it takes (bead
/// mimid-hehk.328). 1000 held logs and a burst of 300 that no group
/// holds all stay cached, where the ceiling of bead mimid-hehk.289 (a
/// quarter of the available memory over 16 MiB a log, never below 256)
/// kept 256 for any host with under 16 GiB available. Less memory
/// available evicts the logs no group holds first, then the held ones,
/// down to the share, however few that leaves (bead mimid-hehk.328).
/// Bead mimid-hehk.289: a burst of logs no group holds never evicts a
/// held one, so a Commit's walk over the leaves verifies none again.
#[test]
fn the_cache_holds_what_fits_its_share_of_available_memory() {
    use super::cache::{Holding, LogCache};
    // No prefixes: this test is about the logs.
    let cache: &'static LogCache = Box::leak(Box::new(LogCache::new(LOG_CACHE_FALLBACK_SHARE, 0)));
    let verify = |credential: &Credential| {
        cache
            .verify(CP, credential)
            .expect("verifies")
            .expect("did_webvh");
    };
    let octets = |credentials: &[Credential]| -> usize {
        credentials
            .iter()
            .map(|c| cache.weight(c.serialized_content()).expect("cached"))
            .sum()
    };
    let cached = |credentials: &[Credential]| {
        credentials
            .iter()
            .filter(|c| cache.contains(c.serialized_content()))
            .count()
    };

    // One room of 1000 devices: each Commit walks every leaf.
    let room = credentials("cache-octets-room", 1000);
    // A burst of logs no group holds (KeyPackages, refused joins).
    let burst = credentials("cache-octets-burst", 300);
    cache.set_memory(u64::MAX);
    let mut held = Holding::new(cache);
    held.set(
        CP,
        room.iter()
            .map(|c| c as &dyn crate::backend::CredentialView),
    );
    room.iter().for_each(verify);
    burst.iter().for_each(verify);
    room.iter().for_each(verify);
    for (n, credential) in room.iter().enumerate() {
        assert_eq!(
            verifications::of(credential.serialized_content()),
            1,
            "held log {n} was verified again"
        );
    }
    let (room_octets, burst_octets) = (octets(&room), octets(&burst));
    let share = room_octets + burst_octets;
    assert!(share < 1 << 30, "far below 16 GiB / 4: {share}");
    assert_eq!(cache.set_memory(4 * share as u64), share);
    assert_eq!(cache.len(), 1300, "everything fits the share");
    assert_eq!(cache.octets(), share);

    // Less memory: the logs no group holds go first, down to the share.
    let share = room_octets + burst_octets / 2;
    assert_eq!(cache.set_memory(4 * share as u64), share);
    assert!(cache.octets() <= share, "{} > {share}", cache.octets());
    assert_eq!(cached(&room), 1000, "no held log is evicted");
    let left = cached(&burst);
    assert!((100..=150).contains(&left), "{left} of the burst left");

    // Less than the held logs take: every unheld one goes, then held ones.
    let share = room_octets / 2;
    cache.set_memory(4 * share as u64);
    assert!(cache.octets() <= share, "{} > {share}", cache.octets());
    assert_eq!(cached(&burst), 0);
    assert!((250..=500).contains(&cached(&room)));

    // A share of about ten logs: the most recently used are kept.
    let share = room_octets / 1000 * 10;
    cache.set_memory(4 * share as u64);
    assert!(cache.octets() <= share, "{} > {share}", cache.octets());
    assert!((1..=10).contains(&cache.len()), "{} logs", cache.len());
    assert!(cache.contains(room[999].serialized_content()));

    // No memory at all: nothing is kept.
    cache.set_memory(0);
    assert_eq!(cache.len(), 0);
    assert_eq!(cache.octets(), 0);
}

/// A log whose DID document lists `aliases` `alsoKnownAs` entries, as
/// large as a hostile peer cares to make it, named `{name}`.
fn large_log(name: &str, aliases: usize) -> DidWebvhCredential {
    let signer = UpdateKey::from_seed(&[150; 32]);
    let also_known_as: Vec<String> = (0..aliases).map(|n| format!("x:{n}")).collect();
    DidLog::create_also_known_as(
        "example.com",
        name,
        "2026-11-20T09:00:00Z",
        &Parameters {
            update_keys: Some(vec![signer.multikey()]),
            next_key_hashes: None,
        },
        &signer,
        &[[1; 32]],
        &also_known_as,
    )
    .expect("log")
    .credential()
    .expect("credential")
}

/// Bead mimid-hehk.328: the memory share wins over every count: large
/// logs, far fewer than the 256 a count once kept whatever the share,
/// never weigh more than the share. The share holds a few of these logs
/// with their prefixes.
#[test]
fn hostile_large_logs_never_push_the_weight_past_the_share() {
    use super::cache::{LogCache, PREFIX_CACHE_CAPACITY};
    let logs: Vec<DidWebvhCredential> = (0..12)
        .map(|n| large_log(&format!("cache-hostile-{n}"), 4000))
        .collect();
    let one = verify_credential(&logs[0]).expect("verifies").memory_size()
        + verify_credential_from(None, &logs[0])
            .prefix
            .expect("prefix")
            .memory_size();
    assert!(one > 100_000, "a large log: {one}");
    let share = 3 * one + one / 2;
    let cache = LogCache::new(LOG_CACHE_FALLBACK_SHARE, PREFIX_CACHE_CAPACITY);
    cache.set_memory(4 * share as u64);
    for log in &logs {
        verify_in(&cache, log).1.expect("verifies");
        assert!(cache.octets() <= share, "{} > {share}", cache.octets());
    }
    assert!((1..12).contains(&cache.len()), "{} logs", cache.len());
    assert!(cache.contains(&logs[11].encode().expect("encode")));
}

/// Bead mimid-hehk.331: a cache that knows no figure for the memory
/// available (no source set, a read that gave nothing) is bounded by its
/// fallback share in octets, where it used to be bounded by a count of
/// logs and prefixes only, which large logs could make tens of GiB. The
/// fallback here holds a few of these logs with their prefixes; the
/// process-wide cache's is [`LOG_CACHE_FALLBACK_SHARE`].
///
/// [`LOG_CACHE_FALLBACK_SHARE`]: super::cache::LOG_CACHE_FALLBACK_SHARE
#[test]
fn without_a_memory_figure_large_logs_stay_within_the_fallback_share() {
    use super::cache::{LogCache, PREFIX_CACHE_CAPACITY};
    let logs: Vec<DidWebvhCredential> = (0..12)
        .map(|n| large_log(&format!("cache-fallback-{n}"), 4000))
        .collect();
    let one = verify_credential(&logs[0]).expect("verifies").memory_size()
        + verify_credential_from(None, &logs[0])
            .prefix
            .expect("prefix")
            .memory_size();
    let fallback = 3 * one + one / 2;
    // No `set_memory` and no source: only the fallback bounds it.
    let cache = LogCache::new(fallback, PREFIX_CACHE_CAPACITY);
    for log in &logs {
        verify_in(&cache, log).1.expect("verifies");
        assert!(
            cache.octets() <= fallback,
            "{} > {fallback}",
            cache.octets()
        );
    }
    assert!((1..12).contains(&cache.len()), "{} logs", cache.len());
    assert!(cache.contains(&logs[11].encode().expect("encode")));
    assert_eq!(LOG_CACHE_FALLBACK_SHARE, 256 << 20);
}

/// Bead mimid-hehk.328: the cached prefixes weigh against the same share
/// as the logs: a share the log fits and the log with its prefix does
/// not keeps the log and gives up the prefix, which used to be counted
/// against [`PREFIX_CACHE_CAPACITY`] only.
///
/// [`PREFIX_CACHE_CAPACITY`]: super::cache::PREFIX_CACHE_CAPACITY
#[test]
fn prefixes_weigh_against_the_share() {
    use super::cache::{LogCache, PREFIX_CACHE_CAPACITY};
    let logs = versions("cache-prefix-weigh", 151, 4);
    let cache = LogCache::new(LOG_CACHE_FALLBACK_SHARE, PREFIX_CACHE_CAPACITY);
    cache.set_memory(u64::MAX);
    let (content, _) = verify_in(&cache, &logs[3]);
    let log = cache.weight(&content).expect("cached");
    let prefix = verify_credential_from(None, &logs[3])
        .prefix
        .expect("prefix")
        .memory_size();
    assert_eq!(cache.prefixes(), 1);
    assert!(
        cache.octets() >= log + prefix,
        "{} < {log} + {prefix}",
        cache.octets()
    );

    let cache = LogCache::new(LOG_CACHE_FALLBACK_SHARE, PREFIX_CACHE_CAPACITY);
    let share = log + prefix / 2;
    cache.set_memory(4 * share as u64);
    verify_in(&cache, &logs[3]).1.expect("verifies");
    assert!(cache.octets() <= share, "{} > {share}", cache.octets());
    assert_eq!((cache.len(), cache.prefixes()), (1, 0));
}

/// Bead mimid-hehk.328: a log is weighed by what it takes, not by the
/// most a log of its length could take (128 times its length, bead
/// mimid-hehk.321): a real log weighs a few times its credential.
#[test]
fn a_real_log_weighs_far_less_than_128_times_its_length() {
    let cache = super::LogCache::new(LOG_CACHE_FALLBACK_SHARE, 0);
    cache.set_memory(u64::MAX);
    let (content, _) = verify_in(&cache, &versions("cache-real-weight", 152, 1)[0]);
    let weight = cache.weight(&content).expect("cached");
    assert!(
        weight * 10 < content.len() * 128,
        "{weight} octets for a credential of {}",
        content.len()
    );
}

/// Bead mimid-hehk.328: the cache reads the memory available when it is
/// about to grow, at most once a second, and follows what it reads; a
/// hit reads nothing, and a read that gives nothing keeps the share. The
/// clock is the test's, moved by hand.
#[test]
fn growth_reads_the_memory_available_at_most_once_a_second() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    let reads = Arc::new(AtomicUsize::new(0));
    // 0 stands for a read that gives nothing.
    let available = Arc::new(AtomicU64::new(u64::MAX));
    let millis = Arc::new(AtomicU64::new(0));
    let start = Instant::now();
    let cache = super::LogCache::new(LOG_CACHE_FALLBACK_SHARE, 0);
    let share = cache.set_memory_source(
        Box::new({
            let (reads, available) = (Arc::clone(&reads), Arc::clone(&available));
            move || {
                reads.fetch_add(1, Ordering::SeqCst);
                Some(available.load(Ordering::SeqCst)).filter(|&a| a > 0)
            }
        }),
        Box::new({
            let millis = Arc::clone(&millis);
            move || start + Duration::from_millis(millis.load(Ordering::SeqCst))
        }),
    );
    assert!(share.is_some());
    assert_eq!(reads.load(Ordering::SeqCst), 1, "read once when set");

    let logs = credentials("cache-reread", 8);
    let verify = |n: usize| {
        cache
            .verify(CP, &logs[n])
            .expect("verifies")
            .expect("did_webvh");
    };
    // A burst within the second reads nothing more.
    (0..3).for_each(verify);
    millis.store(999, Ordering::SeqCst);
    verify(3);
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert_eq!(cache.len(), 4);

    // A second on, the next log read again, and the share it gave holds
    // about two logs.
    let two = 2 * cache.weight(logs[0].serialized_content()).expect("cached") + 1;
    available.store(4 * two as u64, Ordering::SeqCst);
    millis.store(1999, Ordering::SeqCst);
    verify(4);
    assert_eq!(reads.load(Ordering::SeqCst), 2);
    assert!(cache.octets() <= two, "{} > {two}", cache.octets());
    assert_eq!(cache.len(), 2);

    // A hit is not growth, however late.
    millis.store(10_000, Ordering::SeqCst);
    verify(4);
    assert_eq!(reads.load(Ordering::SeqCst), 2);

    // A read that gives nothing keeps the share.
    available.store(0, Ordering::SeqCst);
    (5..8).for_each(verify);
    assert_eq!(reads.load(Ordering::SeqCst), 3);
    assert_eq!(cache.len(), 2);
}

/// A Member and an Observer hold their tree's did_webvh credentials from
/// when they are built or start enforcing, take in a joiner's at the
/// merge, and hold nothing once dropped (bead mimid-hehk.289).
#[test]
fn groups_hold_their_leaves_logs_while_they_live() {
    let (alice, alice_log) = did_device("cache-holding-alice", 141);
    let (bob, bob_log) = did_device("cache-holding-bob", 142);
    let held = |content: &[u8]| super::shared().is_held(content);

    let mut a = Member::create(&alice, b"cache-holding-room", &[], &[]).expect("create");
    assert!(held(&alice_log) && !held(&bob_log));
    let bob_kp = bob.key_package(KeyPackageKind::OneTime).expect("bob kp");
    let bundle = a
        .commit(&alice, &[&bob_kp], &[], &[], no_components)
        .expect("add bob");
    assert!(!held(&bob_log), "a pending Commit's joiner is not held yet");
    a.merge_pending_commit(&alice).expect("merge");
    assert!(held(&bob_log));
    let tree = a.ratchet_tree().expect("tree");
    drop(a);
    assert!(!held(&alice_log) && !held(&bob_log));

    let hub_store = Store::open_in_memory().expect("store");
    let ObserverStart { mut observer, .. } =
        Observer::from_group_info(&hub_store, &bundle.group_info, Some(&tree)).expect("hub");
    assert!(!held(&alice_log), "held only once the rules are enforced");
    observer.enforce_did_webvh(CP).expect("hub checks");
    assert!(held(&alice_log) && held(&bob_log));
    drop(observer);
    assert!(!held(&alice_log) && !held(&bob_log));
}

/// The share is a quarter of the available memory, whatever it is;
/// `MemAvailable` is read from `/proc/meminfo`'s text, and a missing or
/// malformed line gives `None`.
#[test]
fn the_share_comes_from_available_memory() {
    use super::cache::mem_available;
    let cache = super::LogCache::new(LOG_CACHE_FALLBACK_SHARE, 1);
    let gib = 1u64 << 30;
    assert_eq!(cache.set_memory(0), 0);
    assert_eq!(cache.set_memory(3), 0);
    assert_eq!(cache.set_memory(16 * gib + 3), (4 * gib) as usize);
    assert_eq!(
        cache.set_memory(u64::MAX),
        usize::try_from(u64::MAX / 4).unwrap_or(usize::MAX)
    );

    let meminfo = "MemTotal:       65536000 kB\nMemFree:  1000 kB\nMemAvailable:   33554432 kB\n";
    assert_eq!(mem_available(meminfo), Some(32 * gib));
    for bad in [
        "",
        "MemTotal: 1 kB\n",
        "MemAvailable: 12\n",
        "MemAvailable: -1 kB\n",
        "MemAvailable: 1.5 kB\n",
        "MemAvailable: 18446744073709551615 kB\n",
        "MemAvailable: \u{200b}1 kB\n",
    ] {
        assert_eq!(mem_available(bad), None, "{bad:?}");
    }
}
