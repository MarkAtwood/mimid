//! [`verify_credential_from`] against [`verify_credential`] (bead
//! mimid-1wgh.4.81.40; decision mimid-1wgh.228).
//!
//! Oracles: [`verify_credential`], the full verification, which the DIF
//! suite tests (`tests/dif_suite.rs`) check against independent
//! implementations; the logs are the DIF suite's and logs written by
//! [`crate::controller`]. How many lines the profile checks parsed is
//! counted by [`super::PROFILE_CHECKED`]; that the did:webvh steps resume
//! from the prefix is crate-jmap's `resuming_steps_only_the_new_entries`.

use std::path::Path;

use super::*;
use crate::controller::{DidLog, Parameters, UpdateKey};

fn checked() -> usize {
    PROFILE_CHECKED.with(std::cell::Cell::get)
}

fn time(n: usize) -> String {
    format!("2026-11-20T09:{:02}:{:02}Z", n / 60, n % 60)
}

/// A log of `entries` entries, each listing one device, signed by one
/// update key from `seed`.
fn controller_log(seed: u8, entries: usize) -> DidLog {
    let signer = UpdateKey::from_seed(&[seed; 32]);
    let mut log = DidLog::create(
        "example.com",
        &format!("resume-{seed}"),
        &time(0),
        &Parameters {
            update_keys: Some(vec![signer.multikey()]),
            next_key_hashes: None,
            portable: false,
        },
        &signer,
        &[[seed; 32]],
    )
    .expect("create");
    for n in 1..entries {
        let device = u8::try_from(n % 256).expect("small");
        log.append(&time(n), &Parameters::default(), &signer, &[[device; 32]])
            .expect("append");
    }
    log
}

/// The credential holding the first `k` lines of `log`.
fn first_lines(log: &[u8], witness: &[u8], k: usize) -> DidWebvhCredential {
    let head: Vec<u8> = log
        .split_inclusive(|&b| b == b'\n')
        .take(k)
        .flatten()
        .copied()
        .collect();
    DidWebvhCredential::new(head, witness.to_vec()).expect("within limits")
}

fn prefix_of(credential: &DidWebvhCredential) -> LogPrefix {
    verify_credential_from(None, credential)
        .prefix
        .expect("verifies")
}

#[test]
fn a_log_extended_by_one_entry_checks_only_that_entry() {
    let log = controller_log(1, 3).did_log();
    let prefix = prefix_of(&first_lines(&log, b"", 2));
    assert_eq!(prefix.entry_count(), 2);
    let full = DidWebvhCredential::new(log, Vec::new()).expect("within limits");

    let before = checked();
    let resumed = verify_credential_from(Some(&prefix), &full);
    assert_eq!(checked() - before, 1, "only the new entry is parsed");
    assert_eq!(resumed.resumption, Resumption::Resumed { entries: 2 });
    assert_eq!(resumed.result, verify_credential(&full));
    assert_eq!(resumed.prefix.expect("prefix").entry_count(), 3);
}

#[test]
fn a_modified_earlier_entry_is_verified_in_full_and_refused() {
    let log = controller_log(2, 3).did_log();
    let prefix = prefix_of(&first_lines(&log, b"", 2));
    let text = String::from_utf8(log).expect("UTF-8");
    let lines: Vec<&str> = text.lines().collect();
    // The second entry's versionTime moves by a second; the third entry is
    // unchanged, and its entryHash no longer chains to the second.
    let altered = lines[1].replacen(&time(1), "2026-11-20T09:00:59Z", 1);
    assert_ne!(altered, lines[1]);
    let changed = DidWebvhCredential::new(
        format!("{}\n{altered}\n{}\n", lines[0], lines[2]).into_bytes(),
        Vec::new(),
    )
    .expect("within limits");

    let before = checked();
    let outcome = verify_credential_from(Some(&prefix), &changed);
    assert_eq!(outcome.resumption, Resumption::PrefixMismatch);
    assert_eq!(checked() - before, 1 + 3, "the new line, then every line");
    let full = verify_credential(&changed);
    assert!(full.is_err(), "{full:?}");
    assert_eq!(outcome.result, full);
    assert!(outcome.prefix.is_none());
}

#[test]
fn a_truncated_log_or_another_last_entry_takes_the_full_path() {
    let log = controller_log(3, 3).did_log();
    let prefix = prefix_of(&first_lines(&log, b"", 3));

    let truncated = first_lines(&log, b"", 2);
    let outcome = verify_credential_from(Some(&prefix), &truncated);
    assert_eq!(outcome.resumption, Resumption::PrefixMismatch);
    assert_eq!(outcome.result, verify_credential(&truncated));
    assert_eq!(outcome.prefix.expect("verifies").entry_count(), 2);

    // The same first two entries and a different third: another device.
    let mut other = DidLog::create(
        "example.com",
        "resume-3",
        &time(0),
        &Parameters {
            update_keys: Some(vec![UpdateKey::from_seed(&[3; 32]).multikey()]),
            next_key_hashes: None,
            portable: false,
        },
        &UpdateKey::from_seed(&[3; 32]),
        &[[3; 32]],
    )
    .expect("create");
    let signer = UpdateKey::from_seed(&[3; 32]);
    other
        .append(&time(1), &Parameters::default(), &signer, &[[1; 32]])
        .expect("append");
    other
        .append(&time(2), &Parameters::default(), &signer, &[[0xee; 32]])
        .expect("append");
    let other_log = other.did_log();
    assert_eq!(first_lines(&other_log, b"", 2), first_lines(&log, b"", 2));
    let other = DidWebvhCredential::new(other_log, Vec::new()).expect("within limits");
    let outcome = verify_credential_from(Some(&prefix), &other);
    assert_eq!(outcome.resumption, Resumption::PrefixMismatch);
    assert_eq!(outcome.result, verify_credential(&other));
    assert!(outcome.result.is_ok());
}

/// Checks that resuming `credential` from every prefix of `splits` gives
/// what verifying it in full gives.
fn assert_resuming_equals_full(context: &str, credential: &DidWebvhCredential, splits: &[usize]) {
    let full = verify_credential(credential);
    for &k in splits {
        let head = first_lines(credential.did_log(), credential.witness_file(), k);
        let Some(prefix) = verify_credential_from(None, &head).prefix else {
            continue;
        };
        let outcome = verify_credential_from(Some(&prefix), credential);
        assert_eq!(outcome.result, full, "{context} k={k}");
        if full.is_ok() {
            assert_eq!(
                outcome.resumption,
                Resumption::Resumed { entries: k },
                "{context} k={k}"
            );
        }
    }
}

/// Property: for the DIF suite's logs at every split point, and for
/// generated logs of random length at random split points, resuming gives
/// what verifying the whole log gives. The generator is a fixed-seed
/// xorshift, so a failure repeats.
#[test]
fn resuming_at_any_split_point_equals_full_verification() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/dif-didwebvh-test-suite");
    let mut suite = 0;
    for scenario in std::fs::read_dir(&root).expect("fixtures") {
        let scenario = scenario.expect("entry").path();
        if !scenario.is_dir() {
            continue;
        }
        for implementation in std::fs::read_dir(&scenario).expect("scenario") {
            let dir = implementation.expect("entry").path();
            let Ok(log) = std::fs::read(dir.join("did.jsonl")) else {
                continue;
            };
            let witness = std::fs::read(dir.join("did-witness.json")).unwrap_or_default();
            let credential = DidWebvhCredential::new(log, witness).expect("within limits");
            let count = credential
                .did_log()
                .split_inclusive(|&b| b == b'\n')
                .count();
            let splits: Vec<usize> = (1..=count).collect();
            assert_resuming_equals_full(&dir.display().to_string(), &credential, &splits);
            suite += 1;
        }
    }
    assert!(suite >= 80, "{suite} suite logs");

    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = |bound: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state % u64::try_from(bound).expect("small")).expect("small")
    };
    for case in 0..24u8 {
        let entries = 1 + next(8);
        let credential = controller_log(100 + case, entries)
            .credential()
            .expect("credential");
        let splits = [1 + next(entries), 1 + next(entries)];
        assert_resuming_equals_full(&format!("generated {case}"), &credential, &splits);
    }
}

/// Bead mimid-hehk.328: a real log is weighed by what its verification
/// built, a few times its length, not the 128 times its length a cache
/// assumed for any log; a prefix grows with every entry's document. The
/// documents' sizes, measured with a counting allocator, are in
/// `crate::memory`'s tests and module notes.
#[test]
fn a_real_logs_memory_is_a_few_times_its_length() {
    let one = controller_log(41, 1).credential().expect("credential");
    let length = one.did_log().len();
    let log = verify_credential(&one).expect("verifies");
    let size = log.memory_size();
    assert!(
        (length / 2..length * 8).contains(&size),
        "{size} octets for a log of {length}"
    );
    let first = prefix_of(&one).memory_size();
    assert!(first >= size / 2, "{first} for one entry beside {size}");

    let five = controller_log(41, 5).credential().expect("credential");
    let grown = prefix_of(&five).memory_size();
    assert!(
        grown > 3 * first,
        "{grown} for five entries, {first} for one"
    );
    // The head's document only: about one entry's.
    let head = verify_credential(&five).expect("verifies").memory_size();
    assert!(
        head < 2 * size,
        "{head} for the head of five, {size} of one"
    );
}
