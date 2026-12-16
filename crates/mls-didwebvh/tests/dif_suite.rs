//! The DIF did:webvh test suite's logs (`tests/fixtures/dif-didwebvh-test-suite`,
//! see its PROVENANCE) through the draft's verification.
//!
//! Oracle: the suite's own outcomes. Each positive scenario was generated
//! and resolved by independent did:webvh implementations; each negative
//! one is invalid per its README and did:webvh v1.0. On top of that, the
//! draft changes some outcomes, and these tests say which and why:
//!
//! - logs without a final LF (the dart and java implementations) fail the
//!   profile's "each line ending in a single LF";
//! - `negative-versiontime-future` (entry 2 at 9999-06-15, entry 3 at
//!   2000-01-03) fails at entry 3, for going backwards, and not at entry
//!   2: §Log Verification change 3 forbids comparing `versionTime` with a
//!   clock but keeps the strict increase;
//! - `deactivate` fails §Log Verification change 5.
//!
//! Five negative scenarios upstream are `resolve-did` inputs, not logs:
//! their `ts/did.jsonl` is empty and `rust/did.jsonl` is one LF. They are
//! skipped by name here; `tests/vectors/generate.mjs` gives each the same
//! hostile `state.id` in a real signed log, and `tests/vectors.rs` checks
//! the exact refusal.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use jmap_did_types::WebvhError;
use mls_didwebvh::{DidWebvhCredential, LogError, verify_credential};

/// Upstream scenarios whose artifact is a DID string to resolve, with no
/// log to verify. Keep this list exact: a new nonblank log under one of
/// these names must remove the skip and gain an expected [`LogError`].
const UPSTREAM_RESOLVE_ONLY: &[&str] = &[
    "negative-fragment-leaks-into-domain",
    "negative-lowercase-pct-port-ip",
    "negative-path-traversal-did",
    "negative-pct-encoded-ip-host",
    "negative-pct-encoded-traversal",
];

const SKIP_REASON: &str = "upstream's resolve-did scenario supplies a hostile DID string, not a log: ts/did.jsonl is empty and rust/did.jsonl is one LF; tests/vectors/generate.mjs carries that DID as state.id instead";

fn skip_reason(scenario: &str) -> Option<&'static str> {
    UPSTREAM_RESOLVE_ONLY
        .contains(&scenario)
        .then_some(SKIP_REASON)
}

fn expected_negative(scenario: &str) -> LogError {
    let webvh = |entry, source| LogError::Webvh { entry, source };
    match scenario {
        "negative-cross-did-witness-replay" => webvh(2, WebvhError::WitnessThreshold),
        "negative-did-key-body-fragment-mismatch" => webvh(0, WebvhError::InvalidProof),
        "negative-duplicate-witness-ids" => webvh(
            0,
            WebvhError::InvalidParameter {
                name: "witness".to_owned(),
            },
        ),
        "negative-portable-scid-swap" => webvh(0, WebvhError::InvalidDid),
        "negative-pre-rotation-omit-updatekeys" => webvh(2, WebvhError::PreRotation),
        "negative-scid-mismatch-genesis" => webvh(0, WebvhError::InvalidDid),
        "negative-unknown-method-version" => webvh(0, WebvhError::UnsupportedMethod),
        "negative-versiontime-future" => webvh(3, WebvhError::InvalidVersionTime),
        "negative-versiontime-non-monotonic" => webvh(2, WebvhError::InvalidVersionTime),
        "negative-witness-update-threshold-not-met" => webvh(2, WebvhError::WitnessThreshold),
        "negative-wrong-cryptosuite" => webvh(0, WebvhError::InvalidProof),
        "negative-zero-witness-threshold" => webvh(
            0,
            WebvhError::InvalidParameter {
                name: "witness".to_owned(),
            },
        ),
        _ => {
            panic!("no expected LogError for {scenario}; add one or skip it by name with a reason")
        }
    }
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/dif-didwebvh-test-suite")
}

fn credential(dir: &Path) -> DidWebvhCredential {
    let log = std::fs::read(dir.join("did.jsonl")).expect("did.jsonl");
    let witness = std::fs::read(dir.join("did-witness.json")).unwrap_or_default();
    DidWebvhCredential::new(log, witness).expect("within limits")
}

fn verify(dir: &Path) -> Result<mls_didwebvh::VerifiedLog, LogError> {
    verify_credential(&credential(dir))
}

fn is_blank(log: &[u8]) -> bool {
    log.iter().all(|b| b.is_ascii_whitespace())
}

fn dirs() -> Vec<(String, String, PathBuf)> {
    let mut out = Vec::new();
    for scenario in std::fs::read_dir(root()).expect("fixtures") {
        let scenario = scenario.expect("entry").path();
        if !scenario.is_dir() {
            continue;
        }
        for implementation in std::fs::read_dir(&scenario).expect("scenario") {
            let implementation = implementation.expect("entry").path();
            let name = |p: &Path| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("")
                    .to_owned()
            };
            out.push((name(&scenario), name(&implementation), implementation));
        }
    }
    out.sort();
    out
}

#[test]
fn positive_scenarios() {
    let mut valid = 0;
    for (scenario, implementation, dir) in dirs() {
        if scenario.starts_with("negative-") {
            continue;
        }
        let result = verify(&dir);
        let context = format!("{scenario}/{implementation}");
        match (scenario.as_str(), implementation.as_str()) {
            (_, "dart" | "java") => assert!(
                matches!(result, Err(LogError::LineFormat { .. })),
                "{context}: no final LF, got {result:?}"
            ),
            ("deactivate", _) => assert_eq!(result, Err(LogError::Deactivated), "{context}"),
            _ => {
                let log = result.unwrap_or_else(|e| panic!("{context}: {e:?}"));
                assert!(log.head_version_number() >= 1);
                valid += 1;
            }
        }
    }
    assert!(valid >= 40, "only {valid} valid logs");
}

#[test]
fn negative_scenarios() {
    let mut exercised = BTreeSet::new();
    let mut exercised_logs = 0;
    let mut skipped = BTreeSet::new();
    let mut skipped_logs = 0;
    for (scenario, implementation, dir) in dirs() {
        if !scenario.starts_with("negative-") {
            continue;
        }
        let context = format!("{scenario}/{implementation}");
        if let Some(reason) = skip_reason(&scenario) {
            let credential = credential(&dir);
            assert!(
                is_blank(credential.did_log()),
                "{context}: skipped ({reason}), but did.jsonl is no longer blank; remove the skip and assert its LogError"
            );
            skipped.insert(scenario);
            skipped_logs += 1;
            continue;
        }

        let credential = credential(&dir);
        assert!(
            !is_blank(credential.did_log()),
            "{context}: non-skipped negative log is blank, so verification would prove nothing"
        );
        let result = verify_credential(&credential);
        assert_eq!(
            result,
            Err(expected_negative(&scenario)),
            "{context}: wrong refusal"
        );
        exercised.insert(scenario);
        exercised_logs += 1;
    }

    let expected: BTreeSet<String> = [
        "negative-cross-did-witness-replay",
        "negative-did-key-body-fragment-mismatch",
        "negative-duplicate-witness-ids",
        "negative-portable-scid-swap",
        "negative-pre-rotation-omit-updatekeys",
        "negative-scid-mismatch-genesis",
        "negative-unknown-method-version",
        "negative-versiontime-future",
        "negative-versiontime-non-monotonic",
        "negative-witness-update-threshold-not-met",
        "negative-wrong-cryptosuite",
        "negative-zero-witness-threshold",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert_eq!(exercised, expected, "negative scenarios not exercised");
    assert_eq!(exercised_logs, 12, "non-skipped negative logs");
    assert_eq!(
        skipped,
        UPSTREAM_RESOLVE_ONLY
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
        "resolve-only scenarios not found"
    );
    assert_eq!(skipped_logs, 10, "resolve-only logs");
}

/// `head_also_known_as` reads the head DID document's `alsoKnownAs`. The
/// expected values are copied by hand from the suite's
/// `multi-update/ts/did.jsonl`: its last entry lists two did:web DIDs.
#[test]
fn head_also_known_as_is_the_head_documents() {
    let log = verify(&root().join("multi-update/ts")).expect("valid");
    assert_eq!(
        log.head_also_known_as(),
        ["did:web:example.com", "did:web:example.org"]
    );
    // basic-create has no alsoKnownAs.
    let log = verify(&root().join("basic-create/ts")).expect("valid");
    assert!(log.head_also_known_as().is_empty());
}
