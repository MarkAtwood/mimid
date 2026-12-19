//! The `x509` credential of RFC 9420 §5.3 in the agent (bead
//! mimid-7yn7.4.1.4): its anchors, and what the agent tells its user about
//! other members' certificates.
//!
//! An agent with anchors ([`crate::Agent::support_x509`]) lists `x509` in
//! its leaves (bead mimid-7yn7.4.1.3) and checks every `x509` leaf of its
//! rooms against them:
//!
//! - when it adds a user itself ([`crate::Agent::invite`]), a KeyPackage
//!   whose chain does not validate, or whose one user URI SAN is not that user,
//!   is refused;
//! - for a room it is in, a leaf whose chain does not validate is kept and
//!   reported as [`crate::Event::CertificateUnverified`]: one that expired
//!   since it was seen (decision mimid-1wgh.189) and one that never
//!   validated here (decision mimid-1wgh.190) alike, the way
//!   `did_webvh` reports [`crate::Event::IdentityChanged`]. The check runs
//!   when the agent joins a room, after every Commit, and at most every
//!   [`RECHECK_SECONDS`] while it receives, so a certificate that expires in
//!   a quiet room is reported too.
//!
//! Each check's result is kept per room and leaf until the next, as the
//! leaf's [`crate::SenderBinding`] (module [`crate::binding`]).
//!
//! A leaf whose end entity is not bound to its key is never kept: mimi-mls
//! refuses it (RFC 9420 §5.3's MUST; decision mimid-1wgh.190).
//!
//! # Limitations
//!
//! - No revocation (decision mimid-1wgh.188): a revoked certificate is
//!   reported only when it expires.
//! - The agent cannot hold an `x509` credential of its own: the daemon has
//!   no setting for its certificate, though
//!   [`mimi_mls::Identity::set_x509_credential`] exists below it.
//! - A room is not asked for `x509` support in its keyMaterial requests,
//!   so inviting a user whose KeyPackages do not list `x509` into a room
//!   with an `x509` member fails when the Commit is built.
//! - A report is repeated with every check while the problem lasts; the
//!   store keeps one notice per room, user, certificate and problem.
//! - The anchors are read when the daemon starts; a change needs a
//!   restart.

use std::collections::BTreeMap;

use mimi_mls::Identity;
use mimi_mls::member::Member;
use mimi_mls::x509::ChainProblem;
pub use mimi_mls::x509::TrustStore;
use mimid_telemetry::refusals::Refusal;

use crate::Event;
use crate::binding::SenderBinding;

/// The longest the agent goes, while receiving, without checking its
/// rooms' `x509` leaves again. INVENTED, NOT FROM SPEC.
pub const RECHECK_SECONDS: u64 = 60 * 60;

/// One `x509` leaf's last check, which the agent keeps per room and leaf
/// (module [`crate::binding`]) so a message costs no chain validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LeafCheck {
    /// The user URI its end entity presents, unverified unless `problem`
    /// is `None`.
    user: Option<String>,
    /// The SHA-256 of its end-entity certificate's DER, lowercase hex.
    certificate: String,
    /// Whether it failed for an expired certificate, and why it failed;
    /// `None` if it validated.
    problem: Option<(bool, String)>,
}

impl LeafCheck {
    pub(crate) fn new(
        user: Option<String>,
        end_entity_sha256: [u8; 32],
        problem: Option<&ChainProblem>,
    ) -> Self {
        Self {
            user,
            certificate: hex::encode(end_entity_sha256),
            problem: problem.map(|problem| {
                (
                    matches!(problem, ChainProblem::Expired { .. }),
                    problem.to_string(),
                )
            }),
        }
    }

    /// The leaf's binding as of this check.
    pub(crate) fn binding(&self) -> SenderBinding {
        match &self.problem {
            None => SenderBinding::X509 {
                certificate: self.certificate.clone(),
            },
            Some((expired, problem)) => SenderBinding::X509Unverified {
                certificate: self.certificate.clone(),
                expired: *expired,
                problem: problem.clone(),
            },
        }
    }
}

/// The check of every `x509` leaf of `member`'s group, other than this
/// device's own, against `identity`'s anchors at `now` (seconds since the
/// UNIX epoch), by leaf index. Empty for an identity without anchors,
/// whose leaves do not list `x509`, so that no leaf of its groups can
/// carry one (RFC 9420 §7.2: a leaf's credential type is one every member
/// supports).
pub(crate) fn check_leaves(
    member: &Member,
    identity: &Identity,
    now: u64,
) -> BTreeMap<u32, LeafCheck> {
    let Some(trust) = identity.x509_trust() else {
        return BTreeMap::new();
    };
    let own = member.own_leaf_index();
    member
        .x509_members(trust, now)
        .into_iter()
        .filter(|leaf| leaf.leaf != own)
        .map(|leaf| {
            let check = LeafCheck::new(leaf.user, leaf.end_entity_sha256, leaf.problem.as_ref());
            (leaf.leaf, check)
        })
        .collect()
}

/// The [`Event::CertificateUnverified`] of every leaf of `room` whose
/// check, of `checks` ([`check_leaves`]), failed.
pub(crate) fn certificate_events(room: &str, checks: &BTreeMap<u32, LeafCheck>) -> Vec<Event> {
    checks
        .iter()
        .filter_map(|(leaf, check)| {
            let (expired, problem) = check.problem.clone()?;
            // The chain error may include certificate text the peer
            // chose: record it as an escaped string value. One line per
            // window: a room can hold any number of leaves, and the
            // check runs again with every Commit (bead
            // mimid-hehk.199).
            if let Some(suppressed) = Refusal::X509CertificateUnverified.count() {
                tracing::warn!(
                    name: "x509_certificate_unverified",
                    room_id = %room,
                    user = check.user.as_deref(),
                    leaf = *leaf,
                    problem = problem.as_str(),
                    suppressed,
                    "a member's X.509 certificate does not validate; the member stays"
                );
            }
            Some(Event::CertificateUnverified {
                room: room.to_owned(),
                user: check.user.clone().unwrap_or_default(),
                certificate: check.certificate.clone(),
                expired,
                problem,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex, PoisonError};

    use super::*;

    /// The text log `certificate_events` writes through the format the
    /// binaries use when `[log] format` is text.
    fn text_log(emit: impl FnOnce()) -> String {
        #[derive(Clone, Default)]
        struct Sink(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                // A test's buffer: a panic mid-write leaves nothing to
                // keep consistent.
                self.0
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let sink = Sink::default();
        let writer = sink.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, emit);
        let bytes = sink
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        String::from_utf8(bytes).unwrap()
    }

    /// Bead mimid-hehk.353: the path-validation text can come from a
    /// certificate a peer supplied. It stays one quoted, escaped value,
    /// so it cannot forge a log line or another field.
    #[test]
    fn an_x509_problem_cannot_forge_log_lines() {
        let forged = "untrusted\n2026-12-16T00:00:00Z  INFO forged=yes\u{1b}[2J\u{202e}";
        let check = LeafCheck::new(
            Some("mimi://b.example/u/mallory".to_owned()),
            [0xab; 32],
            Some(&ChainProblem::UntrustedPolicy(forged.to_owned())),
        );
        let checks = BTreeMap::from([(7, check)]);
        let mut events = Vec::new();
        let log = text_log(|| {
            events = certificate_events("mimi://a.example/r/x", &checks);
        });
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(log.lines().count(), 1, "{log}");
        assert!(!log.contains(forged), "{log}");
        assert!(!log.contains('\u{1b}'), "{log}");
        assert!(!log.contains('\u{202e}'), "{log}");
        assert!(log.contains(r"untrusted\n2026"), "{log}");
        assert!(log.contains("room_id=mimi://a.example/r/x"), "{log}");
        assert!(log.contains("user="), "{log}");
        assert!(log.contains("mimi://b.example/u/mallory"), "{log}");
        match &events[0] {
            Event::CertificateUnverified { problem, .. } => {
                assert_eq!(
                    problem,
                    &format!("no valid path to a configured anchor: {forged}")
                );
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    /// A room with many leaves that do not validate writes one line, the
    /// first, and counts every one (bead mimid-hehk.199). The window is
    /// process-global, so this is the only test in this binary that
    /// provokes it, as nextest runs it.
    #[test]
    fn unverified_certificates_are_one_line_per_window() {
        let checks: BTreeMap<u32, LeafCheck> = (0..1_000)
            .map(|leaf| {
                (
                    leaf,
                    LeafCheck::new(
                        Some("mimi://b.example/u/mallory".to_owned()),
                        [0xab; 32],
                        Some(&ChainProblem::UntrustedPolicy("no anchor".to_owned())),
                    ),
                )
            })
            .collect();
        let before = Refusal::X509CertificateUnverified.total();
        mimid_telemetry::refusals::reset_test_clock();
        let mut events = Vec::new();
        let log = text_log(|| {
            events = certificate_events("mimi://a.example/r/x", &checks);
            mimid_telemetry::refusals::advance_test_clock(mimid_telemetry::refusals::WINDOW);
            events.extend(certificate_events("mimi://a.example/r/x", &checks));
        });
        mimid_telemetry::refusals::reset_test_clock();
        assert_eq!(events.len(), 2_000, "every leaf is reported to the caller");
        assert_eq!(
            Refusal::X509CertificateUnverified.total() - before,
            2_000,
            "every leaf is counted"
        );
        assert_eq!(log.lines().count(), 2, "{log}");
        let mut lines = log.lines();
        let first = lines.next().unwrap();
        assert!(
            first.contains("a member's X.509 certificate does not validate"),
            "{first}"
        );
        assert!(first.contains("suppressed=0"), "{first}");
        let second = lines.next().unwrap();
        assert!(
            second.contains("suppressed=999"),
            "the line after the window carries the 999 suppressed: {second}"
        );
    }
}
