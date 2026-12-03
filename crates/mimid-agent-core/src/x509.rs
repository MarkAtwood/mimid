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
            tracing::warn!(
                name: "x509_certificate_unverified",
                leaf = *leaf,
                problem = %problem,
                "a member's X.509 certificate does not validate; the member stays"
            );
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
