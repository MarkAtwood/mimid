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

use mimi_mls::Identity;
use mimi_mls::member::Member;
pub use mimi_mls::x509::TrustStore;

use crate::Event;

/// The longest the agent goes, while receiving, without checking its
/// rooms' `x509` leaves again. INVENTED, NOT FROM SPEC.
pub const RECHECK_SECONDS: u64 = 60 * 60;

/// The [`Event::CertificateUnverified`] of every `x509` leaf of `member`'s
/// group, other than this device's own, whose chain does not validate
/// against `identity`'s anchors at `now` (seconds since the UNIX epoch).
/// None for an identity without anchors.
pub(crate) fn certificate_events(
    room: &str,
    member: &Member,
    identity: &Identity,
    now: u64,
) -> Vec<Event> {
    let Some(trust) = identity.x509_trust() else {
        return Vec::new();
    };
    let own = member.own_leaf_index();
    member
        .x509_members(trust, now)
        .into_iter()
        .filter(|leaf| leaf.leaf != own)
        .filter_map(|leaf| {
            let problem = leaf.problem?;
            tracing::warn!(
                name: "x509_certificate_unverified",
                leaf = leaf.leaf,
                problem = %problem,
                "a member's X.509 certificate does not validate; the member stays"
            );
            Some(Event::CertificateUnverified {
                room: room.to_owned(),
                user: leaf.user.unwrap_or_default(),
                certificate: hex::encode(leaf.end_entity_sha256),
                expired: matches!(problem, mimi_mls::x509::ChainProblem::Expired { .. }),
                problem: problem.to_string(),
            })
        })
        .collect()
}
