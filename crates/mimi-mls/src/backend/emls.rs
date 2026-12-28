//! The emls backend (bead mimid-xhtb.3), behind the `emls` feature.
//!
//! emls is a second, independent MLS implementation: sans-I/O, `no_std`
//! with alloc, storing its state as a list of record writes and deletes
//! the caller applies, which is what lets it write inside the caller's
//! SQLite transaction as [`super::MlsState`] requires. Building mimid's
//! MLS layer on two libraries and running the same fixtures through both
//! is the independent oracle AGENTS.md asks for: a difference between
//! them is either a bug in one or a place where mimid relied on OpenMLS
//! behaviour rather than on RFC 9420 and the drafts.
//!
//! # This backend holds no group yet
//!
//! [`Emls`] implements none of [`super::Mls`]. The state, the codec
//! bridge, the observer and the member are beads mimid-xhtb.3.2 through
//! mimid-xhtb.3.5, in that order, and until the member lands there is no
//! group here to hold. What this module does carry is the one agreement
//! both backends must already keep, checked by its test below.

/// The emls backend.
///
/// A marker, as [`super::OpenMls`] is: it names the library, and the
/// associated types of [`super::Mls`] are where the library appears.
/// Those arrive with beads mimid-xhtb.3.2 and mimid-xhtb.3.5, so this
/// type cannot yet be used to build a [`crate::StoreOf`] or a member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Emls;

#[cfg(test)]
mod tests {
    use crate::identity::CIPHERSUITE;

    /// Both backends name RFC 9420 suite 1 with the code point mimid
    /// fixes, so the ciphersuite survives the move between them.
    ///
    /// mimid fixes one suite, and the two libraries spell its constant
    /// differently (`Ed25519` against `ED25519`). The code point is what
    /// goes on the wire, and it is what a KeyPackage one backend wrote
    /// and the other reads is required to agree on, so that is what this
    /// compares rather than the names.
    #[test]
    fn both_backends_fix_the_same_ciphersuite() {
        assert_eq!(
            emls::messages::CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519.0,
            u16::from(CIPHERSUITE),
            "emls and OpenMLS disagree on RFC 9420 suite 1's code point"
        );
        assert_eq!(u16::from(CIPHERSUITE), 1, "mimid is fixed to suite 1");
    }
}
