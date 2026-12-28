//! The emls codec bridge against the mlswg interoperability test vectors
//! (`tests/fixtures/mlswg`, see its PROVENANCE), bead mimid-xhtb.3.3.
//!
//! `tests/wire_mlswg.rs` already puts these vectors to [`mimi_mls::wire`],
//! which proves them canonical with OpenMLS. This file puts the same
//! bytes to emls through
//! [`backend::emls::codec`](mimi_mls::backend::emls::codec) and requires
//! the same answer. The vectors come from the MLS working group, outside
//! both libraries, so neither is the other's oracle here: a disagreement
//! is a bug in one of them, and the vector says which.
//!
//! The direction is AGENTS.md's: decode the fixture, compare, re-encode,
//! require byte-identical output. emls does the re-encode and the
//! comparison inside `decode_from_read`, so `canonical` returning `Ok`
//! *is* the round trip.

#![cfg(feature = "emls")]

use std::fs;
use std::path::Path;

use mimi_mls::backend::emls::codec::{CodecError, ProvedBy, canonical};
use mimi_mls::wire::{GroupInfo, KeyPackage, MLSMessage, Welcome};

const FIXTURE_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/mlswg");

/// The vendored messages.json entries (`wire_mlswg.rs` PROVENANCE), one
/// per ciphersuite.
const ENTRIES: [u32; 3] = [0, 100, 200];

fn message_fixture(entry: u32, field: &str) -> Vec<u8> {
    let name = format!("messages-{entry:03}-{field}.bin");
    fs::read(Path::new(FIXTURE_DIR).join(&name)).unwrap_or_else(|e| panic!("read {name}: {e}"))
}

/// Requires both libraries to accept `bytes` as one canonical value of
/// the same definition.
///
/// `W::tls_deserialize_exact` is this crate's wire newtype, which proves
/// the bytes canonical with OpenMLS and refuses trailing bytes;
/// `canonical::<W>` is emls over the same bytes. Each is a whole check on
/// its own, and the point of running both is that they must agree.
fn both_libraries_accept<W>(bytes: &[u8], what: &str)
where
    W: ProvedBy + mimi_mls::tls_codec::Deserialize,
{
    W::tls_deserialize_exact(bytes)
        .unwrap_or_else(|e| panic!("OpenMLS refused the {what} vector: {e}"));
    canonical::<W>(bytes).unwrap_or_else(|e| panic!("emls refused the {what} vector: {e}"));
}

/// The body of an `MLSMessage` vector: RFC 9420 §6 puts `version` and
/// `wire_format`, two bytes each, before the structure the wire format
/// names.
fn body(message: &[u8]) -> &[u8] {
    assert_eq!(&message[..2], &[0x00, 0x01], "mls10");
    &message[4..]
}

/// Every KeyPackage, Welcome, GroupInfo and MLSMessage vector is one
/// canonical value to emls, as it is to OpenMLS.
#[test]
fn emls_reads_every_mlswg_vector_this_crate_reads() {
    for entry in ENTRIES {
        for field in [
            "mls_key_package",
            "mls_welcome",
            "mls_group_info",
            "public_message_application",
            "public_message_proposal",
            "public_message_commit",
            "private_message",
        ] {
            both_libraries_accept::<MLSMessage>(&message_fixture(entry, field), field);
        }
        // The structures each of the three framed vectors carries, after
        // the four bytes of version and wire_format.
        both_libraries_accept::<KeyPackage>(
            body(&message_fixture(entry, "mls_key_package")),
            "KeyPackage",
        );
        both_libraries_accept::<Welcome>(body(&message_fixture(entry, "mls_welcome")), "Welcome");
        both_libraries_accept::<GroupInfo>(
            body(&message_fixture(entry, "mls_group_info")),
            "GroupInfo",
        );
    }
}

/// A vector with a byte added is refused, so a passing round trip is not
/// emls stopping early and ignoring the rest.
#[test]
fn emls_refuses_a_vector_with_a_trailing_byte() {
    for entry in ENTRIES {
        let mut bytes = body(&message_fixture(entry, "mls_key_package")).to_vec();
        bytes.push(0);
        let error = canonical::<KeyPackage>(&bytes)
            .expect_err("a KeyPackage with a byte after it is not a KeyPackage");
        match error {
            // Either answer is correct: emls may read the extra byte as
            // part of a longer value and fail to decode, or decode the
            // KeyPackage and report what it did not use.
            CodecError::Trailing { used, offered, .. } => {
                assert_eq!(offered, used + 1);
            }
            CodecError::Refused { .. } => {}
        }
    }
}

/// Every strict prefix of a vector is refused, so neither library can be
/// reading a truncated value as a whole one.
#[test]
fn emls_refuses_every_truncated_vector() {
    // One entry: this is quadratic in the vector's length, and the
    // property does not depend on the ciphersuite.
    let message = message_fixture(0, "mls_key_package");
    let bytes = body(&message);
    for len in 0..bytes.len() {
        assert!(
            canonical::<KeyPackage>(&bytes[..len]).is_err(),
            "emls accepted the first {len} of {} bytes as a KeyPackage",
            bytes.len()
        );
    }
}

/// emls refuses a Welcome offered as a KeyPackage, so the pairings in
/// `ProvedBy` are checked by the vectors rather than taken on trust.
#[test]
fn the_pairings_are_not_interchangeable() {
    let welcome = message_fixture(0, "mls_welcome");
    assert!(
        canonical::<KeyPackage>(body(&welcome)).is_err(),
        "a Welcome must not read as a KeyPackage"
    );
    let key_package = message_fixture(0, "mls_key_package");
    assert!(
        canonical::<Welcome>(body(&key_package)).is_err(),
        "a KeyPackage must not read as a Welcome"
    );
}
