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
//!
//! # Both directions
//!
//! Agreement on what to accept is only half an oracle, and it was the
//! only half this file checked until 2026-12-31: the vectors went to
//! both libraries, but every malformed input went to emls alone, so an
//! input emls refused and OpenMLS accepted was invisible. That is the
//! direction that matters most to mimid today, because mimid ships the
//! OpenMLS backend: bytes OpenMLS takes and emls rejects are bytes
//! mimid acts on and a second implementation says are not a message.
//!
//! So every refusal below is two-sided, through
//! [`both_libraries_refuse`], which names which library broke ranks
//! rather than reporting a bare failure. Neither library is the
//! other's oracle: a disagreement is a bug in one of them, and the
//! vector and the RFC say which.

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

/// Requires both libraries to refuse `bytes` as `W`, and says which one
/// broke ranks when they disagree.
///
/// The counterpart of [`both_libraries_accept`], and the half this file
/// was missing. A bare `assert!(emls_refused)` proves emls is strict
/// and says nothing about whether OpenMLS agrees; this reports the four
/// outcomes separately, because they are four different findings:
///
/// - both refuse: the libraries agree, which is the check passing;
/// - OpenMLS accepts, emls refuses: the one that matters today. mimid
///   ships the OpenMLS backend, so these are bytes mimid would act on
///   and a second implementation calls malformed;
/// - emls accepts, OpenMLS refuses: the same finding pointing the other
///   way, and the one the port would inherit;
/// - both accept: not a disagreement at all, but the test's own premise
///   is wrong, and that is worth saying differently from a pass.
fn both_libraries_refuse<W>(bytes: &[u8], what: &str)
where
    W: ProvedBy + mimi_mls::tls_codec::Deserialize,
{
    // `.err()` rather than `unwrap_err()`: the Ok type is the wire
    // newtype, which need not be Debug for this comparison.
    let openmls = W::tls_deserialize_exact(bytes).err();
    let emls = canonical::<W>(bytes).err();
    match (openmls, emls) {
        (Some(_), Some(_)) => {}
        (None, Some(e)) => panic!(
            "OpenMLS accepted {what}, emls refused it ({e}). mimid ships \
             the OpenMLS backend, so this is a byte string mimid would \
             act on and a second implementation calls malformed"
        ),
        (Some(e), None) => panic!("emls accepted {what}, OpenMLS refused it ({e})"),
        (None, None) => panic!("both libraries accepted {what}, which must not decode"),
    }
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

/// A vector with a byte added is refused by both libraries, so a
/// passing round trip is neither of them stopping early and ignoring
/// the rest.
#[test]
fn both_libraries_refuse_a_vector_with_a_trailing_byte() {
    for entry in ENTRIES {
        let mut bytes = body(&message_fixture(entry, "mls_key_package")).to_vec();
        bytes.push(0);
        both_libraries_refuse::<KeyPackage>(&bytes, "a KeyPackage with a byte after it");
        // emls's refusal is also required to say which of the two
        // things happened, which is about its error reporting rather
        // than about the two libraries agreeing.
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

/// Every strict prefix of a vector is refused by both libraries, so
/// neither can be reading a truncated value as a whole one.
///
/// The claim in the old name of this test was "neither library", and
/// only emls was asked. Both are now.
#[test]
fn both_libraries_refuse_every_truncated_vector() {
    // One entry: this is quadratic in the vector's length, and the
    // property does not depend on the ciphersuite.
    let message = message_fixture(0, "mls_key_package");
    let bytes = body(&message);
    for len in 0..bytes.len() {
        both_libraries_refuse::<KeyPackage>(
            &bytes[..len],
            &format!("the first {len} of {} bytes as a KeyPackage", bytes.len()),
        );
    }
}

/// No vector of one definition reads as another, in either library and
/// for every ordered pair, so the pairings in `ProvedBy` are checked by
/// the vectors rather than taken on trust.
///
/// Six ordered pairs rather than the two this once checked, and
/// two-sided rather than emls alone. A structure that reads as another
/// structure in one library and not the other is the most likely place
/// for the two to part company: the outer length prefixes agree by
/// construction, so what differs is how far down each library looks
/// before deciding, and that is exactly what an oracle is for.
#[test]
fn no_vector_reads_as_another_definition_in_either_library() {
    let key_package = message_fixture(0, "mls_key_package");
    let welcome = message_fixture(0, "mls_welcome");
    let group_info = message_fixture(0, "mls_group_info");

    both_libraries_refuse::<KeyPackage>(body(&welcome), "a Welcome offered as a KeyPackage");
    both_libraries_refuse::<KeyPackage>(body(&group_info), "a GroupInfo offered as a KeyPackage");
    both_libraries_refuse::<Welcome>(body(&key_package), "a KeyPackage offered as a Welcome");
    both_libraries_refuse::<Welcome>(body(&group_info), "a GroupInfo offered as a Welcome");
    both_libraries_refuse::<GroupInfo>(body(&key_package), "a KeyPackage offered as a GroupInfo");
    both_libraries_refuse::<GroupInfo>(body(&welcome), "a Welcome offered as a GroupInfo");
}

/// [`both_libraries_refuse`] fails on bytes both libraries accept, so
/// the refusals above are a real check and not a vacuous one.
///
/// Without this, a helper that silently passed everything would make
/// every test using it pass, which is the failure mode a two-sided
/// check is most exposed to: three of its four arms are panics that
/// the fixtures are never expected to reach.
#[test]
#[should_panic(expected = "both libraries accepted")]
fn the_refusal_check_fails_on_bytes_both_libraries_accept() {
    let key_package = message_fixture(0, "mls_key_package");
    both_libraries_refuse::<KeyPackage>(body(&key_package), "a valid KeyPackage");
}
