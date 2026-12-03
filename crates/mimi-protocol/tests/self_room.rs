//! Fixture, hostile-input and application-logic tests for the
//! `mimid_self_room` component (docs/design/self-room.md §3.4; decisions
//! mimid-1wgh.229, mimid-1wgh.243).
//!
//! Every fixture is hand-encoded from the TLS presentation-language text
//! in self-room.md §3.4,
//!
//! ```text
//! struct {
//!     uint8 version;          // 1
//! } MimidSelfRoom;
//! ```
//!
//! byte by byte, with the id from decision mimid-1wgh.229. None is produced
//! by this crate's encoder. The same one-octet data is hand-encoded,
//! independently, in mimid-server's `hub_unknown_component` test.

use mimi_mls::member::ComponentOp;
use mimi_protocol::MimidSelfRoom;
use mimi_protocol::component_id::MIMID_SELF_ROOM;
use mimi_protocol::components::{ComponentError, apply_commit_op, is_known_component};
use mimi_protocol::tls_codec::{self, Deserialize, Serialize, Size};

/// Version 1, the whole struct.
const V1: &[u8] = &[
    0x01, // uint8 version = 1
];

/// A version mimid does not know, with two octets of fields a later
/// version might add after `version`.
const V2_WITH_FIELDS: &[u8] = &[
    0x02, // uint8 version = 2
    0xab, 0xcd, // whatever version 2 defines after it
];

/// Decode, compare, re-encode, require byte-identical output.
fn check_fixture(wire: &[u8], version: u8, unknown: &[u8]) {
    let decoded = MimidSelfRoom::tls_deserialize_exact(wire).expect("fixture decodes");
    assert_eq!(decoded.version(), version);
    assert_eq!(decoded.unknown(), unknown);
    assert_eq!(decoded.tls_serialized_len(), wire.len());
    assert_eq!(decoded.tls_serialize_detached().expect("re-encodes"), wire);
}

#[test]
fn the_component_id_is_decision_229s() {
    assert_eq!(MIMID_SELF_ROOM, 0xf023);
}

#[test]
fn version_1_fixture() {
    check_fixture(V1, 1, &[]);
    let decoded = MimidSelfRoom::tls_deserialize_exact(V1).unwrap();
    assert!(decoded.is_known());
    assert_eq!(decoded, MimidSelfRoom::new());
}

#[test]
fn an_unknown_version_keeps_its_fields_byte_for_byte() {
    check_fixture(V2_WITH_FIELDS, 2, &[0xab, 0xcd]);
    assert!(
        !MimidSelfRoom::tls_deserialize_exact(V2_WITH_FIELDS)
            .unwrap()
            .is_known()
    );
    // Version 0 is not defined either; it is kept, not known.
    check_fixture(&[0x00], 0, &[]);
    check_fixture(&[0xff, 0x00, 0x00], 0xff, &[0x00, 0x00]);
}

#[test]
fn version_1_rejects_anything_after_it() {
    for trailing in [&[0x00][..], &[0x01], &[0x01, 0x02, 0x03]] {
        let wire = [V1, trailing].concat();
        assert!(
            matches!(
                MimidSelfRoom::tls_deserialize_exact(&wire),
                Err(tls_codec::Error::TrailingData)
            ),
            "{wire:02x?}"
        );
    }
}

#[test]
fn empty_data_is_rejected() {
    assert!(MimidSelfRoom::tls_deserialize_exact([]).is_err());
}

#[test]
fn a_huge_unknown_version_round_trips() {
    // The data's size is bounded by the opaque<V> that carries it
    // (mls-extensions-11 §4.6), not here.
    let wire = [&[0x07][..], &vec![0x5a; 1 << 16]].concat();
    check_fixture(&wire, 7, &wire[1..]);
}

// --- mls-extensions-11 §4.7: nothing changes the marker ---

#[test]
fn an_update_of_the_marker_is_invalid() {
    for updates in [&[V1][..], &[V1, V1], &[V2_WITH_FIELDS]] {
        assert_eq!(
            apply_commit_op(MIMID_SELF_ROOM, Some(V1), ComponentOp::Update(updates)),
            Err(ComponentError::Immutable(MIMID_SELF_ROOM))
        );
    }
    // Nor can an update add it to a room that has none.
    assert_eq!(
        apply_commit_op(MIMID_SELF_ROOM, None, ComponentOp::Update(&[V1])),
        Err(ComponentError::Immutable(MIMID_SELF_ROOM))
    );
}

#[test]
fn a_remove_of_the_marker_is_invalid() {
    assert_eq!(
        apply_commit_op(MIMID_SELF_ROOM, Some(V1), ComponentOp::Remove),
        Err(ComponentError::Immutable(MIMID_SELF_ROOM))
    );
}

#[test]
fn a_hub_does_not_take_the_marker_for_a_component_it_updates() {
    // A standalone AppDataUpdate naming it is refused as unknown (decision
    // mimid-1wgh.6.53); the hub carries the GroupContext entry unread.
    assert!(!is_known_component(MIMID_SELF_ROOM));
}
