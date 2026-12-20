//! Fixture and hostile-input tests for the update (protocol-07 §5.3) and
//! notify (§5.5) endpoint bodies.
//!
//! The protocol-07 framing around each MLS structure is hand-encoded from
//! the TLS presentation-language text, byte by byte, with RFC 9420 §2.1.2
//! variable-length prefixes written out. The embedded MLS structures are
//! the mlswg interoperability vectors vendored in
//! `crates/mimi-mls/tests/fixtures/mlswg` (entry 0, ciphersuite 0x0001; see
//! that directory's PROVENANCE for source, commit and SHA-256). A bare
//! Welcome or GroupInfo is the matching `MLSMessage` vector without its
//! 4-byte RFC 9420 §6 header (`version`, `wire_format`). The mlswg
//! PrivateMessages carry proposals and commits only, so the application
//! PrivateMessage is hand-encoded from RFC 9420 §6.3.
//!
//! None of the bytes come from this crate's encoder.

use mimi_mls::wire::{
    AppDataDictionary, CipherSuite, GroupInfo, MLSMessage, PartialGroupInfo, ProposalRef,
    RatchetTreeOption, RatchetTreePresence, Welcome,
};
use mimi_protocol::tls_codec::{self, Deserialize, Serialize, Size};
use mimi_protocol::{
    FanoutEvent, FanoutMessage, Frank, GroupInfoOption, HandshakeBundle, IdentifierUri,
    NotifyRequest, ReceivedExtensions, UpdateRequest, UpdateResponseCode, UpdateResult,
    UpdateRoomResponse, Utf8String, WireProfile,
};

macro_rules! mlswg {
    ($field:literal) => {
        include_bytes!(concat!(
            "../../mimi-mls/tests/fixtures/mlswg/messages-000-",
            $field,
            ".bin"
        ))
        .as_slice()
    };
}

/// RFC 9420 §6 MLSMessage, 428 bytes: a PublicMessage commit.
const COMMIT: &[u8] = mlswg!("public_message_commit");
/// 429 bytes: a PublicMessage proposal.
const PROPOSAL: &[u8] = mlswg!("public_message_proposal");
/// 142 bytes: a PublicMessage application message.
const PUBLIC_APPLICATION: &[u8] = mlswg!("public_message_application");
/// 480 bytes: a PrivateMessage with content_type proposal (2).
const PRIVATE_PROPOSAL: &[u8] = mlswg!("private_message");
/// An mls_semiprivate_message MLSMessage carrying a proposal
/// (semiprivatemessage-08 §3.1, §5.1), hand-encoded: protocol-07
/// L1518-1519 allows one as `proposalOrCommit`.
#[rustfmt::skip]
const SEMIPRIVATE_PROPOSAL: &[u8] = &[
    0x00, 0x01,                         // ProtocolVersion mls10
    0x00, 0x11,                         // WireFormat mls_semiprivate_message
    0x03, b'g', b'i', b'd',             // group_id<V>
    0, 0, 0, 0, 0, 0, 0, 7,             // epoch = 7
    0x02,                               // content_type: proposal(2)
    0x02, 0xde, 0xad,                   // authenticated_data<V>
    0x02, 0xbe, 0xef,                   // partial_context_hash<V>
    0x0b,                               // keys_for_external_receivers<V>: 11 bytes
      0x04, 0xaa, 0xbb, 0xcc, 0xdd,     //   external_receiver_ref<V>
      0x02, 0x11, 0x22,                 //   kem_output<V>
      0x02, 0x33, 0x44,                 //   ciphertext<V>
    0x02, 0xfe, 0xed,                   // framed_content_tbs_hash<V>
    0x01, 0x99,                         // encrypted_sender_data<V>
    0x03, 0x01, 0x02, 0x03,             // ciphertext<V>
];

/// 420 bytes: an mls_welcome MLSMessage.
const WELCOME_MESSAGE: &[u8] = mlswg!("mls_welcome");
/// 424 bytes: an mls_group_info MLSMessage.
const GROUP_INFO_MESSAGE: &[u8] = mlswg!("mls_group_info");
/// 295 bytes: an mls_key_package MLSMessage.
const KEY_PACKAGE_MESSAGE: &[u8] = mlswg!("mls_key_package");
/// 173 bytes: `optional<Node> ratchet_tree<V>` including its prefix.
const RATCHET_TREE: &[u8] = mlswg!("ratchet_tree");

/// RFC 9420 §6 MLSMessage carrying a §6.3 PrivateMessage with an
/// application message. Ciphertext fields are arbitrary: decoding is
/// structural.
const PRIVATE_APPLICATION: &[u8] = &[
    0x00, 0x01, // version: mls10
    0x00, 0x02, // wire_format: mls_private_message
    0x04, b'r', b'o', b'o', b'm', // group_id<V>: 4 bytes
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, // epoch: 7
    0x01, // content_type: application
    0x00, // authenticated_data<V>: empty
    0x03, 0xa1, 0xa2, 0xa3, // encrypted_sender_data<V>: 3 bytes
    0x05, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, // ciphertext<V>: 5 bytes
];

/// RatchetTreeOption `distributionService(4)` (ratchet-tree-options-02 §3).
const TREE_DISTRIBUTION_SERVICE: &[u8] = &[0x04];

/// PartialGroupInfo (ratchet-tree-options-02 §4).
const PARTIAL_GROUP_INFO: &[u8] = &[
    0x00, // ratchet_tree_presence: no_ratchet_tree
    0x00, // group_info_extensions<V>: empty
    0x03, 0x51, 0x52, 0x53, // signature<V>: 3 bytes
];

/// Frank (protocol-07 §5.4), 39 bytes.
const FRANK: &[u8] = &[
    // server_frank[32]
    0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff,
    0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xeb, 0xec, 0xed, 0xee, 0xef,
    0x00, 0x01, // franking_signature_ciphersuite: 0x0001
    0x04, 0x91, 0x92, 0x93, 0x94, // franking_integrity_signature<V>: 4 bytes
];

/// uint64 timestamp 1_700_000_000_000 (0x0000018bcfe56800).
const TIMESTAMP: &[u8] = &[0x00, 0x00, 0x01, 0x8b, 0xcf, 0xe5, 0x68, 0x00];
const TIMESTAMP_VALUE: u64 = 1_700_000_000_000;

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn mls(bytes: &[u8]) -> MLSMessage {
    MLSMessage::tls_deserialize_exact(bytes).expect("mlswg MLSMessage decodes")
}

/// Strips the 4-byte RFC 9420 §6 MLSMessage header.
fn body(message: &[u8]) -> &[u8] {
    &message[4..]
}

fn tree_full() -> Vec<u8> {
    cat(&[&[0x01], RATCHET_TREE]) // representation: full, then ratchet_tree<V>
}

fn frank() -> Frank {
    Frank {
        server_frank: FRANK[..32].try_into().expect("32 bytes"),
        franking_signature_ciphersuite: CipherSuite::from(0x0001),
        franking_integrity_signature: vec![0x91, 0x92, 0x93, 0x94],
    }
}

/// Decode, compare to `expected`, re-encode, require byte-identical output.
fn check_fixture<T>(wire: &[u8], expected: &T)
where
    T: Deserialize + Serialize + Size + PartialEq + std::fmt::Debug,
{
    let decoded = T::tls_deserialize_exact(wire).expect("fixture decodes");
    assert_eq!(&decoded, expected);
    assert_eq!(decoded.tls_serialized_len(), wire.len());
    assert_eq!(decoded.tls_serialize_detached().expect("re-encodes"), wire);
}

fn decode_err<T: Deserialize + std::fmt::Debug>(wire: &[u8]) -> tls_codec::Error {
    T::tls_deserialize_exact(wire).expect_err("must be rejected")
}

/// Every strict prefix must fail to decode, and one extra byte must be
/// reported as trailing data.
fn check_truncation_and_trailing<T: Deserialize + std::fmt::Debug>(wire: &[u8]) {
    for len in 0..wire.len() {
        assert!(
            T::tls_deserialize_exact(&wire[..len]).is_err(),
            "prefix of {len} bytes decoded"
        );
    }
    let mut long = wire.to_vec();
    long.push(0x00);
    assert!(matches!(
        decode_err::<T>(&long),
        tls_codec::Error::TrailingData
    ));
}

fn utf8(s: &str) -> Utf8String {
    Utf8String::new(s).expect("no nulls")
}

// --- UpdateRequest / HandshakeBundle (§5.3) ---

fn commit_full_wire() -> Vec<u8> {
    cat(&[
        COMMIT,                   // proposalOrCommit: PublicMessage commit
        &[0x01],                  // optional<Welcome>: present
        body(WELCOME_MESSAGE),    // Welcome
        &[0x01],                  // GroupInfoRepresentation: full
        body(GROUP_INFO_MESSAGE), // GroupInfo
        &tree_full(),             // RatchetTreeOption: full
    ])
}

fn commit_partial_wire() -> Vec<u8> {
    cat(&[
        COMMIT,                    // proposalOrCommit: PublicMessage commit
        &[0x00],                   // optional<Welcome>: absent
        &[0x02],                   // GroupInfoRepresentation: partial
        PARTIAL_GROUP_INFO,        // PartialGroupInfo
        TREE_DISTRIBUTION_SERVICE, // RatchetTreeOption: distributionService
    ])
}

/// PR #203's full arm under Extensions190: the protocol-07 fields, with
/// `GroupInfo` wrapped in `opaque payload<V>` (420 bytes) and an empty
/// `update_extensions` after the bundle.
fn commit_full_pr203_wire() -> Vec<u8> {
    assert_eq!(body(GROUP_INFO_MESSAGE).len(), 420);
    cat(&[
        COMMIT,                   // proposalOrCommit: PublicMessage commit
        &[0x01],                  // optional<Welcome>: present
        body(WELCOME_MESSAGE),    // Welcome
        &[0x01],                  // GroupInfoRepresentation: full
        &[0x41, 0xa4],            // opaque payload<V>: 420 bytes (0x4000 | 420)
        body(GROUP_INFO_MESSAGE), // GroupInfo
        &tree_full(),             // RatchetTreeOption: full
        &[0x00],                  // update_extensions: empty
    ])
}

/// PR #203's partial arm under Extensions190: `PartialGroupInfo` wrapped
/// in `opaque payload<V>` (6 bytes), then the extension dictionary.
fn commit_partial_pr203_wire() -> Vec<u8> {
    cat(&[
        COMMIT,                    // proposalOrCommit: PublicMessage commit
        &[0x00],                   // optional<Welcome>: absent
        &[0x02],                   // GroupInfoRepresentation: partial
        &[0x06],                   // opaque payload<V>: 6 bytes
        PARTIAL_GROUP_INFO,        // PartialGroupInfo
        TREE_DISTRIBUTION_SERVICE, // RatchetTreeOption: distributionService
        &[0x00],                   // update_extensions: empty
    ])
}

/// Haven DIV-12's partial arm: the same length-prefixed
/// `PartialGroupInfo`, but no #190 extension field (decision
/// mimid-1wgh.389).
fn commit_partial_haven_div12_wire() -> Vec<u8> {
    cat(&[
        COMMIT,                    // proposalOrCommit: PublicMessage commit
        &[0x00],                   // optional<Welcome>: absent
        &[0x02],                   // GroupInfoRepresentation: partial
        &[0x06],                   // opaque payload<V>: 6 bytes
        PARTIAL_GROUP_INFO,        // PartialGroupInfo
        TREE_DISTRIBUTION_SERVICE, // RatchetTreeOption: distributionService
    ])
}

/// An Extensions190 request with an unknown GroupInfoRepresentation 3
/// and a two-byte payload, followed by a RatchetTreeOption.
fn commit_unknown_pr203_wire() -> Vec<u8> {
    cat(&[
        COMMIT,                    // proposalOrCommit: PublicMessage commit
        &[0x00],                   // optional<Welcome>: absent
        &[0x03],                   // GroupInfoRepresentation: unknown(3)
        &[0x02, 0xaa, 0xbb],       // opaque payload<V>: 2 bytes
        TREE_DISTRIBUTION_SERVICE, // RatchetTreeOption: distributionService
        &[0x00],                   // update_extensions: empty
    ])
}

fn full_update_request() -> UpdateRequest {
    UpdateRequest {
        bundle: HandshakeBundle::Commit {
            proposal_or_commit: mls(COMMIT),
            welcome: Some(Welcome::tls_deserialize_exact(body(WELCOME_MESSAGE)).expect("Welcome")),
            group_info_option: GroupInfoOption::Full {
                group_info: GroupInfo::tls_deserialize_exact(body(GROUP_INFO_MESSAGE))
                    .expect("GroupInfo"),
            },
            ratchet_tree_option: RatchetTreeOption::full(RATCHET_TREE).expect("tree"),
        },
    }
}

fn partial_update_request() -> UpdateRequest {
    UpdateRequest {
        bundle: HandshakeBundle::Commit {
            proposal_or_commit: mls(COMMIT),
            welcome: None,
            group_info_option: GroupInfoOption::Partial {
                partial_group_info: PartialGroupInfo::new(
                    RatchetTreePresence::NoRatchetTree,
                    &[0x00],
                    &[0x51, 0x52, 0x53],
                )
                .expect("PartialGroupInfo"),
            },
            ratchet_tree_option: RatchetTreeOption::distribution_service(),
        },
    }
}

fn proposal_wire() -> Vec<u8> {
    cat(&[
        PROPOSAL,      // proposalOrCommit: PublicMessage proposal
        &[0x41, 0xad], // moreProposals<V>: 429 bytes (0x4000 | 0x01ad)
        PROPOSAL,      // one more PublicMessage proposal
    ])
}

#[test]
fn update_request_commit_with_full_group_info() {
    check_fixture(&commit_full_wire(), &full_update_request());
}

#[test]
fn update_request_commit_with_partial_group_info() {
    check_fixture(&commit_partial_wire(), &partial_update_request());
}

#[test]
fn update_request_proposals() {
    let expected = UpdateRequest {
        bundle: HandshakeBundle::Proposal {
            proposal_or_commit: mls(PROPOSAL),
            more_proposals: vec![mls(PROPOSAL)],
        },
    };
    check_fixture(&proposal_wire(), &expected);

    let lone = cat(&[PROPOSAL, &[0x00]]); // moreProposals<V>: empty
    let expected = UpdateRequest {
        bundle: HandshakeBundle::Proposal {
            proposal_or_commit: mls(PROPOSAL),
            more_proposals: vec![],
        },
    };
    check_fixture(&lone, &expected);
}

#[test]
fn update_request_truncation_and_trailing() {
    check_truncation_and_trailing::<UpdateRequest>(&commit_full_wire());
    check_truncation_and_trailing::<UpdateRequest>(&commit_partial_wire());
    check_truncation_and_trailing::<UpdateRequest>(&proposal_wire());
}

/// `UpdateRequest::decode(profile, ...)` for every strict prefix, and one
/// trailing byte after the complete encoding.
fn check_profile_truncation_and_trailing(profile: WireProfile, wire: &[u8]) {
    for len in 0..wire.len() {
        assert!(
            UpdateRequest::decode(profile, &wire[..len]).is_err(),
            "{profile:?} prefix of {len} bytes decoded"
        );
    }
    let mut long = wire.to_vec();
    long.push(0x00);
    assert!(matches!(
        UpdateRequest::decode(profile, &long),
        Err(tls_codec::Error::TrailingData)
    ));
}

#[test]
fn pr203_full_and_partial_group_info_are_profile_encodings() {
    let none = ReceivedExtensions::default();
    for (wire, expected) in [
        (commit_full_pr203_wire(), full_update_request()),
        (commit_partial_pr203_wire(), partial_update_request()),
    ] {
        let (decoded, extensions) = UpdateRequest::decode(WireProfile::Extensions190, &wire)
            .expect("PR #203 encoding decodes");
        assert_eq!(decoded, expected);
        assert_eq!(extensions, none);
        let encoded = decoded
            .encode(WireProfile::Extensions190, extensions.dictionary())
            .expect("re-encodes");
        assert_eq!(encoded, wire);
        assert_eq!(encoded.len(), wire.len(), "size is the encoded length");
        // protocol-07 has no length prefixes: it cannot read either arm.
        assert!(UpdateRequest::decode(WireProfile::Draft07, &wire).is_err());
        // Nor can the opt-in profiles read protocol-07's bare payloads:
        // the encodings are not auto-detected (decision mimid-1wgh.389).
        assert!(UpdateRequest::decode(WireProfile::Extensions190, &commit_full_wire()).is_err());
        assert!(UpdateRequest::decode(WireProfile::Extensions190, &commit_partial_wire()).is_err());
        check_profile_truncation_and_trailing(WireProfile::Extensions190, &wire);
    }
}

#[test]
fn haven_div12_keeps_full_bare_and_prefixes_partial() {
    let none = ReceivedExtensions::default();
    // Full is protocol-07's bare GroupInfo, and there is no #190
    // extension field.
    let full = commit_full_wire();
    let (decoded, extensions) = UpdateRequest::decode(WireProfile::HavenDiv12, &full).unwrap();
    assert_eq!(decoded, full_update_request());
    assert_eq!(extensions, none);
    assert_eq!(
        decoded
            .encode(WireProfile::HavenDiv12, extensions.dictionary())
            .unwrap(),
        full
    );

    // Partial alone is length-prefixed (Haven DIV-12).
    let partial = commit_partial_haven_div12_wire();
    let (decoded, extensions) = UpdateRequest::decode(WireProfile::HavenDiv12, &partial).unwrap();
    assert_eq!(decoded, partial_update_request());
    assert_eq!(extensions, none);
    assert_eq!(
        decoded
            .encode(WireProfile::HavenDiv12, extensions.dictionary())
            .unwrap(),
        partial
    );
    // protocol-07 sees the length prefix as the first PartialGroupInfo
    // byte and refuses it; HavenDiv12 in turn refuses protocol-07's bare
    // partial (decision mimid-1wgh.389: no auto-detection).
    assert!(UpdateRequest::decode(WireProfile::Draft07, &partial).is_err());
    assert!(UpdateRequest::decode(WireProfile::HavenDiv12, &commit_partial_wire()).is_err());
}

#[test]
fn unknown_group_info_representation_is_skipped_under_extensions190() {
    let wire = commit_unknown_pr203_wire();
    let (request, extensions) = UpdateRequest::decode(WireProfile::Extensions190, &wire).unwrap();
    assert_eq!(extensions, ReceivedExtensions::default());
    let HandshakeBundle::Commit {
        group_info_option,
        ratchet_tree_option,
        ..
    } = &request.bundle
    else {
        panic!("a commit");
    };
    assert_eq!(
        group_info_option,
        &GroupInfoOption::Unknown {
            representation: 3,
            payload: vec![0xaa, 0xbb],
        }
    );
    // The length prefix let the following field survive.
    assert_eq!(
        ratchet_tree_option,
        &RatchetTreeOption::distribution_service()
    );
    assert_eq!(
        request
            .encode(WireProfile::Extensions190, extensions.dictionary())
            .unwrap(),
        wire
    );
    // The legacy tls_codec surface stays protocol-07, where an unknown
    // representation has no encoding.
    assert!(request.tls_serialize_detached().is_err());
    assert!(UpdateRequest::decode(WireProfile::Draft07, &wire).is_err());
    check_profile_truncation_and_trailing(WireProfile::Extensions190, &wire);
}

#[test]
fn reserved_and_unknown_representations_are_refused_where_not_skippable() {
    let mut reserved = commit_partial_pr203_wire();
    reserved[COMMIT.len() + 1] = 0x00;
    assert!(matches!(
        UpdateRequest::decode(WireProfile::Extensions190, &reserved),
        Err(tls_codec::Error::UnknownValue(0))
    ));
    let mut unknown = commit_partial_haven_div12_wire();
    unknown[COMMIT.len() + 1] = 0x03;
    assert!(matches!(
        UpdateRequest::decode(WireProfile::HavenDiv12, &unknown),
        Err(tls_codec::Error::UnknownValue(3))
    ));
}

#[test]
fn a_group_info_payload_length_must_match_its_payload() {
    // PartialGroupInfo is 6 octets; a shorter length truncates it, a
    // longer one absorbs the following RatchetTreeOption.
    for length in [0x05, 0x07] {
        let mut wire = commit_partial_pr203_wire();
        wire[COMMIT.len() + 2] = length;
        assert!(UpdateRequest::decode(WireProfile::Extensions190, &wire).is_err());
    }
    // A two-byte varint for the same length is not the minimum encoding.
    let mut non_minimal = commit_partial_pr203_wire();
    non_minimal.splice(COMMIT.len() + 2..=COMMIT.len() + 2, [0x40, 0x06]);
    assert!(UpdateRequest::decode(WireProfile::Extensions190, &non_minimal).is_err());
}

/// protocol-07 L1518-1519 allows a SemiPrivateMessage as
/// `proposalOrCommit`, and L1528-1529 inside `moreProposals`. Before
/// the wire format existed, MLSMessage could not decode one, so it never
/// reached the check (decision mimid-1wgh.4.12, whose premise this
/// changes).
#[test]
fn update_request_accepts_a_semiprivate_handshake() {
    assert_eq!(
        SEMIPRIVATE_PROPOSAL.len(),
        44,
        "the fixture's length, which the <V> prefix below states"
    );
    let wire = cat(&[
        SEMIPRIVATE_PROPOSAL,
        &[0x2c], // moreProposals<V>: 44 bytes
        SEMIPRIVATE_PROPOSAL,
    ]);
    let expected = UpdateRequest {
        bundle: HandshakeBundle::Proposal {
            proposal_or_commit: mls(SEMIPRIVATE_PROPOSAL),
            more_proposals: vec![mls(SEMIPRIVATE_PROPOSAL)],
        },
    };
    check_fixture(&wire, &expected);
}

#[test]
fn update_request_rejects_wrong_handshake_wire_format() {
    // Each would-be proposalOrCommit, followed by a well-formed commit tail.
    let tail = cat(&[&[0x00, 0x02], PARTIAL_GROUP_INFO, TREE_DISTRIBUTION_SERVICE]);
    for message in [
        PRIVATE_PROPOSAL,
        PRIVATE_APPLICATION,
        PUBLIC_APPLICATION,
        WELCOME_MESSAGE,
        GROUP_INFO_MESSAGE,
        KEY_PACKAGE_MESSAGE,
    ] {
        decode_err::<UpdateRequest>(&cat(&[message, &tail]));
        decode_err::<UpdateRequest>(&cat(&[message, &[0x00]]));
    }
}

#[test]
fn update_request_rejects_non_proposals_in_more_proposals() {
    for (prefix, extra) in [
        (&[0x41, 0xac][..], COMMIT),             // 428 bytes
        (&[0x41, 0xe0][..], PRIVATE_PROPOSAL),   // 480 bytes
        (&[0x40, 0x8e][..], PUBLIC_APPLICATION), // 142 bytes
        (&[0x41, 0xa4][..], WELCOME_MESSAGE),    // 420 bytes
    ] {
        decode_err::<UpdateRequest>(&cat(&[PROPOSAL, prefix, extra]));
    }
}

#[test]
fn update_request_rejects_bad_presence_and_representation() {
    let mut wire = commit_partial_wire();
    wire[COMMIT.len()] = 0x02; // optional<Welcome> presence must be 0 or 1
    decode_err::<UpdateRequest>(&wire);

    for representation in [0x00, 0x03, 0xff] {
        let mut wire = commit_partial_wire();
        wire[COMMIT.len() + 1] = representation;
        assert!(matches!(
            decode_err::<UpdateRequest>(&wire),
            tls_codec::Error::UnknownValue(v) if v == u64::from(representation)
        ));
    }
}

#[test]
fn handshake_bundle_encoding_rejects_mismatched_arm() {
    let wrong = [
        HandshakeBundle::Commit {
            proposal_or_commit: mls(PROPOSAL),
            welcome: None,
            group_info_option: GroupInfoOption::Partial {
                partial_group_info: PartialGroupInfo::tls_deserialize_exact(PARTIAL_GROUP_INFO)
                    .expect("PartialGroupInfo"),
            },
            ratchet_tree_option: RatchetTreeOption::distribution_service(),
        },
        HandshakeBundle::Proposal {
            proposal_or_commit: mls(COMMIT),
            more_proposals: vec![],
        },
        HandshakeBundle::Proposal {
            proposal_or_commit: mls(PROPOSAL),
            more_proposals: vec![mls(COMMIT)],
        },
        HandshakeBundle::Proposal {
            proposal_or_commit: mls(PRIVATE_PROPOSAL),
            more_proposals: vec![],
        },
    ];
    for bundle in wrong {
        assert!(matches!(
            bundle.tls_serialize_detached(),
            Err(tls_codec::Error::EncodingError(_))
        ));
    }
}

// --- UpdateRoomResponse (§5.3) ---

#[test]
fn update_room_response_arms() {
    let success = [
        0x00, // responseCode: success
        0x00, // errorDescription<V>: empty
        0x00, 0x00, 0x01, 0x8b, 0xcf, 0xe5, 0x68, 0x00, // accepted_timestamp
    ];
    check_fixture(
        &success,
        &UpdateRoomResponse {
            error_description: utf8(""),
            result: UpdateResult::Success {
                accepted_timestamp: TIMESTAMP_VALUE,
            },
        },
    );

    let wrong_epoch = [
        0x01, // responseCode: wrongEpoch
        0x05, b's', b't', b'a', b'l', b'e', // errorDescription<V>: "stale"
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, // currentEpoch: 258
    ];
    check_fixture(
        &wrong_epoch,
        &UpdateRoomResponse {
            error_description: utf8("stale"),
            result: UpdateResult::WrongEpoch { current_epoch: 258 },
        },
    );

    let not_allowed = [
        0x02, // responseCode: notAllowed
        0x02, b'n', b'o', // errorDescription<V>: "no"
    ];
    check_fixture(
        &not_allowed,
        &UpdateRoomResponse {
            error_description: utf8("no"),
            result: UpdateResult::NotAllowed,
        },
    );

    let invalid_proposal = cat(&[
        &[0x03], // responseCode: invalidProposal
        &[0x00], // errorDescription<V>: empty
        &[0x2a], // invalidProposals<V>: 42 bytes
        &[0x20], // ProposalRef<V>: 32 bytes
        &[0xa5; 32],
        &[0x08], // ProposalRef<V>: 8 bytes
        &[0x5a; 8],
    ]);
    check_fixture(
        &invalid_proposal,
        &UpdateRoomResponse {
            error_description: utf8(""),
            result: UpdateResult::InvalidProposal {
                invalid_proposals: vec![
                    ProposalRef::tls_deserialize_exact(cat(&[&[0x20], &[0xa5; 32]])).expect("ref"),
                    ProposalRef::tls_deserialize_exact(cat(&[&[0x08], &[0x5a; 8]])).expect("ref"),
                ],
            },
        },
    );

    let empty_list = [0x03, 0x00, 0x00]; // invalidProposals<V>: empty
    check_fixture(
        &empty_list,
        &UpdateRoomResponse {
            error_description: utf8(""),
            result: UpdateResult::InvalidProposal {
                invalid_proposals: vec![],
            },
        },
    );

    for wire in [&success[..], &wrong_epoch, &not_allowed, &invalid_proposal] {
        check_truncation_and_trailing::<UpdateRoomResponse>(wire);
    }
}

#[test]
fn update_response_code_values() {
    for (code, value) in [
        (UpdateResponseCode::Success, 0u8),
        (UpdateResponseCode::WrongEpoch, 1),
        (UpdateResponseCode::NotAllowed, 2),
        (UpdateResponseCode::InvalidProposal, 3),
    ] {
        check_fixture(&[value], &code);
    }
}

#[test]
fn update_room_response_rejects_bad_codes_and_strings() {
    for code in [0x04, 0x80, 0xff] {
        assert!(matches!(
            decode_err::<UpdateRoomResponse>(&[code, 0x00]),
            tls_codec::Error::UnknownValue(v) if v == u64::from(code)
        ));
    }
    // errorDescription: invalid UTF-8, then an embedded null.
    decode_err::<UpdateRoomResponse>(&[0x02, 0x01, 0xff]);
    decode_err::<UpdateRoomResponse>(&[0x02, 0x01, 0x00]);
    // Non-minimal varint prefix (0x4001 for length 1).
    decode_err::<UpdateRoomResponse>(&[0x02, 0x40, 0x01, b'x']);
}

// --- FanoutMessage / NotifyRequest (§5.5) ---

fn fanout_application_wire() -> Vec<u8> {
    cat(&[
        TIMESTAMP,           // timestamp
        PRIVATE_APPLICATION, // message: PrivateMessage, application
        &[0x01],             // optional<Frank>: present
        FRANK,
    ])
}

fn fanout_application_unfranked_wire() -> Vec<u8> {
    cat(&[TIMESTAMP, PRIVATE_APPLICATION, &[0x00]]) // optional<Frank>: absent
}

fn fanout_welcome_wire() -> Vec<u8> {
    cat(&[TIMESTAMP, WELCOME_MESSAGE, &tree_full()])
}

fn fanout_proposal_wire() -> Vec<u8> {
    cat(&[TIMESTAMP, PROPOSAL, &[0x00]]) // moreProposals<V>: empty
}

fn fanout_commit_wire() -> Vec<u8> {
    cat(&[
        TIMESTAMP,
        COMMIT,
        &[0x41, 0xad], // externalProposals<V>: 429 bytes
        PROPOSAL,
    ])
}

fn expected_fanouts() -> Vec<(Vec<u8>, FanoutMessage)> {
    let at = |event| FanoutMessage {
        timestamp: TIMESTAMP_VALUE,
        event,
    };
    vec![
        (
            fanout_application_wire(),
            at(FanoutEvent::Application {
                message: mls(PRIVATE_APPLICATION),
                frank: Some(frank()),
            }),
        ),
        (
            fanout_application_unfranked_wire(),
            at(FanoutEvent::Application {
                message: mls(PRIVATE_APPLICATION),
                frank: None,
            }),
        ),
        (
            fanout_welcome_wire(),
            at(FanoutEvent::Welcome {
                message: mls(WELCOME_MESSAGE),
                ratchet_tree_option: RatchetTreeOption::full(RATCHET_TREE).expect("tree"),
            }),
        ),
        (
            fanout_proposal_wire(),
            at(FanoutEvent::Proposal {
                message: mls(PROPOSAL),
                more_proposals: vec![],
            }),
        ),
        (
            fanout_commit_wire(),
            at(FanoutEvent::Commit {
                message: mls(COMMIT),
                external_proposals: vec![mls(PROPOSAL)],
            }),
        ),
    ]
}

#[test]
fn fanout_message_arms() {
    check_fixture(FRANK, &frank());
    for (wire, expected) in expected_fanouts() {
        check_fixture(&wire, &expected);
        check_truncation_and_trailing::<FanoutMessage>(&wire);
    }
}

/// protocol-07 §5.5 L2043-2054: the hub fans a handshake out as it
/// received it, "a SemiPrivateMessage or PublicMessage containing a
/// proposal or commit", and `moreProposals` may hold either. The
/// content type the frame carries in the clear picks the arm (bead
/// mimid-1wgh.4.79.13).
#[test]
fn fanout_accepts_a_semiprivate_handshake() {
    let mut semiprivate_commit = SEMIPRIVATE_PROPOSAL.to_vec();
    assert_eq!(semiprivate_commit[16], 0x02, "the content_type octet");
    semiprivate_commit[16] = 0x03; // content_type: commit(3)

    let proposal = cat(&[
        TIMESTAMP,
        SEMIPRIVATE_PROPOSAL,
        &[0x2c], // moreProposals<V>: 44 bytes
        SEMIPRIVATE_PROPOSAL,
    ]);
    let expected = FanoutMessage {
        timestamp: TIMESTAMP_VALUE,
        event: FanoutEvent::Proposal {
            message: mls(SEMIPRIVATE_PROPOSAL),
            more_proposals: vec![mls(SEMIPRIVATE_PROPOSAL)],
        },
    };
    check_fixture(&proposal, &expected);
    check_truncation_and_trailing::<FanoutMessage>(&proposal);

    let commit = cat(&[TIMESTAMP, &semiprivate_commit, &[0x00]]); // externalProposals<V>: empty
    let expected = FanoutMessage {
        timestamp: TIMESTAMP_VALUE,
        event: FanoutEvent::Commit {
            message: mls(&semiprivate_commit),
            external_proposals: vec![],
        },
    };
    check_fixture(&commit, &expected);
    check_truncation_and_trailing::<FanoutMessage>(&commit);

    // A semiprivate commit does not go in a proposal list.
    decode_err::<FanoutMessage>(&cat(&[
        TIMESTAMP,
        SEMIPRIVATE_PROPOSAL,
        &[0x2c],
        &semiprivate_commit,
    ]));
}

#[test]
fn fanout_rejects_message_without_an_arm() {
    // PublicMessage application, PrivateMessage proposal, GroupInfo and
    // KeyPackage select no arm (decision mimid-1wgh.5.24); each is followed
    // by a byte that any arm could start with.
    for message in [
        PUBLIC_APPLICATION,
        PRIVATE_PROPOSAL,
        GROUP_INFO_MESSAGE,
        KEY_PACKAGE_MESSAGE,
    ] {
        decode_err::<FanoutMessage>(&cat(&[TIMESTAMP, message, &[0x00]]));
    }
}

#[test]
fn fanout_rejects_non_proposals_in_lists() {
    for message in [PROPOSAL, COMMIT] {
        for (prefix, extra) in [
            (&[0x41, 0xac][..], COMMIT),             // 428 bytes
            (&[0x40, 0x8e][..], PUBLIC_APPLICATION), // 142 bytes
            (&[0x41, 0xe0][..], PRIVATE_PROPOSAL),   // 480 bytes
            (&[0x1d][..], PRIVATE_APPLICATION),      // 29 bytes
        ] {
            decode_err::<FanoutMessage>(&cat(&[TIMESTAMP, message, prefix, extra]));
        }
    }
}

#[test]
fn fanout_rejects_bad_frank_presence_and_tree_option() {
    let mut wire = fanout_application_wire();
    wire[TIMESTAMP.len() + PRIVATE_APPLICATION.len()] = 0x02;
    decode_err::<FanoutMessage>(&wire);

    for representation in [0x00, 0x05, 0xff] {
        decode_err::<FanoutMessage>(&cat(&[TIMESTAMP, WELCOME_MESSAGE, &[representation]]));
    }
}

#[test]
fn fanout_encoding_rejects_mismatched_arm() {
    let wrong = [
        FanoutEvent::Application {
            message: mls(WELCOME_MESSAGE),
            frank: None,
        },
        FanoutEvent::Application {
            message: mls(PRIVATE_PROPOSAL),
            frank: None,
        },
        FanoutEvent::Welcome {
            message: mls(PRIVATE_APPLICATION),
            ratchet_tree_option: RatchetTreeOption::distribution_service(),
        },
        FanoutEvent::Proposal {
            message: mls(COMMIT),
            more_proposals: vec![],
        },
        FanoutEvent::Commit {
            message: mls(COMMIT),
            external_proposals: vec![mls(COMMIT)],
        },
    ];
    for event in wrong {
        let message = FanoutMessage {
            timestamp: 0,
            event,
        };
        assert!(matches!(
            message.tls_serialize_detached(),
            Err(tls_codec::Error::EncodingError(_))
        ));
    }
}

#[test]
fn notify_body_is_concatenated_fanout_messages() {
    let fanouts = expected_fanouts();
    let body: Vec<u8> = fanouts.iter().flat_map(|(wire, _)| wire.clone()).collect();
    let expected: Vec<FanoutMessage> = fanouts.into_iter().map(|(_, m)| m).collect();

    let room_id = IdentifierUri::new("mimi://a.example/r/clubhouse").expect("URI");
    let request = NotifyRequest::decode(room_id.clone(), &body).expect("body decodes");
    assert_eq!(request.room_id, room_id);
    assert_eq!(request.fanout_messages, expected);
    assert_eq!(request.to_body().expect("re-encodes"), body);
    assert_eq!(FanoutMessage::decode_all(&body).expect("decodes"), expected);

    // Cutting the body at a message boundary leaves the earlier messages;
    // cutting it anywhere else fails.
    let mut boundaries = vec![0];
    for (wire, _) in expected_fanouts() {
        boundaries.push(boundaries.last().expect("non-empty") + wire.len());
    }
    for len in 0..body.len() {
        let result = FanoutMessage::decode_all(&body[..len]);
        match boundaries.iter().position(|&b| b == len) {
            Some(count) => assert_eq!(result.expect("boundary decodes"), expected[..count]),
            None => assert!(result.is_err(), "cut at {len} decoded"),
        }
    }
    let mut long = body.clone();
    long.push(0x00);
    assert!(FanoutMessage::decode_all(&long).is_err());
}

#[test]
fn notify_rejects_empty_room_id() {
    let body = fanout_proposal_wire();
    assert!(NotifyRequest::decode(IdentifierUri::default(), &body).is_err());
}

// --- #190 extension points (WireProfile, bead mimid-1wgh.55.5) ---
//
// Oracle: the draft change on MarkAtwood/mimi-protocol branch
// extension-points-190: `update_extensions` after the bundle in
// UpdateRequest, `update_response_extensions` after errorDescription in
// UpdateRoomResponse, each an AppDataDictionary (mls-extensions §4.6:
// ComponentData { uint16 component_id; opaque data<V> } in a <V> vector).

/// One component, id 0x8001, data "r1".
fn ext() -> AppDataDictionary {
    AppDataDictionary::new(&[(0x8001, b"r1")]).unwrap()
}

/// [`ext`] encoded by hand: vector length 5, then 0x8001, length 2, "r1".
const EXT_WIRE: &[u8] = &[0x05, 0x80, 0x01, 0x02, b'r', b'1'];

#[test]
fn update_request_extensions_follow_the_bundle() {
    let none = AppDataDictionary::default();
    let wire = proposal_wire();
    let request = UpdateRequest::tls_deserialize_exact(&wire).unwrap();
    // protocol-07: the trait's bytes, and no extensions.
    assert_eq!(request.encode(WireProfile::Draft07, &none).unwrap(), wire);
    assert_eq!(
        UpdateRequest::decode(WireProfile::Draft07, &wire).unwrap(),
        (request.clone(), none.clone().into())
    );
    // The #190 profile: the bundle, then the dictionary.
    let with = cat(&[&wire, EXT_WIRE]);
    assert_eq!(
        request.encode(WireProfile::Extensions190, &ext()).unwrap(),
        with
    );
    assert_eq!(
        UpdateRequest::decode(WireProfile::Extensions190, &with).unwrap(),
        (request.clone(), ext().into())
    );
    assert_eq!(
        request.encode(WireProfile::Extensions190, &none).unwrap(),
        cat(&[&wire, &[0x00]])
    );
    // protocol-07 has no field for them; and its decoder sees trailing bytes.
    assert!(request.encode(WireProfile::Draft07, &ext()).is_err());
    assert!(UpdateRequest::decode(WireProfile::Draft07, &with).is_err());
}

#[test]
fn update_response_extensions_follow_the_error_description() {
    let none = AppDataDictionary::default();
    let response = UpdateRoomResponse {
        error_description: utf8(""),
        result: UpdateResult::WrongEpoch { current_epoch: 2 },
    };
    let wire = response.tls_serialize_detached().unwrap();
    // wrongEpoch(1), an empty errorDescription, then uint64 currentEpoch.
    assert_eq!(wire, cat(&[&[0x01, 0x00], &2u64.to_be_bytes()]));
    assert_eq!(response.encode(WireProfile::Draft07, &none).unwrap(), wire);
    let with = cat(&[&[0x01, 0x00], EXT_WIRE, &2u64.to_be_bytes()]);
    assert_eq!(
        response.encode(WireProfile::Extensions190, &ext()).unwrap(),
        with
    );
    assert_eq!(
        UpdateRoomResponse::decode(WireProfile::Extensions190, &with).unwrap(),
        (response.clone(), ext().into())
    );
    assert_eq!(
        UpdateRoomResponse::decode(WireProfile::Draft07, &wire).unwrap(),
        (response.clone(), none.into())
    );
    assert!(response.encode(WireProfile::Draft07, &ext()).is_err());
    // An unknown component is carried, for the receiver to ignore.
    let unknown = AppDataDictionary::new(&[(0xfffe, b"?")]).unwrap();
    let bytes = response
        .encode(WireProfile::Extensions190, &unknown)
        .unwrap();
    assert_eq!(
        UpdateRoomResponse::decode(WireProfile::Extensions190, &bytes)
            .unwrap()
            .1,
        unknown.into()
    );
}
