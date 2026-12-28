//! Every response code's protocol-07 name, pinned against the draft.
//!
//! The names go on the wire in a peer's error report and are compared
//! by the agent, so they are part of the protocol rather than
//! presentation. They used to be spelled out at the one place that
//! needed them, in mimid-server; this file is what makes moving them
//! beside the codes safe (bead mimid-hehk.187).

use mimi_protocol::{
    GroupInfoCode, IdentifierQueryCode, KeyMaterialUserCode, SubmitResponseCode, UpdateResponseCode,
};

/// protocol-07 §5.3: `UpdateRoomResponse.responseCode`.
#[test]
fn update_response_codes_are_named_as_the_draft_writes_them() {
    assert_eq!(UpdateResponseCode::Success.name(), "success");
    assert_eq!(UpdateResponseCode::WrongEpoch.name(), "wrongEpoch");
    assert_eq!(UpdateResponseCode::NotAllowed.name(), "notAllowed");
    assert_eq!(
        UpdateResponseCode::InvalidProposal.name(),
        "invalidProposal"
    );
}

/// protocol-07 §5.4: `SubmitMessageResponse.statusCode`.
#[test]
fn submit_response_codes_are_named_as_the_draft_writes_them() {
    assert_eq!(SubmitResponseCode::Accepted.name(), "accepted");
    assert_eq!(SubmitResponseCode::NotAllowed.name(), "notAllowed");
    assert_eq!(SubmitResponseCode::EpochTooOld.name(), "epochTooOld");
}

/// protocol-07 §5.2: `KeyMaterialResponse.userStatus`.
#[test]
fn key_material_user_codes_are_named_as_the_draft_writes_them() {
    assert_eq!(KeyMaterialUserCode::Success.name(), "success");
    assert_eq!(KeyMaterialUserCode::PartialSuccess.name(), "partialSuccess");
    assert_eq!(
        KeyMaterialUserCode::IncompatibleProtocol.name(),
        "incompatibleProtocol"
    );
    assert_eq!(
        KeyMaterialUserCode::NoCompatibleMaterial.name(),
        "noCompatibleMaterial"
    );
    assert_eq!(KeyMaterialUserCode::UserUnknown.name(), "userUnknown");
    assert_eq!(KeyMaterialUserCode::NoConsent.name(), "noConsent");
    assert_eq!(
        KeyMaterialUserCode::NoConsentForThisRoom.name(),
        "noConsentForThisRoom"
    );
    assert_eq!(KeyMaterialUserCode::UserDeleted.name(), "userDeleted");
}

/// protocol-07 §5.6: `GroupInfoResponse.status`.
#[test]
fn group_info_codes_are_named_as_the_draft_writes_them() {
    assert_eq!(GroupInfoCode::Success.name(), "success");
    assert_eq!(GroupInfoCode::NotAuthorized.name(), "notAuthorized");
    assert_eq!(GroupInfoCode::NoSuchRoom.name(), "noSuchRoom");
}

/// protocol-07 §5.8: `IdentifierResponse.responseCode`.
#[test]
fn identifier_query_codes_are_named_as_the_draft_writes_them() {
    assert_eq!(IdentifierQueryCode::Success.name(), "success");
    assert_eq!(IdentifierQueryCode::NotFound.name(), "notFound");
    assert_eq!(IdentifierQueryCode::Ambiguous.name(), "ambiguous");
    assert_eq!(IdentifierQueryCode::Forbidden.name(), "forbidden");
    assert_eq!(
        IdentifierQueryCode::UnsupportedField.name(),
        "unsupportedField"
    );
}

/// Within one response, no two codes share a name, so a reader can tell
/// the outcomes apart.
#[test]
fn no_two_codes_of_one_response_share_a_name() {
    let sets: [&[&str]; 5] = [
        &[
            UpdateResponseCode::Success.name(),
            UpdateResponseCode::WrongEpoch.name(),
            UpdateResponseCode::NotAllowed.name(),
            UpdateResponseCode::InvalidProposal.name(),
        ],
        &[
            SubmitResponseCode::Accepted.name(),
            SubmitResponseCode::NotAllowed.name(),
            SubmitResponseCode::EpochTooOld.name(),
        ],
        &[
            KeyMaterialUserCode::Success.name(),
            KeyMaterialUserCode::PartialSuccess.name(),
            KeyMaterialUserCode::IncompatibleProtocol.name(),
            KeyMaterialUserCode::NoCompatibleMaterial.name(),
            KeyMaterialUserCode::UserUnknown.name(),
            KeyMaterialUserCode::NoConsent.name(),
            KeyMaterialUserCode::NoConsentForThisRoom.name(),
            KeyMaterialUserCode::UserDeleted.name(),
        ],
        &[
            GroupInfoCode::Success.name(),
            GroupInfoCode::NotAuthorized.name(),
            GroupInfoCode::NoSuchRoom.name(),
        ],
        &[
            IdentifierQueryCode::Success.name(),
            IdentifierQueryCode::NotFound.name(),
            IdentifierQueryCode::Ambiguous.name(),
            IdentifierQueryCode::Forbidden.name(),
            IdentifierQueryCode::UnsupportedField.name(),
        ],
    ];

    for names in sets {
        let mut seen = names.to_vec();
        seen.sort_unstable();
        let before = seen.len();
        seen.dedup();
        assert_eq!(seen.len(), before, "a name is repeated in {names:?}");
    }
}
