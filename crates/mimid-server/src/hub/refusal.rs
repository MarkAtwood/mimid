//! Why the hub refused an update, as a URI a peer's code can act on
//! (bead mimid-1wgh.55.6; decisions mimid-1wgh.55.2, mimid-1wgh.354).
//!
//! INVENTED, NOT FROM SPEC. Each refusal path in `update.rs` names one
//! [`Reason`]; the hub sends its URI as a
//! [`mimi_protocol::RefusalReason`] in `update_response_extensions` to a
//! peer on the #190 profile only, and logs its name for every peer. The
//! names are decision mimid-1wgh.354's list; a new refusal path adds a
//! variant there and here.

use mimi_mls::observer::ObserverError;

use super::policy::Denied;

/// The prefix of every reason URI mimid sends, a `tag:` URI as its
/// problem types are ([`crate::http::PROBLEM_TYPE_PREFIX`]) until the WG
/// registers names (decision mimid-1wgh.55.2).
pub(crate) const REFUSAL_REASON_PREFIX: &str = "tag:reviewcommit.com,2026:mimid:reason:";

/// One condition that made the hub refuse an update (decision
/// mimid-1wgh.354).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reason {
    WrongGroup,
    RoomPolicyUnusable,
    NotACommit,
    InvalidMls,
    SafeAadMalformed,
    UnexpectedSender,
    UnknownProposalType,
    FromDomainMismatch,
    ExternalCommitWithPendingProposals,
    FieldTooLong,
    FixedMembershipRoomExists,
    ParentRoomNotHosted,
    NotInParent,
    FrankAadDropped,
    PendingProposalsOmitted,
    GroupInfoEmbedsRatchetTree,
    GroupInfoInvalid,
    RatchetTreeUnreachable,
    AppDataUpdateUnknownComponent,
    AppDataUpdateRemoveAbsent,
    AppDataUpdateConflict,
    ProposalRefMissing,
    TooManyPendingProposals,
    MembershipNotAuthorized,
    CapabilityMissing,
    ParticipantConstraint,
    RolesListInvalid,
    ComponentUpdateInvalid,
    UnknownMember,
    SelfRemoveNotMember,
    ExternalSenderProposal,
    IdentityChange,
    GroupContextExtensions,
    PreSharedKey,
    UnsupportedProposal,
    RoomUriNotRoomId,
    ComponentRemoval,
    HubComponent,
    RemovedOrBanned,
    PolicyWithParticipantChange,
    RemovedUserKeepsClients,
    ClientNotAuthorized,
    TooManyClients,
    TooManyUsers,
    MultiDevice,
    NotParticipant,
    JoinCode,
    FixedMembershipAdd,
    FixedMembershipRemoval,
}

impl Reason {
    /// Every reason, for the tests.
    #[cfg(test)]
    pub(crate) const ALL: [Self; 49] = [
        Self::WrongGroup,
        Self::RoomPolicyUnusable,
        Self::NotACommit,
        Self::InvalidMls,
        Self::SafeAadMalformed,
        Self::UnexpectedSender,
        Self::UnknownProposalType,
        Self::FromDomainMismatch,
        Self::ExternalCommitWithPendingProposals,
        Self::FieldTooLong,
        Self::FixedMembershipRoomExists,
        Self::ParentRoomNotHosted,
        Self::NotInParent,
        Self::FrankAadDropped,
        Self::PendingProposalsOmitted,
        Self::GroupInfoEmbedsRatchetTree,
        Self::GroupInfoInvalid,
        Self::RatchetTreeUnreachable,
        Self::AppDataUpdateUnknownComponent,
        Self::AppDataUpdateRemoveAbsent,
        Self::AppDataUpdateConflict,
        Self::ProposalRefMissing,
        Self::TooManyPendingProposals,
        Self::MembershipNotAuthorized,
        Self::CapabilityMissing,
        Self::ParticipantConstraint,
        Self::RolesListInvalid,
        Self::ComponentUpdateInvalid,
        Self::UnknownMember,
        Self::SelfRemoveNotMember,
        Self::ExternalSenderProposal,
        Self::IdentityChange,
        Self::GroupContextExtensions,
        Self::PreSharedKey,
        Self::UnsupportedProposal,
        Self::RoomUriNotRoomId,
        Self::ComponentRemoval,
        Self::HubComponent,
        Self::RemovedOrBanned,
        Self::PolicyWithParticipantChange,
        Self::RemovedUserKeepsClients,
        Self::ClientNotAuthorized,
        Self::TooManyClients,
        Self::TooManyUsers,
        Self::MultiDevice,
        Self::NotParticipant,
        Self::JoinCode,
        Self::FixedMembershipAdd,
        Self::FixedMembershipRemoval,
    ];

    /// The name after [`REFUSAL_REASON_PREFIX`].
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::WrongGroup => "wrong-group",
            Self::RoomPolicyUnusable => "room-policy-unusable",
            Self::NotACommit => "not-a-commit",
            Self::InvalidMls => "invalid-mls",
            Self::SafeAadMalformed => "safe-aad-malformed",
            Self::UnexpectedSender => "unexpected-sender",
            Self::UnknownProposalType => "unknown-proposal-type",
            Self::FromDomainMismatch => "from-domain-mismatch",
            Self::ExternalCommitWithPendingProposals => "external-commit-with-pending-proposals",
            Self::FieldTooLong => "field-too-long",
            Self::FixedMembershipRoomExists => "fixed-membership-room-exists",
            Self::ParentRoomNotHosted => "parent-room-not-hosted",
            Self::NotInParent => "not-in-parent",
            Self::FrankAadDropped => "frank-aad-dropped",
            Self::PendingProposalsOmitted => "pending-proposals-omitted",
            Self::GroupInfoEmbedsRatchetTree => "group-info-embeds-ratchet-tree",
            Self::GroupInfoInvalid => "group-info-invalid",
            Self::RatchetTreeUnreachable => "ratchet-tree-unreachable",
            Self::AppDataUpdateUnknownComponent => "app-data-update-unknown-component",
            Self::AppDataUpdateRemoveAbsent => "app-data-update-remove-absent",
            Self::AppDataUpdateConflict => "app-data-update-conflict",
            Self::ProposalRefMissing => "proposal-ref-missing",
            // Decision mimid-1wgh.376; bead mimid-hehk.46.
            Self::TooManyPendingProposals => "too-many-pending-proposals",
            Self::MembershipNotAuthorized => "membership-not-authorized",
            Self::CapabilityMissing => "capability-missing",
            Self::ParticipantConstraint => "participant-constraint",
            Self::RolesListInvalid => "roles-list-invalid",
            Self::ComponentUpdateInvalid => "component-update-invalid",
            Self::UnknownMember => "unknown-member",
            Self::SelfRemoveNotMember => "self-remove-not-member",
            Self::ExternalSenderProposal => "external-sender-proposal",
            Self::IdentityChange => "identity-change",
            Self::GroupContextExtensions => "group-context-extensions",
            Self::PreSharedKey => "pre-shared-key",
            Self::UnsupportedProposal => "unsupported-proposal",
            Self::RoomUriNotRoomId => "room-uri-not-room-id",
            Self::ComponentRemoval => "component-removal",
            Self::HubComponent => "hub-component",
            Self::RemovedOrBanned => "removed-or-banned",
            Self::PolicyWithParticipantChange => "policy-with-participant-change",
            Self::RemovedUserKeepsClients => "removed-user-keeps-clients",
            Self::ClientNotAuthorized => "client-not-authorized",
            Self::TooManyClients => "too-many-clients",
            Self::TooManyUsers => "too-many-users",
            Self::MultiDevice => "multi-device",
            Self::NotParticipant => "not-participant",
            Self::JoinCode => "join-code",
            Self::FixedMembershipAdd => "fixed-membership-add",
            Self::FixedMembershipRemoval => "fixed-membership-removal",
        }
    }

    /// The reason as sent: [`REFUSAL_REASON_PREFIX`] and the name.
    pub(crate) fn uri(self) -> String {
        format!("{REFUSAL_REASON_PREFIX}{}", self.name())
    }

    /// The reason for a Commit or proposal the Observer refused: a
    /// malformed SafeAAD has its own (decision mimid-1wgh.352 keeps that
    /// refusal for everything but zero-length authenticated_data), any
    /// other failure is not valid MLS.
    pub(crate) fn of_mls(error: &ObserverError) -> Self {
        match error {
            ObserverError::InvalidSafeAad(_) | ObserverError::TrailingAad => Self::SafeAadMalformed,
            _ => Self::InvalidMls,
        }
    }

    /// The reason for a room policy refusal: one per rule
    /// ([`Denied`], room-policy-04), so a client can tell which.
    pub(crate) fn of_policy(denied: &Denied) -> Self {
        match denied {
            Denied::Membership { .. } => Self::MembershipNotAuthorized,
            Denied::Capability(_) => Self::CapabilityMissing,
            Denied::Constraint(_) => Self::ParticipantConstraint,
            Denied::InvalidRoles(_) => Self::RolesListInvalid,
            Denied::Component(_) => Self::ComponentUpdateInvalid,
            Denied::UnknownMember(_) => Self::UnknownMember,
            Denied::NotAMember => Self::SelfRemoveNotMember,
            Denied::ExternalSender => Self::ExternalSenderProposal,
            Denied::IdentityChange => Self::IdentityChange,
            Denied::GroupContextExtensions => Self::GroupContextExtensions,
            Denied::PreSharedKey => Self::PreSharedKey,
            Denied::UnsupportedProposal(_) => Self::UnsupportedProposal,
            Denied::RoomUriNotRoomId => Self::RoomUriNotRoomId,
            Denied::ComponentRemoval(_) => Self::ComponentRemoval,
            Denied::HubComponent(_) => Self::HubComponent,
            Denied::RemovedOrBanned => Self::RemovedOrBanned,
            Denied::PolicyMixedWithParticipantChange(_) => Self::PolicyWithParticipantChange,
            Denied::RemovedUserKeepsClients => Self::RemovedUserKeepsClients,
            Denied::ClientNotAuthorized => Self::ClientNotAuthorized,
            Denied::TooManyClients { .. } => Self::TooManyClients,
            Denied::NotInParent { .. } => Self::NotInParent,
            Denied::TooManyUsers { .. } => Self::TooManyUsers,
            Denied::MultiDevice => Self::MultiDevice,
            Denied::NotParticipant => Self::NotParticipant,
            Denied::JoinCode => Self::JoinCode,
            Denied::FixedMembershipAdd => Self::FixedMembershipAdd,
            Denied::FixedMembershipRemoval => Self::FixedMembershipRemoval,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use mimi_protocol::RefusalReason;

    use super::*;

    /// Every name is distinct, a valid reason URI once prefixed, and
    /// ASCII lowercase words joined by hyphens: a code, never text for
    /// people.
    #[test]
    fn every_reason_has_its_own_uri() {
        let names: BTreeSet<&str> = Reason::ALL.iter().map(|reason| reason.name()).collect();
        assert_eq!(names.len(), Reason::ALL.len());
        for reason in Reason::ALL {
            let name = reason.name();
            assert!(
                name.split('-')
                    .all(|word| !word.is_empty() && word.bytes().all(|b| b.is_ascii_lowercase())),
                "{name}"
            );
            let uri = reason.uri();
            assert_eq!(RefusalReason::new(&uri).unwrap().as_str(), uri);
        }
    }
}
