//! A room looked up without joining it (docs/design/room-catalogue.md
//! §5; bead mimid-7n7n.41.5): the protocol-07 §5.6 GroupInfo request, the
//! checks on the hub's answer that every GroupInfo/fetch of the agent
//! shares, and what a verified GroupInfo says of its room.
//!
//! The answer is untrusted: the hub signs the response, but the room's
//! state is believed only once the GroupInfo's signature verifies against
//! its signer's leaf in the ratchet tree and the tree's hash is the
//! GroupContext's (`mimi_mls::member::Member::inspect_group_info`), the
//! hub that answered is one of the group's external senders, and the
//! group's `room_metadata` names the room asked for. Each component read
//! is capped at [`MAX_LOOKUP_COMPONENT_LEN`] octets and decoded strictly
//! by mimi-protocol's and mimi-room-policy's codecs; one that is too long
//! or does not decode fails the look-up (decision mimid-1wgh.337).

use mimi_mls::label::HpkePrivateKey;
use mimi_mls::member::{GroupInfoDetails, Member};
use mimi_mls::tls_codec::{Deserialize, Serialize};
use mimi_mls::wire::ExternalSender;
use mimi_protocol::component_id::{PARTICIPANT_LIST, ROOM_METADATA};
use mimi_protocol::{
    GroupInfoCode, GroupInfoRatchetTreeTbe, GroupInfoResponse, ParticipantListData, RoomMetaData,
    UserRolePair,
};
use mimi_room_policy::component_id::{BASE_ROOM_POLICY, ROLES_LIST};
use mimi_room_policy::{BaseRoomPolicy, RoleData};

use crate::AgentError;

/// The most octets of one component's data a look-up reads: each of
/// `room_metadata`, `base_room_policy`, `roles_list` and
/// `participant_list`. A longer one fails the look-up. INVENTED, NOT FROM
/// SPEC: decision mimid-1wgh.337. A quarter of the 4 MiB a mimid hub's
/// whole answer may be (decision mimid-1wgh.81), so a room the hub serves
/// at all is not refused for its participant list alone below some
/// 20,000 users.
pub const MAX_LOOKUP_COMPONENT_LEN: usize = 1 << 20;

/// What a room's GroupInfo said of the room at one epoch, verified
/// (module docs): the result of [`crate::Agent::room_details`]. The
/// participant list is counted, not kept (decision mimid-1wgh.313).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RoomDetails {
    /// The room URI asked for.
    pub room: String,
    /// The GroupContext's `epoch`.
    pub epoch: u64,
    /// `room_metadata` (protocol-07 §7.6), if the room has it.
    pub room_metadata: Option<RoomMetaData>,
    /// `base_room_policy` (room-policy-04 §5), if the room has it.
    pub base_room_policy: Option<BaseRoomPolicy>,
    /// `roles_list` (room-policy-04 §3), if the room has it.
    pub roles_list: Option<RoleData>,
    /// How many users the `participant_list` (protocol-07 §7.5) holds; 0
    /// without one.
    pub users: usize,
    /// How many clients the ratchet tree holds: its non-blank leaves.
    pub leaves: usize,
}

/// Why a hub would not show a room ([`RoomLookup::Refused`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RoomRefusal {
    /// protocol-07 §5.6 `notAuthorized`: the requester may not have the
    /// GroupInfo, or the hub hides whether the room exists.
    NotAuthorized,
    /// protocol-07 §5.6 `noSuchRoom`, or the user's provider refused the
    /// request as naming no room it can reach (decision mimid-1wgh.337).
    NoSuchRoom,
    /// The GroupInfo and tree are too large for one answer (decision
    /// mimid-1wgh.81), as the live stream's `tooLarge` says.
    TooLarge,
}

/// The outcome of [`crate::Agent::room_details`]: the room, or the hub's
/// refusal to show it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RoomLookup {
    /// The room, as its verified GroupInfo says.
    Room(Box<RoomDetails>),
    /// The hub, or the user's provider, refused.
    Refused(RoomRefusal),
}

/// A GroupInfo/fetch answer whose response signature verified, for the
/// room asked for, decrypted.
#[derive(Debug)]
pub(crate) struct Opened {
    /// The decrypted `GroupInfoRatchetTreeTBE`.
    pub(crate) tbe: GroupInfoRatchetTreeTbe,
    /// The response's `hub_sender`.
    pub(crate) hub_sender: ExternalSender,
}

/// How a GroupInfo/fetch failed, so each caller can say what it means
/// for what it was doing.
#[derive(Debug)]
pub(crate) enum FetchFailure {
    /// The request could not be made: its keys or its encoding.
    Request(AgentError),
    /// The provider did not answer, or answered with an error.
    Provider(AgentError),
    /// The hub answered `notAuthorized` or `noSuchRoom`.
    Refused(GroupInfoCode, AgentError),
    /// The answer is not a GroupInfoResponse.
    Undecodable(AgentError),
    /// The answer failed a check: its signature, its room, or its
    /// decryption.
    Invalid(AgentError),
}

/// Checks the GroupInfoResponse `response` to a request for `room` whose
/// answer was to be encrypted to `hpke_key`'s public key (protocol-07
/// §5.6): a success, signed by its `hub_sender` over the TBS bytes as
/// received, for `room`, that decrypts. The caller still has to check
/// that `hub_sender` is the room's hub.
pub(crate) fn open_response(
    room: &str,
    hpke_key: &HpkePrivateKey,
    response: &[u8],
) -> Result<Opened, FetchFailure> {
    let success = match GroupInfoResponse::tls_deserialize_exact(response) {
        Ok(GroupInfoResponse::Success(success)) => success,
        Ok(other) => {
            let code = other.status();
            return Err(FetchFailure::Refused(
                code,
                AgentError::Refused {
                    what: format!("GroupInfo/fetch for {room}"),
                    reason: format!("{code:?}"),
                },
            ));
        }
        Err(e) => {
            return Err(FetchFailure::Undecodable(AgentError::tls(
                "a GroupInfoResponse",
                e,
            )));
        }
    };
    // protocol-07 §5.6; docs/design/binary-live-stream.md §8.9.
    success.verify().map_err(|e| {
        FetchFailure::Invalid(AgentError::encoding("the GroupInfoResponse signature", e))
    })?;
    if success.tbs().room_id != room.as_bytes() {
        return Err(FetchFailure::Invalid(AgentError::malformed(
            "GroupInfo/fetch",
            "the response is for another room",
        )));
    }
    let tbe = mimi_protocol::decrypt_group_info(
        hpke_key,
        room.as_bytes(),
        &success.tbs().encrypted_groupinfo_and_tree,
    )
    .map_err(|e| FetchFailure::Invalid(AgentError::encoding("opening the GroupInfo", e)))?;
    Ok(Opened {
        tbe,
        hub_sender: success.tbs().hub_sender.clone(),
    })
}

/// What the answer `opened` to a GroupInfo/fetch for `room` says of the
/// room, verified as the module docs say. Pending proposals are not
/// applied: the details are of the GroupInfo's epoch.
pub(crate) fn details_of(room: &str, opened: &Opened) -> Result<RoomDetails, AgentError> {
    verified(room, opened).map(|(details, _)| details)
}

/// [`details_of`], with the participant list itself beside its count:
/// what [`crate::Agent::join_open`] needs to tell whether the user is in
/// it already. A look-up does not keep it (decision mimid-1wgh.313).
pub(crate) fn verified(
    room: &str,
    opened: &Opened,
) -> Result<(RoomDetails, Vec<UserRolePair>), AgentError> {
    let tree = opened
        .tbe
        .ratchet_tree_option
        .ratchet_tree()
        .ok_or_else(|| {
            AgentError::malformed(
                "GroupInfo/fetch",
                "the response does not carry the full ratchet tree",
            )
        })?;
    let group_info = opened
        .tbe
        .group_info
        .tls_serialize_detached()
        .map_err(|e| AgentError::tls("the GroupInfo", e))?;
    let group_info = [crate::agent::GROUP_INFO_HEADER.as_slice(), &group_info].concat();
    let GroupInfoDetails {
        group,
        leaves,
        external_senders,
        ..
    } = Member::inspect_group_info(&group_info, Some(tree))
        .map_err(|e| AgentError::mls("verifying the GroupInfo against its tree", e))?;
    let hub_sender = opened
        .hub_sender
        .tls_serialize_detached()
        .map_err(|e| AgentError::tls("the hub_sender", e))?;
    if !external_senders.contains(&hub_sender) {
        return Err(AgentError::malformed(
            "GroupInfo/fetch",
            "the hub that answered is not the room's external sender",
        ));
    }
    let component = |id: u16, name: &str| -> Result<Option<&[u8]>, AgentError> {
        match group.components.get(&id) {
            Some(data) if data.len() > MAX_LOOKUP_COMPONENT_LEN => Err(AgentError::malformed(
                "GroupInfo/fetch",
                format!(
                    "the {name} component is {} octets, more than the \
                     {MAX_LOOKUP_COMPONENT_LEN} a look-up reads",
                    data.len()
                ),
            )),
            data => Ok(data.map(Vec::as_slice)),
        }
    };
    let decode = |name: &str, e: mimi_mls::tls_codec::Error| {
        AgentError::malformed("GroupInfo/fetch", format!("the {name} component: {e:?}"))
    };
    let room_metadata = component(ROOM_METADATA, "room_metadata")?
        .map(|data| {
            RoomMetaData::tls_deserialize_exact(data).map_err(|e| decode("room_metadata", e))
        })
        .transpose()?;
    if let Some(metadata) = &room_metadata
        && metadata.room_uri.as_str() != room
    {
        return Err(AgentError::malformed(
            "GroupInfo/fetch",
            "the group's room_uri is another room",
        ));
    }
    let base_room_policy = component(BASE_ROOM_POLICY, "base_room_policy")?
        .map(|data| {
            BaseRoomPolicy::tls_deserialize_exact(data).map_err(|e| decode("base_room_policy", e))
        })
        .transpose()?;
    let roles_list = component(ROLES_LIST, "roles_list")?
        .map(|data| RoleData::tls_deserialize_exact(data).map_err(|e| decode("roles_list", e)))
        .transpose()?;
    let participants = component(PARTICIPANT_LIST, "participant_list")?
        .map(|data| {
            ParticipantListData::tls_deserialize_exact(data)
                .map_err(|e| decode("participant_list", e))
        })
        .transpose()?
        .map(|list| list.participants)
        .unwrap_or_default();
    let details = RoomDetails {
        room: room.to_owned(),
        epoch: group.epoch,
        room_metadata,
        base_room_policy,
        roles_list,
        users: participants.len(),
        leaves,
    };
    Ok((details, participants))
}

/// The refusal a GroupInfo/fetch `failure` for a look-up stands for, if
/// it is one: the hub's `notAuthorized` or `noSuchRoom`, or the live
/// stream's `tooLarge` or `invalidArguments` from the user's provider
/// (decision mimid-1wgh.337). Anything else is an error, and nothing is
/// known of the room.
pub(crate) fn refusal(failure: &FetchFailure) -> Option<RoomRefusal> {
    match failure {
        FetchFailure::Refused(GroupInfoCode::NotAuthorized, _) => Some(RoomRefusal::NotAuthorized),
        FetchFailure::Refused(GroupInfoCode::NoSuchRoom, _) => Some(RoomRefusal::NoSuchRoom),
        FetchFailure::Provider(AgentError::Method { kind, .. })
            if kind == mimid_live::code::TOO_LARGE =>
        {
            Some(RoomRefusal::TooLarge)
        }
        FetchFailure::Provider(AgentError::Method {
            kind, description, ..
        }) if kind == mimid_live::code::INVALID_ARGUMENTS => {
            // WORKAROUND: mimid's provider says invalidArguments for a
            // room its hub does not host, a remote hub's 4xx, and a
            // GroupInfo too large to send, and only its description tells
            // the last apart (decision mimid-1wgh.337). Remove the match on
            // the text once the provider answers tooLarge (bead
            // mimid-7n7n.41.16).
            Some(if description.contains("too large") {
                RoomRefusal::TooLarge
            } else {
                RoomRefusal::NoSuchRoom
            })
        }
        _ => None,
    }
}

impl FetchFailure {
    /// The error inside.
    pub(crate) fn into_error(self) -> AgentError {
        match self {
            Self::Request(e)
            | Self::Provider(e)
            | Self::Refused(_, e)
            | Self::Undecodable(e)
            | Self::Invalid(e) => e,
        }
    }
}

/// The first of `metadata`'s `room_descriptions` (protocol-07 §7.6) that
/// is plain text: its `media_type` empty (which §7.6 makes
/// `text/plain;charset=utf-8`) or `text/plain` with any parameters,
/// compared without ASCII case, and its content UTF-8.
#[must_use]
pub fn plain_description(metadata: &RoomMetaData) -> Option<String> {
    let plain = |media_type: &[u8]| {
        let essence = media_type
            .split(|b| *b == b';')
            .next()
            .unwrap_or_default()
            .trim_ascii();
        essence.is_empty() || essence.eq_ignore_ascii_case(b"text/plain")
    };
    metadata
        .room_descriptions
        .iter()
        .filter(|d| plain(&d.media_type))
        .find_map(|d| String::from_utf8(d.description_content.clone()).ok())
}

/// The target roles of role 0's `authorized_role_changes` entry from
/// role 0 itself in `roles` (room-policy-04 §3, §8.1.1: the roles a user
/// who adds itself by `canOpenJoin` may take), in the order the entry
/// lists them; empty without role 0 or without that entry.
#[must_use]
pub fn open_join_targets(roles: &RoleData) -> Vec<u32> {
    roles
        .roles
        .iter()
        .find(|r| r.role_index == 0)
        .and_then(|role| {
            role.authorized_role_changes
                .iter()
                .find(|change| change.from_role_index == 0)
        })
        .map(|change| change.target_role_indexes.clone())
        .unwrap_or_default()
}

/// The role a user who adds itself to a room with `roles` by
/// `canOpenJoin` asks for (room-policy-04 §8.1.1: "The holder can add
/// itself with any non-zero target_role_indexes from that entry"): the
/// first non-zero index in role 0's entry from role 0
/// ([`open_join_targets`]). INVENTED, NOT FROM SPEC: the draft lets the
/// joiner take any of them, and the agent takes the first without asking
/// the user (decision mimid-1wgh.322). `None` when role 0 does not hold
/// `canOpenJoin` or its entry names no non-zero role.
#[must_use]
pub fn open_join_target(roles: &RoleData) -> Option<u32> {
    if !can_open_join(roles) {
        return None;
    }
    open_join_targets(roles).into_iter().find(|role| *role != 0)
}

/// Whether role 0 of `roles` holds `canOpenJoin` (room-policy-04
/// §8.1.1): whether a user not in the participant list may add itself.
#[must_use]
pub fn can_open_join(roles: &RoleData) -> bool {
    roles
        .roles
        .iter()
        .find(|r| r.role_index == 0)
        .is_some_and(|role| {
            role.role_capabilities
                .contains(&mimi_room_policy::Capability::CAN_OPEN_JOIN)
        })
}
