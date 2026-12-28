//! The update endpoint (protocol-07 §5.3): `POST /update/{roomId}`.

use std::io::{Read, Write};

use mimi_mls::wire::{
    AppDataDictionary, ContentType, GroupInfo, MLSMessage, PartialGroupInfo, ProposalRef,
    RatchetTreeOption, Welcome, WireFormat,
};
use tls_codec::{
    Deserialize, Serialize, Size, TlsDeserialize, TlsSerialize, TlsSize, VLByteSlice, VLBytes,
};

use crate::Utf8String;
use crate::wire_profile::{ReceivedExtensions, WireProfile, exact};

fn decoding_error(message: &str) -> tls_codec::Error {
    tls_codec::Error::DecodingError(message.to_owned())
}

/// Returns the content type of a handshake message, which must be a
/// PublicMessage or a SemiPrivateMessage carrying a proposal or a
/// commit.
///
/// protocol-07 L1518-1519 allows either for `proposalOrCommit`, and
/// L1528-1529 for each of `moreProposals`. A SemiPrivateMessage is
/// "encrypted for the members and the hub provider as the sole
/// external_receiver" (L1582), so the other providers in the room see
/// neither its contents nor its sender.
///
/// The hub reads one with `Hub::read_semiprivate`; this only says the
/// framing is allowed here.
pub(crate) fn handshake_content_type(
    message: &MLSMessage,
) -> Result<ContentType, tls_codec::Error> {
    if !matches!(
        message.wire_format(),
        WireFormat::MlsPublicMessage | WireFormat::MlsSemiPrivateMessage
    ) {
        return Err(decoding_error(
            "handshake message is not a PublicMessage or a SemiPrivateMessage",
        ));
    }
    match message.content_type() {
        Some(content_type @ (ContentType::Proposal | ContentType::Commit)) => Ok(content_type),
        _ => Err(decoding_error(
            "handshake message carries neither a proposal nor a commit",
        )),
    }
}

/// Checks that every message in a `moreProposals` or `externalProposals`
/// list is a PublicMessage or a SemiPrivateMessage carrying a proposal
/// (protocol-07 §5.3, §5.5). An empty list passes.
pub(crate) fn check_proposals(proposals: &[MLSMessage]) -> Result<(), tls_codec::Error> {
    // protocol-07 §5.3, §5.5; decision mimid-1wgh.5.51 (entries), decision
    // mimid-1wgh.5.49 (empty list accepted)
    for proposal in proposals {
        if handshake_content_type(proposal)? != ContentType::Proposal {
            return Err(decoding_error("proposal list contains a commit"));
        }
    }
    Ok(())
}

/// Reports a failed validity check as an encoding error.
fn require(valid: Result<(), tls_codec::Error>) -> Result<(), tls_codec::Error> {
    valid.map_err(|e| tls_codec::Error::EncodingError(e.to_string()))
}

/// `GroupInfoOption` (protocol-07 §5.3), one arm per
/// `GroupInfoRepresentation` value.
///
/// protocol-07 follows the representation with a bare `GroupInfo` or
/// `PartialGroupInfo`. PR #203 wraps either in `opaque payload<V>` so a
/// receiver can skip a representation it does not implement; Haven
/// DIV-12 length-prefixes only the partial payload (decisions
/// mimid-1wgh.55.8, mimid-1wgh.389). [`WireProfile`] selects the
/// encoding; the `tls_codec` traits stay protocol-07.
///
/// Under [`WireProfile::Extensions190`] an undefined representation
/// (3 to 255) is read as [`GroupInfoOption::Unknown`] with its opaque
/// payload, so the fields after it still parse. `reserved(0)` is refused
/// everywhere; protocol-07 and Haven DIV-12 refuse undefined
/// representations too (decision mimid-1wgh.5.52).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum GroupInfoOption {
    /// `full(1)`: the entire GroupInfo.
    Full {
        /// `GroupInfo groupInfo`, without the ratchet_tree extension.
        group_info: GroupInfo,
    },
    /// `partial(2)`: the hub rebuilds the GroupInfo as described in
    /// ratchet-tree-options-02 §4.
    Partial {
        /// `PartialGroupInfo partialGroupInfo`.
        partial_group_info: PartialGroupInfo,
    },
    /// A representation whose opaque payload is kept without being
    /// decoded, as PR #203 frames it. [`WireProfile::Extensions190`]
    /// reads an undefined representation (3 to 255) this way so the
    /// fields after it still parse. [`WireProfile::HavenDiv12`] reads a
    /// `partial(2)` payload this way when it is not a
    /// `PartialGroupInfo`, because Haven treats that payload as opaque;
    /// the hub then refuses it as unusable (decision mimid-1wgh.389).
    /// The legacy protocol-07 codec refuses this arm.
    Unknown {
        /// The `GroupInfoRepresentation` value.
        representation: u8,
        /// The bytes of the `opaque payload<V>`, without its length.
        payload: Vec<u8>,
    },
}

impl GroupInfoOption {
    const FULL: u8 = 1;
    const PARTIAL: u8 = 2;

    /// Encodes this option under `profile`, including the
    /// `GroupInfoRepresentation` byte.
    ///
    /// # Errors
    ///
    /// A tls_codec error if a payload cannot be encoded, or for
    /// [`GroupInfoOption::Unknown`] under a profile that cannot carry it
    /// (decision mimid-1wgh.389).
    pub fn encode(&self, profile: WireProfile) -> Result<Vec<u8>, tls_codec::Error> {
        let mut out = Vec::new();
        self.write_for(profile, &mut out)?;
        Ok(out)
    }

    /// Decodes exactly one option under `profile`, refusing trailing
    /// bytes.
    ///
    /// # Errors
    ///
    /// A tls_codec error for a malformed payload, `reserved(0)`, an
    /// unknown representation under a profile that cannot skip it, or
    /// trailing bytes.
    pub fn decode(profile: WireProfile, bytes: &[u8]) -> Result<Self, tls_codec::Error> {
        exact(bytes, |reader| Self::read_for(profile, reader))
    }

    /// Writes this option under `profile`.
    fn write_for<W: Write>(
        &self,
        profile: WireProfile,
        writer: &mut W,
    ) -> Result<usize, tls_codec::Error> {
        match self {
            Self::Full { group_info } => match profile {
                WireProfile::Draft07 | WireProfile::HavenDiv12 => {
                    Ok(Self::FULL.tls_serialize(writer)? + group_info.tls_serialize(writer)?)
                }
                WireProfile::Extensions190 => {
                    let payload = group_info.tls_serialize_detached()?;
                    Ok(Self::FULL.tls_serialize(writer)?
                        + VLByteSlice(&payload).tls_serialize(writer)?)
                }
            },
            Self::Partial { partial_group_info } => match profile {
                WireProfile::Draft07 => Ok(Self::PARTIAL.tls_serialize(writer)?
                    + partial_group_info.tls_serialize(writer)?),
                WireProfile::Extensions190 | WireProfile::HavenDiv12 => {
                    let payload = partial_group_info.tls_serialize_detached()?;
                    Ok(Self::PARTIAL.tls_serialize(writer)?
                        + VLByteSlice(&payload).tls_serialize(writer)?)
                }
            },
            Self::Unknown {
                representation,
                payload,
            } => match profile {
                // Only undefined representations have no protocol-07
                // arm; reserved 0 and the known arms cannot be sent as
                // Unknown (decision mimid-1wgh.389).
                WireProfile::Extensions190 if *representation >= 3 => Ok(representation
                    .tls_serialize(writer)?
                    + VLByteSlice(payload).tls_serialize(writer)?),
                // HavenDiv12 frames a partial payload opaquely, so an
                // undecoded partial can go back exactly as it arrived.
                WireProfile::HavenDiv12 if *representation == Self::PARTIAL => {
                    Ok(representation.tls_serialize(writer)?
                        + VLByteSlice(payload).tls_serialize(writer)?)
                }
                _ => Err(tls_codec::Error::EncodingError(format!(
                    "GroupInfoOption::Unknown representation {representation} \
                     cannot be encoded under {profile:?}"
                ))),
            },
        }
    }

    /// Reads this option under `profile`. `reader` may have following
    /// fields, so an unknown payload is consumed by its length.
    fn read_for<R: Read>(profile: WireProfile, reader: &mut R) -> Result<Self, tls_codec::Error> {
        let representation = u8::tls_deserialize(reader)?;
        match representation {
            Self::FULL => match profile {
                WireProfile::Draft07 | WireProfile::HavenDiv12 => Ok(Self::Full {
                    group_info: GroupInfo::tls_deserialize(reader)?,
                }),
                WireProfile::Extensions190 => Ok(Self::Full {
                    group_info: read_payload(reader)?,
                }),
            },
            Self::PARTIAL => match profile {
                WireProfile::Draft07 => Ok(Self::Partial {
                    partial_group_info: PartialGroupInfo::tls_deserialize(reader)?,
                }),
                WireProfile::Extensions190 => Ok(Self::Partial {
                    partial_group_info: read_payload(reader)?,
                }),
                WireProfile::HavenDiv12 => {
                    // Haven frames only the partial payload, and its
                    // decoder may not parse it. Keep it opaque when it is
                    // not a PartialGroupInfo so the following fields
                    // still parse and the bytes round-trip.
                    let payload = VLBytes::tls_deserialize(reader)?;
                    match PartialGroupInfo::tls_deserialize_exact(payload.as_slice()) {
                        Ok(partial_group_info) => Ok(Self::Partial { partial_group_info }),
                        Err(_) => Ok(Self::Unknown {
                            representation: Self::PARTIAL,
                            payload: payload.into(),
                        }),
                    }
                }
            },
            // protocol-07 §5.3 reserves 0 (decision mimid-1wgh.5.52).
            0 => Err(tls_codec::Error::UnknownValue(0)),
            other => match profile {
                WireProfile::Extensions190 => Ok(Self::Unknown {
                    representation: other,
                    payload: VLBytes::tls_deserialize(reader)?.into(),
                }),
                WireProfile::Draft07 | WireProfile::HavenDiv12 => {
                    Err(tls_codec::Error::UnknownValue(other.into()))
                }
            },
        }
    }
}

/// Reads an `opaque payload<V>` and decodes exactly one `T` from it.
fn read_payload<T: Deserialize, R: Read>(reader: &mut R) -> Result<T, tls_codec::Error> {
    let payload = VLBytes::tls_deserialize(reader)?;
    T::tls_deserialize_exact(payload.as_slice())
}

impl Size for GroupInfoOption {
    fn tls_serialized_len(&self) -> usize {
        1 + match self {
            Self::Full { group_info } => group_info.tls_serialized_len(),
            Self::Partial { partial_group_info } => partial_group_info.tls_serialized_len(),
            // The skippable form's size, which is the only way Unknown
            // can be encoded; the legacy `Serialize` refuses it.
            Self::Unknown { payload, .. } => VLByteSlice(payload).tls_serialized_len(),
        }
    }
}

impl Serialize for GroupInfoOption {
    fn tls_serialize<W: Write>(&self, writer: &mut W) -> Result<usize, tls_codec::Error> {
        self.write_for(WireProfile::Draft07, writer)
    }
}

impl Deserialize for GroupInfoOption {
    fn tls_deserialize<R: Read>(bytes: &mut R) -> Result<Self, tls_codec::Error> {
        Self::read_for(WireProfile::Draft07, bytes)
    }
}

/// `HandshakeBundle` (protocol-07 §5.3), one arm per
/// `proposalOrCommit.content.content_type`.
///
/// `proposalOrCommit` and every entry of `more_proposals` must be a
/// PublicMessage or a SemiPrivateMessage (protocol-07 §5.3; bead
/// mimid-1wgh.4.79.13); `proposalOrCommit` must carry a commit for
/// [`HandshakeBundle::Commit`] and a proposal for
/// [`HandshakeBundle::Proposal`], and `more_proposals` only proposals
/// (decision mimid-1wgh.5.51). Decoding rejects anything else, and so does
/// encoding, so a value that breaks these rules cannot be sent.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HandshakeBundle {
    /// `case commit`.
    Commit {
        /// `MLSMessage proposalOrCommit`: a PublicMessage or a
        /// SemiPrivateMessage carrying a commit.
        proposal_or_commit: MLSMessage,
        /// `optional<Welcome> welcome`, without the ratchet_tree extension.
        welcome: Option<Welcome>,
        /// `GroupInfoOption groupInfoOption`.
        group_info_option: GroupInfoOption,
        /// `RatchetTreeOption ratchetTreeOption`.
        ratchet_tree_option: RatchetTreeOption,
    },
    /// `case proposal`.
    Proposal {
        /// `MLSMessage proposalOrCommit`: a PublicMessage or a
        /// SemiPrivateMessage carrying a proposal.
        proposal_or_commit: MLSMessage,
        /// `MLSMessage moreProposals<V>`: further proposals, each a
        /// PublicMessage or a SemiPrivateMessage.
        /// May be empty (decision mimid-1wgh.5.49).
        more_proposals: Vec<MLSMessage>,
    },
}

impl HandshakeBundle {
    fn check(&self) -> Result<(), tls_codec::Error> {
        match self {
            Self::Commit {
                proposal_or_commit, ..
            } => {
                if handshake_content_type(proposal_or_commit)? != ContentType::Commit {
                    return Err(decoding_error("commit arm holds a proposal"));
                }
            }
            Self::Proposal {
                proposal_or_commit,
                more_proposals,
            } => {
                if handshake_content_type(proposal_or_commit)? != ContentType::Proposal {
                    return Err(decoding_error("proposal arm holds a commit"));
                }
                check_proposals(more_proposals)?;
            }
        }
        Ok(())
    }
}

impl HandshakeBundle {
    /// Encodes this bundle under `profile`.
    ///
    /// # Errors
    ///
    /// A tls_codec error if an arm is inconsistent or a payload cannot
    /// be encoded under `profile`.
    pub fn encode(&self, profile: WireProfile) -> Result<Vec<u8>, tls_codec::Error> {
        let mut out = Vec::new();
        self.write_for(profile, &mut out)?;
        Ok(out)
    }

    /// Decodes exactly one bundle under `profile`, refusing trailing
    /// bytes.
    ///
    /// # Errors
    ///
    /// A tls_codec error for anything malformed, an arm inconsistent
    /// with its content type, or trailing bytes.
    pub fn decode(profile: WireProfile, bytes: &[u8]) -> Result<Self, tls_codec::Error> {
        exact(bytes, |reader| Self::read_for(profile, reader))
    }

    /// Writes this bundle under `profile`.
    fn write_for<W: Write>(
        &self,
        profile: WireProfile,
        writer: &mut W,
    ) -> Result<usize, tls_codec::Error> {
        require(self.check())?;
        Ok(match self {
            Self::Commit {
                proposal_or_commit,
                welcome,
                group_info_option,
                ratchet_tree_option,
            } => {
                proposal_or_commit.tls_serialize(writer)?
                    + welcome.tls_serialize(writer)?
                    + group_info_option.write_for(profile, writer)?
                    + ratchet_tree_option.tls_serialize(writer)?
            }
            Self::Proposal {
                proposal_or_commit,
                more_proposals,
            } => {
                proposal_or_commit.tls_serialize(writer)? + more_proposals.tls_serialize(writer)?
            }
        })
    }

    /// Reads this bundle under `profile`.
    fn read_for<R: Read>(profile: WireProfile, reader: &mut R) -> Result<Self, tls_codec::Error> {
        let proposal_or_commit = MLSMessage::tls_deserialize(reader)?;
        let bundle = match handshake_content_type(&proposal_or_commit)? {
            ContentType::Commit => Self::Commit {
                proposal_or_commit,
                welcome: Option::<Welcome>::tls_deserialize(reader)?,
                group_info_option: GroupInfoOption::read_for(profile, reader)?,
                ratchet_tree_option: RatchetTreeOption::tls_deserialize(reader)?,
            },
            // handshake_content_type returns only Commit or Proposal.
            _ => Self::Proposal {
                proposal_or_commit,
                more_proposals: Vec::<MLSMessage>::tls_deserialize(reader)?,
            },
        };
        bundle.check()?;
        Ok(bundle)
    }
}

impl Size for HandshakeBundle {
    fn tls_serialized_len(&self) -> usize {
        match self {
            Self::Commit {
                proposal_or_commit,
                welcome,
                group_info_option,
                ratchet_tree_option,
            } => {
                proposal_or_commit.tls_serialized_len()
                    + welcome.tls_serialized_len()
                    + group_info_option.tls_serialized_len()
                    + ratchet_tree_option.tls_serialized_len()
            }
            Self::Proposal {
                proposal_or_commit,
                more_proposals,
            } => proposal_or_commit.tls_serialized_len() + more_proposals.tls_serialized_len(),
        }
    }
}

impl Serialize for HandshakeBundle {
    fn tls_serialize<W: Write>(&self, writer: &mut W) -> Result<usize, tls_codec::Error> {
        self.write_for(WireProfile::Draft07, writer)
    }
}

impl Deserialize for HandshakeBundle {
    fn tls_deserialize<R: Read>(bytes: &mut R) -> Result<Self, tls_codec::Error> {
        Self::read_for(WireProfile::Draft07, bytes)
    }
}

/// `UpdateRequest` (protocol-07 §5.3), the body of `POST /update/{roomId}`.
///
/// The `select (room.protocol)` has no protocol field on the wire; the
/// protocol comes from the room, and only `mls10` is defined, so the body
/// is exactly a [`HandshakeBundle`] (decision mimid-1wgh.5.23).
#[derive(Debug, Clone, PartialEq, Eq, Hash, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct UpdateRequest {
    /// `HandshakeBundle bundle` (`case mls10`).
    pub bundle: HandshakeBundle,
}

impl UpdateRequest {
    /// Encodes this request under `profile`, with `extensions` (the #190
    /// `update_extensions`, after the bundle).
    ///
    /// # Errors
    ///
    /// A tls_codec error if the bundle cannot be encoded, or if
    /// `extensions` is not empty under a profile with no extension field
    /// ([`WireProfile::Draft07`], [`WireProfile::HavenDiv12`]) or over
    /// the caps (decision mimid-1wgh.353).
    pub fn encode(
        &self,
        profile: WireProfile,
        extensions: &AppDataDictionary,
    ) -> Result<Vec<u8>, tls_codec::Error> {
        let mut out = Vec::new();
        self.bundle.write_for(profile, &mut out)?;
        profile.write_extensions(extensions, &mut out)?;
        Ok(out)
    }

    /// Decodes all of `bytes` under `profile`: the request and its
    /// extensions (empty under a profile with no extension field).
    ///
    /// An extensions dictionary over the caps or malformed inside is
    /// dropped, not refused (decision mimid-1wgh.353).
    ///
    /// # Errors
    ///
    /// A tls_codec error for anything malformed, or trailing bytes.
    pub fn decode(
        profile: WireProfile,
        bytes: &[u8],
    ) -> Result<(Self, ReceivedExtensions), tls_codec::Error> {
        exact(bytes, |reader| {
            let bundle = HandshakeBundle::read_for(profile, reader)?;
            Ok((Self { bundle }, profile.read_extensions(reader)?))
        })
    }
}

/// `UpdateResponseCode` (protocol-07 §5.3).
///
/// Decoding rejects the undefined values 4 to 255 with
/// [`tls_codec::Error::UnknownValue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, TlsSerialize, TlsDeserialize, TlsSize)]
#[repr(u8)]
pub enum UpdateResponseCode {
    /// `success(0)`: the request was accepted and will be distributed.
    Success = 0,
    /// `wrongEpoch(1)`: the hub is in a different epoch.
    WrongEpoch = 1,
    /// `notAllowed(2)`: policy or authorization prevented acceptance.
    NotAllowed = 2,
    /// `invalidProposal(3)`: at least one proposal is invalid.
    InvalidProposal = 3,
}

impl UpdateResponseCode {
    /// The code's protocol-07 §5.3 name, as it is written in the
    /// draft and as a peer reports it.
    ///
    /// The names are the protocol's, so they live beside the codes
    /// rather than at each place that has to say one (bead
    /// mimid-hehk.187).
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::WrongEpoch => "wrongEpoch",
            Self::NotAllowed => "notAllowed",
            Self::InvalidProposal => "invalidProposal",
        }
    }
}

/// The `select (responseCode)` arms of an [`UpdateRoomResponse`]
/// (protocol-07 §5.3), one per [`UpdateResponseCode`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum UpdateResult {
    /// `case success`.
    Success {
        /// `uint64 accepted_timestamp`: hub acceptance time in milliseconds
        /// since the UNIX epoch.
        accepted_timestamp: u64,
    },
    /// `case wrongEpoch`.
    WrongEpoch {
        /// `uint64 currentEpoch`: the group's current MLS epoch at the hub.
        current_epoch: u64,
    },
    /// `notAllowed`, which has no arm and carries nothing.
    NotAllowed,
    /// `case invalidProposal`.
    InvalidProposal {
        /// `ProposalRef invalidProposals<V>`. An empty list decodes; the
        /// spec does not require at least one entry (decision
        /// mimid-1wgh.5.49).
        invalid_proposals: Vec<ProposalRef>,
    },
}

impl UpdateResult {
    /// The `responseCode` this arm belongs to.
    pub fn response_code(&self) -> UpdateResponseCode {
        match self {
            Self::Success { .. } => UpdateResponseCode::Success,
            Self::WrongEpoch { .. } => UpdateResponseCode::WrongEpoch,
            Self::NotAllowed => UpdateResponseCode::NotAllowed,
            Self::InvalidProposal { .. } => UpdateResponseCode::InvalidProposal,
        }
    }
}

/// `UpdateRoomResponse` (protocol-07 §5.3), the response body of
/// `POST /update/{roomId}`.
///
/// On the wire `responseCode` comes first, then `errorDescription`, then
/// the arm; [`UpdateResult::response_code`] gives the code. The spec omits
/// the `;` after the struct name; it is read as written intent (decision
/// mimid-1wgh.5.31).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UpdateRoomResponse {
    /// `UTF8String errorDescription` (a [`Utf8String`], decision
    /// mimid-1wgh.5.20).
    pub error_description: Utf8String,
    /// `responseCode` and its arm.
    pub result: UpdateResult,
}

impl Size for UpdateRoomResponse {
    fn tls_serialized_len(&self) -> usize {
        1 + self.error_description.tls_serialized_len()
            + match &self.result {
                UpdateResult::Success { .. } | UpdateResult::WrongEpoch { .. } => 8,
                UpdateResult::NotAllowed => 0,
                UpdateResult::InvalidProposal { invalid_proposals } => {
                    invalid_proposals.tls_serialized_len()
                }
            }
    }
}

impl Serialize for UpdateRoomResponse {
    fn tls_serialize<W: Write>(&self, writer: &mut W) -> Result<usize, tls_codec::Error> {
        self.write(writer, WireProfile::Draft07, &AppDataDictionary::default())
    }
}

impl UpdateRoomResponse {
    /// Encodes this response under `profile`, with `extensions` (the #190
    /// `update_response_extensions`, after `errorDescription`).
    ///
    /// # Errors
    ///
    /// A tls_codec error if a field cannot be encoded, or if `extensions`
    /// is not empty under a profile with no extension field
    /// ([`WireProfile::Draft07`], [`WireProfile::HavenDiv12`]) or over
    /// the caps (decision mimid-1wgh.353).
    pub fn encode(
        &self,
        profile: WireProfile,
        extensions: &AppDataDictionary,
    ) -> Result<Vec<u8>, tls_codec::Error> {
        let mut out = Vec::new();
        self.write(&mut out, profile, extensions)?;
        Ok(out)
    }

    /// Decodes all of `bytes` under `profile`: the response and its
    /// extensions (empty under a profile with no extension field).
    ///
    /// An extensions dictionary over the caps or malformed inside is
    /// dropped, not refused (decision mimid-1wgh.353).
    ///
    /// # Errors
    ///
    /// A tls_codec error for anything malformed, or trailing bytes.
    pub fn decode(
        profile: WireProfile,
        bytes: &[u8],
    ) -> Result<(Self, ReceivedExtensions), tls_codec::Error> {
        exact(bytes, |reader| Self::read(reader, profile))
    }

    fn write<W: Write>(
        &self,
        writer: &mut W,
        profile: WireProfile,
        extensions: &AppDataDictionary,
    ) -> Result<usize, tls_codec::Error> {
        let head = self.result.response_code().tls_serialize(writer)?
            + self.error_description.tls_serialize(writer)?
            + profile.write_extensions(extensions, writer)?;
        let arm = match &self.result {
            UpdateResult::Success { accepted_timestamp } => {
                accepted_timestamp.tls_serialize(writer)?
            }
            UpdateResult::WrongEpoch { current_epoch } => current_epoch.tls_serialize(writer)?,
            UpdateResult::NotAllowed => 0,
            UpdateResult::InvalidProposal { invalid_proposals } => {
                invalid_proposals.tls_serialize(writer)?
            }
        };
        Ok(head + arm)
    }
}

impl Deserialize for UpdateRoomResponse {
    fn tls_deserialize<R: Read>(bytes: &mut R) -> Result<Self, tls_codec::Error> {
        Self::read(bytes, WireProfile::Draft07).map(|(response, _)| response)
    }
}

impl UpdateRoomResponse {
    fn read<R: Read>(
        bytes: &mut R,
        profile: WireProfile,
    ) -> Result<(Self, ReceivedExtensions), tls_codec::Error> {
        let response_code = UpdateResponseCode::tls_deserialize(bytes)?;
        let error_description = Utf8String::tls_deserialize(bytes)?;
        let extensions = profile.read_extensions(bytes)?;
        let result = match response_code {
            UpdateResponseCode::Success => UpdateResult::Success {
                accepted_timestamp: u64::tls_deserialize(bytes)?,
            },
            UpdateResponseCode::WrongEpoch => UpdateResult::WrongEpoch {
                current_epoch: u64::tls_deserialize(bytes)?,
            },
            UpdateResponseCode::NotAllowed => UpdateResult::NotAllowed,
            UpdateResponseCode::InvalidProposal => UpdateResult::InvalidProposal {
                invalid_proposals: Vec::<ProposalRef>::tls_deserialize(bytes)?,
            },
        };
        Ok((
            Self {
                error_description,
                result,
            },
            extensions,
        ))
    }
}
