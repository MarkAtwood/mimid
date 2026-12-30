//! RFC 9420's structures in the TLS presentation language, as mimid
//! declares them (bead mimid-xhtb.11.1).
//!
//! These exist so that `crate::wire`'s newtypes can prove bytes
//! canonical without naming an MLS library.
//! `docs/design/mls-backend-interface.md` §3 asks that of the parts of
//! this crate that are the spec rather than the library, and `wire` is
//! the largest of them: it is in every build and cannot be feature
//! gated, so decoding through a backend would make that backend
//! mandatory and would make `wire`'s decoder one of the two
//! implementations epic mimid-xhtb compares — one implementation
//! wearing two names.
//!
//! # These are a decoder, not a model
//!
//! No value here is kept. `crate::wire`'s types hold the bytes they
//! were decoded from, and these structures exist for the length of one
//! `decode_canonical` call: decode, re-encode, require the same bytes
//! back. Fields are read for that re-encoding and by the few callers
//! that need a value out of the bytes; nothing else uses them, and
//! nothing here validates. Whether a KeyPackage's signature verifies,
//! whether a credential is one this group allows, whether a capability
//! is supported — all of that is above this module.
//!
//! # Where the definitions come from
//!
//! Each is quoted above its type, from RFC 9420 or the draft that
//! defines it, so a reader can line the fields up with the text. The
//! `tls_codec` derives give the encoding; that crate is the TLS
//! presentation language the drafts are written in and not an MLS
//! implementation, which is why using it is not the thing this module
//! exists to avoid.
//!
//! # Unknown code points are values, not errors
//!
//! Every enumerated field here is an integer: `ProtocolVersion`,
//! `CipherSuite`, `ExtensionType`, `ProposalType` and `CredentialType`
//! are `uint16` and are kept as `u16`. RFC 9420 §13.5 has clients send
//! GREASE values in `capabilities` and requires others to tolerate
//! them, and a `Capabilities` list is a claim about the sender rather
//! than an instruction to the reader, so a code point this build does
//! not know is not a reason to refuse the structure that carries it.
//! Deciding what an unknown value means is the caller's job.

use tls_codec::{Deserialize as _, TlsDeserialize, TlsSerialize, TlsSize, VLBytes};

/// RFC 9420 §5.2: `opaque HashReference<V>`, which `KeyPackageRef` and
/// `ProposalRef` both are.
pub(crate) type HashReference = VLBytes;

/// RFC 9420 §5.3: the `basic` credential type, whose body is the
/// member's `identity<V>`. Its sibling `x509` is
/// [`crate::x509::CREDENTIAL_TYPE_X509`].
pub(crate) const CREDENTIAL_TYPE_BASIC: u16 = 0x0001;

/// RFC 9420 §5.3:
///
/// ```text
/// struct {
///     CredentialType credential_type;
///     select (Credential.credential_type) {
///         case basic:
///             opaque identity<V>;
///
///         case x509:
///             Certificate certificates<V>;
///     };
/// } Credential;
/// ```
///
/// Read here as a type code and one `opaque<V>`, which is what every
/// credential type mimid handles is on the wire: `identity<V>` for
/// `basic`, the `certificates<V>` vector for `x509`, and
/// `opaque did_webvh<V>` for `did_webvh`
/// (draft-atwood-mls-didwebvh-credential-01 §4), whose text says it is
/// carried as one opaque vector precisely so that a reader that does
/// not know the type can still get past it.
///
/// The RFC's `select` leaves an unknown credential type's body
/// undefined, so no decoder can be general here. This one refuses a
/// credential whose body is not a single `opaque<V>`, which is the
/// same rule OpenMLS applies, so the two backends answer alike.
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub(crate) struct Credential {
    /// `uint16 CredentialType`.
    pub(crate) credential_type: u16,
    /// The `select`'s body: `identity<V>`, `certificates<V>` or the
    /// credential of an add-on type.
    pub(crate) content: VLBytes,
}

/// RFC 9420 §7.2:
///
/// ```text
/// struct {
///     ProtocolVersion versions<V>;
///     CipherSuite cipher_suites<V>;
///     ExtensionType extensions<V>;
///     ProposalType proposals<V>;
///     CredentialType credentials<V>;
/// } Capabilities;
/// ```
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub(crate) struct Capabilities {
    /// `ProtocolVersion versions<V>`.
    pub(crate) versions: Vec<u16>,
    /// `CipherSuite cipher_suites<V>`.
    pub(crate) cipher_suites: Vec<u16>,
    /// `ExtensionType extensions<V>`.
    pub(crate) extensions: Vec<u16>,
    /// `ProposalType proposals<V>`.
    pub(crate) proposals: Vec<u16>,
    /// `CredentialType credentials<V>`.
    pub(crate) credentials: Vec<u16>,
}

/// RFC 9420 §7.2:
///
/// ```text
/// struct {
///     uint64 not_before;
///     uint64 not_after;
/// } Lifetime;
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub(crate) struct Lifetime {
    /// `uint64 not_before`.
    pub(crate) not_before: u64,
    /// `uint64 not_after`.
    pub(crate) not_after: u64,
}

/// RFC 9420 §7.2:
///
/// ```text
/// struct {
///     ExtensionType extension_type;
///     opaque extension_data<V>;
/// } Extension;
/// ```
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub(crate) struct Extension {
    /// `ExtensionType extension_type`.
    pub(crate) extension_type: u16,
    /// `opaque extension_data<V>`.
    pub(crate) extension_data: VLBytes,
}

/// RFC 9420 §13.1's extension types, by the messages its table says
/// each may appear in. `GI` is a GroupInfo's `extensions`.
///
/// Only the five RFC 9420 registers are named. A type outside them is
/// unrecognized here, whatever another draft calls it, and §13.1 has a
/// client "ignore all unrecognized extensions in the extensions field",
/// so it is kept as received.
pub(crate) mod extension_type {
    /// `application_id(0x0001)`: LN only.
    pub(crate) const APPLICATION_ID: u16 = 0x0001;
    /// `ratchet_tree(0x0002)`: GI.
    pub(crate) const RATCHET_TREE: u16 = 0x0002;
    /// `required_capabilities(0x0003)`: GC only.
    pub(crate) const REQUIRED_CAPABILITIES: u16 = 0x0003;
    /// `external_pub(0x0004)`: GI.
    pub(crate) const EXTERNAL_PUB: u16 = 0x0004;
    /// `external_senders(0x0005)`: GC only.
    pub(crate) const EXTERNAL_SENDERS: u16 = 0x0005;
}

/// A GroupInfo's `Extension extensions<V>`, decoded under RFC 9420
/// §13.1 (decision mimid-1wgh.394).
///
/// The RFC separates three cases that are easy to collapse into one,
/// and this type keeps them apart:
///
/// * An **unrecognized** type is kept as received and re-encodes byte
///   for byte. §12.4.3.1 says "unknown extensions in
///   GroupInfo.extensions MUST be ignored" and §13.1 repeats it. GREASE
///   (§13.5), whose `extension_data` "MAY have any contents selected by
///   the sender", arrives here.
/// * A **recognized** type whose §13.1 row does not list GI is refused.
///   `application_id` is LN only; `required_capabilities` and
///   `external_senders` are GC only. MUST-ignore is scoped to
///   unrecognized types, so one of these in a GroupInfo is a protocol
///   violation, and a parse-time check fails closed.
/// * A **duplicate** type is refused: §13.1 says a list of extensions
///   "MUST NOT have more than one extension of any given type".
///
/// `external_pub` is the one recognized GroupInfo extension whose body
/// this parses, and it parses it strictly: §12.4.3.3 gives the body as
/// one `HPKEPublicKey external_pub`, itself an `opaque<V>`, so a body
/// that is not exactly that is refused.
///
/// `ratchet_tree` is **allowed** here, because §13.1 allows it in a
/// GroupInfo. ratchet-tree-options-02 §4 forbids it in a
/// `PartialGroupInfo` in particular (decision mimid-1wgh.4.30), and
/// that refusal stays with `PartialGroupInfo`, which is the type the
/// rule is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GroupInfoExtensions(pub(crate) Vec<Extension>);

impl tls_codec::Deserialize for GroupInfoExtensions {
    fn tls_deserialize<R: std::io::Read>(bytes: &mut R) -> Result<Self, tls_codec::Error> {
        let extensions = Vec::<Extension>::tls_deserialize(bytes)?;
        let mut seen: Vec<u16> = Vec::with_capacity(extensions.len());
        for extension in &extensions {
            let extension_type = extension.extension_type;
            if seen.contains(&extension_type) {
                return Err(tls_codec::Error::DecodingError(format!(
                    "duplicate extension type {extension_type:#06x} in a GroupInfo"
                )));
            }
            seen.push(extension_type);
            match extension_type {
                extension_type::APPLICATION_ID
                | extension_type::REQUIRED_CAPABILITIES
                | extension_type::EXTERNAL_SENDERS => {
                    return Err(tls_codec::Error::DecodingError(format!(
                        "extension type {extension_type:#06x} may not appear in a GroupInfo \
                         (RFC 9420 §13.1)"
                    )));
                }
                extension_type::EXTERNAL_PUB => {
                    VLBytes::tls_deserialize_exact(extension.extension_data.as_slice()).map_err(
                        |_| {
                            tls_codec::Error::DecodingError(
                                "external_pub is not one HPKEPublicKey opaque<V>".to_owned(),
                            )
                        },
                    )?;
                }
                // ratchet_tree, which §13.1 allows in a GroupInfo, and
                // every unrecognized type, including GREASE.
                _ => {}
            }
        }
        Ok(Self(extensions))
    }
}

impl tls_codec::Size for GroupInfoExtensions {
    fn tls_serialized_len(&self) -> usize {
        self.0.tls_serialized_len()
    }
}

impl tls_codec::Serialize for GroupInfoExtensions {
    fn tls_serialize<W: std::io::Write>(&self, writer: &mut W) -> Result<usize, tls_codec::Error> {
        self.0.tls_serialize(writer)
    }
}

/// RFC 9420 §7.2: the `select` on `LeafNode.leaf_node_source`, with the
/// `LeafNodeSource` enum that chooses it.
///
/// ```text
/// enum {
///     reserved(0),
///     key_package(1),
///     update(2),
///     commit(3),
///     (255)
/// } LeafNodeSource;
/// ```
///
/// Unlike the code points above this is a real enum, because the
/// `select` means the bytes that follow depend on it: a reader that
/// does not know the value cannot find the end of the structure.
/// `reserved(0)` and anything above `commit(3)` are refused for that
/// reason and not as a policy.
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
#[repr(u8)]
pub(crate) enum LeafNodeSource {
    /// `case key_package: Lifetime lifetime;`
    #[tls_codec(discriminant = 1)]
    KeyPackage(Lifetime),
    /// `case update: struct{};`
    Update,
    /// `case commit: opaque parent_hash<V>;`
    Commit(VLBytes),
}

/// RFC 9420 §7.2:
///
/// ```text
/// struct {
///     HPKEPublicKey encryption_key;
///     SignaturePublicKey signature_key;
///     Credential credential;
///     Capabilities capabilities;
///
///     LeafNodeSource leaf_node_source;
///     select (LeafNode.leaf_node_source) {
///         case key_package:
///             Lifetime lifetime;
///
///         case update:
///             struct{};
///
///         case commit:
///             opaque parent_hash<V>;
///     };
///
///     Extension extensions<V>;
///     /* SignWithLabel(., "LeafNodeTBS", LeafNodeTBS) */
///     opaque signature<V>;
/// } LeafNode;
/// ```
///
/// `leaf_node_source` and the `select` it governs are one field here,
/// [`LeafNodeSource`], which is how the presentation language's tagged
/// union becomes a Rust enum.
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub(crate) struct LeafNode {
    /// `HPKEPublicKey encryption_key`, itself `opaque<V>`.
    pub(crate) encryption_key: VLBytes,
    /// `SignaturePublicKey signature_key`, itself `opaque<V>`.
    pub(crate) signature_key: VLBytes,
    /// `Credential credential`.
    pub(crate) credential: Credential,
    /// `Capabilities capabilities`.
    pub(crate) capabilities: Capabilities,
    /// `LeafNodeSource leaf_node_source` and its `select`.
    pub(crate) leaf_node_source: LeafNodeSource,
    /// `Extension extensions<V>`.
    pub(crate) extensions: Vec<Extension>,
    /// `opaque signature<V>`.
    pub(crate) signature: VLBytes,
}

/// The body of the first `extension_type` extension in `extensions`, or
/// `None` when there is none.
///
/// First rather than only: RFC 9420 does not forbid a repeated extension
/// type, and a reader that refused one would refuse an object the group
/// accepted.
fn extension(extensions: &[Extension], extension_type: u16) -> Option<&[u8]> {
    extensions
        .iter()
        .find(|extension| extension.extension_type == extension_type)
        .map(|extension| extension.extension_data.as_slice())
}

impl KeyPackage {
    /// The body of the KeyPackage's own `extension_type` extension, which
    /// is not its LeafNode's: `last_resort_key_package` is a KeyPackage
    /// extension (mls-extensions-11 §6.4.2).
    pub(crate) fn extension(&self, extension_type: u16) -> Option<&[u8]> {
        extension(&self.extensions, extension_type)
    }
}

impl LeafNode {
    /// The LeafNode's `app_data_dictionary` as a [`crate::backend::AppData`],
    /// with no entries where the LeafNode has no dictionary or a
    /// malformed one ([`AppDataDictionary::read`]).
    pub(crate) fn dictionary(&self) -> AppDataDictionary {
        extension(&self.extensions, APP_DATA_DICTIONARY)
            .and_then(AppDataDictionary::read)
            .unwrap_or_default()
    }
}

impl crate::backend::AppData for AppDataDictionary {
    fn app_data(&self, component_id: crate::ComponentId) -> Option<&[u8]> {
        self.get(component_id)
    }

    fn app_data_ids(&self) -> Vec<crate::ComponentId> {
        self.component_data
            .iter()
            .map(|entry| entry.component_id)
            .collect()
    }
}

/// RFC 9420 §7.1:
///
/// ```text
/// struct {
///     HPKEPublicKey encryption_key;
///     opaque parent_hash<V>;
///     uint32 unmerged_leaves<V>;
/// } ParentNode;
/// ```
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub(crate) struct ParentNode {
    /// `HPKEPublicKey encryption_key`, itself `opaque<V>`.
    pub(crate) encryption_key: VLBytes,
    /// `opaque parent_hash<V>`.
    pub(crate) parent_hash: VLBytes,
    /// `uint32 unmerged_leaves<V>`, the leaf indices.
    pub(crate) unmerged_leaves: Vec<u32>,
}

/// RFC 9420 §12.4.3.3:
///
/// ```text
/// struct {
///     NodeType node_type;
///     select (Node.node_type) {
///         case leaf:   LeafNode leaf_node;
///         case parent: ParentNode parent_node;
///     };
/// } Node;
/// ```
///
/// `NodeType` (§8.1) is `reserved(0)`, `leaf(1)`, `parent(2)`. Like
/// [`LeafNodeSource`] this is a real enum rather than an integer,
/// because it governs a `select`: a reader that does not know the value
/// cannot find the end of the node, so `reserved(0)` and anything above
/// `parent(2)` are refused.
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
#[repr(u8)]
pub(crate) enum Node {
    /// `case leaf: LeafNode leaf_node`.
    ///
    /// Boxed only because a LeafNode dwarfs a ParentNode and every
    /// blank node would otherwise carry that size; `Box` is transparent
    /// to the codec, and OpenMLS's `NodeIn` boxes the same variant.
    #[tls_codec(discriminant = 1)]
    Leaf(Box<LeafNode>),
    /// `case parent: ParentNode parent_node`.
    Parent(ParentNode),
}

/// RFC 9420 §12.4.3.3: `optional<Node> ratchet_tree<V>`, the body of a
/// `ratchet_tree` extension.
///
/// A `None` entry is the null optional, which is a blank node. The
/// vector is taken as it comes: RFC 9420 puts the tree's shape rules in
/// §7.8 and the node checks in §12.4.3.3, which run against a group and
/// a cipher suite, not against these bytes.
pub(crate) type RatchetTree = Vec<Option<Node>>;

/// mls-extensions-11 §5:
///
/// ```text
/// struct {
///     ComponentID component_ids<V>;
/// } ComponentsList;
/// ```
///
/// The body of both the `app_components` and the `safe_aad` entries of
/// an [`AppDataDictionary`]; which one it is comes from the entry's
/// `component_id`, not from the encoding, so one type serves both.
#[derive(Debug, Clone, Default, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub(crate) struct ComponentsList {
    /// `ComponentID component_ids<V>`.
    pub(crate) component_ids: Vec<u16>,
}

/// mls-extensions-11 §7.1.1: the `app_data_dictionary` extension type,
/// 0x0006 (suggested), whose body is an [`AppDataDictionary`].
pub(crate) const APP_DATA_DICTIONARY: u16 = 0x0006;

/// mls-extensions-11 §4.6:
///
/// ```text
/// struct {
///     ComponentID component_id;
///     opaque data<V>;
/// } ComponentData;
/// ```
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub(crate) struct ComponentData {
    /// `ComponentID component_id`, itself a `uint16`.
    pub(crate) component_id: u16,
    /// `opaque data<V>`.
    pub(crate) data: VLBytes,
}

/// mls-extensions-11 §4.6:
///
/// ```text
/// struct {
///     ComponentData component_data<V>;
/// } AppDataDictionary;
/// ```
///
/// The section's two MUSTs — the entries sorted by `component_id`, and
/// at most one entry per `component_id` — are checked at parse time by
/// [`AppDataDictionary::read`], which is the only way this type is
/// built from bytes. Sorted and unique together mean strictly
/// ascending, so one pass over the pairs decides both.
#[derive(Debug, Clone, Default, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub(crate) struct AppDataDictionary {
    /// `ComponentData component_data<V>`.
    pub(crate) component_data: Vec<ComponentData>,
}

impl AppDataDictionary {
    /// The dictionary `data` encodes, or `None` if it is not exactly one
    /// whole dictionary whose entries are strictly ascending by
    /// `component_id` (mls-extensions-11 §4.6).
    ///
    /// `None` rather than an error because of what the caller does with
    /// it: every dictionary mimid reads here sits in an untrusted leaf,
    /// and [`crate::backend::AppData`] promises that a malformed one
    /// reads as having no entries, so that one member's bad leaf is not
    /// a refusal for the whole group.
    pub(crate) fn read(data: &[u8]) -> Option<Self> {
        let dictionary = Self::tls_deserialize_exact(data).ok()?;
        dictionary.ordering_fault().is_none().then_some(dictionary)
    }

    /// Which of mls-extensions-11 §4.6's two MUSTs the entries break, if
    /// either: sorted by `component_id`, and at most one entry per
    /// `component_id`.
    ///
    /// The two are reported apart because they are two rules, and a
    /// reader told only "not strictly ascending" cannot tell which of
    /// its own invariants slipped.
    ///
    /// Separate from [`AppDataDictionary::read`] because the two callers
    /// reach the decoded value by different routes: `read` from a byte
    /// slice, and [`crate::wire::AppDataDictionary`] from
    /// [`crate::wire::decode_canonical`], which has already proved the
    /// encoding canonical and must not decode it a second time.
    pub(crate) fn ordering_fault(&self) -> Option<&'static str> {
        self.component_data.windows(2).find_map(|pair| {
            match pair[0].component_id.cmp(&pair[1].component_id) {
                std::cmp::Ordering::Less => None,
                std::cmp::Ordering::Equal => {
                    Some("AppDataDictionary has duplicate entries for one component_id")
                }
                std::cmp::Ordering::Greater => {
                    Some("AppDataDictionary entries are out of order by component_id")
                }
            }
        })
    }

    /// The entry for `component_id`, or `None` when there is none.
    pub(crate) fn get(&self, component_id: u16) -> Option<&[u8]> {
        self.component_data
            .binary_search_by_key(&component_id, |entry| entry.component_id)
            .ok()
            .map(|at| self.component_data[at].data.as_slice())
    }
}

/// RFC 9420 §10:
///
/// ```text
/// struct {
///     ProtocolVersion version;
///     CipherSuite cipher_suite;
///     HPKEPublicKey init_key;
///     LeafNode leaf_node;
///     Extension extensions<V>;
///     /* SignWithLabel(., "KeyPackageTBS", KeyPackageTBS) */
///     opaque signature<V>;
/// } KeyPackage;
/// ```
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub(crate) struct KeyPackage {
    /// `ProtocolVersion version`.
    pub(crate) version: u16,
    /// `CipherSuite cipher_suite`.
    pub(crate) cipher_suite: u16,
    /// `HPKEPublicKey init_key`, itself `opaque<V>`.
    pub(crate) init_key: VLBytes,
    /// `LeafNode leaf_node`.
    pub(crate) leaf_node: LeafNode,
    /// `Extension extensions<V>`.
    pub(crate) extensions: Vec<Extension>,
    /// `opaque signature<V>`.
    pub(crate) signature: VLBytes,
}

/// RFC 9420 §7.6:
///
/// ```text
/// struct {
///     opaque kem_output<V>;
///     opaque ciphertext<V>;
/// } HPKECiphertext;
/// ```
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub(crate) struct HpkeCiphertext {
    /// `opaque kem_output<V>`.
    pub(crate) kem_output: VLBytes,
    /// `opaque ciphertext<V>`.
    pub(crate) ciphertext: VLBytes,
}

/// RFC 9420 §11.1:
///
/// ```text
/// struct {
///     ExtensionType extension_types<V>;
///     ProposalType proposal_types<V>;
///     CredentialType credential_types<V>;
/// } RequiredCapabilities;
/// ```
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub(crate) struct RequiredCapabilities {
    /// `ExtensionType extension_types<V>`.
    pub(crate) extension_types: Vec<u16>,
    /// `ProposalType proposal_types<V>`.
    pub(crate) proposal_types: Vec<u16>,
    /// `CredentialType credential_types<V>`.
    pub(crate) credential_types: Vec<u16>,
}

/// RFC 9420 §12.1.8.1:
///
/// ```text
/// struct {
///   SignaturePublicKey signature_key;
///   Credential credential;
/// } ExternalSender;
/// ```
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub(crate) struct ExternalSender {
    /// `SignaturePublicKey signature_key`, itself `opaque<V>`.
    pub(crate) signature_key: VLBytes,
    /// `Credential credential`.
    pub(crate) credential: Credential,
}

/// RFC 9420 §12.4.3.1:
///
/// ```text
/// struct {
///   KeyPackageRef new_member;
///   HPKECiphertext encrypted_group_secrets;
/// } EncryptedGroupSecrets;
/// ```
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub(crate) struct EncryptedGroupSecrets {
    /// `KeyPackageRef new_member`.
    pub(crate) new_member: HashReference,
    /// `HPKECiphertext encrypted_group_secrets`.
    pub(crate) encrypted_group_secrets: HpkeCiphertext,
}

/// RFC 9420 §12.4.3.1:
///
/// ```text
/// struct {
///   CipherSuite cipher_suite;
///   EncryptedGroupSecrets secrets<V>;
///   opaque encrypted_group_info<V>;
/// } Welcome;
/// ```
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub(crate) struct Welcome {
    /// `CipherSuite cipher_suite`.
    pub(crate) cipher_suite: u16,
    /// `EncryptedGroupSecrets secrets<V>`.
    pub(crate) secrets: Vec<EncryptedGroupSecrets>,
    /// `opaque encrypted_group_info<V>`.
    pub(crate) encrypted_group_info: VLBytes,
}

/// RFC 9420 §6: the `select` on `Sender.sender_type`, with the
/// `SenderType` enum that chooses it.
///
/// ```text
/// enum {
///     reserved(0),
///     member(1),
///     external(2),
///     new_member_proposal(3),
///     new_member_commit(4),
///     (255)
/// } SenderType;
///
/// struct {
///     SenderType sender_type;
///     select (Sender.sender_type) {
///         case member:
///             uint32 leaf_index;
///         case external:
///             uint32 sender_index;
///         case new_member_commit:
///         case new_member_proposal:
///             struct{};
///     };
/// } Sender;
/// ```
///
/// The variants are in the `SenderType` enum's order, which is not the
/// `select`'s: the enum numbers `new_member_proposal(3)` before
/// `new_member_commit(4)`, while the `select` lists the commit case
/// first because the two share a body. Swapping them would be
/// invisible to a re-encode and to a differential against another
/// implementation, since both carry no payload and encode as one byte
/// either way; the hand-written fixture is what holds the numbering.
///
/// Like [`LeafNodeSource`] this is a real enum rather than a kept code
/// point, because the bytes that follow depend on it: `reserved(0)` and
/// anything above `new_member_commit(4)` are refused because no reader
/// can find the end of the structure, not as a policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
#[repr(u8)]
pub(crate) enum Sender {
    /// `case member: uint32 leaf_index;`
    #[tls_codec(discriminant = 1)]
    Member(u32),
    /// `case external: uint32 sender_index;`
    External(u32),
    /// `case new_member_proposal: struct{};`
    NewMemberProposal,
    /// `case new_member_commit: struct{};`
    NewMemberCommit,
}

/// RFC 9420 §6.3:
///
/// ```text
/// struct {
///     opaque group_id<V>;
///     uint64 epoch;
///     ContentType content_type;
///     opaque authenticated_data<V>;
///     opaque encrypted_sender_data<V>;
///     opaque ciphertext<V>;
/// } PrivateMessage;
/// ```
///
/// # What is carried and what is validated
///
/// `ciphertext` and `encrypted_sender_data` are carried whole and are
/// not read here (decision mimid-1wgh.396). They are ciphertext: this
/// module could not parse them if it wanted to, and the backend
/// decrypts and then parses what is inside. `content_type` and
/// `authenticated_data` are in the clear by RFC 9420 §6.3 and are the
/// two fields mimid routes on; nothing here checks that `content_type`
/// agrees with the plaintext, which only the holder of the keys can do.
///
/// `content_type` is [`super::ContentType`], the one declaration this
/// crate has of it, so a `PrivateMessage` and the public API agree on
/// which byte values are a content type.
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub(crate) struct PrivateMessage {
    /// `opaque group_id<V>`.
    pub(crate) group_id: VLBytes,
    /// `uint64 epoch`.
    pub(crate) epoch: u64,
    /// `ContentType content_type`, in the clear (§6.3).
    pub(crate) content_type: super::ContentType,
    /// `opaque authenticated_data<V>`, in the clear (§6.3).
    pub(crate) authenticated_data: VLBytes,
    /// `opaque encrypted_sender_data<V>`. Carried, never read here.
    pub(crate) encrypted_sender_data: VLBytes,
    /// `opaque ciphertext<V>`. Carried, never read here.
    pub(crate) ciphertext: VLBytes,
}

#[cfg(test)]
mod tests {
    use crate::backend::AppData as _;
    use tls_codec::{Serialize as _, Size as _};

    use super::*;

    /// An `AppDataDictionary` encoding `entries` in the order given, so
    /// that a test can write an order the draft forbids.
    fn dictionary(entries: &[(u16, &[u8])]) -> Vec<u8> {
        AppDataDictionary {
            component_data: entries
                .iter()
                .map(|(component_id, data)| ComponentData {
                    component_id: *component_id,
                    data: data.to_vec().into(),
                })
                .collect(),
        }
        .tls_serialize_detached()
        .expect("encode")
    }

    /// A `Capabilities` listing only `code_point`, in every one of its
    /// five lists, encoded.
    fn capabilities_listing(code_point: u16) -> Vec<u8> {
        Capabilities {
            versions: vec![code_point],
            cipher_suites: vec![code_point],
            extensions: vec![code_point],
            proposals: vec![code_point],
            credentials: vec![code_point],
        }
        .tls_serialize_detached()
        .expect("encode capabilities")
    }

    /// A minimal LeafNode whose source is `source`.
    fn leaf_node(source: LeafNodeSource) -> LeafNode {
        LeafNode {
            encryption_key: vec![1; 32].into(),
            signature_key: vec![2; 32].into(),
            credential: Credential {
                credential_type: CREDENTIAL_TYPE_BASIC,
                content: b"mimi://a.example/u/alice".to_vec().into(),
            },
            capabilities: Capabilities {
                // Distinct per list, so that a field swap shows:
                // see `each_capabilities_list_is_the_one_the_rfc_puts_there`.
                versions: vec![1],
                cipher_suites: vec![2],
                extensions: vec![0x0303],
                proposals: vec![0x0404],
                credentials: vec![CREDENTIAL_TYPE_BASIC],
            },
            leaf_node_source: source,
            extensions: Vec::new(),
            signature: vec![3; 64].into(),
        }
    }

    /// A minimal KeyPackage, encoded.
    fn key_package() -> Vec<u8> {
        KeyPackage {
            version: 1,
            cipher_suite: 1,
            init_key: vec![4; 32].into(),
            leaf_node: leaf_node(LeafNodeSource::KeyPackage(Lifetime {
                not_before: 0,
                not_after: u64::MAX,
            })),
            extensions: Vec::new(),
            signature: vec![5; 64].into(),
        }
        .tls_serialize_detached()
        .expect("encode a KeyPackage")
    }

    /// A credential is a type code and one `opaque<V>`, for every
    /// credential type mimid handles, and the body comes back whole.
    #[test]
    fn a_credential_is_a_type_code_and_one_opaque_body() {
        for (credential_type, body) in [
            (CREDENTIAL_TYPE_BASIC, &b"mimi://a.example/u/alice"[..]),
            (crate::x509::CREDENTIAL_TYPE_X509, &b"\x08leaf der"[..]),
            // did_webvh, whose draft carries the credential as one
            // opaque vector for exactly this reason.
            (0x0005, &b"a did:webvh log"[..]),
            // An empty body is a credential too.
            (CREDENTIAL_TYPE_BASIC, &b""[..]),
        ] {
            let encoded = Credential {
                credential_type,
                content: body.to_vec().into(),
            }
            .tls_serialize_detached()
            .expect("encode");

            let decoded = Credential::tls_deserialize_exact(&encoded).expect("decode");

            assert_eq!(decoded.credential_type, credential_type);
            assert_eq!(decoded.content.as_slice(), body);
            assert_eq!(
                decoded.tls_serialize_detached().expect("re-encode"),
                encoded
            );
        }
    }

    /// A credential whose body is not a single `opaque<V>` is refused
    /// rather than read as far as it goes.
    #[test]
    fn a_credential_whose_body_is_not_one_opaque_is_refused() {
        // Type code, a one-byte body, then a byte too many.
        let trailing = b"\x00\x01\x01A!";
        assert!(Credential::tls_deserialize_exact(trailing).is_err());

        // A length that claims more than the body holds.
        let truncated = b"\x00\x01\x04ab";
        assert!(Credential::tls_deserialize_exact(truncated).is_err());

        // A type code and nothing else.
        assert!(Credential::tls_deserialize_exact(b"\x00\x01").is_err());
    }

    /// Code points this build does not know are values, not errors:
    /// RFC 9420 §13.5 has clients send GREASE values in `capabilities`
    /// and requires others to tolerate them.
    #[test]
    fn capabilities_keep_code_points_this_build_does_not_know() {
        // 0x0A0A is one of §13.5's GREASE values.
        for code_point in [0x0A0A, 0xFFFF, 0x0000] {
            let encoded = capabilities_listing(code_point);
            let decoded = Capabilities::tls_deserialize_exact(&encoded).expect("decode");

            assert_eq!(decoded.versions, vec![code_point]);
            assert_eq!(decoded.credentials, vec![code_point]);
            assert_eq!(
                decoded.tls_serialize_detached().expect("re-encode"),
                encoded
            );
        }
    }

    /// `leaf_node_source` governs a `select`, so a value outside it
    /// leaves the rest of the LeafNode unparsable and is refused.
    /// `reserved(0)` and anything above `commit(3)` are such values.
    #[test]
    fn a_leaf_node_source_outside_the_select_is_refused() {
        let good = leaf_node(LeafNodeSource::Update)
            .tls_serialize_detached()
            .expect("encode");
        LeafNode::tls_deserialize_exact(&good).expect("the Update source decodes");

        // The discriminant sits after the four fields before it, not
        // at the first byte that happens to equal 2.
        let node = leaf_node(LeafNodeSource::Update);
        let source_at = node.encryption_key.tls_serialized_len()
            + node.signature_key.tls_serialized_len()
            + node.credential.tls_serialized_len()
            + node.capabilities.tls_serialized_len();
        assert_eq!(good[source_at], 2, "the Update discriminant");

        for bad in [0u8, 4, 255] {
            let mut broken = good.clone();
            broken[source_at] = bad;
            assert!(
                LeafNode::tls_deserialize_exact(&broken).is_err(),
                "leaf_node_source {bad} is not one of the select's cases"
            );
        }
    }

    /// Each of the three sources round-trips, the two that carry a
    /// field included.
    #[test]
    fn every_leaf_node_source_round_trips() {
        for source in [
            LeafNodeSource::KeyPackage(Lifetime {
                not_before: 7,
                not_after: 11,
            }),
            LeafNodeSource::Update,
            LeafNodeSource::Commit(vec![9; 32].into()),
        ] {
            let node = leaf_node(source.clone());
            let encoded = node.tls_serialize_detached().expect("encode");
            let decoded = LeafNode::tls_deserialize_exact(&encoded).expect("decode");

            assert_eq!(decoded.leaf_node_source, source);
            assert_eq!(decoded, node);
            assert_eq!(
                decoded.tls_serialize_detached().expect("re-encode"),
                encoded
            );
        }
    }

    /// Every prefix of a KeyPackage short of the whole is refused, and
    /// so is every extra byte after it.
    #[test]
    fn a_key_package_is_refused_unless_it_is_exactly_whole() {
        let encoded = key_package();
        KeyPackage::tls_deserialize_exact(&encoded).expect("the whole decodes");

        for cut in 0..encoded.len() {
            assert!(
                KeyPackage::tls_deserialize_exact(&encoded[..cut]).is_err(),
                "a KeyPackage truncated to {cut} bytes must be refused"
            );
        }

        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(KeyPackage::tls_deserialize_exact(&trailing).is_err());
    }

    /// A ratchet tree of a leaf, a blank and a parent is the same bytes
    /// for mimid and for OpenMLS, in both directions.
    ///
    /// The blank is the point: a blank node is the null optional, one
    /// zero byte, and getting its presence flag wrong would shift every
    /// node after it while still decoding.
    #[test]
    fn a_ratchet_tree_is_the_same_bytes_as_openmls_reads() {
        let tree: RatchetTree = vec![
            Some(Node::Leaf(Box::new(leaf_node(LeafNodeSource::Update)))),
            None,
            Some(Node::Parent(ParentNode {
                encryption_key: vec![9; 32].into(),
                parent_hash: vec![8; 32].into(),
                unmerged_leaves: vec![0, 2],
            })),
        ];
        let mine = tree.tls_serialize_detached().expect("encode");

        let theirs = openmls::treesync::RatchetTreeIn::tls_deserialize_exact(&mine)
            .expect("OpenMLS reads the tree mimid wrote");
        assert_eq!(
            theirs.tls_serialize_detached().expect("re-encode"),
            mine,
            "and writes the same bytes back"
        );
        assert_eq!(
            RatchetTree::tls_deserialize_exact(&mine).expect("and mimid reads its own"),
            tree
        );
    }

    /// A `ParentNode` is the three fields RFC 9420 §7.1 names, in that
    /// order and at those widths, against bytes written out by hand.
    ///
    /// A re-encode cannot show this and neither can OpenMLS: its
    /// `ParentNode` accessors are `pub(crate)`, so only the bytes are
    /// comparable, and bytes agree with a wrong reading that is
    /// self-consistent. `unmerged_leaves` as `uint16` instead of
    /// `uint32` reads `[1, 2]` back as `[0x00010002]` and re-encodes
    /// identically; swapping the two `opaque<V>` fields is invisible the
    /// same way. Written out by hand, both show.
    #[test]
    fn a_parent_node_is_its_three_fields_at_their_widths() {
        let parent = ParentNode {
            encryption_key: vec![9; 4].into(),
            parent_hash: vec![8; 2].into(),
            unmerged_leaves: vec![1, 2],
        };

        #[rustfmt::skip]
        let expected = [
            // HPKEPublicKey encryption_key: opaque<V>, 4 bytes.
            0x04, 0x09, 0x09, 0x09, 0x09,
            // opaque parent_hash<V>, 2 bytes.
            0x02, 0x08, 0x08,
            // uint32 unmerged_leaves<V>: 8 bytes of content, two uint32.
            0x08,
            0x00, 0x00, 0x00, 0x01,
            0x00, 0x00, 0x00, 0x02,
        ];

        assert_eq!(
            parent.tls_serialize_detached().expect("encode"),
            expected,
            "the encoding is the one §7.1 writes"
        );
        assert_eq!(
            ParentNode::tls_deserialize_exact(expected).expect("decode"),
            parent,
            "and reading those bytes gives the fields back"
        );
    }

    /// A `Sender` is the type byte RFC 9420 §6 numbers and the field
    /// that byte selects, against bytes written out by hand.
    ///
    /// The two payload-carrying arms both carry one `uint32`, and the
    /// two empty arms both carry nothing, so either pair could be
    /// swapped without changing a single encoded byte. A re-encode
    /// cannot show that and neither can a differential against another
    /// implementation. Only the numbers can, which is why they are
    /// written here rather than taken from the derive.
    #[test]
    fn a_sender_is_its_type_byte_and_the_field_that_byte_selects() {
        #[rustfmt::skip]
        let cases: [(Sender, &[u8]); 4] = [
            (
                Sender::Member(0x0102_0304),
                &[
                    // SenderType member(1).
                    0x01,
                    // uint32 leaf_index.
                    0x01, 0x02, 0x03, 0x04,
                ],
            ),
            (
                Sender::External(0x0506_0708),
                &[
                    // SenderType external(2).
                    0x02,
                    // uint32 sender_index.
                    0x05, 0x06, 0x07, 0x08,
                ],
            ),
            (
                // new_member_proposal is 3 and new_member_commit is 4.
                // The `select` lists the commit case first because the
                // two share a body; the enum numbers them the other way
                // round, and the enum is what the wire carries.
                Sender::NewMemberProposal,
                &[0x03],
            ),
            (Sender::NewMemberCommit, &[0x04]),
        ];

        for (sender, expected) in cases {
            assert_eq!(
                sender.tls_serialize_detached().expect("encode"),
                expected,
                "{sender:?} is the encoding §6 writes"
            );
            assert_eq!(
                Sender::tls_deserialize_exact(expected).expect("decode"),
                sender,
                "and reading those bytes gives it back"
            );
        }
    }

    /// RFC 9420 §6: `SenderType` is `reserved(0)` through
    /// `new_member_commit(4)`. It governs a `select`, so anything else
    /// is refused rather than skipped.
    #[test]
    fn a_sender_type_outside_the_select_is_refused() {
        for bad in [0u8, 5, 6, 255] {
            // With a uint32 after it, so the refusal is the type byte
            // and not the length.
            let encoded = [bad, 0x00, 0x00, 0x00, 0x01];
            assert!(
                Sender::tls_deserialize_exact(encoded).is_err(),
                "sender_type {bad} must be refused"
            );
        }
    }

    /// A `PrivateMessage` is the six fields RFC 9420 §6.3 names, in
    /// that order, against bytes written out by hand.
    ///
    /// Four of the six are `opaque<V>`, so any two of them could be
    /// swapped and the byte stream would be identical; the fixture
    /// gives each a different length and different contents so a swap
    /// shows. `content_type` sits third, before `authenticated_data`,
    /// which is the order §6.3 writes and not the order §6 writes for
    /// `FramedContent`, where `content_type` comes after it.
    #[test]
    fn a_private_message_is_its_six_fields_in_the_order_section_6_3_writes() {
        let message = PrivateMessage {
            group_id: vec![0xa1, 0xa2].into(),
            epoch: 0x0102_0304_0506_0708,
            content_type: super::super::ContentType::Commit,
            authenticated_data: vec![0xb1].into(),
            encrypted_sender_data: vec![0xc1, 0xc2, 0xc3].into(),
            ciphertext: vec![0xd1, 0xd2, 0xd3, 0xd4].into(),
        };

        #[rustfmt::skip]
        let expected = [
            // opaque group_id<V>, 2 bytes.
            0x02, 0xa1, 0xa2,
            // uint64 epoch.
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
            // ContentType commit(3), in the clear.
            0x03,
            // opaque authenticated_data<V>, 1 byte, in the clear.
            0x01, 0xb1,
            // opaque encrypted_sender_data<V>, 3 bytes.
            0x03, 0xc1, 0xc2, 0xc3,
            // opaque ciphertext<V>, 4 bytes.
            0x04, 0xd1, 0xd2, 0xd3, 0xd4,
        ];

        assert_eq!(
            message.tls_serialize_detached().expect("encode"),
            expected,
            "the encoding is the one §6.3 writes"
        );
        assert_eq!(
            PrivateMessage::tls_deserialize_exact(expected).expect("decode"),
            message,
            "and reading those bytes gives the fields back"
        );
    }

    /// A `PrivateMessage` is refused unless it is exactly whole: no
    /// trailing byte, no truncation.
    #[test]
    fn a_private_message_is_refused_unless_it_is_exactly_whole() {
        let message = PrivateMessage {
            group_id: vec![7; 4].into(),
            epoch: 9,
            content_type: super::super::ContentType::Application,
            authenticated_data: Vec::new().into(),
            encrypted_sender_data: vec![8; 16].into(),
            ciphertext: vec![9; 32].into(),
        };
        let good = message.tls_serialize_detached().expect("encode");

        let mut trailing = good.clone();
        trailing.push(0);
        assert!(PrivateMessage::tls_deserialize_exact(&trailing).is_err());

        assert!(PrivateMessage::tls_deserialize_exact(&good[..good.len() - 1]).is_err());

        // content_type is the one enumerated field, and it governs a
        // `select` in the plaintext the ciphertext holds.
        let content_type_at = good.len()
            - message.authenticated_data.tls_serialized_len()
            - message.encrypted_sender_data.tls_serialized_len()
            - message.ciphertext.tls_serialized_len()
            - 1;
        assert_eq!(good[content_type_at], 1, "the content_type sits here");
        for bad in [0u8, 4, 255] {
            let mut encoded = good.clone();
            encoded[content_type_at] = bad;
            assert!(
                PrivateMessage::tls_deserialize_exact(&encoded).is_err(),
                "content_type {bad} must be refused"
            );
        }
    }

    /// RFC 9420 §8.1: `NodeType` is `reserved(0)`, `leaf(1)`,
    /// `parent(2)`. It governs a `select`, so anything else is refused
    /// rather than skipped.
    #[test]
    fn a_node_type_outside_the_select_is_refused() {
        let parent = ParentNode {
            encryption_key: vec![9; 32].into(),
            parent_hash: vec![8; 32].into(),
            unmerged_leaves: Vec::new(),
        };
        let good = vec![Some(Node::Parent(parent.clone()))]
            .tls_serialize_detached()
            .expect("encode");

        // The parent's body runs to the end, and `node_type` is the
        // byte before it.
        let type_at = good.len() - parent.tls_serialized_len() - 1;
        assert_eq!(good[type_at], 2, "the parent node_type sits here");

        for bad in [0u8, 3, 255] {
            let mut encoded = good.clone();
            encoded[type_at] = bad;
            assert!(
                RatchetTree::tls_deserialize_exact(&encoded).is_err(),
                "node_type {bad} must be refused"
            );
        }
    }

    /// mimid's `ComponentsList` is the same bytes as OpenMLS's, which
    /// this replaced.
    ///
    /// Worth a test of its own because nothing else would notice: the
    /// list goes into `app_components` inside the group's own state, so
    /// a difference here would be written into groups and read back by
    /// the same wrong code, and would show only against another
    /// implementation.
    #[test]
    fn a_components_list_is_the_same_bytes_as_openmls_writes() {
        for ids in [vec![], vec![1u16], vec![1, 2, 0xf00d]] {
            let mine = ComponentsList {
                component_ids: ids.clone(),
            }
            .tls_serialize_detached()
            .expect("encode");
            let theirs = openmls::component::ComponentsList::new(ids.clone())
                .tls_serialize_detached()
                .expect("encode");

            assert_eq!(mine, theirs, "for {ids:?}");
            assert_eq!(
                ComponentsList::tls_deserialize_exact(&theirs)
                    .expect("mimid reads what OpenMLS wrote")
                    .component_ids,
                ids
            );
        }
    }

    /// A `ComponentsList` is refused unless it is exactly one whole
    /// list.
    #[test]
    fn a_components_list_is_refused_unless_it_is_exactly_whole() {
        let encoded = ComponentsList {
            component_ids: vec![1, 2],
        }
        .tls_serialize_detached()
        .expect("encode");

        for at in 0..encoded.len() {
            assert!(
                ComponentsList::tls_deserialize_exact(&encoded[..at]).is_err(),
                "a list truncated to {at} bytes must not read"
            );
        }
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(ComponentsList::tls_deserialize_exact(&trailing).is_err());
    }

    /// A dictionary's entries are readable by `component_id`, in the
    /// order mls-extensions-11 §4.6 requires of them.
    #[test]
    fn a_dictionary_reads_its_entries_in_ascending_order() {
        let encoded = dictionary(&[(1, b"one".as_slice()), (4, b"four"), (9, b"")]);
        let read = AppDataDictionary::read(&encoded).expect("a sorted dictionary reads");

        assert_eq!(read.app_data_ids(), vec![1, 4, 9]);
        assert_eq!(read.get(1), Some(b"one".as_slice()));
        assert_eq!(read.get(4), Some(b"four".as_slice()));
        assert_eq!(
            read.get(9),
            Some(b"".as_slice()),
            "an entry with no data is still an entry"
        );
        assert_eq!(read.get(2), None, "and an absent id is absent");
    }

    /// mls-extensions-11 §4.6: entries out of order are refused, and
    /// OpenMLS refuses the same bytes.
    #[test]
    fn a_dictionary_whose_entries_are_out_of_order_is_refused() {
        let encoded = dictionary(&[(4, b"four".as_slice()), (1, b"one")]);

        assert_eq!(AppDataDictionary::read(&encoded), None);
        assert!(
            openmls::extensions::AppDataDictionary::tls_deserialize_exact(&encoded).is_err(),
            "OpenMLS checks the same MUST, so the two agree"
        );
    }

    /// mls-extensions-11 §4.6: at most one entry per `component_id`, so a
    /// repeated id is refused even where it is not out of order.
    #[test]
    fn a_dictionary_that_repeats_a_component_id_is_refused() {
        let encoded = dictionary(&[(4, b"first".as_slice()), (4, b"second")]);

        assert_eq!(AppDataDictionary::read(&encoded), None);
        assert!(
            openmls::extensions::AppDataDictionary::tls_deserialize_exact(&encoded).is_err(),
            "OpenMLS checks this MUST too"
        );
    }

    /// A dictionary that is not exactly one whole dictionary is refused,
    /// at every truncation and with any byte after it.
    #[test]
    fn a_dictionary_is_refused_unless_it_is_exactly_whole() {
        let encoded = dictionary(&[(1, b"one".as_slice()), (4, b"four")]);
        assert!(AppDataDictionary::read(&encoded).is_some());

        for at in 0..encoded.len() {
            assert_eq!(
                AppDataDictionary::read(&encoded[..at]),
                None,
                "a dictionary truncated to {at} bytes must not read"
            );
        }
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert_eq!(AppDataDictionary::read(&trailing), None);
    }

    /// A LeafNode with no `app_data_dictionary`, or a malformed one, has
    /// no entries rather than failing to read: [`crate::backend::AppData`]'s
    /// rule, so that one member's bad leaf is not a refusal for the group.
    #[test]
    fn a_leaf_with_no_dictionary_or_a_bad_one_has_no_entries() {
        let mut leaf = leaf_node(LeafNodeSource::Update);
        assert_eq!(leaf.dictionary().app_data_ids(), Vec::<u16>::new());

        for bad in [
            // Out of order, which §4.6 forbids.
            dictionary(&[(4, b"four".as_slice()), (1, b"one")]),
            // Truncated.
            vec![0xff],
        ] {
            leaf.extensions = vec![Extension {
                extension_type: APP_DATA_DICTIONARY,
                extension_data: bad.into(),
            }];
            assert_eq!(leaf.dictionary().app_data_ids(), Vec::<u16>::new());
            assert_eq!(leaf.dictionary().app_data(4), None);
        }

        leaf.extensions = vec![Extension {
            extension_type: APP_DATA_DICTIONARY,
            extension_data: dictionary(&[(1, b"one".as_slice())]).into(),
        }];
        assert_eq!(leaf.dictionary().app_data_ids(), vec![1]);
        assert_eq!(leaf.dictionary().app_data(1), Some(b"one".as_slice()));
    }

    /// A KeyPackage's own extensions are not its LeafNode's, which is
    /// what `last_resort_key_package` depends on (mls-extensions-11
    /// §6.4.2): it is a KeyPackage extension.
    #[test]
    fn a_key_packages_extensions_are_not_its_leaf_nodes() {
        let encoded = key_package();
        let mut package = KeyPackage::tls_deserialize_exact(&encoded).expect("the fixture decodes");
        package.leaf_node.extensions = vec![Extension {
            extension_type: APP_DATA_DICTIONARY,
            extension_data: dictionary(&[(4, b"leaf".as_slice())]).into(),
        }];

        assert_eq!(
            package.extension(APP_DATA_DICTIONARY),
            None,
            "a dictionary on the leaf is not the KeyPackage's"
        );

        package.extensions = vec![Extension {
            extension_type: APP_DATA_DICTIONARY,
            extension_data: dictionary(&[(4, b"package".as_slice())]).into(),
        }];
        assert_eq!(
            package
                .extension(APP_DATA_DICTIONARY)
                .and_then(AppDataDictionary::read)
                .and_then(|read| read.get(4).map(<[u8]>::to_vec)),
            Some(b"package".to_vec())
        );
    }

    /// Each list of a `Capabilities` is the one the RFC puts at that
    /// position, checked against a second reader.
    ///
    /// A round trip cannot show this. The five lists are all
    /// `uint16 v<V>`, so swapping two of them decodes and re-encodes
    /// to byte-identical output and every fixture still passes; only
    /// comparing field by field with a reader that was written
    /// separately can tell. Each list here carries a different value
    /// so that a swap moves one.
    #[test]
    fn each_capabilities_list_is_the_one_the_rfc_puts_there() {
        let mine = Capabilities {
            versions: vec![0x0101],
            cipher_suites: vec![0x0202],
            extensions: vec![0x0303],
            proposals: vec![0x0404],
            credentials: vec![0x0505],
        };
        let encoded = mine.tls_serialize_detached().expect("encode");

        let theirs = openmls::prelude::Capabilities::tls_deserialize_exact(&encoded)
            .expect("OpenMLS reads the capabilities mimid wrote");

        // ProtocolVersion and VerifiableCiphersuite offer no u16
        // conversion, so these two are compared as they encode.
        assert_eq!(
            theirs.versions().tls_serialize_detached().expect("encode"),
            mine.versions.tls_serialize_detached().expect("encode")
        );
        assert_eq!(
            theirs
                .ciphersuites()
                .tls_serialize_detached()
                .expect("encode"),
            mine.cipher_suites.tls_serialize_detached().expect("encode")
        );
        assert_eq!(
            theirs
                .extensions()
                .iter()
                .map(|v| u16::from(*v))
                .collect::<Vec<_>>(),
            mine.extensions
        );
        assert_eq!(
            theirs
                .proposals()
                .iter()
                .map(|v| u16::from(*v))
                .collect::<Vec<_>>(),
            mine.proposals
        );
        assert_eq!(
            theirs
                .credentials()
                .iter()
                .map(|v| u16::from(*v))
                .collect::<Vec<_>>(),
            mine.credentials
        );
    }

    /// Each list of a `RequiredCapabilities` likewise, for the same
    /// reason: three lists of the same type, distinguishable only
    /// against a second reader.
    #[test]
    fn each_required_capabilities_list_is_the_one_the_rfc_puts_there() {
        let mine = RequiredCapabilities {
            extension_types: vec![0x0303],
            proposal_types: vec![0x0404],
            credential_types: vec![0x0505],
        };
        let encoded = mine.tls_serialize_detached().expect("encode");

        let theirs =
            openmls::extensions::RequiredCapabilitiesExtension::tls_deserialize_exact(&encoded)
                .expect("OpenMLS reads the required capabilities mimid wrote");

        assert_eq!(
            theirs
                .extension_types()
                .iter()
                .map(|v| u16::from(*v))
                .collect::<Vec<_>>(),
            mine.extension_types
        );
        assert_eq!(
            theirs
                .proposal_types()
                .iter()
                .map(|v| u16::from(*v))
                .collect::<Vec<_>>(),
            mine.proposal_types
        );
        assert_eq!(
            theirs
                .credential_types()
                .iter()
                .map(|v| u16::from(*v))
                .collect::<Vec<_>>(),
            mine.credential_types
        );
    }

    /// mimid and OpenMLS read the same bytes as the same structures.
    ///
    /// The point of bead mimid-xhtb.11.1 is to stop decoding through
    /// OpenMLS, not to start disagreeing with it. This pins the
    /// structures mimid now declares against the library they
    /// replaced, on the way past; `tests/wire_mlswg.rs` does the same
    /// against the working group's own vectors, which is the check
    /// that outlives OpenMLS being here at all.
    #[test]
    fn openmls_reads_these_structures_the_same_way() {
        let encoded = key_package();
        let theirs = openmls::key_packages::KeyPackageIn::tls_deserialize_exact(&encoded)
            .expect("OpenMLS reads the KeyPackage mimid wrote");
        assert_eq!(
            theirs.tls_serialize_detached().expect("re-encode"),
            encoded,
            "and re-encodes it to the same bytes"
        );

        // Field by field, not only as a round trip: a LeafNode's
        // `encryption_key` and `signature_key` are both `opaque<V>`,
        // so swapping them round-trips to identical bytes and only a
        // second reader can tell them apart.
        let mine = KeyPackage::tls_deserialize_exact(&encoded).expect("decode");
        let leaf = theirs.unverified_credential();
        assert_eq!(
            leaf.signature_key.as_slice(),
            mine.leaf_node.signature_key.as_slice(),
            "the signature key is the second field of a LeafNode, not the first"
        );
        assert_ne!(
            leaf.signature_key.as_slice(),
            mine.leaf_node.encryption_key.as_slice(),
            "and the fixture's two keys differ, so that assertion can fail"
        );
        assert_eq!(
            leaf.credential.serialized_content(),
            mine.leaf_node.credential.content.as_slice(),
            "and the credential follows them both"
        );

        let credential = Credential {
            credential_type: CREDENTIAL_TYPE_BASIC,
            content: b"mimi://a.example/u/alice".to_vec().into(),
        }
        .tls_serialize_detached()
        .expect("encode");
        let theirs = openmls::credentials::Credential::tls_deserialize_exact(&credential)
            .expect("OpenMLS reads the credential");
        assert_eq!(theirs.serialized_content(), b"mimi://a.example/u/alice");
    }
}
