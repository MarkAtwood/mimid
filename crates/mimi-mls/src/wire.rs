//! MLS wire types for the protocol crate, as newtypes whose TLS encoding
//! delegates to OpenMLS.
//!
//! mimi-protocol embeds MLS structures in its own TLS-encoded messages
//! without a length prefix, so it needs types that implement
//! [`tls_codec`]'s traits but do not expose OpenMLS (decision
//! mimid-1wgh.4.24). Each type here is named after the RFC 9420,
//! mls-extensions-11 or ratchet-tree-options-02 structure it carries.
//!
//! # Decoding
//!
//! Decode with [`tls_codec::Deserialize`]: `tls_deserialize` for a value
//! embedded in a larger structure, or `tls_deserialize_exact` for a whole
//! buffer, which rejects trailing bytes. Decoding is strict: after OpenMLS
//! has parsed a value, it is re-encoded and must reproduce the input
//! exactly, so non-canonical encodings fail. Enum values outside the
//! defined range are rejected.
//!
//! None of these types implement [`tls_codec::DeserializeBytes`]. In
//! tls_codec 0.5.0 that path panics in debug builds on truncated input
//! (bug mimid-1wgh.33), so it must never see untrusted bytes.
//!
//! # Encoding
//!
//! Every type keeps the exact bytes it was decoded from, and
//! [`tls_codec::Serialize`] writes those bytes back unchanged. `as_bytes()`
//! returns them, so signatures and hashes are computed over the bytes as
//! received. Extensions that OpenMLS does not know round-trip unchanged.
//!
//! # Limitations
//!
//! - The only size limit is tls_codec's: each variable-length vector holds
//!   at most 2^30 - 1 bytes. Callers must bound the size of a whole message
//!   before decoding it.
//! - [`KeyPackage`], [`Welcome`], [`GroupInfo`] and [`MLSMessage`] carrying
//!   those reject ciphersuites OpenMLS does not implement, because OpenMLS
//!   parses the ciphersuite as a closed enum. [`CipherSuite`] itself accepts
//!   any value.
//! - Apart from [`MLSMessage`]'s clear header fields
//!   ([`MLSMessage::wire_format`], [`MLSMessage::content_type`],
//!   [`MLSMessage::group_id`], [`MLSMessage::epoch`] and
//!   [`MLSMessage::authenticated_data`]), [`AppDataDictionary`]'s entries,
//!   [`ExternalSender`]'s fields, a basic [`Credential`]'s `identity`,
//!   [`GroupInfo::has_ratchet_tree_extension`], [`Welcome::new_member_refs`],
//!   what [`KeyPackage::verify`] returns and the fields of the
//!   ratchet-tree-options-02 types, the types expose only their encoding.
//! - [`Credential::identity`] and [`VerifiedKeyPackageInfo::identity`]
//!   expose only the `basic` credential type. The content of any other type
//!   is available only inside its encoding.
//! - Decoding checks structure only. No signature, MAC or membership check
//!   happens here. [`KeyPackage::verify`] is the one exception: it checks a
//!   KeyPackage's signatures, ciphersuite and lifetime on request.
//! - [`KeyPackage::verify`] checks the lifetime at the time it is given and
//!   also at the system clock, because OpenMLS's KeyPackage validation
//!   always checks the system clock, and the OpenMLS fork is deliberately
//!   not changed to skip it. A KeyPackage outside its lifetime by either
//!   time is refused.
//! - [`KeyPackage::verify`] refuses a lifetime longer than
//!   [`MAX_KEY_PACKAGE_LIFETIME_SECONDS`] (365 days plus one hour), the
//!   RFC 9420 §7.2 maximum mimid chose (decision mimid-1wgh.7.25). Other
//!   implementations may allow longer lifetimes.
//! - [`KeyPackage::verify`] does not validate the credential (RFC 9420
//!   §5.3.1). It returns a basic credential's identity for the caller to
//!   check.
//! - A `last_resort_key_package` component whose data is not empty
//!   (mls-extensions-11 §6.4.2) is ignored, so
//!   [`VerifiedKeyPackageInfo::is_last_resort`] is `false` for it (decision
//!   mimid-1wgh.7.26). OpenMLS's
//!   pre-standard `last_resort` extension (type 10) is not recognized.

mod app_data;
mod ratchet_tree_options;
pub(crate) mod rfc9420;
mod semiprivate;

use std::io::{self, Read, Write};
use std::sync::LazyLock;

use emls::registry::Registry;
use tls_codec::{Deserialize, Serialize, VLBytes};

pub use app_data::AppDataDictionary;
pub use ratchet_tree_options::{
    PartialGroupInfo, RatchetTreeOption, RatchetTreePresence, RatchetTreeRepresentation,
};
pub use rfc9420::{
    Capabilities, CipherSuite, ContentType, Credential, ExternalSender, GroupInfo,
    GroupInfoExtensions, HPKECiphertext, HPKEPublicKey, KeyPackage, KeyPackageError, KeyPackageRef,
    MAX_KEY_PACKAGE_LIFETIME_SECONDS, MLSMessage, ProposalRef, RequiredCapabilities,
    SignaturePublicKey, VerifiedKeyPackageInfo, Welcome, WireFormat,
};
mod wire_formats;
pub use wire_formats::{
    MAX_WIRE_FORMATS, REQUIRED_WIRE_FORMATS_EXTENSION, SUPPORTED_WIRE_FORMATS_EXTENSION,
    WireFormats,
};

pub use semiprivate::{
    ContentSpans, EXTERNAL_RECEIVERS_COMPONENT, ExternalReceiver, ExternalReceiverRef,
    ExternalReceivers, KeyForExternalReceiver, MAX_EXTERNAL_RECEIVERS,
    MAX_LISTED_EXTERNAL_RECEIVERS, Opened, PerMessageKeyAndNonces, RECEIVER_LABEL,
    SEMIPRIVATE_WIRE_FORMAT, SemiPrivateContentAAD, SemiPrivateMessage, SemiPrivateMessageContent,
    SemiPrivateMessageContext, UnsealError,
};

/// The most bytes one MLS structure may take, which is what each
/// variable-length vector may hold: RFC 9420 encodes every such vector
/// with at most a four-octet length whose top two bits are the length of
/// the length, so 2^30 - 1 is the format's own ceiling.
///
/// emls makes the budget an argument of its Read-boundary decoder, where
/// tls_codec left it implicit. This value is that implicit limit written
/// down, so moving a decoder to emls changes what it accepts in no way.
/// AGENTS.md asks for a limit computed from what it guards in preference
/// to a fixed number, and this is the fixed number: threading the
/// enclosing MIMI message's remaining length down to here is bead
/// mimid-xhtb.11.6's plan point 1(c) and is deliberately not done in the
/// same change as the decoder swap.
const MAX_STRUCTURE_BYTES: usize = (1 << 30) - 1;

/// The add-on code points this crate reads, as emls's [`Registry`].
///
/// RFC 9420 leaves wire formats, proposal types and credential types to
/// open registries, and emls follows it: a code point it does not define
/// is decoded by a parser the application registers, and refused when
/// none is. The OpenMLS fork has the same code points as variants of its
/// own enums, which is most of why the fork exists (bead mimid-mj94).
/// Registering them here is the replacement for those variants.
///
/// This registry decodes; it does not validate. The handlers that
/// `emls_extensions::register` installs alongside the parsers judge
/// proposals and extensions inside a group, and nothing in [`crate::wire`]
/// has a group. The backend's registry, which does have one and carries
/// mimid's components with it, is bead mimid-xhtb.3.4.3; when it lands,
/// the two must register the same parsers, or the crate will disagree
/// with itself about which code points exist.
pub(crate) fn emls_registry() -> &'static Registry {
    static REGISTRY: LazyLock<Registry> = LazyLock::new(|| {
        let mut registry = Registry::new();
        // mls-extensions-11: the AppDataUpdate, AppEphemeral and
        // SelfRemove proposal bodies. No components: a component list
        // is what the handlers check an update against, and this
        // registry only parses.
        emls_extensions::register(&mut registry, core::iter::empty());
        // semiprivatemessage-08 §3.1: the mls_semiprivate_message wire
        // format's body.
        emls_semiprivate::register(&mut registry);
        // A proposal type with no parser above reads its body as one
        // opaque<V> instead of making the message unreadable
        // (decision mimid-1wgh.409). RFC 9420 §12.1's Proposal is a
        // select with no default arm, so the spec does not say how an
        // unregistered type is framed; Haven, the OpenMLS fork and
        // mls-rs all write it length-prefixed, which is what lets the
        // message be read past and re-encoded byte for byte.
        //
        // The bet this takes: a peer that writes such a body with no
        // length prefix is misframed here rather than refused, and
        // the symptom is a decode error further on instead of a clean
        // refusal at the type. mls-rs offers that shape through its CustomDecoder
        // trait, so it is a real encoding and not a hypothetical.
        //
        // Decoding is not admission. emls refuses a Proposal::Other
        // with no registered handler when a Commit is applied, and
        // §7.3's capability check refuses a type no member lists;
        // neither was reachable while decoding refused first.
        registry.read_unregistered_proposals_as_opaque();
        registry
    });
    &REGISTRY
}

/// A reader that keeps a copy of every byte read through it.
struct Recorder<'a, R> {
    inner: &'a mut R,
    consumed: Vec<u8>,
}

impl<R: Read> Read for Recorder<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        let read = buf
            .get(..n)
            .ok_or_else(|| io::Error::other("reader returned more bytes than requested"))?;
        self.consumed.extend_from_slice(read);
        Ok(n)
    }
}

/// Reads one `T` with its Read-based decoder and returns it together with
/// the exact bytes it consumed.
///
/// # Errors
///
/// Returns the decoder's error, or [`tls_codec::Error::DecodingError`] if
/// re-encoding the value does not reproduce the consumed bytes.
fn decode_canonical<T, R>(reader: &mut R) -> Result<(T, Vec<u8>), tls_codec::Error>
where
    T: Deserialize + Serialize,
    R: Read,
{
    let mut recorder = Recorder {
        inner: reader,
        consumed: Vec::new(),
    };
    let value = T::tls_deserialize(&mut recorder)?;
    if value.tls_serialize_detached()? != recorder.consumed {
        return Err(tls_codec::Error::DecodingError(
            "non-canonical encoding".to_owned(),
        ));
    }
    Ok((value, recorder.consumed))
}

/// Reads one `T` from `reader` with emls's decoder and returns it with
/// the exact bytes it consumed, leaving whatever follows in `reader`.
///
/// This is [`decode_canonical`]'s counterpart for the types decision
/// mimid-1wgh.405 moves to emls, and it needs no re-encoding check of
/// its own: `decode_from_read_with` re-encodes every value and refuses
/// input its encoding does not reproduce.
///
/// # Errors
///
/// Returns [`tls_codec::Error::EndOfStream`] for truncated input and
/// [`tls_codec::Error::DecodingError`] for everything else emls refuses,
/// including a non-canonical encoding, an unregistered code point and a
/// value over [`MAX_STRUCTURE_BYTES`].
fn decode_emls<T, R>(reader: &mut R) -> Result<(T, Vec<u8>), tls_codec::Error>
where
    T: emls_codec::Decode + emls_codec::Encode,
    R: Read,
{
    emls_codec::read::decode_from_read_with::<T, R>(reader, MAX_STRUCTURE_BYTES, emls_registry())
        .map(emls_codec::read::Decoded::into_parts)
        .map_err(emls_error)
}

/// emls's refusal as the error [`tls_codec::Deserialize`] must return.
///
/// Truncation keeps its own variant, because callers reading a stream
/// tell "not enough bytes yet" from "these bytes are wrong" by it.
/// Everything else becomes a message, since tls_codec has no variant
/// that carries another library's error.
fn emls_error(error: emls_codec::read::ReadDecodeError) -> tls_codec::Error {
    use emls_codec::read::ReadDecodeError;

    match error {
        ReadDecodeError::Io(e) => e.into(),
        ReadDecodeError::Decode(e) if e.kind == emls_codec::DecodeErrorKind::UnexpectedEnd => {
            tls_codec::Error::EndOfStream
        }
        other => tls_codec::Error::DecodingError(other.to_string()),
    }
}

/// Checks that the `authenticated_data` of a TLS-encoded PublicMessage or
/// PrivateMessage `MLSMessage` starts with one canonical SafeAAD struct
/// (mls-extensions-11 §4.9), using only the Read-based decoders. Other wire
/// formats pass. A zero-length `authenticated_data` is not a SafeAAD (the
/// empty one is the byte 0x00) and fails (decision mimid-1wgh.71).
///
/// OpenMLS parses the SafeAAD itself with `DeserializeBytes`, which in
/// tls_codec 0.5.0 panics in debug builds on a truncated item (bug
/// mimid-1wgh.33). Callers run this on a message that `MlsMessageIn` has
/// already decoded, before OpenMLS sees it, so OpenMLS parses only a
/// SafeAAD whose items all fit inside it. Bytes after the SafeAAD pass
/// here: callers refuse them once OpenMLS has verified the message, so a
/// current-epoch Commit carrying them marks the group out of sync
/// (decisions mimid-1wgh.4.17, mimid-1wgh.4.60).
pub(crate) fn check_safe_aad(message: &[u8]) -> Result<(), tls_codec::Error> {
    let Some(aad) = framed_authenticated_data(message)? else {
        return Ok(());
    };
    decode_canonical::<openmls::framing::SafeAad, _>(&mut aad.as_slice())?;
    Ok(())
}

/// Reads the clear `authenticated_data` of a PublicMessage (RFC 9420 §6.2,
/// from its FramedContent), PrivateMessage (§6.3) or SemiPrivateMessage
/// (semiprivatemessage-08 §3.1) `MLSMessage`, or returns `None` for the
/// other wire formats.
fn framed_authenticated_data(mut message: &[u8]) -> Result<Option<VLBytes>, tls_codec::Error> {
    let reader = &mut message;
    u16::tls_deserialize(reader)?; // ProtocolVersion version
    match u16::tls_deserialize(reader)? {
        // mls_public_message: FramedContent starts with group_id, epoch,
        // sender.
        1 => {
            VLBytes::tls_deserialize(reader)?; // opaque group_id<V>
            u64::tls_deserialize(reader)?; // uint64 epoch
            match u8::tls_deserialize(reader)? {
                // member: uint32 leaf_index; external: uint32 sender_index
                1 | 2 => {
                    u32::tls_deserialize(reader)?;
                }
                // new_member_proposal, new_member_commit: no field
                3 | 4 => {}
                other => return Err(tls_codec::Error::UnknownValue(other.into())),
            }
        }
        // mls_private_message, and mls_semiprivate_message, whose frame
        // starts the same way (semiprivatemessage-08 §3.1): group_id,
        // epoch, content_type.
        2 | SEMIPRIVATE_WIRE_FORMAT => {
            VLBytes::tls_deserialize(reader)?; // opaque group_id<V>
            u64::tls_deserialize(reader)?; // uint64 epoch
            u8::tls_deserialize(reader)?; // ContentType content_type
        }
        _ => return Ok(None),
    }
    VLBytes::tls_deserialize(reader).map(Some) // opaque authenticated_data<V>
}

/// Writes the kept bytes of a wire type.
fn write_bytes<W: Write>(writer: &mut W, bytes: &[u8]) -> Result<usize, tls_codec::Error> {
    writer.write_all(bytes)?;
    Ok(bytes.len())
}

/// Implements `as_bytes`, `AsRef<[u8]>`, [`tls_codec::Size`] and
/// [`tls_codec::Serialize`] for a type whose `bytes` field holds its exact
/// encoding.
macro_rules! impl_encoding_from_bytes {
    ($name:ident) => {
        impl $name {
            /// Returns the exact TLS encoding of this value, as it was
            /// received.
            pub fn as_bytes(&self) -> &[u8] {
                &self.bytes
            }
        }

        impl AsRef<[u8]> for $name {
            fn as_ref(&self) -> &[u8] {
                &self.bytes
            }
        }

        impl tls_codec::Size for $name {
            fn tls_serialized_len(&self) -> usize {
                self.bytes.len()
            }
        }

        impl tls_codec::Serialize for $name {
            fn tls_serialize<W: std::io::Write>(
                &self,
                writer: &mut W,
            ) -> Result<usize, tls_codec::Error> {
                crate::wire::write_bytes(writer, &self.bytes)
            }
        }
    };
}

/// Defines a wire type that holds only its encoding and decodes through
/// the OpenMLS type `$openmls`.
macro_rules! opaque_wire_type {
    ($(#[$meta:meta])* $name:ident => $openmls:ty) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, Hash)]
        pub struct $name {
            bytes: Vec<u8>,
        }

        crate::wire::impl_encoding_from_bytes!($name);

        impl tls_codec::Deserialize for $name {
            fn tls_deserialize<R: std::io::Read>(
                bytes: &mut R,
            ) -> Result<Self, tls_codec::Error> {
                let (_, bytes) = crate::wire::decode_canonical::<$openmls, R>(bytes)?;
                Ok(Self { bytes })
            }
        }
    };
}

/// Defines a wire type that holds only its encoding and decodes through
/// the emls type `$emls`.
///
/// [`opaque_wire_type`]'s counterpart for the structures decision
/// mimid-1wgh.405 moves to emls. The two differ only in which library
/// reads the bytes; both keep the encoding verbatim, because a
/// signature or a hash may cover it.
macro_rules! emls_wire_type {
    ($(#[$meta:meta])* $name:ident => $emls:ty) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, Hash)]
        pub struct $name {
            bytes: Vec<u8>,
        }

        crate::wire::impl_encoding_from_bytes!($name);

        impl tls_codec::Deserialize for $name {
            fn tls_deserialize<R: std::io::Read>(
                bytes: &mut R,
            ) -> Result<Self, tls_codec::Error> {
                let (_, bytes) = crate::wire::decode_emls::<$emls, R>(bytes)?;
                Ok(Self { bytes })
            }
        }
    };
}

use emls_wire_type;
use impl_encoding_from_bytes;
use opaque_wire_type;

#[cfg(test)]
mod tests {
    use super::*;

    /// A SemiPrivateMessage carries `authenticated_data` in the clear
    /// after the same three fields as a PrivateMessage
    /// (semiprivatemessage-08 §3.1), so the SafeAAD check reaches it
    /// there too: the hub reads a semiprivate handshake's content (bead
    /// mimid-1wgh.4.79.13), and OpenMLS parses its SafeAAD only after
    /// that (bug mimid-1wgh.33).
    #[test]
    fn a_semiprivate_message_s_authenticated_data_is_checked() {
        #[rustfmt::skip]
        let frame: &[u8] = &[
            0x00, 0x01, 0x00, 0x11,         // version mls10, mls_semiprivate_message
            0x03, b'g', b'i', b'd',         // group_id<V>
            0, 0, 0, 0, 0, 0, 0, 7,         // epoch = 7
            0x03,                           // content_type: commit
            0x02, 0xaa, 0xbb,               // authenticated_data<V>
            0x00,                           // the rest is not read
        ];
        assert_eq!(
            framed_authenticated_data(frame)
                .unwrap()
                .unwrap()
                .as_slice(),
            [0xaa, 0xbb]
        );

        #[rustfmt::skip]
        let truncated: &[u8] = &[
            0x00, 0x01, 0x00, 0x11,
            0x03, b'g', b'i', b'd',
            0, 0, 0, 0, 0, 0, 0, 7,
            0x03,
            0x02, 0x05, 0x00,               // a SafeAAD whose aad_items<V> claims 5 octets
        ];
        assert!(check_safe_aad(truncated).is_err());
    }
}
