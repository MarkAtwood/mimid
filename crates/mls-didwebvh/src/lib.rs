//! The `did_webvh` MLS credential of draft-atwood-mls-didwebvh-credential-00
//! ("User-Controlled Device Authorization for MLS using did:webvh
//! Credentials"), without an MLS library.
//!
//! This crate is synchronous and pure, does no I/O and never reads a clock.
//! It provides:
//!
//! - [`DidWebvhCredential`]: the `DIDWebVHCredential` structure, with the
//!   draft's 1,048,576-byte limits on `did_log` and `witness_file`;
//! - [`verify_credential`]: §Log Verification and §did:webvh Profile, giving
//!   a [`VerifiedLog`];
//! - [`verify_credential_from`]: the same for a log that has grown,
//!   verifying only the entries after the [`LogPrefix`] of a shorter copy
//!   (INVENTED, NOT FROM SPEC; decision mimid-1wgh.228);
//! - [`DidWebvhHeads`]: the `did_webvh_heads` record, which mimid carries
//!   as an `app_data_dictionary` component rather than as the draft's
//!   GroupContext extension (decision mimid-1wgh.4.81.33);
//! - [`rules`]: §Binding to the LeafNode, §Expected Heads, §Rules, the
//!   Welcome checks and §Successor Credentials, over abstract leaves;
//! - [`CodePoints`]: the credential type and the record's component ID,
//!   which IANA has not assigned, as settings;
//! - [`controller`]: the controller side, writing a log whose DID documents
//!   list the user's devices, with pre-rotation.
//!
//! `mimi-mls` applies all of this to OpenMLS groups.
//!
//! The did:webvh method itself is "The did:webvh DID Method v1.0"
//! (<https://identity.foundation/didwebvh/v1.0/>), `spec-v1.0/` of
//! <https://github.com/decentralized-identity/didwebvh> at commit 91f3cba,
//! the commit the draft cites. `spec-v1.0/` is byte-identical at deef9cf
//! and at main bf3d9b4 (2026-11-02), the copy in `~/PROJECT/IETF/specs`.
//!
//! # Limitations
//!
//! - The did:webvh Read (Resolve) steps come from
//!   [`jmap_did_types::verify_webvh_log`] (decision mimid-1wgh.4.81.7).
//!   Where that verifier is stricter or looser than v1.0, so is this crate.
//!   It applies IDNA processing to the domain, which the profile's ASCII
//!   rule makes a no-op except for `xn--` labels: a malformed `xn--` label
//!   is refused, which an implementation doing no IDNA processing at all
//!   would accept.
//! - Integers above 2^53 - 1 in a log entry are refused; non-integer
//!   numbers with more precision than a double holds are not detected
//!   (decision mimid-1wgh.4.81.9). JSON nesting deeper than 128 levels is
//!   refused (serde_json's limit; the draft sets none).
//! - The ASCII domain rule leaves no way to write a port (`%3A`) in the
//!   DID (decision mimid-1wgh.4.81.12).
//! - An Ed25519 key's 32 bytes are not checked to be a valid curve point
//!   when building `authorized_keys`; a leaf with such a key fails MLS
//!   signature verification anyway (decision mimid-1wgh.4.81.10).
//! - [`DidWebvhHeads`] decoding is capped at [`heads::MAX_HEADS`] entries,
//!   a limit the draft does not set (decision mimid-1wgh.4.81.13).
//! - The record is not the draft's GroupContext extension: it is the
//!   `app_data_dictionary` component [`CodePoints::heads_component`],
//!   changed by AppDataUpdate proposals whose `update` entries replace or
//!   add the entries of the same SCIDs, and never removed. The draft does
//!   not define this form (its Open Issues 1 and 5 ask about it), and the
//!   default component ID is a private-use value (INVENTED, NOT FROM SPEC;
//!   decisions mimid-1wgh.4.81.33, mimid-1wgh.4.81.35). The struct and its
//!   codec are the draft's.
//! - In an MLS `Credential`, the structure is carried inside an
//!   `opaque<V>`, which the draft does not say (decision mimid-1wgh.4.81.8).
//! - [`VerifiedLog::memory_size`] and [`LogPrefix::memory_size`] count
//!   from the layout of std's collections and serde_json's `Value`
//!   without `preserve_order`, measured on x86-64: exact for strings and
//!   arrays, up to half again over for a JSON object of more than eleven
//!   members. A change to either layout makes them estimates. The
//!   prefix's fields are crate-jmap's, so its size is counted from the
//!   versions it is built from (INVENTED, NOT FROM SPEC; bead
//!   mimid-hehk.328).
//! - [`controller`] writes no witness proofs and no `witness` parameter, and
//!   its JCS handles only integers within ±(2^53 - 1). It does not publish
//!   the log: [`controller::DidLog::did_log`] gives the bytes to publish.

#![forbid(unsafe_code)]

mod config;
pub mod controller;
mod credential;
pub mod heads;
mod json;
mod keys;
mod memory;
pub mod rules;
mod tls;
mod verify;

pub use config::{CodePointError, CodePoints};
pub use credential::{
    CredentialError, DidWebvhCredential, MAX_DID_LOG_LENGTH, MAX_WITNESS_FILE_LENGTH,
};
pub use heads::{DidWebvhHead, DidWebvhHeads};
pub use json::{IJsonError, MAX_SAFE_INTEGER, check_i_json};
pub use keys::{PublicKey, authorized_keys, decode_ed25519_multikey, ed25519_multikey};
pub use tls::{DecodeError, EncodeError};
pub use verify::{
    LogError, LogPrefix, Resumption, Verification, VerifiedLog, verify_credential,
    verify_credential_from,
};
