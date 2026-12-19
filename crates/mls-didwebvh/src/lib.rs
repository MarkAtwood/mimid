//! The `did_webvh` MLS credential of draft-atwood-mls-didwebvh-credential-01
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
//! - [`DidWebvhHeads`]: the `did_webvh_heads` record, an
//!   `app_data_dictionary` component (§The Heads Component);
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
//! - A verified log authorizes a user's device keys, not a provider's
//!   transport identity. Provider authentication is outside this crate:
//!   in the `mimid` binary, `mimid-server`'s `provider_auth` does it with
//!   RFC 9421 request signatures (keys configured per peer or published
//!   in DNS), DANE client certificates checked against DNSSEC-secure
//!   TLSA records, or PKIX client certificates validated to configured
//!   anchors. A provider holding none of the user's update keys cannot
//!   append the log or authorize a device. Verification reads no clock,
//!   so a stale but otherwise valid log is not detected as stale; first
//!   contact and custody of update keys are also outside this crate.
//! - The did:webvh Read (Resolve) steps come from
//!   [`jmap_did_types::verify_webvh_log`] (decision mimid-1wgh.4.81.7).
//!   Where that verifier is stricter or looser than v1.0, so is this crate.
//!   It applies IDNA processing to the domain, which the profile's ASCII
//!   rule makes a no-op except for `xn--` labels: a malformed `xn--` label
//!   is refused, which an implementation doing no IDNA processing at all
//!   would accept.
//! - Non-integer numbers with more precision than a double holds are read
//!   as the nearest double, as RFC 8785 reads them, not refused. JSON
//!   nesting deeper than 128 levels is refused (serde_json's limit; the
//!   draft sets none).
//! - An `updateKeys` element is checked to be a multikey of a public-key
//!   multicodec, of the type's length where the type fixes one, not to be
//!   a valid key of that type (decision mimid-1wgh.383).
//! - The ASCII domain rule leaves no way to write a port (`%3A`) in the
//!   DID (decision mimid-1wgh.4.81.12).
//! - An Ed25519 key's 32 bytes are not checked to be a valid curve point
//!   when building `authorized_keys`; a leaf with such a key fails MLS
//!   signature verification anyway (decision mimid-1wgh.4.81.10).
//! - [`DidWebvhHeads`] decoding is capped at [`heads::MAX_HEADS`] entries,
//!   a limit the draft does not set (decision mimid-1wgh.4.81.13).
//! - A deployment uses one credential type: [`CodePoints::DEFAULT`] is
//!   -01's interim 0xF013, and 0x0008, which a mimid built before that
//!   default sends, is not also accepted. Such a peer interoperates only
//!   if one side is configured with the other's value.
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
pub use json::{IJsonError, check_i_json};
pub use keys::{PublicKey, authorized_keys, decode_ed25519_multikey, ed25519_multikey};
pub use tls::{DecodeError, EncodeError};
pub use verify::{
    LogError, LogPrefix, Resumption, Verification, VerifiedLog, verify_credential,
    verify_credential_from,
};
