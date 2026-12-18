//! The KeyPackage operations, `PublishKeyPackage`, `ListKeyPackages` and
//! `DestroyKeyPackage` (docs/design/binary-live-stream.md §9; bead
//! mimid-1wgh.12.3).
//!
//! A KeyPackage record is one of the account's stored KeyPackages
//! ([`KeyPackages`]), named by its TLS-encoded KeyPackageRef (RFC 9420
//! §5.2; decision JM-2 of the mimid-1wgh.12 plan), so a ref names one
//! KeyPackage for good. Whether it is last resort is derived from it.
//!
//! The type's state is the highest number of the account's rows in the
//! KeyPackage change log (`key_package_change`, written by triggers on
//! every store and removal), so it changes when a KeyPackage is created,
//! destroyed, replaced or handed out to a keyMaterial request. The log
//! keeps only each account's highest row, as nothing resumes from a state
//! (bead mimid-1wgh.177.1.44).
//!
//! `PublishKeyPackage`: `lastResort` may be given and must equal the
//! derived value. The KeyPackage must pass
//! [`KeyPackages::upload_key_package_with`]'s checks, else
//! `invalidProperties` naming `keyPackage`, with a description naming the
//! check that failed (clean-room findings C4, C5). A last-resort
//! KeyPackage replaces the client's previous one. Past `maxKeyPackages`,
//! counted after that replacement (decision mimid-1wgh.12.27), it is
//! `overQuota`. `DestroyKeyPackage` removes one; an unknown ref is
//! `notFound`.
//!
//! # Limitations
//!
//! - The state says only that the KeyPackages changed; the client lists
//!   them again to learn how.

use std::time::SystemTime;

use mimi_mls::tls_codec::Deserialize;
use mimi_mls::wire::{KeyPackage, KeyPackageError};

use crate::follower::key_packages::{KeyPackageEntry, KeyPackages, UploadError};
use crate::store::{InsertOptions, Store};
use crate::stream::auth::Account;
use crate::stream::{MAX_KEY_PACKAGE_LIFETIME, OpError, Refusal};

fn server_fail(caller: &Account, error: &(dyn std::error::Error + 'static)) -> OpError {
    tracing::error!(
        name: "key_package_op_failed",
        account_id = caller.account_id(),
        user = %caller.user().as_str(),
        error,
        "KeyPackage operation failed"
    );
    OpError::server_fail("internal error")
}

/// The account's stored KeyPackages, with their bytes.
async fn stored(
    key_packages: &KeyPackages,
    caller: &Account,
) -> Result<Vec<(KeyPackageEntry, Vec<u8>)>, OpError> {
    key_packages
        .list_key_packages_with_bytes(caller.user())
        .await
        .map_err(|e| server_fail(caller, &e))
}

/// The account's KeyPackage state (bead mimid-1wgh.12.40).
///
/// # Errors
///
/// Returns [`crate::store::StoreError`] if the store fails.
pub(crate) async fn key_package_state(
    store: &Store,
    caller: &Account,
) -> Result<String, crate::store::StoreError> {
    Ok(store
        .key_package_modseq(caller.user().as_str())
        .await?
        .to_string())
}

/// The state, or `serverFail`.
async fn state_now(store: &Store, caller: &Account) -> Result<String, OpError> {
    key_package_state(store, caller)
        .await
        .map_err(|e| server_fail(caller, &e))
}

/// A refusal of type `kind`, naming `properties` if given, whose
/// description names the check that failed (clean-room finding C5).
fn set_error(kind: &str, properties: Option<&[&str]>, description: &str) -> Refusal {
    let refusal = Refusal::new(kind).with_description(description);
    match properties {
        Some(properties) => refusal.with_properties(properties),
        None => refusal,
    }
}

/// Whether `bytes` is a last-resort KeyPackage, if it decodes and
/// verifies; the full checks are the upload's.
fn derived_last_resort(bytes: &[u8]) -> Option<bool> {
    let key_package = KeyPackage::tls_deserialize_exact(bytes).ok()?;
    key_package
        .verify(SystemTime::now())
        .ok()
        .map(|info| info.is_last_resort())
}

/// Stores the KeyPackage `bytes`, with the claimed `lastResort` if
/// given: the stored entry, or the refusal (`invalidProperties`,
/// `overQuota`, `tooLarge`).
///
/// # Errors
///
/// `serverFail` if the store fails.
pub(crate) async fn create_one(
    key_packages: &KeyPackages,
    caller: &Account,
    bytes: &[u8],
    claimed: Option<bool>,
    max_key_packages: u64,
) -> Result<Result<KeyPackageEntry, Refusal>, OpError> {
    // findings log F10: RFC 8620 §5.3 `tooLarge`.
    if bytes.len() > crate::stream::MAX_MLS_OBJECT_SIZE {
        return Ok(Err(set_error(
            "tooLarge",
            Some(&["keyPackage"]),
            "keyPackage is larger than maxMlsObjectSize",
        )));
    }
    if let (Some(claimed), Some(derived)) = (claimed, derived_last_resort(bytes))
        && claimed != derived
    {
        return Ok(Err(set_error(
            "invalidProperties",
            Some(&["lastResort"]),
            "lastResort does not match the KeyPackage",
        )));
    }
    let options = InsertOptions {
        replace_last_resort: true,
        max_key_packages: Some(max_key_packages),
        max_clients: key_packages.max_clients(),
        // Set from the clock by `upload_key_package_with`.
        expired_before: None,
    };
    match key_packages
        .upload_key_package_with(caller.user(), bytes, options)
        .await
    {
        Ok(entry) => Ok(Ok(entry)),
        // binary-live-stream.md §9.1: past maxKeyPackages, or a new
        // signature key past maxClients (bead mimid-e64f.22).
        Err(UploadError::OverQuota) => Ok(Err(set_error(
            "overQuota",
            None,
            &format!("the account would have more than maxKeyPackages ({max_key_packages})"),
        ))),
        Err(UploadError::TooManyClients) => Ok(Err(set_error(
            "overQuota",
            None,
            "the signature key is new and maxClients keys are already bound",
        ))),
        Err(UploadError::Store(error)) => Err(server_fail(caller, &error)),
        Err(error) => {
            tracing::debug!(
                error = &error as &dyn std::error::Error,
                "KeyPackage create refused"
            );
            Ok(Err(set_error(
                "invalidProperties",
                Some(&["keyPackage"]),
                &upload_refusal(&error),
            )))
        }
    }
}

/// The `description` of a refused upload (docs/design/binary-live-stream.md
/// §5.3, §9.1: sent as the `detail` naming the check that failed;
/// clean-room finding C5): the error and its sources, or, for a lifetime past
/// `maxKeyPackageLifetime`, that limit (clean-room finding C4).
fn upload_refusal(error: &UploadError) -> String {
    if let UploadError::Invalid(KeyPackageError::LifetimeTooLong) = error {
        return format!(
            "the KeyPackage's leaf node lifetime is longer than maxKeyPackageLifetime \
             ({MAX_KEY_PACKAGE_LIFETIME} seconds)"
        );
    }
    crate::stream::error_chain(error)
}

/// Removes the KeyPackage whose TLS-encoded KeyPackageRef is
/// `reference`: whether there was one.
///
/// # Errors
///
/// `serverFail` if the store fails.
pub(crate) async fn destroy_one(
    key_packages: &KeyPackages,
    caller: &Account,
    reference: &[u8],
) -> Result<bool, OpError> {
    key_packages
        .delete_key_package(caller.user(), reference)
        .await
        .map_err(|e| server_fail(caller, &e))
}

/// Every KeyPackage of the account: the state and each entry with its
/// bytes. The state is read first, so a change between the two reads
/// moves it again rather than being missed.
///
/// # Errors
///
/// `serverFail` if the store fails.
pub(crate) async fn list(
    key_packages: &KeyPackages,
    store: &Store,
    caller: &Account,
) -> Result<(String, Vec<(KeyPackageEntry, Vec<u8>)>), OpError> {
    let state = state_now(store, caller).await?;
    let entries = stored(key_packages, caller).await?;
    Ok((state, entries))
}
