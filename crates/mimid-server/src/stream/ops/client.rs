//! The Client operations, `ListClients` and `DestroyClient`
//! (docs/design/binary-live-stream.md §10; bead mimid-e64f.22).
//!
//! A Client record is one signature key bound to the account
//! ([`KeyPackages::clients`]). Its signature key is the TLS-encoded
//! SignaturePublicKey (RFC 9420 §5.1.1), length prefix first, and its
//! `id` the base32 of the SHA-256 of those same octets, the last segment
//! of the client URI mimid gives the client ([`client_record_id`];
//! decision mimid-1wgh.7.8, amended by bead mimid-1wgh.177.1.26).
//!
//! The type's state is the highest number of the account's rows in the
//! client change log (`client_change`, written by triggers when a key is
//! bound or unbound).
//!
//! `DestroyClient` unbinds the key ([`KeyPackages::unbind_client`]): its
//! KeyPackages are destroyed and it no longer counts toward `maxClients`
//! or passes `CreateRoom`'s check. An unknown id is `notFound`.
//!
//! # Limitations
//!
//! - The change log keeps every row; nothing prunes it.
//! - A key bound before migration 0015 has no stored key and is not
//!   listed.

use crate::follower::key_packages::{KeyPackages, client_record_id, signature_public_key_octets};
use crate::store::Store;
use crate::stream::OpError;
use crate::stream::auth::Account;

/// One Client record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClientEntry {
    /// `id`.
    pub(crate) id: String,
    /// The TLS-encoded SignaturePublicKey.
    pub(crate) signature_key: Vec<u8>,
}

fn server_fail(caller: &Account, error: &(dyn std::error::Error + 'static)) -> OpError {
    tracing::error!(
        name: "client_op_failed",
        account_id = caller.account_id(),
        user = %caller.user().as_str(),
        error,
        "Client operation failed"
    );
    OpError::server_fail("internal error")
}

/// The account's Client state.
///
/// # Errors
///
/// Returns [`crate::store::StoreError`] if the store fails.
pub(crate) async fn client_state(
    store: &Store,
    caller: &Account,
) -> Result<String, crate::store::StoreError> {
    Ok(store
        .client_modseq(caller.user().as_str())
        .await?
        .to_string())
}

/// Every Client record of the account: the state and the records. The
/// state is read first, so a change between the two reads moves it again.
///
/// # Errors
///
/// `serverFail` if the store fails.
pub(crate) async fn list(
    key_packages: &KeyPackages,
    store: &Store,
    caller: &Account,
) -> Result<(String, Vec<ClientEntry>), OpError> {
    let state = client_state(store, caller)
        .await
        .map_err(|e| server_fail(caller, &e))?;
    let rows = key_packages
        .clients(caller.user())
        .await
        .map_err(|e| server_fail(caller, &e))?;
    let entries = rows
        .into_iter()
        .map(|row| ClientEntry {
            id: client_record_id(&row.client_id).to_owned(),
            signature_key: signature_public_key_octets(&row.signature_key),
        })
        .collect();
    Ok((state, entries))
}

/// Destroys record `id`: whether there was one.
///
/// # Errors
///
/// `serverFail` if the store fails.
pub(crate) async fn destroy_one(
    key_packages: &KeyPackages,
    caller: &Account,
    id: &str,
) -> Result<bool, OpError> {
    // Only Id characters reach the store; anything else names no record.
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Ok(false);
    }
    key_packages
        .unbind_client(caller.user(), &key_packages.client_uri_of_record(id))
        .await
        .map_err(|e| server_fail(caller, &e))
}
