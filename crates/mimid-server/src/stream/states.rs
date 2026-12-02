//! The states a subscription's `Changed` notice watches
//! (docs/design/binary-live-stream.md §7): `Chat`, and, when the server
//! keeps KeyPackages, `KeyPackage` and `Client`, and `Consent`. Messages
//! arrive as `Deliver`s instead.
//!
//! - `Chat` moves when a Chat is created, a hosted room is renamed, the
//!   account joins or leaves a room, or a Chat's `privateMetadata` is
//!   written ([`Projection::chat_state`]).
//! - `KeyPackage` moves when one is created, destroyed, replaced or
//!   handed out to a keyMaterial request (bead mimid-1wgh.12.40).
//! - `Client` moves when a signature key is bound or unbound (bead
//!   mimid-e64f.22).
//! - `Consent` moves when one of the account's Consent records does
//!   (bead mimid-1wgh.12.43).

use std::collections::BTreeMap;

use super::auth::Account;
use super::projection::{Projection, ProjectionError};
use crate::follower::key_packages::KeyPackages;
use crate::store::{Store, StoreError};

/// Why the account's states could not be read.
#[derive(Debug, thiserror::Error)]
pub(super) enum StateError {
    #[error(transparent)]
    Projection(#[from] ProjectionError),
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// The account's state strings for the `Changed` notice, by type name.
pub(super) async fn notices(
    projection: &Projection,
    key_packages: Option<&KeyPackages>,
    store: &Store,
    account: &Account,
) -> Result<BTreeMap<&'static str, String>, StateError> {
    let mut states = BTreeMap::new();
    states.insert("Chat", projection.chat_state(account).await?);
    if key_packages.is_some() {
        states.insert(
            "KeyPackage",
            super::ops::key_package::key_package_state(store, account).await?,
        );
        states.insert(
            "Client",
            super::ops::client::client_state(store, account).await?,
        );
    }
    states.insert(
        "Consent",
        store
            .consent_state(account.user().as_str())
            .await?
            .to_string(),
    );
    Ok(states)
}
