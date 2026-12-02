//! Bearer-token authentication of the live stream (mimid-1wgh.11.1; plan
//! of mimid-1wgh.12 §3; decision mimid-1wgh.73).
//!
//! [`Authenticator::authenticate_token`] is the stream's only
//! authorization point (AGENTS.md: the live stream checks the bearer
//! token of its `ClientHello`, again before each request and each run of
//! `Deliver`s) and the only non-test code that builds a [`LocalUser`]. A
//! malformed, unknown or revoked token is refused alike, so a client
//! cannot tell a revoked token from one that never existed.
//!
//! Each successful check records the token's last use, to the minute
//! ([`crate::store::LAST_USED_GRANULARITY_MS`]), and the [`Account`] it
//! yields names the token's id, so a connection can close when that
//! token is revoked (bead mimid-v9co). Nothing caches a token's validity:
//! every check reads the database, so a revocation holds for the next
//! request at once.

use std::sync::Arc;

use crate::config::Domain;
use crate::follower::relay::LocalUser;
use crate::hub::{Clock, SystemClock};
use crate::store::{BearerToken, Store};

/// What a token check needs: the store holding token hashes and this
/// provider's domain.
#[derive(Clone)]
pub struct Authenticator {
    store: Store,
    provider: Domain,
    /// Stamps each token's last use.
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for Authenticator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authenticator")
            .field("store", &self.store)
            .field("provider", &self.provider)
            .finish_non_exhaustive()
    }
}

impl Authenticator {
    /// Authenticates tokens against `store` for users of `provider`,
    /// stamping their last use with the system clock.
    pub fn new(store: Store, provider: Domain) -> Self {
        Self {
            store,
            provider,
            clock: Arc::new(SystemClock),
        }
    }

    /// This authenticator, stamping last use with `clock`.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// The account the bearer token `text` authenticates: the check of
    /// every `ClientHello` (decision mimid-1wgh.73) and of every later
    /// request on its connection.
    ///
    /// # Errors
    ///
    /// [`AuthRejection::Unauthorized`] for a malformed, unknown or revoked
    /// token, alike; [`AuthRejection::Internal`] if the store fails.
    pub async fn authenticate_token(&self, text: &str) -> Result<Account, AuthRejection> {
        let Ok(token) = BearerToken::parse(text) else {
            tracing::debug!("authentication refused: malformed bearer token");
            return Err(AuthRejection::Unauthorized);
        };
        self.authenticate_bearer(&token).await
    }

    async fn authenticate_bearer(&self, token: &BearerToken) -> Result<Account, AuthRejection> {
        let owner = match self.store.account_for_token(token).await {
            Ok(Some(owner)) => owner,
            Ok(None) => {
                tracing::debug!("authentication refused: unknown or revoked bearer token");
                return Err(AuthRejection::Unauthorized);
            }
            Err(error) => {
                tracing::error!(
                    name: "auth_store_failed",
                    error = &error as &dyn std::error::Error,
                    "authentication failed: store error"
                );
                return Err(AuthRejection::Internal);
            }
        };
        // create_account admits only local users, and the store refuses to
        // open for another domain, so a failure here is a corrupt row.
        let user = LocalUser::authenticated(&self.provider, &owner.user_uri).map_err(|_| {
            tracing::error!(
                name: "auth_user_not_local",
                account_id = %owner.account_id,
                "authentication failed: stored user is not local"
            );
            AuthRejection::Internal
        })?;
        // A failure to record the last use does not refuse the request:
        // the token is valid, and the next request tries again.
        if let Err(error) = self
            .store
            .touch_token(&owner.token_id, owner.last_used_at, self.clock.now_ms())
            .await
        {
            tracing::warn!(
                name: "auth_last_used_failed",
                error = &error as &dyn std::error::Error,
                token_id = owner.token_id,
                "could not record a token's last use"
            );
        }
        // At least as severe as a refusal, which is DEBUG (bead mimid-bfzm).
        tracing::debug!(account_id = %owner.account_id, "request authenticated");
        Ok(Account {
            account_id: owner.account_id,
            user,
            token_id: owner.token_id,
        })
    }
}

/// The account a bearer token authenticated.
///
/// Only [`Authenticator::authenticate_token`] builds one, after checking
/// the token; holding one authorizes acting as [`Account::user`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    account_id: String,
    user: LocalUser,
    /// The id of the token that authenticated the request.
    token_id: String,
}

impl Account {
    /// The account's id (a ULID).
    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    /// The authenticated local user.
    pub fn user(&self) -> &LocalUser {
        &self.user
    }

    /// The id of the bearer token that authenticated the request.
    pub fn token_id(&self) -> &str {
        &self.token_id
    }

    /// Resolves once the token that authenticated this account is
    /// revoked ([`Store::subscribe_revocations`]), at once if it already
    /// was; never if the store is gone.
    pub(crate) async fn revoked(&self, store: &Store) {
        let mut revoked = store.subscribe_revocations();
        if revoked
            .wait_for(|set| set.contains(&self.token_id))
            .await
            .is_err()
        {
            std::future::pending::<()>().await;
        }
    }
}

/// Why a token check refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthRejection {
    /// The bearer token is malformed, unknown or revoked.
    Unauthorized,
    /// The store failed or holds a corrupt account.
    Internal,
}
