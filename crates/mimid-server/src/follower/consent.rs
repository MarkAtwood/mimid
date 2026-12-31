//! Consent (protocol-07 §5.7): the check made before serving key material
//! (§5.2 `noConsent`), the receiving side of the requestConsent and
//! updateConsent endpoints, and the sending side used by the live
//! stream's Consent operations (docs/design/binary-live-stream.md §11.6,
//! §11.7; bead mimid-1wgh.12.43).
//!
//! A received entry is checked and stored: a requestConsent `request` is
//! kept until a `cancel` with the same scope deletes it, the message
//! retention window passes ([`Follower::sweep_consent`]), or the sending
//! peer's bound evicts it (below), and the latest updateConsent `grant` or
//! `revoke` per scope is kept (migration 0007). It
//! also updates the local user's Consent record (migration 0008), which is
//! what the user sees over JMAP. An entry whose local URI is not a user URI
//! (protocol-07 §2.1; decision mimid-1wgh.6.76) or names a user who has
//! neither an account nor a client is refused as unknown (decision
//! mimid-1wgh.7.36; bead mimid-1wgh.177.1.28); an operation the
//! endpoint does not take is refused as unprocessable (protocol-07 §5.7;
//! decision mimid-1wgh.7.42), and a domain §5.7 does not allow as invalid
//! (decision mimid-1wgh.7.37).
//!
//! A peer holds at most [`Follower::consent_request_bound`] open requests
//! per local user: the users of that peer who share a room this provider
//! hosts with the user, plus [`CONSENT_REQUEST_SLACK`]. A new request past
//! it evicts that peer's oldest for the user, which also withdraws it from
//! the user's Consent record; no other peer's request is touched (bead
//! mimid-hehk.301; decision mimid-1wgh.7.35).
//!
//! The key material check ([`refusal`]) uses the target user's own
//! consent policy (decision mimid-1wgh.369). An account is `explicit`
//! unless its operator chose `implicit`: explicit mode needs a `grant`
//! for the request's room, one for any room, or hosted-room contact;
//! a grant only for another room is `noConsentForThisRoom`, and
//! no account is a refusal. Contact is dynamic and room-scoped: the
//! target's provider must host the request's room and its current
//! participant list must name both users; no consent record is written.
//! Implicit mode keeps the behaviour every
//! account had before migration 0040: only a matching `revoke` refuses,
//! one for the request's room before one for any room. Decisions
//! received from other providers are never enforced here (decision
//! mimid-1wgh.7.35), since they are about this provider's users
//! fetching elsewhere.
//!
//! # Limitations
//!
//! - The KeyPackages of a received `grant` are stored with the entry but
//!   not verified or used, and a sent `grant` carries none.
//! - Entries are accepted only from configured peers (decision
//!   mimid-1wgh.7.41). The `From` header is authenticated in front of the
//!   follower ([`crate::provider_auth`]); for a peer in observe mode it is
//!   not, so a party that can reach the endpoint can still store an entry
//!   by claiming to be that peer.
//! - The shared-room count sees only rooms this provider hosts: a room
//!   hosted elsewhere, the peer's own included, adds nobody, since this
//!   provider does not follow its participant list. A peer whose users
//!   meet the user only in such rooms gets the slack alone.
//! - With `message_retention_secs = "unlimited"` nothing expires: open
//!   requests stay until cancelled, answered or evicted, and destroyed
//!   Consent records are never pruned. Within the window, destroyed
//!   records (one per evicted or cancelled request) are bounded only by
//!   the rate at which peers send requests.
//! - Updates (`grant`, `revoke`) are one per scope and are not capped:
//!   they name a user of this provider as requester, so a peer can only
//!   answer requests that user sent or invent scopes for them; the latter
//!   is not bounded.
//! - An unknown local user is answered `404` (decision mimid-1wgh.7.36), so
//!   a peer can learn which users exist.

use mimi_mls::tls_codec::{Deserialize, Serialize};
use mimi_mls::wire::AppDataDictionary;
use mimi_protocol::{
    ConsentEntry, ConsentOperation, IdentifierUri, KeyMaterialRequestTbs, KeyMaterialUserCode,
};

use std::time::Duration;

use super::{Follower, FollowerError};
use crate::config::Domain;
use crate::hub::{identity_domain, normalized_for_lookup, user_uri_domain};
use crate::peer::PeerError;
use crate::store::{
    ConsentDecision, ConsentKey, ConsentPatch, ConsentRefusal, ConsentSnapshot, ReceivedConsent,
    Store, StoreError,
};

/// Open requests a peer may hold per local user beyond its users who
/// share a hosted room with that user (bead mimid-hehk.301). INVENTED, NOT
/// FROM SPEC: it covers first contact, when no user of the peer shares a
/// room with the target yet, or shares only rooms this provider does not
/// host; sixteen lets a few of the peer's users each ask about a few rooms
/// before the oldest is evicted, and keeps what one peer can make a user's
/// account hold small.
pub const CONSENT_REQUEST_SLACK: usize = 16;

/// What one [`Follower::sweep_consent`] ended.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConsentSwept {
    /// Received requests deleted (`consent_request`).
    pub requests: u64,
    /// Accounts whose Consent records lost an outstanding request.
    pub accounts: usize,
    /// Destroyed Consent records pruned (`consent_destroyed`).
    pub destroyed: u64,
}

/// The consent state of one keyMaterial request, for a caller that may
/// still check hosted-room contact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConsentCheck {
    /// The snapshot the check read; `None` when a corrupt policy or
    /// decision was refused.
    pub(crate) snapshot: Option<ConsentSnapshot>,
    /// The refusal known without contact: a revoke, a grant, an implicit
    /// account, a missing account, or corruption.
    pub(crate) refusal: Option<KeyMaterialUserCode>,
    /// Whether the account is explicit with no decision, so contact can
    /// still change the answer (decision mimid-1wgh.369).
    pub(crate) contact_needed: bool,
}

/// Reads the target account's consent state once, without consulting a
/// contact oracle. If contact can still matter, `refusal` is `None`; the
/// caller either settles it with no oracle or checks contact immediately
/// before the claim, which re-reads the mode and decisions and evaluates
/// the snapshot with [`ConsentSnapshot::evaluate`].
///
/// # Errors
///
/// Returns [`StoreError`] if the store fails. A corrupt policy or
/// decision is answered `noConsent`, not an internal error.
pub(crate) async fn check(
    store: &Store,
    request: &KeyMaterialRequestTbs,
) -> Result<ConsentCheck, StoreError> {
    let Some(snapshot) = snapshot_for(store, request).await? else {
        return Ok(ConsentCheck {
            snapshot: None,
            refusal: Some(KeyMaterialUserCode::NoConsent),
            contact_needed: false,
        });
    };
    let contact_needed = snapshot.needs_contact();
    let refusal = if contact_needed {
        None
    } else {
        snapshot.evaluate(false).map(user_code)
    };
    Ok(ConsentCheck {
        snapshot: Some(snapshot),
        refusal,
        contact_needed,
    })
}

/// Why the target user refuses `request`, if they do, under the target
/// account's consent policy (decision mimid-1wgh.369). `contact_allowed`
/// is the hosted-room contact check for this request (false without an
/// oracle). A missing account or a corrupt stored policy fails closed as
/// `noConsent`.
///
/// # Errors
///
/// Returns [`StoreError`] if the store fails. A corrupt policy or
/// decision is answered `noConsent`, not an internal error.
pub async fn refusal(
    store: &Store,
    request: &KeyMaterialRequestTbs,
    contact_allowed: bool,
) -> Result<Option<KeyMaterialUserCode>, StoreError> {
    let Some(snapshot) = snapshot_for(store, request).await? else {
        return Ok(Some(KeyMaterialUserCode::NoConsent));
    };
    Ok(snapshot.evaluate(contact_allowed).map(user_code))
}

/// The snapshot for `request`, or `None` when a corrupt stored policy or
/// decision is refused fail-closed.
async fn snapshot_for(
    store: &Store,
    request: &KeyMaterialRequestTbs,
) -> Result<Option<ConsentSnapshot>, StoreError> {
    let target = normalized_for_lookup(request.target_user.as_str(), "targetUser");
    let requester = normalized_for_lookup(request.requesting_user.as_str(), "requestingUser");
    let room = normalized_for_lookup(request.room_id.as_str(), "roomId");
    match store.consent_snapshot(&target, &requester, &room).await {
        Ok(snapshot) => Ok(Some(snapshot)),
        Err(StoreError::Corrupt(what)) => {
            tracing::warn!(
                name: "key_material_consent_unusable",
                target_user = target.as_ref(),
                reason = what,
                "stored consent policy is corrupt; keyMaterial refused"
            );
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// The protocol-07 §5.2 user status of a consent refusal.
pub(crate) fn user_code(refusal: ConsentRefusal) -> KeyMaterialUserCode {
    match refusal {
        ConsentRefusal::NoConsent => KeyMaterialUserCode::NoConsent,
        ConsentRefusal::NoConsentForThisRoom => KeyMaterialUserCode::NoConsentForThisRoom,
    }
}

/// Why a consent entry from `Consent/set` was not delivered (bead
/// mimid-1wgh.12.43).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConsentSendError {
    /// The other user is not known: a local user with no account and no
    /// client, a URI that names no provider, or a provider that answered
    /// `404`.
    #[error("the other user is unknown")]
    UnknownUser,
    /// The other user's provider is not a configured peer, cannot be
    /// reached, or answered with an error other than `404`.
    #[error("the other user's provider did not take the entry")]
    NotSent(#[source] Option<PeerError>),
    /// A URI of the scope is not an RFC 3986 URI.
    #[error("a URI of the scope is invalid")]
    InvalidUri(#[source] mimi_protocol::Error),
    /// The entry does not encode.
    #[error("cannot encode the entry")]
    Encode(#[source] mimi_mls::tls_codec::Error),
    /// The database failed.
    #[error("database error")]
    Store(#[from] StoreError),
}

/// The change an entry makes to the receiving user's Consent record, and
/// whether a record it leaves empty is dropped.
fn received_patch(operation: ConsentOperation) -> (ConsentPatch, bool) {
    match operation {
        ConsentOperation::Request => (
            ConsentPatch {
                requested: Some(true),
                decision: None,
            },
            false,
        ),
        ConsentOperation::Cancel => (
            ConsentPatch {
                requested: Some(false),
                decision: None,
            },
            true,
        ),
        ConsentOperation::Grant => (
            ConsentPatch {
                requested: Some(false),
                decision: Some(Some(ConsentDecision::Grant)),
            },
            false,
        ),
        ConsentOperation::Revoke => (
            ConsentPatch {
                requested: Some(false),
                decision: Some(Some(ConsentDecision::Revoke)),
            },
            false,
        ),
    }
}

/// Why a received consent entry breaks protocol-07 §5.7 (decisions
/// mimid-1wgh.7.37, mimid-1wgh.7.42).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ConsentViolation {
    /// The operation belongs to the other endpoint: requestConsent carries
    /// `request` or `cancel`, updateConsent `grant` or `revoke`. Answered
    /// `422` (protocol-07 §5.7; decision mimid-1wgh.7.42).
    #[error("operation {0:?} is not allowed on this endpoint")]
    WrongOperation(ConsentOperation),
    /// The path's domain is not this provider's.
    #[error("path domain is not this provider")]
    PathNotThisProvider,
    /// The URI that must name a user of this provider (`targetUri` for
    /// requestConsent, `requesterUri` for updateConsent) does not.
    #[error("the local user's URI is not in this provider's domain")]
    LocalUriElsewhere,
    /// The URI that must name a user of the sending provider does not match
    /// the `From` domain.
    #[error("the remote user's URI is not in the sending provider's domain")]
    RemoteUriNotFromSender,
    /// A URI is longer than this provider accepts (bead mimid-1wgh.52.2).
    #[error("a URI is over the size limit")]
    UriTooLong,
}

/// The endpoint an entry arrived on.
#[derive(Debug, Clone, Copy)]
enum Endpoint {
    RequestConsent,
    UpdateConsent,
}

impl Follower {
    /// protocol-07 §5.7 `POST /requestConsent/{targetDomain}`: checks and
    /// stores a `request`, or deletes the matching request for a `cancel`
    /// (a `cancel` with no match is accepted too). `target_domain` is the
    /// path's domain and `from` the sending provider.
    ///
    /// # Errors
    ///
    /// Returns [`FollowerError::NotAPeer`] if `from` is this provider or not
    /// a configured peer (decision mimid-1wgh.7.41),
    /// [`FollowerError::InvalidRequest`] if `body` is not exactly one
    /// ConsentEntry, [`FollowerError::ConsentRefused`] for an operation
    /// or domain §5.7 does not allow, [`FollowerError::UnknownUser`] if the
    /// target has neither an account nor a client here, and
    /// [`FollowerError::Store`] if the database fails.
    pub async fn request_consent(
        &self,
        target_domain: &str,
        from: &Domain,
        body: &[u8],
    ) -> Result<(), FollowerError> {
        self.receive_consent(Endpoint::RequestConsent, target_domain, from, body)
            .await
    }

    /// protocol-07 §5.7 `POST /updateConsent/{requesterDomain}`: checks and
    /// stores a `grant` or `revoke`, replacing any earlier one for the same
    /// scope. `requester_domain` is the path's domain and `from` the sending
    /// provider.
    ///
    /// # Errors
    ///
    /// As for [`Follower::request_consent`], with the requester as the
    /// local user.
    pub async fn update_consent(
        &self,
        requester_domain: &str,
        from: &Domain,
        body: &[u8],
    ) -> Result<(), FollowerError> {
        self.receive_consent(Endpoint::UpdateConsent, requester_domain, from, body)
            .await
    }

    async fn receive_consent(
        &self,
        endpoint: Endpoint,
        path_domain: &str,
        from: &Domain,
        body: &[u8],
    ) -> Result<(), FollowerError> {
        // Decision mimid-1wgh.7.41: only configured peers, as for /notify
        // (decision mimid-1wgh.7.4), checked before the body is decoded.
        if *from == self.domain || !self.peers.as_ref().is_some_and(|peers| peers.knows(from)) {
            return Err(FollowerError::NotAPeer);
        }
        let entry =
            ConsentEntry::tls_deserialize_exact(body).map_err(FollowerError::InvalidRequest)?;
        let refuse = |violation| Err(FollowerError::ConsentRefused(violation));
        // protocol-07 §5.7; decision mimid-1wgh.7.42
        let allowed = match endpoint {
            Endpoint::RequestConsent => matches!(
                entry.consent_operation,
                ConsentOperation::Request | ConsentOperation::Cancel
            ),
            Endpoint::UpdateConsent => matches!(
                entry.consent_operation,
                ConsentOperation::Grant | ConsentOperation::Revoke
            ),
        };
        if !allowed {
            return refuse(ConsentViolation::WrongOperation(entry.consent_operation));
        }
        if path_domain != self.domain.as_str() {
            return refuse(ConsentViolation::PathNotThisProvider);
        }
        // §5.7: for requestConsent the targetUri is in the receiving
        // provider's domain and the requesterUri in the sending provider's;
        // updateConsent is the reverse.
        // Both users are looked up and stored by their RFC 3986 §6.2.2
        // normal form, so a cancel written differently from its request
        // still matches it (decision mimid-1wgh.52).
        // Bead mimid-1wgh.52.2: the entry is stored, so its URIs are bounded.
        for uri in [
            Some(&entry.requester_uri),
            Some(&entry.target_uri),
            entry.room_id.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            if self
                .limits
                .uri("consent URI", uri.as_str().as_bytes())
                .is_err()
            {
                return refuse(ConsentViolation::UriTooLong);
            }
        }
        let requester = normalized_for_lookup(entry.requester_uri.as_str(), "requesterUri");
        let target = normalized_for_lookup(entry.target_uri.as_str(), "targetUri");
        let (local, remote) = match endpoint {
            Endpoint::RequestConsent => (&target, &requester),
            Endpoint::UpdateConsent => (&requester, &target),
        };
        if identity_domain(local.as_bytes()).as_ref() != Some(&self.domain) {
            return refuse(ConsentViolation::LocalUriElsewhere);
        }
        if identity_domain(remote.as_bytes()).as_ref() != Some(from) {
            return refuse(ConsentViolation::RemoteUriNotFromSender);
        }
        crate::hub::note_non_user_uri("consent remote user", remote.as_bytes());
        // Decision mimid-1wgh.7.36, widened by bead mimid-1wgh.177.1.28.
        if !self.known_user(local).await? {
            return Err(FollowerError::UnknownUser);
        }

        let room_id = entry
            .room_id
            .as_ref()
            .map(|room| normalized_for_lookup(room.as_str(), "roomId"));
        let key = ConsentKey {
            requester_uri: &requester,
            target_uri: &target,
            room_id: room_id.as_deref(),
        };
        let received = ReceivedConsent {
            entry: body.to_vec(),
            from_domain: from.to_string(),
            received_at: self.clock.now_ms(),
        };
        // Decision mimid-1wgh.7.35.
        match entry.consent_operation {
            ConsentOperation::Request => {
                // Bead mimid-hehk.301: the peer's oldest past its bound go.
                let bound = self.consent_request_bound(local, from).await?;
                let evicted = self
                    .store
                    .put_consent_request(&key, &received, bound)
                    .await?;
                for gone in &evicted {
                    let gone_key = ConsentKey {
                        requester_uri: &gone.requester_uri,
                        target_uri: &target,
                        room_id: gone.room_id.as_deref(),
                    };
                    self.record_received(local, ConsentOperation::Cancel, &gone_key)
                        .await?;
                }
                if !evicted.is_empty() {
                    tracing::info!(
                        name: "consent_requests_evicted",
                        peer = from.as_str(),
                        evicted = evicted.len(),
                        bound,
                        "a peer's oldest consent requests for a user evicted past its bound"
                    );
                }
            }
            ConsentOperation::Cancel => {
                // §5.7: a cancel with no matching request needs no action.
                self.store.delete_consent_request(&key).await?;
            }
            ConsentOperation::Grant => {
                self.store
                    .put_consent_update(&key, ConsentDecision::Grant, &received)
                    .await?;
            }
            ConsentOperation::Revoke => {
                self.store
                    .put_consent_update(&key, ConsentDecision::Revoke, &received)
                    .await?;
            }
        }
        self.record_received(local, entry.consent_operation, &key)
            .await?;
        tracing::debug!(
            operation = ?entry.consent_operation,
            peer = from.as_str(),
            "consent entry stored"
        );
        Ok(())
    }

    /// How many open requests `peer` may hold for the local user `target`
    /// (RFC 3986 normal form): the users of `peer` who share a room this
    /// provider hosts with `target`, plus [`CONSENT_REQUEST_SLACK`] (bead
    /// mimid-hehk.301). Computed again for each new request, so it follows
    /// the rooms as they change.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the target's rooms cannot be read.
    pub async fn consent_request_bound(
        &self,
        target: &str,
        peer: &Domain,
    ) -> Result<usize, StoreError> {
        let sharing = match self.relay.get() {
            Some(relay) => {
                let rooms = self.store.follower_rooms(target).await?;
                relay.hub().users_sharing_room(&rooms, target, peer).await
            }
            None => 0,
        };
        Ok(sharing.saturating_add(CONSENT_REQUEST_SLACK))
    }

    /// Ends what the message retention window has passed (bead
    /// mimid-hehk.301; decision mimid-1wgh.7.35): received requests
    /// unanswered for `retention`, the outstanding requests of Consent
    /// records not changed for it (each account told), and destroyed
    /// records destroyed longer ago, after which a `Consent/changes` from
    /// before them answers `cannotCalculateChanges`.
    ///
    /// # Errors
    ///
    /// Returns the store's error; what an earlier step ended stays ended,
    /// and the next sweep goes on.
    pub async fn sweep_consent(&self, retention: Duration) -> Result<ConsentSwept, StoreError> {
        let now = self.clock.now_ms();
        let retention_ms = u64::try_from(retention.as_millis()).unwrap_or(u64::MAX);
        // Received at or before now - retention: expired, as for messages
        // (crate::retention). A retention longer than the clock's reading
        // expires nothing.
        let cutoff = now
            .checked_sub(retention_ms)
            .map_or(0, |oldest_kept| oldest_kept.saturating_add(1));
        let requests = self.store.delete_expired_consent_requests(cutoff).await?;
        let owners = self.store.expire_consent_requests(cutoff, now).await?;
        for owner in &owners {
            self.announce_consent(owner);
        }
        let destroyed = self.store.prune_consent_destroyed(cutoff).await?;
        Ok(ConsentSwept {
            requests,
            accounts: owners.len(),
            destroyed,
        })
    }

    /// Runs [`Follower::sweep_consent`] now and then every
    /// [`MESSAGE_SWEEP_INTERVAL`](crate::retention::MESSAGE_SWEEP_INTERVAL),
    /// until the task is aborted.
    ///
    /// # Panics
    ///
    /// Panics if called outside a Tokio runtime.
    pub fn spawn_consent_sweep(
        self: &std::sync::Arc<Self>,
        retention: Duration,
    ) -> tokio::task::JoinHandle<()> {
        let follower = std::sync::Arc::clone(self);
        tokio::spawn(async move {
            let mut ticks = tokio::time::interval(crate::retention::MESSAGE_SWEEP_INTERVAL);
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticks.tick().await;
                match follower.sweep_consent(retention).await {
                    Ok(swept) if swept != ConsentSwept::default() => tracing::info!(
                        name: "consent_sweep",
                        requests = swept.requests,
                        accounts = swept.accounts,
                        destroyed = swept.destroyed,
                        "expired consent requests and destroyed records ended"
                    ),
                    Ok(_) => tracing::debug!("nothing expired"),
                    Err(error) => tracing::warn!(
                        name: "consent_sweep_failed",
                        error = &error as &dyn std::error::Error,
                        "expired consent rows not all ended; the next sweep goes on"
                    ),
                }
            }
        })
    }

    /// Whether `user` (RFC 3986 normal form) is a user of this provider
    /// for consent: a user URI (protocol-07 §2.1; decision mimid-1wgh.6.76)
    /// with an account or a client (decision mimid-1wgh.7.36, which said a
    /// client). protocol-07 §5.7 answers 404 only for an unknown user, and
    /// consent is asked before the user is added, so it must not wait for
    /// the user's first KeyPackage, which is what makes a client (bead
    /// mimid-1wgh.177.1.28).
    async fn known_user(&self, user: &str) -> Result<bool, StoreError> {
        Ok(user_uri_domain(user).is_some()
            && (self.store.account_of_user(user).await?.is_some()
                || !self.store.clients_of_user(user).await?.is_empty()))
    }

    /// Updates `owner`'s Consent record for an entry with `operation` and
    /// scope `key` that reached them, from a peer or from a local user.
    async fn record_received(
        &self,
        owner: &str,
        operation: ConsentOperation,
        key: &ConsentKey<'_>,
    ) -> Result<(), StoreError> {
        let (patch, drop_if_empty) = received_patch(operation);
        self.store
            .upsert_consent_record(owner, key, patch, drop_if_empty, self.clock.now_ms())
            .await?;
        self.announce_consent(owner);
        Ok(())
    }

    /// Delivers a consent entry for a local user's `Consent/set` (bead
    /// mimid-1wgh.12.43): `request` and `cancel` go from the requester to
    /// the target, `grant` and `revoke` from the target to the requester.
    /// The URIs of `key` are in RFC 3986 normal form. When the other user
    /// is local, their Consent record is updated as a received entry would
    /// update it; otherwise the entry is sent to their provider, with no
    /// KeyPackages in a `grant`.
    ///
    /// # Errors
    ///
    /// See [`ConsentSendError`].
    pub async fn send_consent(
        &self,
        operation: ConsentOperation,
        key: &ConsentKey<'_>,
    ) -> Result<(), ConsentSendError> {
        let to_target = matches!(
            operation,
            ConsentOperation::Request | ConsentOperation::Cancel
        );
        let other = if to_target {
            key.target_uri
        } else {
            key.requester_uri
        };
        let Some(domain) = identity_domain(other.as_bytes()) else {
            return Err(ConsentSendError::UnknownUser);
        };
        if domain == self.domain {
            if !self.known_user(other).await? {
                return Err(ConsentSendError::UnknownUser);
            }
            self.record_received(other, operation, key).await?;
            return Ok(());
        }
        let uri = |text: &str| IdentifierUri::new(text).map_err(ConsentSendError::InvalidUri);
        let entry = ConsentEntry {
            consent_operation: operation,
            requester_uri: uri(key.requester_uri)?,
            target_uri: uri(key.target_uri)?,
            room_id: key.room_id.map(uri).transpose()?,
            client_key_packages: Vec::new(),
            consent_extensions: AppDataDictionary::new(&[]).map_err(ConsentSendError::Encode)?,
        };
        let body = entry
            .tls_serialize_detached()
            .map_err(ConsentSendError::Encode)?;
        let peers = self.peers.as_ref().ok_or(ConsentSendError::NotSent(None))?;
        let sent = if to_target {
            peers.request_consent(&domain, body).await
        } else {
            peers.update_consent(&domain, body).await
        };
        match sent {
            Ok(()) => Ok(()),
            Err(PeerError::Rejected { status: 404, .. }) => Err(ConsentSendError::UnknownUser),
            Err(error) => Err(ConsentSendError::NotSent(Some(error))),
        }
    }
}
