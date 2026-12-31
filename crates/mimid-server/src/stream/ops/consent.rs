//! The Consent operations, `ListConsent`, `GetConsentPolicy`,
//! `SetConsentPolicy`, `CreateConsent`, `UpdateConsent` and
//! `DestroyConsent` (docs/design/binary-live-stream.md §11; bead
//! mimid-1wgh.12.43). The two policy operations name no user: each is
//! bound to the authenticated account (decision mimid-1wgh.369).
//!
//! A Consent record is one of the account's [`ConsentRecord`]s: one
//! ConsentScope (protocol-07 §5.7) in which the account's user is the
//! requester or the target. The URIs are kept and shown in RFC 3986
//! §6.2.2 normal form (decision mimid-1wgh.52). The type's state is the
//! account's highest Consent modseq ([`Store::consent_state`]).
//!
//! Each Consent record change is delivered through
//! [`Follower::send_consent`] before it is stored: a `request` or
//! `cancel` when the user is the requester, a
//! `grant` or `revoke` when the user is the target. mimid sends revokes:
//! the note (§11.4) lets a provider skip them, and a requester that is told can
//! stop asking. An unknown other user is `invalidProperties` naming that
//! user's URI; an entry another provider did not take is
//! `consentNotSent`, and the record does not change.
//!
//! Each change to a record of the account is published on the change bus
//! as [`Change::Consent`], so that the account's subscribed connections
//! are sent `Changed` naming Consent (docs/design/binary-live-stream.md
//! §7; bead mimid-1wgh.177.1.40.4).
//!
//! # Limitations
//!
//! - A record whose scope another account of this server also holds is
//!   changed in both accounts, but not in one transaction.

use mimi_protocol::ConsentOperation;

use crate::follower::Follower;
use crate::follower::consent::ConsentSendError;
use crate::hub::{normalized_for_lookup, user_uri_domain};
use crate::store::{ConsentDecision, ConsentKey, ConsentMode, ConsentPatch, ConsentRecord, Store};
use crate::stream::auth::Account;
use crate::stream::bus::{Change, ChangeBus};
use crate::stream::{OpError, Refusal};

fn refusal(code: &str, properties: Option<&[&str]>) -> Refusal {
    let refusal = Refusal::new(code);
    match properties {
        Some(properties) => refusal.with_properties(properties),
        None => refusal,
    }
}

/// `alreadyExists`, naming the record of the same scope.
fn already_exists(existing_id: String) -> Refusal {
    Refusal {
        existing_id: Some(existing_id),
        ..Refusal::new("alreadyExists")
    }
}

/// The decision a name stands for, as the operations carry it.
fn decision_of(name: &str) -> Option<ConsentDecision> {
    match name {
        "grant" => Some(ConsentDecision::Grant),
        "revoke" => Some(ConsentDecision::Revoke),
        _ => None,
    }
}

/// What `CreateConsent` carries.
#[derive(Debug, Clone, Default)]
pub(crate) struct NewConsent {
    pub(crate) requester_uri: String,
    pub(crate) target_uri: String,
    pub(crate) room: Option<String>,
    pub(crate) requested: Option<bool>,
    pub(crate) decision: Option<String>,
}

/// The scope of a create, checked.
struct Scope {
    requester: String,
    target: String,
    room: Option<String>,
}

impl Scope {
    fn key(&self) -> ConsentKey<'_> {
        ConsentKey {
            requester_uri: &self.requester,
            target_uri: &self.target,
            room_id: self.room.as_deref(),
        }
    }
}

/// The record's scope, as a key.
fn key_of(record: &ConsentRecord) -> ConsentKey<'_> {
    ConsentKey {
        requester_uri: &record.requester_uri,
        target_uri: &record.target_uri,
        room_id: record.room_id.as_deref(),
    }
}

/// The property naming the other user of a record whose owner is (or is
/// not) the target.
fn other_property(as_target: bool) -> &'static str {
    if as_target {
        "requesterUri"
    } else {
        "targetUri"
    }
}

/// The account's Consent records: one create, update or destroy at a
/// time through [`Cx::create_one`], [`Cx::update_one`] and
/// [`Cx::destroy_one`], which answer with the record or the refusal.
pub(crate) struct Cx<'a> {
    store: &'a Store,
    follower: &'a Follower,
    /// Where a change to one of the account's records is published.
    bus: &'a ChangeBus,
    /// The account's user, in RFC 3986 normal form.
    owner: String,
    /// The account's id.
    account_id: String,
}

impl<'a> Cx<'a> {
    /// The Consent records of `caller`'s account.
    pub(crate) fn new(
        store: &'a Store,
        follower: &'a Follower,
        bus: &'a ChangeBus,
        caller: &Account,
    ) -> Self {
        Self {
            store,
            follower,
            bus,
            owner: normalized_for_lookup(caller.user().as_str(), "userUri").into_owned(),
            account_id: caller.account_id().to_owned(),
        }
    }
}

impl Cx<'_> {
    /// `serverFail` for an internal failure, logged with this account.
    fn server_fail(&self, error: &(dyn std::error::Error + 'static)) -> OpError {
        tracing::error!(
            name: "consent_op_failed",
            account_id = self.account_id,
            user = %self.owner,
            error,
            "Consent operation failed"
        );
        OpError::server_fail("internal error")
    }

    /// A delivery failure as a refusal, or an operation error for the
    /// database.
    fn send_error(&self, error: ConsentSendError, as_target: bool) -> Result<Refusal, OpError> {
        match error {
            ConsentSendError::Store(error) => Err(self.server_fail(&error)),
            ConsentSendError::UnknownUser | ConsentSendError::InvalidUri(_) => Ok(refusal(
                "invalidProperties",
                Some(&[other_property(as_target)]),
            )),
            error => {
                tracing::debug!(
                    error = &error as &dyn std::error::Error,
                    "consent entry not delivered"
                );
                Ok(Refusal::new("consentNotSent").with_description(error.to_string()))
            }
        }
    }

    /// Tells the account's subscribed connections that its Consent state
    /// moved (§7).
    fn changed(&self) {
        self.bus.publish(Change::Consent {
            user_uri: self.owner.clone(),
        });
    }

    pub(crate) async fn state(&self) -> Result<String, OpError> {
        Ok(self
            .store
            .consent_state(&self.owner)
            .await
            .map_err(|e| self.server_fail(&e))?
            .to_string())
    }

    pub(crate) async fn records(&self) -> Result<Vec<ConsentRecord>, OpError> {
        self.store
            .consent_records(&self.owner)
            .await
            .map_err(|e| self.server_fail(&e))
    }

    /// The account's keyMaterial consent policy. The operation has no
    /// user field: it is the authenticated account's own (decision
    /// mimid-1wgh.369).
    pub(crate) async fn policy(&self) -> Result<ConsentMode, OpError> {
        match self
            .store
            .consent_mode(&self.owner)
            .await
            .map_err(|e| self.server_fail(&e))?
        {
            Some(mode) => Ok(mode),
            None => {
                tracing::error!(
                    name: "consent_policy_missing",
                    account_id = self.account_id,
                    user = %self.owner,
                    "the authenticated account has no consent policy"
                );
                Err(OpError::server_fail("the account has no consent policy"))
            }
        }
    }

    /// Sets the account's own keyMaterial consent policy (decision
    /// mimid-1wgh.369). A policy change is a Consent notice: the
    /// account's front ends show the mode with its records.
    pub(crate) async fn set_policy(&self, mode: ConsentMode) -> Result<(), OpError> {
        let changed = self
            .store
            .set_consent_mode(&self.owner, mode)
            .await
            .map_err(|e| self.server_fail(&e))?;
        if !changed {
            tracing::error!(
                name: "consent_policy_missing",
                account_id = self.account_id,
                user = %self.owner,
                "the authenticated account has no consent policy"
            );
            return Err(OpError::server_fail("the account has no consent policy"));
        }
        tracing::info!(
            name: "consent_policy_changed",
            account_id = self.account_id,
            user = %self.owner,
            mode = mode.as_str(),
            "the account's consent policy changed through the live stream"
        );
        self.changed();
        Ok(())
    }

    /// Checks a create; returns the scope, `requested` and `decision`, or
    /// the refusal.
    fn create_args(
        &self,
        create: &NewConsent,
    ) -> Result<(Scope, bool, Option<ConsentDecision>), Refusal> {
        let invalid = |property: &str| refusal("invalidProperties", Some(&[property]));
        let user = |property: &'static str, text: &str| -> Result<String, Refusal> {
            let uri = normalized_for_lookup(text, property).into_owned();
            // protocol-07 §2.1: a user URI (decision mimid-1wgh.6.76).
            if user_uri_domain(&uri).is_none() {
                return Err(invalid(property));
            }
            Ok(uri)
        };
        let requester = user("requesterUri", &create.requester_uri)?;
        let target = user("targetUri", &create.target_uri)?;
        let room = match create.room.as_deref() {
            None => None,
            Some(text) if !text.is_empty() => {
                Some(normalized_for_lookup(text, "roomId").into_owned())
            }
            Some(_) => return Err(invalid("roomId")),
        };
        let as_target = target == self.owner;
        if (requester == self.owner) == as_target {
            // Neither or both is the account's user.
            return Err(refusal(
                "invalidProperties",
                Some(&["requesterUri", "targetUri"]),
            ));
        }
        let decision = match create.decision.as_deref() {
            None => None,
            Some(name) => Some(decision_of(name).ok_or_else(|| invalid("decision"))?),
        };
        let requested = match (as_target, create.requested) {
            // Server-set when the owner is the target.
            (true, Some(_)) => return Err(invalid("requested")),
            (true, None) => false,
            (false, None | Some(true)) => true,
            (false, Some(false)) => return Err(invalid("requested")),
        };
        match (as_target, decision) {
            // A create as target records a decision; as requester it asks.
            (true, None) | (false, Some(_)) => return Err(invalid("decision")),
            _ => {}
        }
        Ok((
            Scope {
                requester,
                target,
                room,
            },
            requested,
            decision,
        ))
    }

    /// Creates the record `create`: the new record, or the refusal.
    pub(crate) async fn create_one(
        &self,
        create: &NewConsent,
    ) -> Result<Result<ConsentRecord, Refusal>, OpError> {
        let (scope, requested, decision) = match self.create_args(create) {
            Ok(parsed) => parsed,
            Err(error) => return Ok(Err(error)),
        };
        let as_target = scope.target == self.owner;
        let key = scope.key();
        let existing = self
            .records()
            .await?
            .into_iter()
            .find(|r| same_scope(&key_of(r), &key));
        if let Some(existing) = existing {
            return Ok(Err(already_exists(existing.id)));
        }
        let operation = match decision {
            Some(ConsentDecision::Revoke) => ConsentOperation::Revoke,
            Some(_) => ConsentOperation::Grant,
            None => ConsentOperation::Request,
        };
        if let Err(error) = self.follower.send_consent(operation, &key).await {
            return self.send_error(error, as_target).map(Err);
        }
        let now = now_ms();
        match self
            .store
            .create_consent_record(&self.owner, &key, requested, decision, now)
            .await
            .map_err(|e| self.server_fail(&e))?
        {
            Ok(record) => {
                self.changed();
                Ok(Ok(record))
            }
            Err(existing_id) => Ok(Err(already_exists(existing_id))),
        }
    }

    /// Changes `requested` (the user is the requester) or `decision` (the
    /// user is the target; `Some(None)` clears it) of the record `id`:
    /// `Ok(())`, or the refusal. Naming the property of the other side is
    /// `invalidProperties`; naming neither changes nothing.
    pub(crate) async fn update_one(
        &self,
        id: &str,
        requested: Option<bool>,
        decision: Option<Option<&str>>,
    ) -> Result<Result<(), Refusal>, OpError> {
        let Some(record) = self
            .store
            .consent_record(&self.owner, id)
            .await
            .map_err(|e| self.server_fail(&e))?
        else {
            return Ok(Err(refusal("notFound", None)));
        };
        let as_target = record.owner_is_target();
        if as_target && requested.is_some() {
            return Ok(Err(refusal("invalidProperties", Some(&["requested"]))));
        }
        if !as_target && decision.is_some() {
            return Ok(Err(refusal("invalidProperties", Some(&["decision"]))));
        }
        let (operation, change) = if as_target {
            let decision = match decision {
                None => return Ok(Ok(())),
                Some(None) => None,
                Some(Some(name)) => match decision_of(name) {
                    Some(decision) => Some(decision),
                    None => return Ok(Err(refusal("invalidProperties", Some(&["decision"])))),
                },
            };
            let operation = match decision {
                Some(ConsentDecision::Revoke) => Some(ConsentOperation::Revoke),
                Some(_) => Some(ConsentOperation::Grant),
                // Back to the server's own policy: nothing is sent.
                None => None,
            };
            let requested = if decision.is_some() {
                Some(false)
            } else {
                None
            };
            (
                operation,
                ConsentPatch {
                    requested,
                    decision: Some(decision),
                },
            )
        } else {
            let Some(requested) = requested else {
                return Ok(Ok(()));
            };
            let operation = (requested != record.requested).then_some(if requested {
                ConsentOperation::Request
            } else {
                ConsentOperation::Cancel
            });
            (
                operation,
                ConsentPatch {
                    requested: Some(requested),
                    decision: None,
                },
            )
        };
        if let Some(operation) = operation
            && let Err(error) = self
                .follower
                .send_consent(operation, &key_of(&record))
                .await
        {
            return self.send_error(error, as_target).map(Err);
        }
        match self
            .store
            .patch_consent_record(&self.owner, id, change, now_ms())
            .await
            .map_err(|e| self.server_fail(&e))?
        {
            Some(_) => {
                self.changed();
                Ok(Ok(()))
            }
            None => Ok(Err(refusal("notFound", None))),
        }
    }

    /// Destroys the record `id`, cancelling a request still open:
    /// `Ok(())`, or the refusal.
    pub(crate) async fn destroy_one(&self, id: &str) -> Result<Result<(), Refusal>, OpError> {
        let Some(record) = self
            .store
            .consent_record(&self.owner, id)
            .await
            .map_err(|e| self.server_fail(&e))?
        else {
            return Ok(Err(refusal("notFound", None)));
        };
        if !record.owner_is_target()
            && record.requested
            && let Err(error) = self
                .follower
                .send_consent(ConsentOperation::Cancel, &key_of(&record))
                .await
        {
            return self.send_error(error, false).map(Err);
        }
        if self
            .store
            .destroy_consent_record(&self.owner, id, now_ms())
            .await
            .map_err(|e| self.server_fail(&e))?
        {
            self.changed();
            Ok(Ok(()))
        } else {
            Ok(Err(refusal("notFound", None)))
        }
    }
}

/// Milliseconds since the UNIX epoch.
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Whether two keys name the same ConsentScope.
fn same_scope(a: &ConsentKey<'_>, b: &ConsentKey<'_>) -> bool {
    a.requester_uri == b.requester_uri && a.target_uri == b.target_uri && a.room_id == b.room_id
}
