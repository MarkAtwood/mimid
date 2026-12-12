//! The user's identity decisions (docs/design/identity-trust.md §2.2,
//! §4.3, §5.2): the comparison code of a contact, accepting a contact's
//! changed did:webvh identity, verifying and unverifying a person or one
//! of their devices; and the sender-trust snapshot a received message is
//! stored with (§5.3). INVENTED, NOT FROM SPEC, all of it (decisions
//! mimid-1wgh.207, mimid-1wgh.208, mimid-1wgh.210).
//!
//! Which facts live where:
//!
//! - the pins, and the SCID a contact presented against theirs, are
//!   mimid-agent-core's (`Agent::pinned_scid`, `Agent::presented_scid`),
//!   and accepting moves them there (`Agent::accept_identity`);
//! - the user's verifications are the store's:
//!   [`Person::verified_scid`] and [`crate::record::Client::verified_at`];
//! - what a message says of its sender is [`Message::sender_trust`],
//!   stamped once.
//!
//! # Limitations
//!
//! - Verifications are local to this device (§5.5): verifying on one
//!   device does not verify on another.
//! - The notices go to the rooms named in each action, not yet to the
//!   local mimid chat of decision mimid-1wgh.202 (bead mimid-7n7n.28).
//! - A comparison code costs two runs of
//!   [`mimid_agent_core::fingerprint::ITERATIONS`] SHA-512 rounds the
//!   first time; mimid-agent-core caches each half by its inputs
//!   (bead mimid-7n7n.25), so asking again costs two lookups.
//!
//! [`Message::sender_trust`]: crate::record::Message::sender_trust

use mimid_agent_core::fingerprint::{ComparisonCode, Half, client_id, comparison_code, user_half};
use mimid_agent_core::uri::normalized_uri;
use mimid_agent_core::{AgentError, IdentityAccepted, SenderBinding};

use super::ActionError;
use crate::change::Change;
use crate::notice::{
    identity_accepted_notice, identity_accepted_notice_ref, no_user_identity, one_sided_label,
    verification_notice, verification_notice_ref,
};
use crate::record::{Key, NoticeKind, Person, SenderTrust};
use crate::state::State;
use crate::store::Store;
use crate::sync::now_ms;

/// The digits a user compares with a contact (docs/design/identity-trust.md
/// §3.2), as [`Store::comparison_code`] gives them.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Comparison {
    /// The person's user URI, normalized.
    pub user: String,
    /// The SCID the digits are over: the person's pinned SCID, or the one
    /// they presented against it and the user has not accepted yet. The
    /// user confirms these digits by passing it to
    /// [`Store::verify_person`].
    pub scid: String,
    /// Whether [`Comparison::scid`] is a presented SCID, not the pin:
    /// verifying it accepts it (decision mimid-1wgh.210).
    pub changed: bool,
    /// The digits.
    pub code: Code,
}

/// The digits of a [`Comparison`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Code {
    /// Both sides have did:webvh: the 60 digits, the same on both sides.
    Both(ComparisonCode),
    /// Only the contact has did:webvh: their 30-digit half, which the
    /// contact reads from their own agent ([`Code::Own`]), and the label
    /// that says it verifies them only (decision mimid-1wgh.207, Mark's
    /// Q2 A; [`crate::notice::one_sided_label`]).
    TheirsOnly {
        /// The contact's half.
        half: Half,
        /// What a front end shows with it.
        label: String,
    },
    /// The user asked for their own: their half, which a contact
    /// compares as one side of [`Code::Both`] or as [`Code::TheirsOnly`].
    Own(Half),
}

impl Store {
    /// The comparison code of `user` (docs/design/identity-trust.md §3.2,
    /// §5.2): over the user's own SCID (`Agent::did_webvh_scid`) and the
    /// contact's, which is the SCID they presented against their pin if
    /// there is one (`Agent::presented_scid`, kept also for a contact
    /// who shares no room, from a refused invite), else their pin. One
    /// half when only the contact has did:webvh; the user's own half for
    /// the user.
    ///
    /// # Errors
    ///
    /// [`ActionError::NoUserIdentity`] when the contact (or, for the
    /// user, the user) has no did:webvh identity: there is nothing
    /// per-user to compare, only devices. [`ActionError::Agent`] for an
    /// SCID or URI the fingerprint module refuses.
    pub async fn comparison_code(&self, user: &str) -> Result<Comparison, ActionError> {
        let contact = normalized_uri(user).into_owned();
        let me = normalized_uri(&self.user).into_owned();
        let (own, presented, pinned) = {
            let agent = self.agent.lock().await;
            (
                agent.did_webvh_scid().map(str::to_owned),
                agent.presented_scid(user).map(str::to_owned),
                agent.pinned_scid(user).map(str::to_owned),
            )
        };
        let half = |scid: &str, uri: &str| {
            user_half(scid, uri).map_err(|e| {
                ActionError::Agent(AgentError::Invalid(format!(
                    "no comparison code for {uri}: {e}"
                )))
            })
        };
        if contact == me {
            let scid = own.ok_or_else(|| self.no_user_identity(&contact))?;
            let code = Code::Own(half(&scid, &me)?);
            return Ok(Comparison {
                user: contact,
                scid,
                changed: false,
                code,
            });
        }
        let changed = presented.is_some();
        let scid = presented
            .or(pinned)
            .ok_or_else(|| self.no_user_identity(&contact))?;
        let theirs = half(&scid, &contact)?;
        let code = match own {
            Some(own) => Code::Both(comparison_code(&half(&own, &me)?, &theirs)),
            None => Code::TheirsOnly {
                half: theirs,
                label: one_sided_label(&self.name_of(&contact)),
            },
        };
        Ok(Comparison {
            user: contact,
            scid,
            changed,
            code,
        })
    }

    /// Accepts contact `user`'s changed did:webvh identity
    /// (`Agent::accept_identity`; docs/design/identity-trust.md §4.3;
    /// decision mimid-1wgh.210): `Some(scid)` pins them to an SCID they
    /// presented, `None` removes the pin, the downgrade, which
    /// [`IdentityAccepted::is_downgrade`] reports so a front end can warn
    /// as the notice does.
    ///
    /// Then: [`Person::verified_scid`] is cleared, since what the user
    /// compared is no longer the pin; one account-level
    /// [`NoticeKind::IdentityAccepted`] notice is stored
    /// ([`crate::notice`] "Where a notice goes"), its text warning of a
    /// downgrade; and a sync is wanted, at which their
    /// devices are bound again (`Agent::binding_generation`).
    ///
    /// # Errors
    ///
    /// [`ActionError::Agent`] for an SCID `user` has not presented, a
    /// downgrade of a contact with no pin, the user's own identity, or a
    /// state that cannot be saved.
    pub async fn accept_identity(
        &self,
        user: &str,
        scid: Option<&str>,
    ) -> Result<IdentityAccepted, ActionError> {
        let mut agent = self.agent.lock().await;
        let accepted = agent.accept_identity(user, scid).await?;
        let mut changes = Vec::new();
        self.after_accept(&accepted, &mut changes);
        drop(agent);
        self.record(changes);
        self.want_sync();
        Ok(accepted)
    }

    /// Records that the user compared the comparison code over contact
    /// `user`'s SCID `scid` ([`Comparison::scid`]) and confirmed it
    /// (docs/design/identity-trust.md §2.2, §5.2): sets
    /// [`Person::verified_scid`], which covers every device that SCID's
    /// log authorizes. If `scid` is one they presented against their pin
    /// ([`Comparison::changed`]), it is accepted first: comparing the new
    /// code and confirming it is accepting it (decision mimid-1wgh.210).
    /// One account-level [`NoticeKind::VerificationChanged`] notice is
    /// stored ([`crate::notice`] "Where a notice goes"). Messages already
    /// stored keep the trust they arrived with (decision mimid-1wgh.208).
    ///
    /// Returns whether anything changed: `false` when `scid` was already
    /// the verified one.
    ///
    /// # Errors
    ///
    /// [`ActionError::OwnIdentity`] for the user;
    /// [`ActionError::NoUserIdentity`] for a contact with no did:webvh
    /// identity (verify their devices with [`Store::verify_client`]);
    /// [`ActionError::ComparedOther`] when `scid` is no longer the SCID
    /// the code would be computed over, so the user compared something
    /// else; those of [`Store::accept_identity`].
    pub async fn verify_person(&self, user: &str, scid: &str) -> Result<bool, ActionError> {
        let contact = normalized_uri(user).into_owned();
        if contact == normalized_uri(&self.user) {
            return Err(ActionError::OwnIdentity);
        }
        let mut agent = self.agent.lock().await;
        let presented = agent.presented_scid(user).map(str::to_owned);
        let current = presented
            .clone()
            .or_else(|| agent.pinned_scid(user).map(str::to_owned))
            .ok_or_else(|| self.no_user_identity(&contact))?;
        if current != scid {
            return Err(ActionError::ComparedOther {
                compared: scid.to_owned(),
                current,
            });
        }
        let mut changes = Vec::new();
        if presented.is_some() {
            let accepted = agent.accept_identity(user, Some(scid)).await?;
            self.after_accept(&accepted, &mut changes);
        }
        let changed = self.mark_person_verified(&contact, user, scid, &mut changes);
        drop(agent);
        let moved = presented.is_some();
        self.record(changes);
        if moved {
            self.want_sync();
        }
        Ok(changed)
    }

    /// Sets [`Person::verified_scid`] of `contact` (normalized; `user` as
    /// given) to `scid`, with the notice: the records' half of
    /// [`Store::verify_person`]. Returns whether it changed.
    fn mark_person_verified(
        &self,
        contact: &str,
        user: &str,
        scid: &str,
        changes: &mut Vec<Change>,
    ) -> bool {
        let at = now_ms();
        let changed = {
            let mut state = self.state();
            let key = match person_key(&state, contact) {
                Some(key) => key,
                None => self.person_for(&mut state, user, changes),
            };
            match state.people.get_mut(&key) {
                Some(person) if person.verified_scid.as_deref() != Some(scid) => {
                    person.verified_scid = Some(scid.to_owned());
                    person.verified_at = Some(at);
                    changes.push(Change::PersonChanged(key));
                    true
                }
                _ => false,
            }
        };
        if changed {
            self.verification_notice(contact, None, None, true, at, changes);
        }
        changed
    }

    /// Clears [`Person::verified_scid`] of `user`, with an account-level
    /// [`NoticeKind::VerificationChanged`] notice. Returns whether it was
    /// set.
    pub async fn unverify_person(&self, user: &str) -> bool {
        let contact = normalized_uri(user).into_owned();
        let agent = self.agent.lock().await;
        let mut changes = Vec::new();
        let changed = self.clear_person_verified(&contact, &mut changes);
        drop(agent);
        self.record(changes);
        changed
    }

    /// Clears [`Person::verified_scid`] of `contact` (normalized), with
    /// the notice: the records' half of [`Store::unverify_person`].
    /// Returns whether it was set.
    fn clear_person_verified(&self, contact: &str, changes: &mut Vec<Change>) -> bool {
        let changed = {
            let mut state = self.state();
            let key = person_key(&state, contact);
            match key.clone().and_then(|key| state.people.get_mut(&key)) {
                Some(person) if person.verified_scid.is_some() => {
                    person.verified_scid = None;
                    person.verified_at = None;
                    changes.extend(key.map(Change::PersonChanged));
                    true
                }
                _ => false,
            }
        };
        if changed {
            let at = now_ms();
            self.verification_notice(contact, None, None, false, at, changes);
        }
        changed
    }

    /// Records that the user compared the fingerprint of device `client`
    /// (a [`crate::record::Client`] key) with its owner and confirmed it
    /// (docs/design/identity-trust.md §2.2): sets its `verifiedAt`. For a
    /// BasicCredential or `x509` contact this is the only verification
    /// there is. An account-level [`NoticeKind::VerificationChanged`]
    /// notice is stored. Returns whether anything changed.
    ///
    /// # Errors
    ///
    /// [`ActionError::NoSuchClient`] for no such device;
    /// [`ActionError::NoFingerprint`] for one whose key has no
    /// fingerprint to compare.
    pub async fn verify_client(&self, client: &str) -> Result<bool, ActionError> {
        self.set_client_verified(client, true).await
    }

    /// Clears device `client`'s `verifiedAt`, with a notice as
    /// [`Store::verify_client`]. Returns whether it was set.
    ///
    /// # Errors
    ///
    /// [`ActionError::NoSuchClient`] for no such device.
    pub async fn unverify_client(&self, client: &str) -> Result<bool, ActionError> {
        self.set_client_verified(client, false).await
    }

    /// [`Store::verify_client`] (`verified`) or [`Store::unverify_client`].
    async fn set_client_verified(&self, client: &str, verified: bool) -> Result<bool, ActionError> {
        let agent = self.agent.lock().await;
        let mut changes = Vec::new();
        let changed = self.mark_client_verified(client, verified, &mut changes)?;
        drop(agent);
        self.record(changes);
        Ok(changed)
    }

    /// Verifies or unverifies contact `user` and their devices as one
    /// write asks (`asked`), each confirmation checked against what a
    /// front end shows now ([`crate::identity_view::view`]) under the
    /// agent's lock, so that nothing can move between the check and the
    /// write: the store's half of draft-atwood-jmap-chat-00 §Verifying a
    /// Contact (bead mimid-7n7n.10.9). Either every part is done or none
    /// is.
    ///
    /// - Verifying the person needs a code that covers them, and the code
    ///   shown equal octet for octet to its display form now. When the
    ///   code is over an SCID they presented against their pin, that SCID
    ///   is accepted first, as [`Store::verify_person`] does (decision
    ///   mimid-1wgh.210), and their devices are bound again before this
    ///   returns, so a view computed after it shows their trust now.
    /// - Unverifying the person clears [`Person::verified_scid`]; it does
    ///   not undo an accept.
    /// - Verifying a device needs it to be one of the person's devices
    ///   now, with a fingerprint, and the fingerprint shown equal octet
    ///   for octet to its display form.
    ///
    /// Each change stores its notice, as the actions it shares code with
    /// do.
    ///
    /// # Errors
    ///
    /// [`ActionError::NotVerified`] with every [`Refusal`] found;
    /// [`ActionError::OwnIdentity`] for the user; those of
    /// [`Store::accept_identity`].
    pub async fn apply_verification(
        &self,
        user: &str,
        asked: &Verification,
    ) -> Result<(), ActionError> {
        let contact = normalized_uri(user).into_owned();
        if contact == normalized_uri(&self.user) {
            return Err(ActionError::OwnIdentity);
        }
        let mut agent = self.agent.lock().await;
        let mut changes = Vec::new();
        self.refresh_identities(&agent, &mut changes);
        let now = {
            let state = self.state();
            crate::identity_view::view(&state, user)
        };
        let refused = refusals(&now, asked);
        if !refused.is_empty() {
            drop(agent);
            self.record(changes);
            return Err(ActionError::NotVerified(refused));
        }
        let mut accepted = false;
        match (&asked.person, &now.code) {
            (Some(Confirm::Verify { .. }), Some(code)) => {
                if let Some(scid) = code.scid.as_deref() {
                    if code.presented {
                        let answer = agent.accept_identity(user, Some(scid)).await?;
                        self.after_accept(&answer, &mut changes);
                        accepted = true;
                    }
                    self.mark_person_verified(&contact, user, scid, &mut changes);
                }
            }
            (Some(Confirm::Unverify), _) => {
                self.clear_person_verified(&contact, &mut changes);
            }
            _ => {}
        }
        for (client, confirm) in &asked.devices {
            let verified = matches!(confirm, Confirm::Verify { .. });
            self.mark_client_verified(client, verified, &mut changes)?;
        }
        if accepted {
            // The devices' bindings moved with the pin
            // (`Agent::binding_generation`).
            self.refresh_dids(&agent, None, &mut changes);
            self.refresh_clients(&agent, &mut changes);
            self.refresh_identities(&agent, &mut changes);
        }
        drop(agent);
        self.record(changes);
        if accepted {
            self.want_sync();
        }
        Ok(())
    }

    /// The records' half of [`Store::set_client_verified`]: sets or
    /// clears device `client`'s `verifiedAt`, with the notice for a
    /// contact's device. Returns whether it changed.
    fn mark_client_verified(
        &self,
        client: &str,
        verified: bool,
        changes: &mut Vec<Change>,
    ) -> Result<bool, ActionError> {
        let at = now_ms();
        let (user, group) = {
            let mut state = self.state();
            let record = state
                .clients
                .get_mut(client)
                .ok_or_else(|| ActionError::NoSuchClient(client.to_owned()))?;
            let Some(fingerprint) = record.fingerprint.clone() else {
                if verified {
                    return Err(ActionError::NoFingerprint(client.to_owned()));
                }
                // A record with no fingerprint was never verified.
                return Ok(false);
            };
            if record.verified_at.is_some() == verified {
                return Ok(false);
            }
            record.verified_at = verified.then_some(at);
            let group = fingerprint.get(..5).unwrap_or(&fingerprint).to_owned();
            (record.user.clone(), group)
        };
        changes.push(Change::ClientChanged(client.to_owned()));
        if user != normalized_uri(&self.user) {
            self.verification_notice(&user, Some(client), Some(&group), verified, at, changes);
        }
        Ok(true)
    }

    /// What follows `Agent::accept_identity` in the records: the person's
    /// verified SCID cleared, and the [`NoticeKind::IdentityAccepted`]
    /// notices (see [`Store::accept_identity`]).
    fn after_accept(&self, accepted: &IdentityAccepted, changes: &mut Vec<Change>) {
        let contact = normalized_uri(&accepted.user).into_owned();
        let at = now_ms();
        {
            let mut state = self.state();
            if let Some(key) = person_key(&state, &contact)
                && let Some(person) = state.people.get_mut(&key)
                && person.verified_scid.is_some()
            {
                person.verified_scid = None;
                person.verified_at = None;
                changes.push(Change::PersonChanged(key));
            }
        }
        // One account-level notice (bead mimid-7n7n.28, step 1).
        let reference = identity_accepted_notice_ref(
            &contact,
            accepted.previous.as_deref(),
            accepted.accepted.as_deref(),
            at,
        );
        let kind = NoticeKind::IdentityAccepted {
            user: contact.clone(),
            previous: accepted.previous.clone(),
            scid: accepted.accepted.clone(),
        };
        let scid = accepted.accepted.as_deref();
        self.store_account_notice(None, &accepted.user, reference, kind, changes, |name| {
            identity_accepted_notice(name, scid)
        });
    }

    /// Stores the [`NoticeKind::VerificationChanged`] notice for `user`
    /// (normalized), their device `client` with fingerprint group `group`
    /// or their identity: one account-level notice, not one in every
    /// shared room, which for a decision the user just made is noise
    /// (docs/design/identity-trust.md §5.2; bead mimid-7n7n.28, step 1).
    fn verification_notice(
        &self,
        user: &str,
        client: Option<&str>,
        group: Option<&str>,
        verified: bool,
        at: u64,
        changes: &mut Vec<Change>,
    ) {
        let reference = verification_notice_ref(user, client, verified, at);
        let kind = NoticeKind::VerificationChanged {
            user: user.to_owned(),
            client: client.map(str::to_owned),
            verified,
        };
        self.store_account_notice(None, user, reference, kind, changes, |name| {
            verification_notice(name, group, verified)
        });
    }

    /// [`ActionError::NoUserIdentity`] for `user`, by the name the user
    /// gave them.
    fn no_user_identity(&self, user: &str) -> ActionError {
        ActionError::NoUserIdentity(no_user_identity(&self.name_of(user)))
    }

    /// The user's name for `user` (normalized), else the URI.
    fn name_of(&self, user: &str) -> String {
        let state = self.state();
        person_key(&state, user)
            .and_then(|key| state.people.get(&key))
            .and_then(|p| p.display_name.clone())
            .filter(|name| !name.trim().is_empty())
            .unwrap_or_else(|| user.to_owned())
    }
}

/// What one write asks of a person or a device
/// ([`Store::apply_verification`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Confirm {
    /// Verify it: the user was shown `shown`, the comparison code or the
    /// fingerprint in its display form, and confirmed it.
    Verify {
        /// What the user was shown.
        shown: String,
    },
    /// Withdraw the verification.
    Unverify,
}

/// One write's verifications of a person and their devices
/// ([`Store::apply_verification`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Verification {
    /// What is asked of the person, if anything.
    pub person: Option<Confirm>,
    /// What is asked of each device, by Client key.
    pub devices: Vec<(Key, Confirm)>,
}

/// Why [`Store::apply_verification`] refused; draft-atwood-jmap-chat-00
/// §Verifying a Contact names each.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// The person has no comparison code.
    NoCode,
    /// The code shown is not the code now.
    CodeNotShown,
    /// The code covers only the user, so it verifies nothing about the
    /// person.
    OwnerOnly,
    /// No device of the person's now has this key.
    NoSuchDevice(Key),
    /// The device has no fingerprint to compare.
    NoFingerprint(Key),
    /// The fingerprint shown is not the device's.
    FingerprintNotShown(Key),
}

/// What [`Store::apply_verification`] refuses of `asked` against `now`,
/// in the order draft-atwood-jmap-chat-00 §Verifying a Contact gives
/// them: no code, the echo, then a code covering only the owner.
fn refusals(now: &crate::identity_view::View, asked: &Verification) -> Vec<Refusal> {
    use crate::identity_view::Covers;
    let mut refused = Vec::new();
    if let Some(Confirm::Verify { shown }) = &asked.person {
        match &now.code {
            None => refused.push(Refusal::NoCode),
            Some(code) if code.display.as_bytes() != shown.as_bytes() => {
                refused.push(Refusal::CodeNotShown);
            }
            Some(code) if code.covers == Covers::Owner => refused.push(Refusal::OwnerOnly),
            Some(_) => {}
        }
    }
    let devices = now.devices.as_deref().unwrap_or_default();
    for (client, confirm) in &asked.devices {
        let Some(device) = devices.iter().find(|d| d.shown.client.key == *client) else {
            refused.push(Refusal::NoSuchDevice(client.clone()));
            continue;
        };
        if let Confirm::Verify { shown } = confirm {
            match &device.fingerprint {
                None => refused.push(Refusal::NoFingerprint(client.clone())),
                Some(fp) if fp.as_bytes() != shown.as_bytes() => {
                    refused.push(Refusal::FingerprintNotShown(client.clone()));
                }
                Some(_) => {}
            }
        }
    }
    refused
}

/// The key of the person whose user URI is `user` in RFC 3986 normal form.
fn person_key(state: &State, user: &str) -> Option<Key> {
    if let Some(key) = state.person_of_user(user) {
        return Some(key.clone());
    }
    state
        .people
        .values()
        .find(|p| normalized_uri(&p.user) == user)
        .map(|p| p.key.clone())
}

/// The person of `user` (normalized), if there is one.
fn person_of<'a>(state: &'a State, user: &str) -> Option<&'a Person> {
    person_key(state, user).and_then(|key| state.people.get(&key))
}

/// The sending device of a received message from `sender`, whose leaf's
/// key is `key`, and its [`SenderTrust`] now from `binding` and the
/// user's verifications in `state` (docs/design/identity-trust.md §2.3,
/// §5.3): what [`crate::record::Message::sender_client`] and
/// [`crate::record::Message::sender_trust`] are stored as. Both `None`
/// for an empty key, and the trust `None` for no binding: a message
/// journaled before either was kept.
pub(crate) fn snapshot(
    state: &State,
    sender: &str,
    key: &[u8],
    binding: Option<&SenderBinding>,
) -> (Option<Key>, Option<SenderTrust>) {
    if key.is_empty() {
        return (None, None);
    }
    let client = client_id(key).to_string();
    let Some(binding) = binding else {
        return (Some(client), None);
    };
    let user = normalized_uri(sender);
    let device_verified = state
        .clients
        .get(&client)
        .is_some_and(|c| c.user == user && c.verified_at.is_some());
    let verified_scid = person_of(state, &user).and_then(|p| p.verified_scid.as_deref());
    let any_device = state
        .clients
        .values()
        .any(|c| c.user == user && c.verified_at.is_some());
    let trust = SenderTrust::of(binding, device_verified, verified_scid, any_device);
    (Some(client), Some(trust))
}

/// The sending device and trust a message keeps when an edit or a
/// retraction whose own [`snapshot`] is `edit` changes it, the message
/// having `message` (bead mimid-hehk.126): the edit's, unless its trust
/// is `None` or the message's is marked worse. Worse is
/// [`SenderTrust::is_marked`] against not, and among the marked the
/// order of the variants (`changed`, `certificateUnverified`,
/// `unverified`); an unmarked trust is replaced by the edit's, since the
/// text shown is the edit's.
pub(crate) fn changed_by(
    message: (Option<Key>, Option<SenderTrust>),
    edit: (Option<Key>, Option<SenderTrust>),
) -> (Option<Key>, Option<SenderTrust>) {
    // ponytail: one pair per message, not one per revision, so a message
    // marked once stays marked after a later edit from a verified device,
    // and its edit history does not say which device wrote each version.
    // Per-revision trust in `record::Revision` is the upgrade.
    let rank = |trust: Option<SenderTrust>| match trust {
        Some(SenderTrust::Changed) => 0,
        Some(SenderTrust::CertificateUnverified) => 1,
        Some(SenderTrust::Unverified) => 2,
        _ => 3,
    };
    if edit.1.is_some() && rank(edit.1) <= rank(message.1) {
        edit
    } else {
        message
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [`changed_by`] row by row: the edit's pair unless its trust is
    /// unknown or the message's is marked worse (bead mimid-hehk.126).
    #[test]
    fn an_edit_takes_the_message_to_the_worse_mark() {
        use SenderTrust::{CertificateUnverified, Changed, Pinned, Provider, Unverified, Verified};
        let pair = |c: &str, t| (Some(c.to_owned()), t);
        for (message, edit, kept) in [
            (Some(Verified), Some(Unverified), "edit"),
            (Some(Verified), Some(Provider), "edit"),
            (Some(Pinned), Some(Verified), "edit"),
            (None, Some(Pinned), "edit"),
            (Some(Unverified), Some(Unverified), "edit"),
            (Some(Unverified), Some(Changed), "edit"),
            (Some(Unverified), Some(CertificateUnverified), "edit"),
            (Some(Unverified), Some(Verified), "message"),
            (Some(Changed), Some(Unverified), "message"),
            (Some(CertificateUnverified), Some(Unverified), "message"),
            (Some(Verified), None, "message"),
            (Some(Changed), None, "message"),
        ] {
            let want = if kept == "edit" {
                pair("e", edit)
            } else {
                pair("m", message)
            };
            assert_eq!(
                changed_by(pair("m", message), pair("e", edit)),
                want,
                "{message:?} edited by {edit:?}"
            );
        }
    }
    use crate::identity_view::{Scids, view};

    const ME: &str = "mimi://a.example/u/me";
    const BOB: &str = "mimi://a.example/u/bob";
    /// 46 base58btc characters, as `user_half` takes an SCID.
    const SCID: &str = "QmTestScidQmTestScidQmTestScidQmTestScidQmTest";

    /// A Client of bob's, without a fingerprint when `fingerprint` is
    /// `None`, gone from every room when `left`.
    fn client(key: &str, fingerprint: Option<&str>, left: bool) -> crate::record::Client {
        serde_json::from_value(serde_json::json!({
            "key": key,
            "user": BOB,
            "signatureKey": "00",
            "fingerprint": fingerprint,
            "binding": SenderBinding::Basic,
            "firstSeen": 1_700_000_000_000_u64,
            "lastSeen": 1_700_000_000_000_u64,
            "leftAt": left.then_some(1_700_000_100_000_u64),
        }))
        .unwrap()
    }

    fn state(scids: Option<Scids>) -> State {
        let mut state = State::new(ME);
        let person: Person = serde_json::from_value(serde_json::json!({
            "key": "p1", "user": BOB, "firstSeen": 0,
        }))
        .unwrap();
        state.people.insert("p1".into(), person);
        state.reindex();
        let fingerprint = "123456789012345678901234567890";
        for c in [
            client("printed", Some(fingerprint), false),
            client("bare", None, false),
            client("gone", Some(fingerprint), true),
        ] {
            state.clients.insert(c.key.clone(), c);
        }
        if let Some(scids) = scids {
            state.identities.people.insert(BOB.to_owned(), scids);
        }
        state
    }

    fn verify(shown: &str) -> Confirm {
        Confirm::Verify {
            shown: shown.to_owned(),
        }
    }

    /// Each reason of draft-atwood-jmap-chat-00 §Verifying a Contact, from
    /// the records alone: no code; a device with no fingerprint; one that
    /// left every room, which is no longer one of the person's devices;
    /// a fingerprint shown without its spaces, which is not its display
    /// form octet for octet.
    #[test]
    fn each_refusal_is_found_from_the_records() {
        let now = view(&state(None), BOB);
        assert!(now.code.is_none());
        let asked = Verification {
            person: Some(verify("12345")),
            devices: vec![
                ("bare".into(), verify("")),
                ("gone".into(), verify("12345 67890 12345 67890 12345 67890")),
                ("printed".into(), verify("123456789012345678901234567890")),
                ("absent".into(), Confirm::Unverify),
            ],
        };
        assert_eq!(
            refusals(&now, &asked),
            [
                Refusal::NoCode,
                Refusal::NoFingerprint("bare".into()),
                Refusal::NoSuchDevice("gone".into()),
                Refusal::FingerprintNotShown("printed".into()),
                Refusal::NoSuchDevice("absent".into()),
            ]
        );
        // The display form passes, and so does withdrawing a device's.
        let asked = Verification {
            person: None,
            devices: vec![
                (
                    "printed".into(),
                    verify("12345 67890 12345 67890 12345 67890"),
                ),
                ("bare".into(), Confirm::Unverify),
            ],
        };
        assert_eq!(refusals(&now, &asked), []);
    }

    /// A code over bob's SCID: other digits are refused, the code itself
    /// is not; and a code covering only the user is refused as such.
    #[test]
    fn the_echo_must_be_the_code_now_and_cover_the_person() {
        let scids = Scids {
            pinned: Some(SCID.to_owned()),
            presented: None,
        };
        let now = view(&state(Some(scids)), BOB);
        let code = now.code.clone().expect("a code over bob's SCID");
        let ask = |shown: &str| Verification {
            person: Some(verify(shown)),
            devices: Vec::new(),
        };
        assert_eq!(refusals(&now, &ask(&code.display)), []);
        assert_eq!(
            refusals(&now, &ask(&code.display.replace(' ', ""))),
            [Refusal::CodeNotShown]
        );
        // The user has an SCID, bob none: the user's half, covering only
        // the user.
        let mut mine = state(None);
        mine.identities.own_scid = Some(SCID.to_owned());
        let now = view(&mine, BOB);
        let code = now.code.clone().expect("the user's half");
        assert_eq!(code.covers, crate::identity_view::Covers::Owner);
        assert_eq!(refusals(&now, &ask(&code.display)), [Refusal::OwnerOnly]);
    }
}
