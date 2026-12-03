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
//!   [`mimid_agent_core::fingerprint::ITERATIONS`] SHA-512 rounds, and
//!   nothing is cached (bead mimid-7n7n.25).
//!
//! [`Message::sender_trust`]: crate::record::Message::sender_trust

use mimid_agent_core::fingerprint::{ComparisonCode, Half, client_id, comparison_code, user_half};
use mimid_agent_core::uri::normalized_uri;
use mimid_agent_core::{Agent, AgentError, IdentityAccepted, SenderBinding};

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
    /// compared is no longer the pin; an [`NoticeKind::IdentityAccepted`]
    /// notice goes into each room holding an identity-changed notice for
    /// the old pin, and into the one-to-one room with them, its text
    /// warning of a downgrade; and a sync is wanted, at which their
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
        let accepted = agent.accept_identity(user, scid)?;
        let mut changes = Vec::new();
        self.after_accept(&agent, &accepted, &mut changes);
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
    /// A [`NoticeKind::VerificationChanged`] notice goes into the
    /// one-to-one room with them, if there is one. Messages already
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
            let accepted = agent.accept_identity(user, Some(scid))?;
            self.after_accept(&agent, &accepted, &mut changes);
        }
        let at = now_ms();
        let changed = {
            let mut state = self.state();
            let key = match person_key(&state, &contact) {
                Some(key) => key,
                None => self.person_for(&mut state, user, &mut changes),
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
            self.verification_notice(&agent, &contact, None, None, true, at, &mut changes);
        }
        drop(agent);
        let moved = presented.is_some();
        self.record(changes);
        if moved {
            self.want_sync();
        }
        Ok(changed)
    }

    /// Clears [`Person::verified_scid`] of `user`, with a
    /// [`NoticeKind::VerificationChanged`] notice in the one-to-one room
    /// with them, if there is one. Returns whether it was set.
    pub async fn unverify_person(&self, user: &str) -> bool {
        let contact = normalized_uri(user).into_owned();
        let agent = self.agent.lock().await;
        let mut changes = Vec::new();
        let changed = {
            let mut state = self.state();
            let key = person_key(&state, &contact);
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
            self.verification_notice(&agent, &contact, None, None, false, at, &mut changes);
        }
        drop(agent);
        self.record(changes);
        changed
    }

    /// Records that the user compared the fingerprint of device `client`
    /// (a [`crate::record::Client`] key) with its owner and confirmed it
    /// (docs/design/identity-trust.md §2.2): sets its `verifiedAt`. For a
    /// BasicCredential or `x509` contact this is the only verification
    /// there is. A [`NoticeKind::VerificationChanged`] notice goes into
    /// the one-to-one room with its owner, if there is one. Returns
    /// whether anything changed.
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
        let mut changes = vec![Change::ClientChanged(client.to_owned())];
        if user != normalized_uri(&self.user) {
            self.verification_notice(
                &agent,
                &user,
                Some(client),
                Some(&group),
                verified,
                at,
                &mut changes,
            );
        }
        drop(agent);
        self.record(changes);
        Ok(true)
    }

    /// What follows `Agent::accept_identity` in the records: the person's
    /// verified SCID cleared, and the [`NoticeKind::IdentityAccepted`]
    /// notices (see [`Store::accept_identity`]).
    fn after_accept(&self, agent: &Agent, accepted: &IdentityAccepted, changes: &mut Vec<Change>) {
        let contact = normalized_uri(&accepted.user).into_owned();
        let at = now_ms();
        let rooms: Vec<String> = {
            let mut state = self.state();
            if let Some(key) = person_key(&state, &contact)
                && let Some(person) = state.people.get_mut(&key)
                && person.verified_scid.is_some()
            {
                person.verified_scid = None;
                person.verified_at = None;
                changes.push(Change::PersonChanged(key));
            }
            let mut rooms: Vec<String> = state
                .messages
                .values()
                .filter(|m| {
                    matches!(&m.notice, Some(NoticeKind::IdentityChanged { user, pinned, .. })
                        if normalized_uri(user) == contact
                            && Some(pinned) == accepted.previous.as_ref())
                })
                .filter_map(|m| state.rooms.get(&m.room).map(|r| r.uri.clone()))
                .chain(direct_room_uri(&state, &self.user, &contact))
                .collect();
            rooms.sort();
            rooms.dedup();
            rooms
        };
        for room in rooms {
            let reference = identity_accepted_notice_ref(
                &room,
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
            self.store_notice(
                agent,
                &room,
                &accepted.user,
                reference,
                kind,
                changes,
                |name| identity_accepted_notice(name, scid),
            );
        }
    }

    /// Stores the [`NoticeKind::VerificationChanged`] notice for `user`
    /// (normalized), their device `client` with fingerprint group `group`
    /// or their identity, in the one-to-one room with them, if any: the
    /// Person and Client records carry the state, and a notice in every
    /// shared room for a decision the user just made is noise
    /// (docs/design/identity-trust.md §5.2).
    #[allow(clippy::too_many_arguments)]
    fn verification_notice(
        &self,
        agent: &Agent,
        user: &str,
        client: Option<&str>,
        group: Option<&str>,
        verified: bool,
        at: u64,
        changes: &mut Vec<Change>,
    ) {
        let Some(room) = direct_room_uri(&self.state(), &self.user, user) else {
            return;
        };
        let reference = verification_notice_ref(&room, user, client, verified, at);
        let kind = NoticeKind::VerificationChanged {
            user: user.to_owned(),
            client: client.map(str::to_owned),
            verified,
        };
        self.store_notice(agent, &room, user, reference, kind, changes, |name| {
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

/// The URI of the active one-to-one room of `me` with `peer`, both
/// compared in RFC 3986 normal form.
fn direct_room_uri(state: &State, me: &str, peer: &str) -> Option<String> {
    state
        .rooms
        .values()
        .filter(|r| r.status == crate::record::RoomStatus::Active)
        .find(|r| r.direct_peer(me).is_some_and(|p| normalized_uri(p) == peer))
        .map(|r| r.uri.clone())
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
