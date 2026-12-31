//! Who this device says it is, and who it believes others are: the
//! `did_webvh` credential, the `x509` credential, and the pinning
//! between a user and the SCID it presented.
//!
//! draft-atwood-mls-didwebvh-credential-01 lets a device carry a
//! did:webvh log in its credential instead of a bare name, so a peer
//! can check the name against a log it fetches rather than against the
//! word of whoever sent it. [`Agent::use_did_webvh_credential`] takes
//! this device onto one, [`Agent::refresh_did_webvh_log`] rereads it
//! from disk after the controller appends to it, and
//! [`Agent::accept_identity`] records the SCID a user presented so a
//! later leaf that presents another is a rebinding and not a new user.
//!
//! The `x509` side is [`Agent::support_x509`] and the rechecking under
//! it, which reports a certificate that expired while nobody was
//! looking.
//!
//! Split out of `agent.rs` under bead mimid-hehk.225. The methods are
//! unchanged; they are inherent methods of [`Agent`] wherever their
//! text lives, so this module adds nothing to the crate's surface and
//! rustdoc still shows them on the type.

use mimi_mls::member::Member;
use mimi_mls::tls_codec::Deserialize;
use mimi_mls::wire::MLSMessage;
use mimi_protocol::{HandshakeBundle, UpdateRequest};

use super::{
    Agent, BASIC_CREDENTIAL_TYPE, DidWebvhApplied, Event, IdentityAccepted, Offered, participants,
    read_did_webvh_files, unix_now,
};
use crate::didwebvh::{Pin, check_pin};
use crate::outbox;
use crate::state::RoomStatus;
use crate::uri::normalized_uri;
use crate::{AgentError, with_causes};

impl Agent {
    /// The SCID of this device's `did_webvh` credential, or `None` with a
    /// BasicCredential.
    pub fn did_webvh_scid(&self) -> Option<&str> {
        self.identity.did_webvh_log().map(|log| log.scid())
    }

    /// The code points under which this device reads `did_webvh` leaves:
    /// its credential's, else those of `DidWebvhConfig::code_points` when
    /// `support` is on, or `None` for a BasicCredential identity without
    /// support, which reads no leaf's SCID or DID ([`Agent::clients`]).
    /// A caller that keeps [`Agent::clients`] keys it by this as well.
    pub fn did_webvh_code_points(&self) -> Option<mimi_mls::mls_didwebvh::CodePoints> {
        self.identity.did_webvh_code_points()
    }

    /// The SCID pinned for `user` (draft-atwood-mls-didwebvh-credential-01
    /// §Reference Identifiers), if any.
    pub fn pinned_scid(&self, user: &str) -> Option<&str> {
        self.state
            .pinned_scids
            .get(normalized_uri(user).as_ref())
            .map(String::as_str)
    }

    /// The SCID `user` last presented against its pin, in a room or in a
    /// refused invite, and not accepted yet: what
    /// [`Agent::accept_identity`] can re-pin to
    /// (docs/design/identity-trust.md §4.2).
    pub fn presented_scid(&self, user: &str) -> Option<&str> {
        self.state.presented_scid(normalized_uri(user).as_ref())
    }

    /// Accepts a changed `did_webvh` identity for contact `user`
    /// (docs/design/identity-trust.md §4.3; decision mimid-1wgh.210).
    /// INVENTED, NOT FROM SPEC: draft-atwood-mls-didwebvh-credential-01
    /// §Reference Identifiers says to alert the user to a change, not how
    /// the user answers.
    ///
    /// - `Some(scid)` pins `user` to `scid`, which must be the SCID
    ///   [`Agent::presented_scid`] names for `user` or one a leaf of
    ///   `user`'s presents in a room this agent is in, so no one can pin
    ///   an SCID nobody presented.
    /// - `None` is the downgrade: the pin is removed, so a BasicCredential
    ///   device of `user`'s can be added and its leaves are no longer
    ///   reported as a change. That is the provider impersonation the pin
    ///   guards against (decision mimid-1wgh.4.81.21); the caller warns
    ///   the user, and [`IdentityAccepted::is_downgrade`] says when to.
    ///
    /// The SCID kept as presented is forgotten, and the state is saved.
    /// It records that the user said yes, not that anyone compared
    /// anything.
    ///
    /// # Errors
    ///
    /// [`AgentError::Invalid`] for an SCID `user` has not presented, for
    /// a downgrade of a user with no pin, or for the agent's own user;
    /// a database error if the state cannot be saved.
    pub async fn accept_identity(
        &mut self,
        user: &str,
        presented: Option<&str>,
    ) -> Result<IdentityAccepted, AgentError> {
        let _turn = self.turn().await;
        let contact = normalized_uri(user).into_owned();
        if contact == normalized_uri(&self.me) {
            return Err(AgentError::Invalid(
                "the agent's own identity is not a contact's to accept".to_owned(),
            ));
        }
        let previous = self.state.pinned_scids.get(&contact).cloned();
        match presented {
            Some(scid) => {
                if self.state.presented_scid(&contact) != Some(scid)
                    && !self.a_leaf_presents(&contact, scid)
                {
                    return Err(AgentError::Invalid(format!(
                        "{user} has not presented SCID {scid}"
                    )));
                }
                self.state
                    .pinned_scids
                    .insert(contact.clone(), scid.to_owned());
            }
            None => {
                if previous.is_none() {
                    return Err(AgentError::Invalid(format!(
                        "{user} is not pinned to an SCID"
                    )));
                }
                self.state.pinned_scids.remove(&contact);
            }
        }
        self.state.forget_presented_scid(&contact);
        self.binding_generation += 1;
        self.save()?;
        tracing::info!(
            name: "did_webvh_identity_accepted",
            downgrade = presented.is_none(),
            "a contact's changed identity was accepted"
        );
        Ok(IdentityAccepted {
            user: user.to_owned(),
            previous,
            accepted: presented.map(str::to_owned),
        })
    }

    /// Whether a leaf of `user` (a normalized user URI) presents `scid`
    /// in a room this agent is in now.
    fn a_leaf_presents(&mut self, user: &str, scid: &str) -> bool {
        let rooms: Vec<String> = self.members.keys().cloned().collect();
        rooms.iter().any(|room| {
            self.room_leaves(room).is_some_and(|leaves| {
                leaves.leaves.iter().any(|leaf| {
                    leaf.scid.as_deref() == Some(scid)
                        && normalized_uri(&String::from_utf8_lossy(&leaf.identity)) == user
                })
            })
        })
    }

    /// Takes `credential`, a `did_webvh` credential from the user's
    /// controller (draft-atwood-mls-didwebvh-credential-01), and offers it
    /// to every active room. This is the one check-and-apply path for a
    /// new log, whether it comes from [`Agent::open`]'s log file, the
    /// daemon's endpoint or its watch of that file (bead
    /// mimid-1wgh.4.81.28).
    ///
    /// A log equal to the credential the agent holds changes nothing
    /// ([`DidWebvhApplied::unchanged`]). Otherwise the log must verify,
    /// authorize this device's signature key, and name this user's URI in
    /// `alsoKnownAs` (decision mimid-1wgh.4.81.21). The first credential
    /// may be taken only by a fresh identity, before any KeyPackage or
    /// room (see [`crate::didwebvh`]). A later one must extend the current
    /// log (§Successor Credentials). Each active room then gets a Commit
    /// whose UpdatePath carries it, with the record change and the Removes
    /// of devices the new log no longer lists (§Revoking a Device). Where
    /// that Commit cannot be built, the credential is sent instead as an
    /// Update proposal (`Member::propose_credential_update`) for another
    /// member to commit (§Rules). The record is an `app_data_dictionary`
    /// component (decision mimid-1wgh.4.81.33), so another party's pending
    /// GroupContextExtensions proposal does not stop the Commit (the
    /// draft's Open Issue 5). A room where
    /// neither works is in [`DidWebvhApplied::failed`] and reported as an
    /// [`Event::Problem`] at the next [`Agent::poll`]. A device the new log
    /// revokes cannot take it at all.
    ///
    /// # Errors
    ///
    /// [`AgentError::Invalid`] if the log names another user or the
    /// identity is not fresh, and [`AgentError::Mls`] if the credential
    /// does not verify, authorize this device, or extend the current one.
    /// Nothing is changed in those cases. [`AgentError::Database`] if the
    /// state cannot be saved: a failure of the first save puts the
    /// identity and the state back as they were, so a later call with the
    /// same log is not [`DidWebvhApplied::unchanged`] and offers it. A
    /// failure of the save after the rooms were offered leaves the saved
    /// credential and the Commits or proposals already sent in place;
    /// this call's events stay in memory for the next save, and a restart
    /// before it loses them (bead mimid-hehk.190).
    pub async fn use_did_webvh_credential(
        &mut self,
        credential: mimi_mls::mls_didwebvh::DidWebvhCredential,
    ) -> Result<DidWebvhApplied, AgentError> {
        let log = mimi_mls::mls_didwebvh::verify_credential(&credential)
            .map_err(|e| AgentError::mls("verifying the did_webvh log", e))?;
        if self.identity.did_webvh_credential() == Some(&credential) {
            return Ok(DidWebvhApplied {
                version: log.head_version_number(),
                unchanged: true,
                ..DidWebvhApplied::default()
            });
        }
        let named = mimi_mls::didwebvh::mimi_user_uri(&log).map(normalized_uri);
        if named != Some(normalized_uri(&self.me)) {
            return Err(AgentError::Invalid(format!(
                "the did_webvh log does not name {} in alsoKnownAs",
                self.me
            )));
        }
        let first = self.identity.did_webvh_credential().is_none();
        if first && (self.state.signature_key_bound || !self.state.rooms.is_empty()) {
            return Err(AgentError::Invalid(
                "a BasicCredential identity that published a KeyPackage or joined a room cannot \
                 switch to did_webvh"
                    .to_owned(),
            ));
        }
        let encoded = credential
            .encode()
            .map_err(|e| AgentError::encoding("the did_webvh credential", e))?;
        // The save below may fail. The identity and the state then go
        // back to what they were, so a retry with the same log is not
        // `unchanged` and offers it (bead mimid-hehk.190).
        let previous_credential = self.identity.credential_snapshot();
        let previous_state = self.state.did_webvh_credential.clone();
        self.identity
            .set_did_webvh_credential(self.did_webvh.code_points, credential)
            .map_err(|e| AgentError::mls("taking the did_webvh credential", e))?;
        self.state.did_webvh_credential = Some(hex::encode(encoded));
        if let Err(error) = self.save_now().await {
            self.identity.restore_credential(previous_credential);
            self.state.did_webvh_credential = previous_state;
            return Err(error);
        }
        tracing::info!(
            name: "did_webvh_credential_taken",
            version = log.head_version_number(),
            "did_webvh credential taken"
        );
        let rooms: Vec<String> = self
            .state
            .rooms
            .iter()
            .filter(|(_, room)| room.status == RoomStatus::Active)
            .map(|(uri, _)| uri.clone())
            .collect();
        let mut applied = DidWebvhApplied {
            version: log.head_version_number(),
            ..DidWebvhApplied::default()
        };
        let mut events = Vec::new();
        for room in rooms {
            match self.offer_credential(&room).await {
                Ok(Offered::Committed) => {
                    events.push(Event::MembersChanged {
                        committer: Some(self.me.clone()),
                        epoch: self.members.get(&room).map_or(0, Member::epoch),
                        participants: self
                            .members
                            .get(&room)
                            .map(participants)
                            .transpose()
                            .ok()
                            .flatten()
                            .unwrap_or_default(),
                        room: room.clone(),
                    });
                    applied.committed.push(room);
                }
                Ok(Offered::Proposed) => applied.proposed.push(room),
                Err(e) => {
                    let description =
                        format!("offering the new did_webvh credential: {}", with_causes(&e));
                    events.push(Event::Problem {
                        room: Some(room.clone()),
                        description: description.clone(),
                    });
                    applied.failed.push((room, description));
                }
            }
        }
        tracing::info!(
            name: "did_webvh_credential_offered",
            committed = applied.committed.len(),
            proposed = applied.proposed.len(),
            failed = applied.failed.len(),
            "did_webvh credential offered to the rooms"
        );
        self.deliver(events);
        self.save_now().await?;
        Ok(applied)
    }

    /// Offers the identity's new credential to `room`: a Commit, or, when
    /// that Commit cannot be built, an Update proposal (bead
    /// mimid-1wgh.4.81.28 (c)). A Commit the hub refuses is not retried as
    /// a proposal: the refusal is the answer.
    async fn offer_credential(&mut self, room: &str) -> Result<Offered, AgentError> {
        const WHAT: &str = "credential update";
        let turn = self.turn().await;
        #[cfg(test)]
        let built = if self.fail_credential_commits {
            Err(AgentError::mls(
                format!("building the {WHAT} Commit"),
                mimi_mls::member::MemberError::Commit("injected by the test".into()),
            ))
        } else {
            self.build_commit(room, &[], &[], &[], WHAT, None)
        };
        #[cfg(not(test))]
        let built = self.build_commit(room, &[], &[], &[], WHAT, None);
        drop(turn);
        match built {
            Ok(entry) => {
                self.send_update(&entry, WHAT, false).await?;
                Ok(Offered::Committed)
            }
            Err(error) => {
                tracing::info!(
                    name: "did_webvh_update_proposed",
                    error = &error as &dyn std::error::Error,
                    "the credential-update Commit cannot be built; proposing an Update instead"
                );
                // One transaction: the proposal OpenMLS stores and its
                // outbox entry (module outbox).
                let entry = self
                    .transaction(|agent| {
                        let member = agent
                            .members
                            .get_mut(room)
                            .ok_or_else(|| AgentError::NoSuchRoom(room.to_owned()))?;
                        let proposal =
                            member
                                .propose_credential_update(&agent.identity)
                                .map_err(|e| {
                                    AgentError::mls("building the credential Update proposal", e)
                                })?;
                        let request = UpdateRequest {
                            bundle: HandshakeBundle::Proposal {
                                proposal_or_commit: MLSMessage::tls_deserialize_exact(
                                    &proposal[..],
                                )
                                .map_err(|e| AgentError::encoding("own Update proposal", e))?,
                                more_proposals: vec![],
                            },
                        };
                        agent.queue_update(room, outbox::Kind::Proposals, &request, None)
                    })
                    .await?;
                self.send_update(&entry, "credential Update proposal", false)
                    .await?;
                Ok(Offered::Proposed)
            }
        }
    }

    /// Has this agent support the `x509` credential of RFC 9420 §5.3,
    /// validating other members' chains against `trust` (module
    /// [`crate::x509`]): every leaf it builds from now on lists `x509`, an
    /// invited user's `x509` KeyPackage must validate, and other members'
    /// certificates that do not are reported as
    /// [`Event::CertificateUnverified`]. Call it right after
    /// [`Agent::open`], before KeyPackages are published, as the daemon
    /// does with its `[x509]` anchors. Not stored.
    pub fn support_x509(&mut self, trust: mimi_mls::x509::TrustStore) {
        self.identity.support_x509(trust);
    }

    /// The [`Event::CertificateUnverified`] of every active room, when
    /// [`crate::x509::RECHECK_SECONDS`] have passed since the last such
    /// check, so that a certificate that expires in a quiet room is
    /// reported.
    pub(super) fn recheck_certificates(&mut self) -> Vec<Event> {
        if self.identity.x509_trust().is_none() {
            return Vec::new();
        }
        let now = unix_now();
        if now.saturating_sub(self.x509_checked_at) < crate::x509::RECHECK_SECONDS {
            return Vec::new();
        }
        self.x509_checked_at = now;
        let mut events = Vec::new();
        for (room, member) in &self.members {
            let checks = crate::x509::check_leaves(member, &self.identity, now);
            events.extend(crate::x509::certificate_events(room, &checks));
            if self.leaf_cache.set_x509(room, member, checks) {
                self.binding_generation += 1;
            }
        }
        events
    }

    /// Checks every leaf of `room` against the contact pins, pinning new
    /// SCIDs, and returns an [`Event::IdentityChanged`] per mismatch; and
    /// an [`Event::CertificateUnverified`] per `x509` leaf whose chain
    /// does not validate (module [`crate::x509`]).
    pub(super) fn check_contacts(&mut self, room: &str) -> Vec<Event> {
        // The leaves at the room's epoch now: after a Commit or a join, a
        // new entry, whose `x509` checks are made now.
        let Some(leaves) = self.room_leaves(room) else {
            return Vec::new();
        };
        let me = normalized_uri(&self.me);
        let mut events = crate::x509::certificate_events(room, &leaves.x509);
        // The users pinned here for the first time, with their SCIDs.
        let mut new_pins: Vec<(String, String)> = Vec::new();
        for leaf in leaves.leaves.iter() {
            let user_uri = String::from_utf8_lossy(&leaf.identity);
            let user = normalized_uri(&user_uri);
            if user_uri.is_empty() || user == me {
                continue;
            }
            let had_pin = self.state.pinned_scids.contains_key(user.as_ref());
            let pin = check_pin(&mut self.state.pinned_scids, &user, leaf.scid.as_deref());
            if !had_pin && let Some(scid) = self.state.pinned_scids.get(user.as_ref()) {
                new_pins.push((user.clone().into_owned(), scid.clone()));
            }
            if let Pin::Changed { pinned, presented } = pin {
                // What Agent::accept_identity may re-pin to
                // (docs/design/identity-trust.md §4.2).
                if let Some(scid) = &presented {
                    self.state.record_presented_scid(&user, scid);
                }
                tracing::warn!(
                    name: "did_webvh_scid_changed",
                    room_id = %room,
                    user = %user,
                    leaf = leaf.leaf,
                    "a contact's leaf presents another SCID than the pinned one"
                );
                events.push(Event::IdentityChanged {
                    room: room.to_owned(),
                    user: user_uri.into_owned(),
                    pinned,
                    presented,
                });
            }
        }
        // A new pin breaks the binding of a leaf of that user with
        // another SCID, or none, in another room whose epoch did not move.
        if new_pins
            .iter()
            .any(|(user, scid)| self.pin_rebinds_elsewhere(room, user, scid))
        {
            self.binding_generation += 1;
        }
        events
    }

    /// Whether pinning `user` (normalized) to `scid` changes the binding
    /// of a leaf of theirs in a room other than `room`: one presents
    /// another SCID or none, or a room's leaves at its current epoch are
    /// not in the cache to tell.
    fn pin_rebinds_elsewhere(&self, room: &str, user: &str, scid: &str) -> bool {
        self.members
            .iter()
            .filter(|(other, _)| other.as_str() != room)
            .any(|(other, member)| match self.leaf_cache.get(other, member) {
                Some(entry) => entry.leaves.iter().any(|leaf| {
                    leaf.scid.as_deref() != Some(scid)
                        && normalized_uri(&String::from_utf8_lossy(&leaf.identity)) == user
                }),
                None => true,
            })
    }

    /// The credential type (RFC 9420 §17.5) of this identity's leaves:
    /// its `did_webvh` credential's, or basic.
    pub fn credential_type(&self) -> u16 {
        match (
            self.identity.did_webvh_credential(),
            self.identity.did_webvh_code_points(),
        ) {
            (Some(_), Some(code_points)) => code_points.credential_type(),
            _ => BASIC_CREDENTIAL_TYPE,
        }
    }

    /// [`AgentError::CredentialTypeNotAccepted`] if the provider listed
    /// the credential types it accepts and this identity's is not one.
    pub(super) fn check_credential_type(&self) -> Result<(), AgentError> {
        let credential_type = self.credential_type();
        match self.provider.credential_types() {
            Some(accepted) if !accepted.contains(&credential_type) => {
                Err(AgentError::CredentialTypeNotAccepted {
                    credential_type,
                    accepted: accepted.to_vec(),
                })
            }
            _ => Ok(()),
        }
    }

    /// Reads the `did_webvh` log and witness files of
    /// [`crate::DidWebvhConfig::log_file`] now and takes them as
    /// [`Agent::open`] and the daemon's watch of the files do
    /// ([`Agent::use_did_webvh_credential`]; bead mimid-1wgh.138.11).
    /// `None` when no log file is configured. A file older than the log
    /// the agent holds is refused, and the agent keeps that log, as at
    /// [`Agent::open`].
    ///
    /// # Errors
    ///
    /// [`AgentError::State`] if a file cannot be read or is not a
    /// did:webvh log, [`AgentError::Invalid`] for a log older than the
    /// one held, and the errors of [`Agent::use_did_webvh_credential`].
    /// A file error changes nothing; a save failure has the effects
    /// documented there.
    pub async fn refresh_did_webvh_log(&mut self) -> Result<Option<DidWebvhApplied>, AgentError> {
        let Some(path) = self.did_webvh.log_file.clone() else {
            return Ok(None);
        };
        let credential = read_did_webvh_files(&path, self.did_webvh.witness_file.as_deref())?;
        if let (Some(current), Ok(file)) = (
            self.identity.did_webvh_log(),
            mimi_mls::mls_didwebvh::verify_credential(&credential),
        ) && file.is_prefix_of(current)
            && file.head_version_number() < current.head_version_number()
        {
            return Err(AgentError::Invalid(format!(
                "the log file holds version {}, older than version {} the agent holds; keeping \
                 that",
                file.head_version_number(),
                current.head_version_number()
            )));
        }
        self.use_did_webvh_credential(credential).await.map(Some)
    }
}
