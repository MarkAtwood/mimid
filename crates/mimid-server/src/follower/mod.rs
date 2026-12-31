//! The follower role: rooms hosted by other providers, as seen by this
//! provider's users (plan of mimid-1wgh.7).
//!
//! The follower receives `/notify` fanout for followed rooms, serves its
//! users' KeyPackages through keyMaterial (protocol-07 §5.2), and relays its
//! users' requests to each room's hub, which is the room URI's authority
//! (decision mimid-1wgh.7.5). It validates decoding and envelope
//! consistency only; it runs no MLS Observer (decision mimid-1wgh.7.2).
//!
//! Fanout, from `/notify` ([`Follower::accept_fanout`]) or from this
//! provider's own hub ([`LocalDelivery`](crate::hub::fanout::LocalDelivery)),
//! must come from the room's hub. Its FanoutMessages are stored exactly as
//! received, in arrival order. A room never stores two FanoutMessages with
//! byte-identical inner `message`s (decision mimid-1wgh.7.30), nor two with
//! the same `senderMsgId` (draft-atwood-jmap-chat-mimi-00 as of
//! jmap-chat-spec cda0d12, §fanout-messages, since removed), and refuses a
//! `timestamp` above [`notify::MAX_FANOUT_TIMESTAMP`] (decision
//! mimid-1wgh.12.26). A Welcome makes members of the local users holding a
//! claim on one of its KeyPackageRefs (decision mimid-1wgh.7.7), from just
//! after the Commit it accompanies, so that a message of the new epoch
//! stored before the Welcome is not hidden from them (bead
//! mimid-1wgh.177.1.34). Users read
//! the log through [`Follower::rooms`] and [`Follower::events`], and learn
//! of new events through [`Follower::subscribe`] and of relayed joins and
//! leavings through [`Follower::subscribe_membership`].
//!
//! Users' requests to rooms' hubs go through the follower's [`Relay`]
//! ([`Follower::set_relay`]). A relayed update the hub accepts makes the
//! user a member of the room, and [`Follower::leave`] ends a membership
//! (decision mimid-1wgh.7.7). The hub need not echo a user's own message
//! (protocol-07 §5.5), so when it accepts a relayed SubmitMessage or update
//! the follower stores the FanoutMessage the hub would have sent: the
//! response's `accepted_timestamp`, the request's message, and the
//! response's `frank` or the request's `moreProposals` (decision
//! mimid-1wgh.7.30). The log is per room, so this reaches every local
//! member. An echo, from the mimid hub (which echoes) or after a failover,
//! is absorbed by the inner-message rule.
//!
//! A gap in a room's fanout is filled, and each room is probed for a
//! missed tail, by asking its hub for catch-up (`notify.rs`;
//! docs/design/mimi-catchup.md): in process through the [`Relay`] for a
//! room this provider's own hub hosts, over HTTP through the peer client
//! for any other (decision mimid-1wgh.373).
//!
//! A relayed SubmitMessage or update the hub accepted is recorded with the
//! hub's response ([`Store::record_accepted`]), and the same bytes from the
//! same user for the same room are answered from that record without
//! reaching the hub again (docs/design/binary-live-stream.md §5.7, §8.5,
//! §8.6; findings log F11), so a client that lost the answer can
//! send again safely.
//!
//! # Limitations
//!
//! - Received consent entries are stored, not enforced
//!   ([`Follower::request_consent`], [`Follower::update_consent`]); their
//!   limitations are listed in `consent.rs`.
//! - [`Follower::key_material`] serves only if
//!   [`Follower::with_key_packages`] gave the follower its
//!   [`KeyPackages`]; its limitations are listed in `key_packages.rs`.
//! - The follower itself does not authenticate the `From` header: the
//!   provider-authentication layer in front of it does
//!   ([`crate::provider_auth`]; mimid-75nk). Behind no layer, or for a
//!   peer in observe mode, any party that can reach the endpoint can store
//!   fanout as a configured peer for that peer's rooms. Nothing in a FanoutMessage is
//!   verified: with no Observer, the follower cannot check MLS signatures
//!   (decision mimid-1wgh.7.2).
//! - A user removed from a group stays a member of the room here, and
//!   keeps receiving its ciphertext, until [`Follower::leave`] records the
//!   leaving (decision mimid-1wgh.7.2). Leaving is recorded locally only;
//!   nothing is sent to the hub.
//! - A user who creates a room becomes a member of it only when the caller
//!   records it with [`Store::add_follower_member`] (plan of
//!   mimid-1wgh.7).
//! - Events are delivered in arrival order, not reordered by hub timestamp
//!   (decision mimid-1wgh.7.17).
//! - The follower log keeps each event for the message retention, counted
//!   from its hub timestamp ([`crate::retention`]); with `"unlimited"` it
//!   keeps every event, and grows without bound.
//! - A Welcome stays visible only while its KeyPackage claim is kept, so
//!   claim cleanup must keep claims a stored Welcome names.
//! - Deduplication is per room, not per JMAP Chat as the draft words it
//!   (decision mimid-1wgh.12.24). Events stored before migration 0004 have
//!   no inner-message hash or `senderMsgId` and are not deduplicated
//!   against.
//! - The stored copy of a user's own Commit carries an empty
//!   `externalProposals`: a hub's response does not carry the proposals it
//!   staples to an external Commit, so the user's other clients and the
//!   room's other local members miss them unless the hub also echoes the
//!   Commit and the echo arrives first. mimid's hub staples none
//!   (`hub/update.rs`), so its echo and the stored copy are byte-identical.
//! - The stored copy is appended when the response arrives, so it can
//!   precede earlier hub events still on their way here; the log keeps
//!   arrival order (decision mimid-1wgh.7.17), and clients must cope with
//!   a Commit or message arriving before an earlier epoch's Commit.
//! - A catch-up fill that fails, or stops short, is tried again by the
//!   next probe ([`Follower::probe_all`], every 15 minutes by default),
//!   not sooner, and asks again from the first missing sequence rather
//!   than from where it stopped. The follower records one missing
//!   sequence per room, not which it holds, so a fill that a delivery
//!   overtook leaves a gap recorded after what it reached even if
//!   nothing is missing there; the next attempt finds that out (bead
//!   mimid-hehk.47).
//! - The probe sweeps each hub's rooms in turn, all hubs at once, and
//!   leaves a hub's remaining rooms for the next round once a request to
//!   it gets no answer (bead mimid-hehk.50). So a hub that is down costs
//!   one timeout per round, but its rooms after the first are probed a
//!   round later than they might have been had it come back meanwhile,
//!   and a hub that answers slowly without failing still holds up its
//!   own rooms (not another's) for its whole sweep.
//! - A range the hub no longer holds is counted, logged
//!   (`catch_up_gap_unfillable`, with its first and last sequence) and
//!   given up; the store keeps only that the room has lost some
//!   (`gap_unfillable`), not where, so the hole's position is in the
//!   log alone (bead mimid-hehk.48). A probe whose answer is
//!   out-of-window records nothing: the next delivery's jump finds that
//!   loss, so a room that goes quiet after it is not told.

pub mod consent;
pub mod identifier;
pub mod key_packages;
pub mod notify;
pub mod relay;

use std::sync::{Arc, OnceLock};

use mimi_mls::tls_codec::Deserialize;
use mimi_protocol::{
    FanoutEvent, FanoutMessage, HandshakeBundle, KeyMaterialRequest, SubmitMessageRequest,
    SubmitMessageResponse, SubmitResult, UpdateRequest, UpdateResult, UpdateRoomResponse,
};
use sha2::{Digest, Sha256};
use tokio::sync::broadcast;

use crate::config::Domain;
use crate::hub::Clock;
use crate::peer::PeerClient;
use crate::store::{AcceptedKind, FollowerEvent, Store, StoreError};
use key_packages::{KeyMaterialError, KeyPackages};
use relay::{LocalUser, Relay, RelayError};

/// The most events [`Follower::events`] returns at once. INVENTED, NOT
/// FROM SPEC.
pub const MAX_EVENTS_PER_PAGE: u32 = 1_000;

/// How many announcements [`Follower::subscribe`] buffers for a slow
/// receiver before it lags. INVENTED, NOT FROM SPEC.
pub const SUBSCRIBE_CAPACITY: usize = 1_024;

/// How often a follower probes each room's hub by default: 15 minutes
/// (decision mimid-1wgh.37.104.11).
///
/// Minutes rather than seconds because the probe is about noticing, not
/// latency: a client resyncs when a gap is recorded regardless, so no
/// user is waiting on it. Long enough that a provider with many rooms
/// is not making requests constantly, short enough that a quiet room's
/// missing tail is found while its hub still holds it -- retention's
/// floor is an hour
/// ([`MIN_MESSAGE_RETENTION_SECS`](crate::retention::MIN_MESSAGE_RETENTION_SECS)).
pub const DEFAULT_CATCH_UP_PROBE_SECS: u64 = 15 * 60;

/// The follower role of the provider for `domain`: the log of fanout for
/// the rooms its users follow, stored as the module documentation
/// describes, and the relay of their requests to each room's hub.
pub struct Follower {
    domain: Domain,
    store: Store,
    clock: Arc<dyn Clock>,
    /// The configured peers: the providers `/notify` and consent entries are
    /// accepted from.
    peers: Option<PeerClient>,
    /// Announces each new event as (room ID, seq).
    appended: broadcast::Sender<(String, u64)>,
    /// Announces each relayed join and each leaving as (room ID, user URI).
    membership: broadcast::Sender<(String, String)>,
    /// The local users' KeyPackages, if keyMaterial is served.
    key_packages: Option<Arc<KeyPackages>>,
    /// Announces each local user whose Consent records changed (bead
    /// mimid-1wgh.12.43).
    consent: broadcast::Sender<String>,
    /// Announces each room whose follower position may have moved: a
    /// gap recorded, filled, or found unfillable.
    positions: broadcast::Sender<String>,
    /// The relay to rooms' hubs, once [`Follower::set_relay`] gave it.
    /// Set after construction: the relay holds this provider's hub, whose
    /// fanout worker holds the follower.
    relay: OnceLock<Relay>,
    /// Size limits on fields received (bead mimid-1wgh.52.2).
    limits: crate::limits::FieldLimits,
    /// Where a peer's malformed input is recorded
    /// ([`Follower::with_posture`]).
    posture: Option<Arc<crate::peer_posture::PeerPosture>>,
    /// The rooms a catch-up fill is running for, so two triggers do not
    /// ask for and apply the same fanout twice (decision
    /// mimid-1wgh.37.104.9).
    ///
    /// A `std::sync::Mutex` and not tokio's: it is only ever held to
    /// insert or remove a room id, never across an await.
    filling: std::sync::Mutex<std::collections::BTreeSet<String>>,
}

impl std::fmt::Debug for Follower {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Follower")
            .field("domain", &self.domain)
            .field("peers", &self.peers)
            .finish_non_exhaustive()
    }
}

impl Follower {
    /// Starts the follower for the provider `domain` on `store`. Until
    /// [`Follower::with_peers`] names the configured peers, `/notify` is
    /// refused from every provider.
    pub fn new(domain: Domain, store: Store, clock: Arc<dyn Clock>) -> Self {
        let (appended, _) = broadcast::channel(SUBSCRIBE_CAPACITY);
        let (membership, _) = broadcast::channel(SUBSCRIBE_CAPACITY);
        let (consent, _) = broadcast::channel(SUBSCRIBE_CAPACITY);
        let (positions, _) = broadcast::channel(SUBSCRIBE_CAPACITY);
        Self {
            domain,
            store,
            clock,
            peers: None,
            appended,
            membership,
            key_packages: None,
            consent,
            positions,
            relay: OnceLock::new(),
            limits: crate::limits::FieldLimits::default(),
            posture: None,
            filling: std::sync::Mutex::default(),
        }
    }

    /// Records in `posture` the malformed input a peer sends the
    /// follower's routes (`refused_malformed`, docs/design/peer-posture.md
    /// §6; decision mimid-1wgh.371).
    #[must_use]
    pub fn with_posture(mut self, posture: Arc<crate::peer_posture::PeerPosture>) -> Self {
        self.posture = Some(posture);
        self
    }

    /// The posture [`Follower::with_posture`] set, if any.
    #[must_use]
    pub fn posture(&self) -> Option<&Arc<crate::peer_posture::PeerPosture>> {
        self.posture.as_ref()
    }

    /// Sets the size limits on fields the follower receives (bead
    /// mimid-1wgh.52.2). Without this, the defaults apply.
    #[must_use]
    pub fn with_limits(mut self, limits: crate::limits::FieldLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Gives the follower the configured peers (decision mimid-1wgh.7.4).
    #[must_use]
    pub fn with_peers(mut self, peers: PeerClient) -> Self {
        self.peers = Some(peers);
        self
    }

    /// Gives the follower the local users' KeyPackages, which it serves
    /// through keyMaterial.
    #[must_use]
    pub fn with_key_packages(mut self, key_packages: Arc<KeyPackages>) -> Self {
        self.key_packages = Some(key_packages);
        self
    }

    /// The local users' KeyPackages, if the follower was given them
    /// ([`Follower::with_key_packages`]).
    pub fn key_packages(&self) -> Option<&Arc<KeyPackages>> {
        self.key_packages.as_ref()
    }

    /// Gives the follower the relay its users' requests go through.
    ///
    /// # Errors
    ///
    /// Returns `relay` back, boxed, if the follower already has one.
    pub fn set_relay(&self, relay: Relay) -> Result<(), Box<Relay>> {
        self.relay.set(relay).map_err(Box::new)
    }

    /// The domain of the provider this follower serves.
    pub fn domain(&self) -> &Domain {
        &self.domain
    }

    fn relay(&self) -> Result<&Relay, FollowerError> {
        self.relay
            .get()
            .ok_or(FollowerError::NotConfigured("relay"))
    }

    /// Relays `user`'s TLS-encoded `UpdateRequest` to the hub of `room_id`
    /// ([`Relay::relay_update`]) and returns the hub's
    /// `UpdateRoomResponse` as received. If the hub accepted the update,
    /// its FanoutMessage is stored in the room's log, with
    /// `accepted_timestamp` as its `timestamp`, the request's
    /// `moreProposals`, and an empty `externalProposals` for a Commit
    /// (decision mimid-1wgh.7.30), and `user` becomes a member of the
    /// room, seeing every event stored after the request was sent
    /// (decision mimid-1wgh.7.7).
    ///
    /// # Errors
    ///
    /// Returns [`FollowerError::NotConfigured`] if the follower has no
    /// relay, [`FollowerError::Relay`] if relaying fails, and the errors of
    /// storing the FanoutMessage, among them [`FollowerError::Store`] and
    /// [`FollowerError::TimestampOutOfRange`]. If storing fails after the
    /// hub accepted, the caller retries; the retry is answered from the
    /// record below, and a FanoutMessage already stored is not stored
    /// again.
    ///
    /// A request the hub accepted is recorded; the same `request` from
    /// `user` for `room_id` again gets the recorded response without
    /// being relayed (findings log F11), and its FanoutMessage and the
    /// membership are stored again if an earlier attempt stopped before.
    pub async fn relay_update(
        &self,
        user: &LocalUser,
        room_id: &str,
        request: &[u8],
    ) -> Result<Vec<u8>, FollowerError> {
        let relay = self.relay()?;
        let hash: [u8; 32] = Sha256::digest(request).into();
        // Taken before sending, so that fanout racing the response, such
        // as the echo of the user's own Commit, stays visible.
        let since_seq = self.store.follower_next_seq().await?;
        let response = match self
            .store
            .accepted_response(
                user.as_str(),
                room_id,
                AcceptedKind::Update,
                &hash,
                self.clock.now_ms(),
            )
            .await?
        {
            Some(response) => {
                tracing::debug!(room_id, "an accepted update is answered again");
                response
            }
            None => relay
                .relay_update(user, room_id, request)
                .await
                .map_err(FollowerError::Relay)?,
        };
        let decoded = UpdateRoomResponse::tls_deserialize_exact(&response)
            .map_err(|error| FollowerError::Relay(RelayError::InvalidResponse(error)))?;
        if let UpdateResult::Success { accepted_timestamp } = decoded.result {
            self.store
                .record_accepted(
                    user.as_str(),
                    room_id,
                    AcceptedKind::Update,
                    &hash,
                    &response,
                    self.clock.now_ms(),
                )
                .await?;
            // The relay decoded the request already.
            let request = UpdateRequest::tls_deserialize_exact(request)
                .map_err(FollowerError::InvalidRequest)?;
            let event = match request.bundle {
                HandshakeBundle::Commit {
                    proposal_or_commit, ..
                } => FanoutEvent::Commit {
                    message: proposal_or_commit,
                    external_proposals: Vec::new(),
                },
                HandshakeBundle::Proposal {
                    proposal_or_commit,
                    more_proposals,
                } => FanoutEvent::Proposal {
                    message: proposal_or_commit,
                    more_proposals,
                },
            };
            let fanout = FanoutMessage {
                timestamp: accepted_timestamp,
                event,
            };
            self.store_accepted(room_id, &fanout).await?;
            let hub = notify::room_hub(room_id)?;
            if self
                .store
                .add_follower_member(room_id, &hub, user.as_str(), since_seq, self.clock.now_ms())
                .await?
            {
                tracing::info!(
                    name: "followed_room_joined",
                    room_id,
                    user = user.as_str(),
                    "user joined followed room"
                );
                self.announce_membership(room_id, user);
            }
        }
        Ok(response)
    }

    /// Relays `user`'s TLS-encoded `SubmitMessageRequest` to the hub of
    /// `room_id` ([`Relay::relay_submit_message`]) and returns the hub's
    /// `SubmitMessageResponse` as received. If the hub accepted the
    /// message, its FanoutMessage is stored in the room's log, with
    /// `accepted_timestamp` as its `timestamp` and the response's `frank`
    /// (decision mimid-1wgh.7.30). As for [`Follower::relay_update`], an
    /// accepted request is recorded and the same bytes again are answered
    /// from the record (findings log F11).
    ///
    /// # Errors
    ///
    /// Returns [`FollowerError::NotConfigured`] if the follower has no
    /// relay, [`FollowerError::Relay`] if relaying fails, and the errors of
    /// storing the FanoutMessage, which the caller handles by retrying as
    /// for [`Follower::relay_update`].
    pub async fn relay_submit_message(
        &self,
        user: &LocalUser,
        room_id: &str,
        request: &[u8],
    ) -> Result<Vec<u8>, FollowerError> {
        let relay = self.relay()?;
        let hash: [u8; 32] = Sha256::digest(request).into();
        let response = match self
            .store
            .accepted_response(
                user.as_str(),
                room_id,
                AcceptedKind::Send,
                &hash,
                self.clock.now_ms(),
            )
            .await?
        {
            Some(response) => {
                tracing::debug!(room_id, "an accepted message is answered again");
                response
            }
            None => relay
                .relay_submit_message(user, room_id, request)
                .await
                .map_err(FollowerError::Relay)?,
        };
        let decoded = SubmitMessageResponse::tls_deserialize_exact(&response)
            .map_err(|error| FollowerError::Relay(RelayError::InvalidResponse(error)))?;
        if let SubmitResult::Accepted {
            accepted_timestamp,
            frank,
        } = decoded.result
        {
            self.store
                .record_accepted(
                    user.as_str(),
                    room_id,
                    AcceptedKind::Send,
                    &hash,
                    &response,
                    self.clock.now_ms(),
                )
                .await?;
            // The relay decoded the request already.
            let request = SubmitMessageRequest::tls_deserialize_exact(request)
                .map_err(FollowerError::InvalidRequest)?;
            let fanout = FanoutMessage {
                timestamp: accepted_timestamp,
                event: FanoutEvent::Application {
                    message: request.app_message,
                    frank,
                },
            };
            self.store_accepted(room_id, &fanout).await?;
        }
        Ok(response)
    }

    /// Relays `user`'s TLS-encoded `GroupInfoRequest` to the hub of
    /// `room_id` ([`Relay::relay_group_info`]).
    ///
    /// # Errors
    ///
    /// As for [`Follower::relay_submit_message`].
    pub async fn relay_group_info(
        &self,
        user: &LocalUser,
        room_id: &str,
        request: &[u8],
    ) -> Result<Vec<u8>, FollowerError> {
        self.relay()?
            .relay_group_info(user, room_id, request)
            .await
            .map_err(FollowerError::Relay)
    }

    /// Relays `user`'s TLS-encoded `KeyMaterialRequest` to the hub of its
    /// `roomId` ([`Relay::relay_key_material`]).
    ///
    /// # Errors
    ///
    /// As for [`Follower::relay_submit_message`].
    pub async fn relay_key_material(
        &self,
        user: &LocalUser,
        request: &[u8],
    ) -> Result<Vec<u8>, FollowerError> {
        self.relay()?
            .relay_key_material(user, request)
            .await
            .map_err(FollowerError::Relay)
    }

    /// Relays `user`'s TLS-encoded `AbuseReport` to the hub of `room_id`
    /// ([`Relay::relay_report_abuse`]). Nothing is stored.
    ///
    /// # Errors
    ///
    /// As for [`Follower::relay_submit_message`].
    pub async fn relay_report_abuse(
        &self,
        user: &LocalUser,
        room_id: &str,
        request: &[u8],
    ) -> Result<(), FollowerError> {
        self.relay()?
            .relay_report_abuse(user, room_id, request)
            .await
            .map_err(FollowerError::Relay)
    }

    /// Ends `user`'s membership of the followed room `room_id`: events
    /// stored from now on are not shown to the user, until the user joins
    /// again (decision mimid-1wgh.7.7). Does nothing if `user` is not a
    /// member. Only the local record changes: leaving the MLS group is the
    /// client's own update.
    ///
    /// # Errors
    ///
    /// Returns [`FollowerError::Store`] if the store fails.
    pub async fn leave(&self, user: &LocalUser, room_id: &str) -> Result<(), FollowerError> {
        if self
            .store
            .leave_follower_room(room_id, user.as_str(), self.clock.now_ms())
            .await?
        {
            tracing::info!(
                name: "followed_room_left",
                room_id,
                user = user.as_str(),
                "user left followed room"
            );
            self.announce_membership(room_id, user);
        }
        Ok(())
    }

    /// The followed rooms `user` is a member of, by room ID.
    ///
    /// # Errors
    ///
    /// Returns [`FollowerError::Store`] if the store fails.
    pub async fn rooms(&self, user: &LocalUser) -> Result<Vec<String>, FollowerError> {
        Ok(self.store.follower_rooms(user.as_str()).await?)
    }

    /// Up to `limit` (at most [`MAX_EVENTS_PER_PAGE`]) events of the room
    /// `room_id` with a seq above `after_seq` that `user` may see, in
    /// arrival order (decision mimid-1wgh.7.7). A user who is not a member
    /// sees none, a member sees nothing from before joining, and a Welcome
    /// is seen only by users holding a claim on one of its KeyPackageRefs
    /// (decision mimid-1wgh.12.17).
    ///
    /// # Errors
    ///
    /// Returns [`FollowerError::Store`] if the store fails or `after_seq`
    /// exceeds `i64::MAX`.
    pub async fn events(
        &self,
        user: &LocalUser,
        room_id: &str,
        after_seq: u64,
        limit: u32,
    ) -> Result<Vec<FollowerEvent>, FollowerError> {
        Ok(self
            .store
            .follower_events(
                user.as_str(),
                room_id,
                after_seq,
                limit.min(MAX_EVENTS_PER_PAGE),
            )
            .await?)
    }

    /// Announces, as (room ID, seq), every event stored from now on, for
    /// every room and user. Receivers read the events through
    /// [`Follower::events`], which applies visibility. A receiver more than
    /// [`SUBSCRIBE_CAPACITY`] announcements behind gets
    /// [`broadcast::error::RecvError::Lagged`] and should re-read.
    pub fn subscribe(&self) -> broadcast::Receiver<(String, u64)> {
        self.appended.subscribe()
    }

    /// Announces, as (room ID, user URI), every membership from now on that
    /// [`Follower::relay_update`] adds and every one [`Follower::leave`]
    /// ends (decision mimid-1wgh.12.34). A join by Welcome stores an event,
    /// so [`Follower::subscribe`] announces it. A receiver more than
    /// [`SUBSCRIBE_CAPACITY`] announcements behind gets
    /// [`broadcast::error::RecvError::Lagged`].
    pub fn subscribe_membership(&self) -> broadcast::Receiver<(String, String)> {
        self.membership.subscribe()
    }

    /// Subscribes to the local users whose Consent records changed (bead
    /// mimid-1wgh.12.43), as user URIs.
    pub fn subscribe_consent(&self) -> broadcast::Receiver<String> {
        self.consent.subscribe()
    }

    /// Announces each room whose follower position may have moved, as
    /// room IDs: a delivery that recorded a gap, and every attempt to
    /// fill one, whether it closed the gap, failed, or found the hub no
    /// longer holds it ([`Store::follower_position`]).
    ///
    /// For a caller following the position rather than reading it over
    /// and over. An announcement means "look again", not "it moved": a
    /// fill that recovered nothing is announced too, because a caller
    /// waiting for the position to settle has to be told when it will
    /// not move further. A receiver more than [`SUBSCRIBE_CAPACITY`]
    /// announcements behind gets
    /// [`broadcast::error::RecvError::Lagged`] and should re-read.
    pub fn subscribe_positions(&self) -> broadcast::Receiver<String> {
        self.positions.subscribe()
    }

    /// The sending side of [`Follower::subscribe`], so a caller can
    /// take a receiver at the moment it needs one rather than keeping
    /// one alive and falling behind.
    ///
    /// The channel is this follower's. A caller that keeps the sender
    /// past the follower holds a channel nothing announces on any more,
    /// and keeping the sender keeps it open, so a receiver taken from it
    /// waits instead of closing: ask whatever owns the follower for the
    /// sender each time, rather than keeping one across a restart.
    #[must_use]
    pub fn appended_sender(&self) -> broadcast::Sender<(String, u64)> {
        self.appended.clone()
    }

    fn announce_position(&self, room_id: &str) {
        // An error only means nobody is subscribed.
        let _ = self.positions.send(room_id.to_owned());
    }

    fn announce_consent(&self, user_uri: &str) {
        // An error only means nobody is subscribed.
        let _ = self.consent.send(user_uri.to_owned());
    }

    fn announce_membership(&self, room_id: &str, user: &LocalUser) {
        // An error only means nobody is subscribed.
        let _ = self
            .membership
            .send((room_id.to_owned(), user.as_str().to_owned()));
    }

    /// Handles protocol-07 §5.2 `POST /keyMaterial/{targetUser}` for a user
    /// of this provider: `request` is the body and `from` the domain of the
    /// request's `From` header. Returns the TLS-encoded
    /// `KeyMaterialResponse` ([`KeyPackages::serve_key_material`]).
    ///
    /// # Errors
    ///
    /// Returns [`FollowerError::InvalidRequest`] if `request` is not exactly
    /// one [`KeyMaterialRequest`], [`FollowerError::NotConfigured`] if the
    /// follower has no [`KeyPackages`], and [`FollowerError::KeyMaterial`]
    /// if serving fails.
    pub async fn key_material(
        &self,
        target_user: &str,
        from: &Domain,
        request: &[u8],
    ) -> Result<Vec<u8>, FollowerError> {
        self.key_material_requiring(target_user, from, request, &[])
            .await
    }

    /// As [`Follower::key_material`], serving only KeyPackages whose
    /// LeafNode lists every component in `required_components`, the
    /// request's required components entry (INVENTED, NOT FROM SPEC;
    /// decision mimid-1wgh.355).
    ///
    /// # Errors
    ///
    /// As for [`Follower::key_material`].
    pub async fn key_material_requiring(
        &self,
        target_user: &str,
        from: &Domain,
        request: &[u8],
        required_components: &[u16],
    ) -> Result<Vec<u8>, FollowerError> {
        let Some(key_packages) = &self.key_packages else {
            KeyMaterialRequest::tls_deserialize_exact(request)
                .map_err(FollowerError::InvalidRequest)?;
            return Err(FollowerError::NotConfigured("keyMaterial for local users"));
        };
        key_packages
            .serve_key_material_requiring(from, target_user, request, required_components)
            .await
            .map_err(|error| match error {
                KeyMaterialError::InvalidRequest(error) => FollowerError::InvalidRequest(error),
                error => FollowerError::KeyMaterial(error),
            })
    }
}

/// An error handling a follower request.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum FollowerError {
    /// The request body does not decode.
    #[error("undecodable request")]
    InvalidRequest(#[source] mimi_mls::tls_codec::Error),
    /// The request body is larger than
    /// [`MAX_BODY_LEN`](crate::http::MAX_BODY_LEN).
    #[error("request body too large")]
    BodyTooLarge,
    /// The room ID is not a `mimi://<domain>/...` URI, so it names no hub.
    #[error("invalid room ID")]
    InvalidRoomId,
    /// The `/notify` or consent source is this provider or not a configured
    /// peer (decisions mimid-1wgh.7.4, mimid-1wgh.7.41).
    #[error("source provider is not a configured peer")]
    NotAPeer,
    /// The fanout source is not the room's hub (decisions mimid-1wgh.7.4,
    /// mimid-1wgh.7.5).
    #[error("source provider is not the room's hub")]
    NotRoomHub,
    /// A FanoutMessage `timestamp` exceeds
    /// [`notify::MAX_FANOUT_TIMESTAMP`], so it has no ULID `senderMsgId`
    /// (decision mimid-1wgh.12.26).
    #[error("fanout timestamp out of range")]
    TimestampOutOfRange,
    /// A FanoutMessage built from an accepted request does not encode.
    #[error("cannot encode fanout")]
    Encode(#[source] mimi_mls::tls_codec::Error),
    /// The database failed.
    #[error("database error")]
    Store(#[from] StoreError),
    /// A request to the room's hub failed or was refused at the
    /// transport.
    ///
    /// A catch-up REFUSAL does not come this way: §5.1's out-of-window
    /// answer is a response code inside a `200`, so that only the hub
    /// can say it (bead mimid-1wgh.37.104.14). This variant is the
    /// request not arriving or not being answered, which says nothing
    /// about whether a gap can be filled and is retried.
    #[error("the room's hub refused or failed a request")]
    Peer(#[source] Box<crate::peer::PeerError>),
    /// This follower was built without the part the endpoint needs: its
    /// relay, or a source of KeyPackages. Every endpoint is implemented;
    /// the `mimid` binary always supplies these, so only an embedder or
    /// a test meets this. The answer stays `501`, which from the peer's
    /// side is what happened: this provider does not serve the endpoint.
    #[error("{0} is not configured")]
    NotConfigured(&'static str),
    /// Serving keyMaterial failed.
    #[error("keyMaterial failed")]
    KeyMaterial(#[source] KeyMaterialError),
    /// Relaying a user's request failed.
    #[error("relay failed")]
    Relay(#[source] RelayError),
    /// A consent entry breaks protocol-07 §5.7 (decision mimid-1wgh.7.37).
    #[error("consent entry refused")]
    ConsentRefused(#[source] consent::ConsentViolation),
    /// The local user a consent entry names has neither an account nor a
    /// client here (decision mimid-1wgh.7.36; bead mimid-1wgh.177.1.28).
    #[error("unknown local user")]
    UnknownUser,
    /// The identifierQuery path names another provider (decision
    /// mimid-1wgh.7.40).
    #[error("path domain is not this provider")]
    PathNotThisProvider,
}
