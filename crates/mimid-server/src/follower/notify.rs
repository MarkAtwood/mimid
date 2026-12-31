//! Inbound protocol-07 §5.5 `/notify`: FanoutMessages from a room's hub,
//! deduplicated per room by inner message and by `senderMsgId` (decisions
//! mimid-1wgh.7.30, mimid-1wgh.12.24) and appended to the follower log in
//! arrival order (decision mimid-1wgh.7.17). The local users' own accepted
//! messages take the same path when the hub accepts them.
//!
//! Nothing is decrypted. The follower reads only what MLS carries in the
//! clear: each message's wire format, content type and group ID, and a
//! Welcome's KeyPackageRefs (decision mimid-1wgh.7.2).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use mimi_mls::tls_codec::{self, Deserialize, Serialize};
use mimi_mls::wire::{MLSMessage, Welcome};
use mimi_protocol::{
    CATCH_UP_LIMIT, CatchUpRequest, CatchUpResponse, CatchUpResponseCode, CatchUpResult,
    FanoutEvent, FanoutMessage, IdentifierUri,
};
use mimid_telemetry::refusals::Refusal;
use sha2::{Digest, Sha256};

use super::relay::Relay;
use super::{Follower, FollowerError};
use crate::config::Domain;
use crate::fanout_sequence::Sequences;
use crate::http::MAX_BODY_LEN;
use crate::hub::fanout::LocalDelivery;
use crate::hub::room_uri_domain;
use crate::peer::{PeerClient, PeerError};
use crate::store::{FanoutKind, NewFanout};

/// RFC 9420 §6: the MLSMessage header of a Welcome, `version` mls10
/// (0x0001) and `wire_format` mls_welcome (0x0003).
const WELCOME_MESSAGE_HEADER: [u8; 4] = [0x00, 0x01, 0x00, 0x03];

/// The largest FanoutMessage `timestamp` stored: 2^48 - 1 ms, the largest
/// time a ULID `senderMsgId` holds (draft-atwood-jmap-chat-mimi-00 as of
/// jmap-chat-spec cda0d12, §fanout-messages, since removed;
/// docs/design/binary-live-stream.md Appendix B; decision mimid-1wgh.12.26).
pub const MAX_FANOUT_TIMESTAMP: u64 = (1 << 48) - 1;

/// One FanoutMessage of a `/notify` body.
struct Received<'a> {
    /// The FanoutMessage exactly as received.
    bytes: &'a [u8],
    message: FanoutMessage,
    /// The Welcome a `welcome` arm carries.
    welcome: Option<Welcome>,
}

impl Received<'_> {
    fn group_id(&self) -> Option<&[u8]> {
        event_message(&self.message.event).group_id()
    }

    fn to_new(&self) -> NewFanout<'_> {
        let kind = match self.message.event {
            FanoutEvent::Application { .. } => FanoutKind::Application,
            FanoutEvent::Welcome { .. } => FanoutKind::Welcome,
            FanoutEvent::Proposal { .. } => FanoutKind::Proposal,
            FanoutEvent::Commit { .. } => FanoutKind::Commit,
        };
        let hash: [u8; 32] = Sha256::digest(self.bytes).into();
        NewFanout {
            bytes: self.bytes,
            hash,
            message_hash: Sha256::digest(event_message(&self.message.event).as_bytes()).into(),
            sender_msg_id: sender_msg_id(self.message.timestamp, &hash),
            hub_timestamp: self.message.timestamp,
            kind,
            group_id: self.group_id(),
            welcome_refs: self.welcome.as_ref().map_or_else(Vec::new, |welcome| {
                welcome
                    .new_member_refs()
                    .iter()
                    .map(|reference| reference.as_bytes())
                    .collect()
            }),
        }
    }
}

/// The `senderMsgId` of a FanoutMessage with `timestamp` and SHA-256
/// `hash`, as a 16-byte binary ULID: the low 48 bits of `timestamp`,
/// big-endian, then `hash[..10]` (draft-atwood-jmap-chat-mimi-00 as of
/// jmap-chat-spec cda0d12, §fanout-messages, since removed). `timestamp`
/// must not exceed
/// [`MAX_FANOUT_TIMESTAMP`].
fn sender_msg_id(timestamp: u64, hash: &[u8; 32]) -> [u8; 16] {
    let mut id = [0; 16];
    id[..6].copy_from_slice(&timestamp.to_be_bytes()[2..]);
    id[6..].copy_from_slice(&hash[..10]);
    id
}

fn event_message(event: &FanoutEvent) -> &MLSMessage {
    match event {
        FanoutEvent::Application { message, .. }
        | FanoutEvent::Welcome { message, .. }
        | FanoutEvent::Proposal { message, .. }
        | FanoutEvent::Commit { message, .. } => message,
    }
}

/// Splits a `/notify` body into its FanoutMessages, keeping each one's
/// exact bytes. The rules are those of [`FanoutMessage::decode_all`]: an
/// empty body is no messages (decision mimid-1wgh.5.49), and a body ending
/// partway through a message is an error.
fn split(body: &[u8]) -> Result<Vec<Received<'_>>, tls_codec::Error> {
    let mut rest = body;
    let mut received = Vec::new();
    while !rest.is_empty() {
        let start = rest;
        let message = FanoutMessage::tls_deserialize(&mut rest)?;
        // `rest` is a suffix of `start`, so this cannot underflow.
        let bytes = &start[..start.len() - rest.len()];
        let welcome = match &message.event {
            FanoutEvent::Welcome { message, .. } => Some(welcome_of(message)?),
            _ => None,
        };
        received.push(Received {
            bytes,
            message,
            welcome,
        });
    }
    Ok(received)
}

/// The Welcome inside an `mls_welcome` MLSMessage. Only its structure and
/// clear KeyPackageRefs are read.
fn welcome_of(message: &MLSMessage) -> Result<Welcome, tls_codec::Error> {
    let body = message
        .as_bytes()
        .strip_prefix(&WELCOME_MESSAGE_HEADER)
        .ok_or_else(|| tls_codec::Error::DecodingError("not an mls10 Welcome".to_owned()))?;
    Welcome::tls_deserialize_exact(body)
}

/// The domain of the hub of the room `room_id`: the authority of its room
/// URI `mimi://<domain>/r/<name>` (decision mimid-1wgh.7.5).
pub(super) fn room_hub(room_id: &str) -> Result<Domain, FollowerError> {
    // An empty roomId names no room (decision mimid-1wgh.5.50), and gives
    // no domain here.
    IdentifierUri::new(room_id).map_err(|_| FollowerError::InvalidRoomId)?;
    // protocol-07 §2.1; decision mimid-1wgh.6.76
    room_uri_domain(room_id).ok_or(FollowerError::InvalidRoomId)
}

/// How a catch-up fill or probe reaches a room's hub. Both take it from
/// [`Follower::catch_up_route`], so they cannot route differently.
enum CatchUpRoute<'a> {
    /// The room is this provider's own: its hub answers in process
    /// (decision mimid-1wgh.373).
    Own(&'a Relay),
    /// The room is another provider's, asked over HTTP.
    Peer(&'a PeerClient),
}

impl CatchUpRoute<'_> {
    /// Sends `request`, an encoded `CatchUpRequest`, to `hub`, the hub of
    /// `room_id`, and returns its encoded `CatchUpResponse`, or `None`
    /// if a remote hub publishes no `catchUp` template
    /// ([`PeerClient::catch_up`]).
    async fn ask(
        &self,
        hub: &Domain,
        room_id: &str,
        request: Vec<u8>,
    ) -> Result<Option<Vec<u8>>, FollowerError> {
        match self {
            Self::Own(relay) => relay
                .catch_up_own(room_id, &request)
                .await
                .map(Some)
                .map_err(FollowerError::Relay),
            Self::Peer(peers) => peers
                .catch_up(hub, room_id, request)
                .await
                .map_err(|error| FollowerError::Peer(Box::new(error))),
        }
    }
}

impl Follower {
    /// How to reach `hub` for catch-up: in process if it is this
    /// provider's own (decision mimid-1wgh.373), else through the peer
    /// client. `None` if there is no way: no relay for this provider's
    /// own hub, or no peer client for another's.
    fn catch_up_route(&self, hub: &Domain) -> Option<CatchUpRoute<'_>> {
        if *hub == self.domain {
            self.relay.get().map(CatchUpRoute::Own)
        } else {
            self.peers.as_ref().map(CatchUpRoute::Peer)
        }
    }

    /// Handles protocol-07 §5.5 `POST /notify/{roomId}`: `body` is the
    /// request body and `from` the domain of its `From` header.
    ///
    /// `from` must be a configured peer (decision mimid-1wgh.7.4); this
    /// provider's own hub delivers through [`LocalDelivery`] instead. Then
    /// the FanoutMessages are stored as [`Follower`] describes. A body
    /// whose messages are all duplicates is accepted (§5.5).
    ///
    /// # Errors
    ///
    /// Returns [`FollowerError::NotAPeer`] if `from` is this provider or
    /// not a configured peer, and otherwise the errors of the shared
    /// storage path: [`FollowerError::BodyTooLarge`],
    /// [`FollowerError::InvalidRoomId`], [`FollowerError::NotRoomHub`],
    /// [`FollowerError::InvalidRequest`],
    /// [`FollowerError::TimestampOutOfRange`] or [`FollowerError::Store`].
    /// Nothing is written on error.
    pub async fn accept_fanout(
        &self,
        room_id: &str,
        from: &Domain,
        body: &[u8],
    ) -> Result<Option<u64>, FollowerError> {
        self.accept_fanout_at(room_id, from, body, 0).await
    }

    /// [`Follower::accept_fanout`] for a `/notify` carrying the room's
    /// fanout sequence (docs/design/mimi-catchup.md §4), which moves
    /// this follower's recorded position and can reveal a gap.
    ///
    /// `fanout_seq` 0 means the request carried none, which is every
    /// implementation but this one today, and is treated as nothing to
    /// compare against rather than as a gap.
    ///
    /// # Errors
    ///
    /// As [`Follower::accept_fanout`].
    pub async fn accept_fanout_at(
        &self,
        room_id: &str,
        from: &Domain,
        body: &[u8],
        fanout_seq: u64,
    ) -> Result<Option<u64>, FollowerError> {
        self.accept_fanout_sequences(room_id, from, body, Sequences::one(fanout_seq))
            .await
    }

    /// [`Follower::accept_fanout_at`] for a `/notify` that may carry
    /// several consecutive fanouts, `sequences` naming the first and the
    /// last (decision mimid-1wgh.363).
    ///
    /// A range that does not name exactly one sequence per FanoutMessage
    /// of `body` says nothing true about position, and is taken as no
    /// sequence (`fanout_sequence_ignored`), as a header that does not
    /// parse is; the messages are stored all the same.
    ///
    /// # Errors
    ///
    /// As [`Follower::accept_fanout`].
    pub async fn accept_fanout_sequences(
        &self,
        room_id: &str,
        from: &Domain,
        body: &[u8],
        sequences: Sequences,
    ) -> Result<Option<u64>, FollowerError> {
        if *from == self.domain || !self.peers.as_ref().is_some_and(|peers| peers.knows(from)) {
            return Err(FollowerError::NotAPeer);
        }
        self.store_fanout(room_id, from, body, sequences).await
    }

    /// The storage path shared by `/notify` and [`LocalDelivery`].
    ///
    /// Returns the gap this delivery revealed, if it revealed one, so
    /// the caller can start a fill off the request path (decision
    /// mimid-1wgh.37.104.9).
    ///
    /// Its own span: this is where a message arrives at the receiving
    /// provider, from `/notify` or from this provider's own hub, and the
    /// last hop before the agent is woken (bead mimid-604m).
    #[tracing::instrument(
        level = "debug",
        name = "store_fanout",
        skip_all,
        fields(
            room_id = %room_id,
            peer = %from,
            fanout_seq = sequences.first,
            last_fanout_seq = sequences.last,
            messages = tracing::field::Empty
        )
    )]
    async fn store_fanout(
        &self,
        room_id: &str,
        from: &Domain,
        body: &[u8],
        sequences: Sequences,
    ) -> Result<Option<u64>, FollowerError> {
        if body.len() > MAX_BODY_LEN {
            return Err(FollowerError::BodyTooLarge);
        }
        let hub = room_hub(room_id)?;
        if hub != *from {
            return Err(FollowerError::NotRoomHub);
        }
        let received = split(body).map_err(FollowerError::InvalidRequest)?;
        tracing::Span::current().record("messages", received.len());
        if received
            .iter()
            .any(|message| message.message.timestamp > MAX_FANOUT_TIMESTAMP)
        {
            return Err(FollowerError::TimestampOutOfRange);
        }
        let sequences = if sequences.count() > 1
            && u64::try_from(received.len()).ok() != Some(sequences.count())
        {
            // Decision mimid-1wgh.363: a range must name each message.
            if let Some(suppressed) = Refusal::FanoutSequenceIgnored.count() {
                tracing::warn!(
                    name: "fanout_sequence_ignored",
                    room_id,
                    peer = %from,
                    first = sequences.first,
                    last = sequences.last,
                    messages = received.len(),
                    suppressed,
                    "the delivery's fanout sequences do not match its messages; they are \
                     ignored, as if absent"
                );
            }
            Sequences::NONE
        } else {
            sequences
        };
        let messages: Vec<NewFanout<'_>> = received.iter().map(Received::to_new).collect();
        let appended = self
            .store
            .append_fanout_sequences(room_id, &hub, self.clock.now_ms(), &messages, sequences)
            .await?;
        // Decodable but odd: accepted, since a refusal would stall the
        // hub's queue for good (decision mimid-1wgh.6.19).
        if received.iter().any(|message| {
            message
                .group_id()
                .is_some_and(|group_id| Some(group_id) != appended.group_id.as_deref())
        }) {
            // One line per window: a hub can send any number of
            // fanouts (bead mimid-hehk.199).
            if let Some(suppressed) = Refusal::FanoutGroupMismatch.count() {
                tracing::warn!(
                    name: "fanout_group_mismatch",
                    room_id,
                    peer = %from,
                    suppressed,
                    "fanout names an MLS group other than the room's"
                );
            }
        }
        // INFO, and named: a delivery stored is what an operator wants
        // from the log, and it is what a reader outside this process can
        // follow, there being no in-process signal to subscribe to
        // (bead mimid-67e0.2). One line per fanout and not per message,
        // so a busy room costs one line per inbound delivery request.
        tracing::info!(
            name: "fanout_accepted",
            room_id,
            peer = %from,
            messages = received.len(),
            new = appended.new_seqs.len(),
            "fanout accepted"
        );
        for seq in appended.new_seqs {
            // An error only means nobody is subscribed.
            let _ = self.appended.send((room_id.to_owned(), seq));
        }
        if appended.gap_from.is_some() {
            self.announce_position(room_id);
        }
        Ok(appended.gap_from)
    }

    /// Stores `fanout`, the FanoutMessage of a local user's request that
    /// the hub of `room_id` accepted, as if that hub had sent it, since the
    /// hub need not echo it (protocol-07 §5.5; decision mimid-1wgh.7.30).
    /// The usual deduplication absorbs a later echo, and an earlier one
    /// absorbs this copy.
    ///
    /// # Errors
    ///
    /// Returns [`FollowerError::Encode`] if `fanout` does not encode, and
    /// otherwise the errors of [`Follower::accept_fanout`] other than
    /// [`FollowerError::NotAPeer`] and [`FollowerError::NotRoomHub`].
    /// Fills `room_id`'s known gap from its hub, and returns how many
    /// fanouts were recovered (docs/design/mimi-catchup.md §5, §10; bead
    /// mimid-1wgh.37.104.4).
    ///
    /// The hub is asked in process when it is this provider's own, and
    /// otherwise over HTTP through the peer client (decision
    /// mimid-1wgh.373).
    ///
    /// Does nothing and recovers none when the room has no recorded gap,
    /// when the hub publishes no `catchUp` template, or when there is no
    /// way to reach the hub: no relay ([`Follower::set_relay`]) for this
    /// provider's own, no peer client for another's. A hub without the
    /// template does not support catch-up, which is the whole of the
    /// negotiation, so this is not an error and not retried.
    ///
    /// Each recovered fanout is applied through the SAME path a live
    /// `/notify` uses ([`Follower::accept_fanout_at`]'s storage half),
    /// carrying its own sequence, so a recovered fanout and a delivered
    /// one are indistinguishable afterwards and applying one moves the
    /// follower's position exactly as arrival would. The gap is cleared
    /// only once the recovered run reaches the highest the follower
    /// held; a fill that fails, gets nothing, or is given nothing new
    /// leaves it recorded for [`Follower::probe_all`] to try again.
    ///
    /// NOT CALLED FROM `/notify`. A peer's queue is head-of-line
    /// blocked (decision mimid-1wgh.6.19), so making a delivery wait on
    /// this round trip would let a slow fill stall that peer's whole
    /// queue. `/notify` records the gap and returns; this is driven
    /// separately.
    ///
    /// # Errors
    ///
    /// [`FollowerError::Store`] if the store fails,
    /// [`FollowerError::InvalidRequest`] if the hub's answer does not
    /// decode, [`FollowerError::Relay`] if this provider's own hub fails
    /// the request, and [`FollowerError::Peer`] if the request to the hub
    /// fails or is refused at the transport.
    ///
    /// A catch-up refusal is not an HTTP error but an answer: the hub
    /// sends a `200` carrying a `CatchUpResponse` whose result is the
    /// response code. In particular, §5.1's out-of-window refusal is
    /// [`CatchUpResult::OutOfWindow`] with `oldest_held`: the unfillable
    /// range before `oldest_held` is recorded as lost and never asked for
    /// again, the part of the gap from `oldest_held` on is asked for in
    /// the same fill, and the call returns `Ok` with what was recovered
    /// (bead mimid-hehk.48; decision mimid-1wgh.37.104.10).
    pub async fn fill_gap(&self, room_id: &str) -> Result<usize, FollowerError> {
        let filled = self.fill_gap_inner(room_id).await;
        // Whatever the attempt did, the position is worth looking at
        // again: it closed the gap, moved part of the way, or found the
        // hub no longer holds it, and a caller following the position
        // has to be told even when it did not move
        // ([`Follower::subscribe_positions`]).
        self.announce_position(room_id);
        filled
    }

    async fn fill_gap_inner(&self, room_id: &str) -> Result<usize, FollowerError> {
        let Some(at) = self.store.follower_position(room_id).await? else {
            return Ok(0);
        };
        let Some(gap_from) = at.gap_from else {
            return Ok(0);
        };
        let hub = room_hub(room_id)?;
        let Some(route) = self.catch_up_route(&hub) else {
            return Ok(0);
        };
        // Decision mimid-1wgh.37.104.9: two deliveries can record a gap
        // for the same room at once, and two concurrent fills would ask
        // for and apply the same fanout twice. Taken here rather than at
        // each trigger so that EVERY caller is deduplicated, the probe
        // included.
        let Some(_busy) = Filling::claim(self, room_id) else {
            return Ok(0);
        };
        let mut recovered = 0usize;
        // `from` means "after this", so asking from one below the first
        // missing sequence asks for the gap itself.
        let mut from = gap_from.saturating_sub(1);
        // What the recovered run has to reach. The follower records only
        // the FIRST missing sequence, not which ones it holds, so the
        // end of the gap is the highest it already had: above that it is
        // current by definition. A run that abuts it has closed the gap.
        //
        // This leans on the hub serving contiguously from what was
        // asked -- every sequence it holds that went to this requester,
        // in order (`Store::fanout_since`) -- which is what lets a
        // follower that tracks one number know when it is whole again.
        //
        // A delivery may move the highest on while this runs, and with a
        // gap recorded a jump in it is not recorded, so what was reached
        // is checked against the highest when the gap is cleared
        // (`Store::clear_gap`), not against this.
        let target = at.highest;
        // Set only when the run reached the target: every other way out
        // of the loop has filled nothing past it, so the gap stays.
        let mut reached = None;
        loop {
            let request = CatchUpRequest {
                from,
                limit: CATCH_UP_LIMIT,
            }
            .to_body()
            .map_err(FollowerError::Encode)?;
            let Some(body) = route.ask(&hub, room_id, request).await? else {
                return Ok(recovered);
            };
            let answer = CatchUpResponse::decode(&body).map_err(FollowerError::InvalidRequest)?;
            // §5.1, carried as a response code and not an HTTP status, so
            // that only the hub can say it (bead mimid-1wgh.37.104.14).
            // An answer, not a failure: the fanout before `oldest_held`
            // is gone for good. That range is counted and given up, and
            // the rest of the gap, which the hub still holds, is asked
            // for next (bead mimid-hehk.48).
            if let CatchUpResult::OutOfWindow { oldest_held } = answer.result {
                let wanted = from.saturating_add(1);
                // The hub holds from `oldest_held` on, so the part of the
                // gap from there is still to be had. One at or below
                // what was asked contradicts the refusal, and one at or
                // above the target leaves nothing of the gap held (0
                // is "holds none"), so both give the whole rest up.
                let resume = (oldest_held > wanted && oldest_held < target).then_some(oldest_held);
                // What the follower now holds or knows lost: the target
                // itself is held, so a gap given up whole ends below it.
                let through = resume.map_or(target, |held| held - 1);
                let lost_to = through.min(target.saturating_sub(1));
                // Nothing of the gap is lost when what was asked for is
                // already held: a gap recorded after what a fill reached
                // that was not there (`Store::clear_gap`).
                if lost_to < wanted {
                    reached = Some(target);
                    break;
                }
                // Decision mimid-1wgh.37.104.10: retention only ever
                // deletes, so the dropped range is never asked for
                // again; the store moves the gap past it in the same
                // write that counts it.
                if self.store.mark_gap_unfillable(room_id, through).await? {
                    tracing::warn!(
                        name: "catch_up_gap_unfillable",
                        room_id,
                        peer = %hub,
                        lost_from = wanted,
                        lost_to,
                        oldest_held,
                        "the room's hub no longer holds fanout this provider \
                         missed, so its users will never see it"
                    );
                }
                let Some(held) = resume else {
                    return Ok(recovered);
                };
                from = held - 1;
                continue;
            }
            // Any other refusal is not a permanent loss: a room this
            // hub will not serve us, or does not have, says nothing
            // about what we are missing, so the gap stays as it is and
            // the next attempt asks again.
            if answer.result.response_code() != CatchUpResponseCode::Success {
                // One line per window: a hub that refuses every room
                // would otherwise write one per room per attempt (bead
                // mimid-sami). `catch_up_gap_unfillable` above, the
                // permanent loss, keeps its line per room.
                if let Some(suppressed) = Refusal::CatchUpRefused.count() {
                    tracing::warn!(
                        name: "catch_up_refused",
                        room_id,
                        peer = %hub,
                        code = ?answer.result.response_code(),
                        suppressed,
                        "the room's hub refused catch-up"
                    );
                }
                return Ok(recovered);
            }
            let last = answer.entries().last().map(|entry| entry.sequence);
            for entry in answer.entries() {
                let bytes = entry
                    .message
                    .tls_serialize_detached()
                    .map_err(FollowerError::Encode)?;
                self.store_fanout(room_id, &hub, &bytes, Sequences::one(entry.sequence))
                    .await?;
                recovered += 1;
            }
            // Stops when an answer adds nothing, not only when the gap
            // is closed: a hub that keeps answering without advancing
            // would otherwise spin here.
            let Some(last) = last else {
                break;
            };
            // The run now abuts what the follower already held, so the
            // gap is closed even though the hub may hold more that this
            // follower already has.
            if last.saturating_add(1) >= target || answer.caught_up() {
                reached = Some(last.max(target));
                break;
            }
            // A hub whose answer does not reach past what was asked
            // cannot help, and must not be asked again: `from = last`
            // would repeat the identical request forever and apply the
            // same fanout in a tight loop. A peer's answer is untrusted,
            // so this fails closed rather than trusting a hub to make
            // progress. §5's primitive serves what FOLLOWS `from`, so a
            // conforming hub never lands here.
            if last <= from {
                // One line per window: a hub that never advances
                // would otherwise write one per answer (bead
                // mimid-hehk.199).
                if let Some(suppressed) = Refusal::CatchUpDidNotAdvance.count() {
                    tracing::warn!(
                        name: "catch_up_did_not_advance",
                        room_id,
                        peer = %hub,
                        asked_from = from,
                        highest_given = last,
                        suppressed,
                        "the room's hub answered catch-up without passing what \
                         was asked for; giving up on this gap for now"
                    );
                }
                break;
            }
            from = last;
        }
        // Only once the run reaches what the follower held: a partial
        // fill leaves the gap recorded, and the probe asks again from
        // its start (bead mimid-hehk.47).
        if let Some(reached) = reached {
            self.store.clear_gap(room_id, reached).await?;
        }
        Ok(recovered)
    }

    pub(super) async fn store_accepted(
        &self,
        room_id: &str,
        fanout: &FanoutMessage,
    ) -> Result<(), FollowerError> {
        let hub = room_hub(room_id)?;
        let body = fanout
            .tls_serialize_detached()
            .map_err(FollowerError::Encode)?;
        // No sequence: this path replays one message the follower
        // already decided to store, so it says nothing new about its
        // position in the room's fanout.
        self.store_fanout(room_id, &hub, &body, Sequences::NONE)
            .await
            .map(|_| ())
    }

    /// Probes every room at startup and then on a timer, forever
    /// (decision mimid-1wgh.37.104.11).
    ///
    /// At startup because a provider that was down missed the tail of a
    /// room and has no jump to notice, and on a timer because a provider
    /// that never restarts has none either: "restart to find out whether
    /// you are missing messages" is not an operational answer.
    ///
    /// The cost is one request per followed room per interval, almost
    /// always returning nothing. That is the price of the guarantee, and
    /// the default interval is minutes rather than seconds because the
    /// probe is about NOTICING: a client resyncs when the gap is
    /// recorded regardless, so no user is waiting on it.
    pub fn spawn_probe(self: &Arc<Self>, every: Duration) -> tokio::task::JoinHandle<()> {
        let follower = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticks = tokio::time::interval(every);
            // Delay, not Burst: a provider that was suspended must not
            // then probe every room several times over.
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                // The first tick is immediate, which is the startup
                // probe.
                ticks.tick().await;
                // Each room's failure is logged in probe_all; this is
                // the rooms not being listable at all.
                if let Err(error) = follower.probe_all().await {
                    tracing::warn!(
                        name: "catch_up_probe_sweep_failed",
                        error = &error as &dyn std::error::Error,
                        "could not list the rooms to probe; the next tick tries again"
                    );
                }
            }
        })
    }

    /// Asks `room_id`'s hub whether anything followed the highest
    /// sequence this provider holds, and applies whatever comes back.
    ///
    /// Returns how many fanouts were recovered.
    ///
    /// INVENTED, NOT FROM SPEC (decision mimid-1wgh.37.104.11).
    ///
    /// This is the half a follower cannot work out for itself. A gap is
    /// NOTICED by a jump in live fanout, which needs a later fanout to
    /// arrive; if the ones missed are the most recent and the room then
    /// goes quiet, there is no jump and the follower believes it is
    /// current while its users silently miss messages. A probe asks the
    /// question instead of inferring it.
    ///
    /// An answer that is not the end of what the hub holds
    /// ([`CatchUpResponse::caught_up`]) is followed by a request from its
    /// last entry, until one is, or one does not move on (bead
    /// mimid-hehk.49: a hub pages its answers by size).
    ///
    /// Does nothing for a room whose highest is 0: a hub that does not
    /// number its fanout leaves it there, and asking from 0 would ask
    /// for the room's whole retained history
    /// ([`Store::probeable_rooms`](crate::store::Store::probeable_rooms)).
    ///
    /// # Errors
    ///
    /// As [`Follower::fill_gap`].
    pub async fn probe(&self, room_id: &str, highest: u64) -> Result<usize, FollowerError> {
        if highest == 0 {
            return Ok(0);
        }
        let hub = room_hub(room_id)?;
        let Some(route) = self.catch_up_route(&hub) else {
            return Ok(0);
        };
        // The same guard as a fill: a probe and a fill of one room would
        // otherwise ask for and apply the same fanout twice.
        let Some(_busy) = Filling::claim(self, room_id) else {
            return Ok(0);
        };
        let mut recovered = 0usize;
        let mut from = highest;
        // Page after page until the hub says there is no more, or an
        // answer does not move past what was asked: a hub pages a long
        // tail by size (bead mimid-hehk.49), and a probe that took one
        // page would leave the rest for the next probe, minutes later.
        loop {
            let request = CatchUpRequest {
                from,
                limit: CATCH_UP_LIMIT,
            }
            .to_body()
            .map_err(FollowerError::Encode)?;
            let Some(body) = route.ask(&hub, room_id, request).await? else {
                break;
            };
            let answer = CatchUpResponse::decode(&body).map_err(FollowerError::InvalidRequest)?;
            // A refusal records nothing. A probe asks from what this
            // provider HOLDS, so out-of-window means the hub has pruned
            // past our own position, which the next live fanout reveals
            // as a gap in the ordinary way; and the other refusals say
            // nothing about what we are missing.
            if answer.result.response_code() != CatchUpResponseCode::Success {
                break;
            }
            for entry in answer.entries() {
                let bytes = entry
                    .message
                    .tls_serialize_detached()
                    .map_err(FollowerError::Encode)?;
                self.store_fanout(room_id, &hub, &bytes, Sequences::one(entry.sequence))
                    .await?;
                recovered += 1;
            }
            match answer.entries().last() {
                Some(last) if !answer.caught_up() && last.sequence > from => from = last.sequence,
                _ => break,
            }
        }
        if recovered > 0 {
            tracing::info!(
                name: "catch_up_probe_recovered",
                room_id,
                peer = %hub,
                recovered,
                asked_from = highest,
                "a probe found fanout this provider had missed with no later \
                 fanout to reveal it"
            );
        }
        Ok(recovered)
    }

    /// Probes every room [`Store::probeable_rooms`](crate::store::Store::probeable_rooms)
    /// offers, first filling the room's recorded gap if it has one.
    /// Returns how many fanouts were recovered across all of them.
    ///
    /// The fill is here because nothing else retries one. A fill starts
    /// when a delivery records a gap, and a delivery records none while
    /// one is recorded, so a fill that failed -- the hub down, this
    /// provider stopped mid-fill, or the request dropped before the fill
    /// was spawned -- would otherwise leave the gap unasked for good;
    /// the probe alone asks from the highest held, past it (bead
    /// mimid-hehk.47; decision mimid-1wgh.37.104.9).
    ///
    /// Each hub is swept on its own, all of them together, and one room
    /// at a time within a hub (bead mimid-hehk.50). Together, so that a
    /// hub that does not answer holds up only its own rooms: asked one
    /// after another, every room sorting after a dead hub's waited out
    /// its timeout once per dead room. One room at a time within a hub,
    /// because a probe almost always returns nothing, so there is
    /// nothing to win by hurrying, and a hub should not get a request per
    /// room at once. So the requests in flight are at most one per hub,
    /// and the hubs are this provider's own and its configured peers:
    /// fanout is taken only from a room's hub, and only from a peer
    /// (decisions mimid-1wgh.7.4, mimid-1wgh.7.5), and a room of any
    /// other domain fails at once without a request.
    ///
    /// A room that fails is logged and the hub's other rooms are still
    /// probed, unless the request got no answer at all (the connection
    /// refused or dropped, or the timeout passed): then the hub's
    /// remaining rooms wait for the next round, so a dead hub costs one
    /// timeout per round rather than one per room. A hub that keeps
    /// answering 503 is left the same way after
    /// `REJECTED_503_SWEEP_LIMIT` consecutive answers (bead
    /// mimid-hehk.342): it is up, but not serving this sweep, and asking
    /// its remaining rooms would only spend requests. One 503 does not
    /// stop the sweep, since a single room's failure may be transient.
    ///
    /// Only rooms with a current local member are offered by
    /// [`Store::probeable_rooms`](crate::store::Store::probeable_rooms),
    /// so a room this provider has nobody in is not asked about.
    ///
    /// # Errors
    ///
    /// [`FollowerError::Store`] if the rooms cannot be listed.
    pub async fn probe_all(&self) -> Result<usize, FollowerError> {
        let mut by_hub: BTreeMap<String, Vec<(String, u64, bool)>> = BTreeMap::new();
        for room in self.store.probeable_rooms().await? {
            // A room ID that names no hub is grouped under "" and fails
            // in `probe`, which logs it.
            let hub =
                room_uri_domain(&room.0).map_or_else(String::new, |hub| hub.as_str().to_owned());
            by_hub.entry(hub).or_default().push(room);
        }
        let sweeps = by_hub
            .into_iter()
            .map(|(hub, rooms)| self.probe_hub(hub, rooms));
        Ok(futures_util::future::join_all(sweeps)
            .await
            .into_iter()
            .sum())
    }

    /// [`Follower::probe_all`]'s sweep of the rooms of `hub`, in order,
    /// stopping at the first request that got no answer, or after
    /// [`REJECTED_503_SWEEP_LIMIT`] consecutive 503 answers.
    async fn probe_hub(&self, hub: String, rooms: Vec<(String, u64, bool)>) -> usize {
        let total = rooms.len();
        let mut recovered = 0usize;
        let mut unavailable = 0usize;
        for (done, (room_id, highest, gap)) in rooms.into_iter().enumerate() {
            let mut unanswered = false;
            if gap {
                match self.fill_gap(&room_id).await {
                    Ok(found) => {
                        recovered += found;
                        unavailable = 0;
                    }
                    Err(error) => {
                        unanswered = no_answer(&error);
                        unavailable = if rejected_503(&error) {
                            unavailable + 1
                        } else {
                            0
                        };
                        // One line per window: a hub that is down
                        // would otherwise write one per room per probe
                        // (bead mimid-hehk.199).
                        if let Some(suppressed) = Refusal::CatchUpFailed.count() {
                            tracing::warn!(
                                name: "catch_up_failed",
                                room_id,
                                error = &error as &dyn std::error::Error,
                                suppressed,
                                "could not fill the gap in this room's fanout; it stays \
                                 recorded and the next probe tries again"
                            );
                        }
                    }
                }
            }
            if !unanswered && unavailable < REJECTED_503_SWEEP_LIMIT {
                match self.probe(&room_id, highest).await {
                    Ok(found) => {
                        recovered += found;
                        unavailable = 0;
                    }
                    Err(error) => {
                        unanswered = no_answer(&error);
                        unavailable = if rejected_503(&error) {
                            unavailable + 1
                        } else {
                            0
                        };
                        tracing::warn!(
                            name: "catch_up_probe_failed",
                            room_id,
                            error = &error as &dyn std::error::Error,
                            "could not probe this room's hub; the next probe tries again"
                        );
                    }
                }
            }
            if unanswered {
                let skipped = total - done - 1;
                if skipped > 0 {
                    tracing::warn!(
                        name: "catch_up_probe_hub_skipped",
                        peer = hub,
                        skipped,
                        "the hub did not answer; its other rooms wait for the \
                         next probe"
                    );
                }
                break;
            }
            if unavailable >= REJECTED_503_SWEEP_LIMIT {
                let skipped = total - done - 1;
                if skipped > 0 {
                    tracing::warn!(
                        name: "catch_up_probe_hub_skipped",
                        peer = hub,
                        skipped,
                        "the hub answered 503 to repeated catch-up requests; \
                         its other rooms wait for the next probe"
                    );
                }
                break;
            }
        }
        recovered
    }

    /// Starts a catch-up fill for `room_id` in the background, if one is
    /// not already running (decision mimid-1wgh.37.104.9).
    ///
    /// Spawned and not awaited ON PURPOSE. A peer's queue is head-of-line
    /// blocked (decision mimid-1wgh.6.19), so awaiting a catch-up round
    /// trip inside a `/notify` would let a slow hub stall that peer's
    /// whole queue. The delivery answers; the fill runs after.
    ///
    /// The outcome is logged rather than returned, because by then there
    /// is nobody to return it to.
    pub fn spawn_fill(self: &Arc<Self>, room_id: &str) {
        let follower = Arc::clone(self);
        let room_id = room_id.to_owned();
        tokio::spawn(async move {
            match follower.fill_gap(&room_id).await {
                Ok(0) => {}
                Ok(recovered) => tracing::info!(
                    name: "catch_up_filled",
                    room_id,
                    recovered,
                    "recovered fanout this provider had missed"
                ),
                Err(error) => {
                    if let Some(suppressed) = Refusal::CatchUpFailed.count() {
                        tracing::warn!(
                            name: "catch_up_failed",
                            room_id,
                            error = &error as &dyn std::error::Error,
                            suppressed,
                            "could not fill the gap in this room's fanout; it stays \
                             recorded and the next probe tries again"
                        );
                    }
                }
            }
        });
    }
}

/// The hub of this provider delivers its own domain's fanout here, with
/// the same checks and storage as `/notify` (decision mimid-1wgh.6.17).
impl LocalDelivery for Arc<Follower> {
    type Error = FollowerError;

    async fn deliver(
        &self,
        room_id: &str,
        body: &[u8],
        sequences: Sequences,
    ) -> Result<(), FollowerError> {
        // This provider's own hub numbers its fanout too, so its own
        // deliveries can reveal a gap -- after a crash between a hub
        // write and the local delivery, for one.
        if self
            .store_fanout(room_id, &self.domain, body, sequences)
            .await?
            .is_some()
        {
            self.spawn_fill(room_id);
        }
        Ok(())
    }
}

/// How many consecutive `503 Service Unavailable` answers end one hub's
/// catch-up sweep for the round.
///
/// INVENTED, NOT FROM SPEC (bead mimid-hehk.342): one 503 may be a
/// single room's transient failure, but a hub that keeps answering 503
/// is not serving this sweep, and asking its remaining rooms would only
/// spend requests. Two is the smallest repeated signal and bounds the
/// waste at one extra request. Any answer other than 503, including a
/// catch-up refusal in a 200, resets the count.
const REJECTED_503_SWEEP_LIMIT: usize = 2;

/// Whether `error` is a peer's HTTP 503 answer. The hub answered, so
/// [`no_answer`] is false; a run of these is what
/// [`REJECTED_503_SWEEP_LIMIT`] stops a sweep for.
fn rejected_503(error: &FollowerError) -> bool {
    matches!(
        error,
        FollowerError::Peer(peer)
            if matches!(**peer, PeerError::Rejected { status: 503, .. })
    )
}

/// Whether `error` is a request to a room's hub that got no answer at
/// all: refused, dropped, or past its timeout. An answer, even a
/// refusal, says the hub is there; this says asking its next room now
/// would most likely wait as long again (bead mimid-hehk.50).
fn no_answer(error: &FollowerError) -> bool {
    matches!(error, FollowerError::Peer(peer) if matches!(**peer, PeerError::Http(_)))
}

/// One room's catch-up fill, held while it runs so another trigger for
/// the same room does nothing (decision mimid-1wgh.37.104.9).
///
/// Releases on drop, so an early return or an error cannot leave a room
/// marked busy forever.
struct Filling<'a> {
    follower: &'a Follower,
    room_id: String,
}

impl<'a> Filling<'a> {
    /// Claims `room_id` for a fill, or `None` if one is already running.
    fn claim(follower: &'a Follower, room_id: &str) -> Option<Self> {
        let mut filling = lock_filling(follower);
        if !filling.insert(room_id.to_owned()) {
            return None;
        }
        drop(filling);
        Some(Self {
            follower,
            room_id: room_id.to_owned(),
        })
    }
}

impl Drop for Filling<'_> {
    fn drop(&mut self) {
        lock_filling(self.follower).remove(&self.room_id);
    }
}

/// The busy-room set, poisoned or not: it is only ever held for one
/// `insert` or `remove` of a room id, which a panic cannot leave half
/// done, so a poisoned lock must not stop every later catch-up fill.
fn lock_filling(follower: &Follower) -> std::sync::MutexGuard<'_, BTreeSet<String>> {
    follower
        .filling
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A panic while the busy-room set was held must not stop every
    /// catch-up fill: a claim still takes the poisoned lock, and its drop
    /// still frees the room (bead mimid-hehk.164).
    #[tokio::test]
    async fn a_poisoned_busy_set_still_claims_and_releases() {
        let dir = tempfile::tempdir().unwrap();
        let domain = Domain::try_from("a.example".to_owned()).unwrap();
        let store = crate::store::Store::open_without_fsync(&dir.path().join("m.sqlite"), &domain)
            .await
            .unwrap();
        let follower = Follower::new(domain, store, Arc::new(crate::hub::SystemClock));
        std::thread::scope(|scope| {
            let poisoner = scope.spawn(|| {
                let _held = follower.filling.lock().unwrap();
                panic!("poison the busy-room set");
            });
            assert!(poisoner.join().is_err());
        });
        assert!(follower.filling.is_poisoned());

        let busy = Filling::claim(&follower, "mimi://b.example/r/x");
        assert!(busy.is_some(), "a poisoned lock refused the claim");
        assert!(Filling::claim(&follower, "mimi://b.example/r/x").is_none());
        drop(busy);
        assert!(
            Filling::claim(&follower, "mimi://b.example/r/x").is_some(),
            "the drop did not free the room"
        );
    }

    /// protocol-07 §2.1; decision mimid-1wgh.6.76: only a room URI
    /// `mimi://<domain>/r/<name>` names a room and its hub.
    #[test]
    fn room_hub_requires_a_room_uri() {
        let hub = room_hub("mimi://a.example/r/clubhouse").unwrap();
        assert_eq!(hub.as_str(), "a.example");
        for room_id in [
            "mimi://a.example",
            "mimi://a.example/",
            "mimi://a.example/u/alice",
            "mimi://a.example/d/x",
            "mimi://a.example/r",
            "mimi://a.example/r/",
            "mimi://a.example/r/a/b",
            "mimi://a.example/r/x?y",
            "mimi://a.example/r/x#y",
        ] {
            let result = room_hub(room_id);
            assert!(
                matches!(result, Err(FollowerError::InvalidRoomId)),
                "{room_id}: {result:?}"
            );
        }
    }
}
