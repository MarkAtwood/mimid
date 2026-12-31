//! protocol-07 §5.4 `POST /submitMessage/{roomId}`: accept, frank and
//! enqueue an application message for fanout.
//!
//! The steps, under the room's lock (`registry.rs`; bead mimid-1wgh.6.85):
//!
//! 1. Look up the room, then decode the [`SubmitMessageRequest`]. The body
//!    size cap is [`crate::http::MAX_BODY_LEN`], enforced before the body
//!    reaches the hub.
//! 2. A request whose exact bytes were already accepted for the room gets
//!    the same response again, and nothing is written; one whose first
//!    copy's write is queued and not yet committed is refused
//!    [`HubError::Busy`] (see Limitations).
//! 3. The PrivateMessage's clear header must name the room's group and its
//!    current epoch: an older epoch gets `epochTooOld` with the current one,
//!    anything else `notAllowed` (§5.4).
//! 4. The `From` domain must be the `sendingUri` domain (decision
//!    mimid-1wgh.6.9).
//! 5. Room policy must let `sendingUri` send ([`policy::authorize_send`]).
//! 6. In a franked room, one whose Safe AAD requires `frank_aad`, a
//!    message with a `frank_aad` Safe AAD item is franked: the hub
//!    computes `server_frank` and signs the `FrankingIntegrityTBS`
//!    (§5.4.1.2). One with a malformed item is refused. One with none is
//!    accepted unfranked or refused by the sending peer's franking posture
//!    ([`crate::peer_posture`]; decision mimid-1wgh.371, which made
//!    `learn` the default in place of decision mimid-1wgh.6.3's refusal),
//!    and observed either way. A decodable item in any room pins the
//!    peer. In a room without franking the message is accepted unfranked
//!    (decision mimid-1wgh.52).
//! 7. In one transaction the message is logged and a FanoutMessage is
//!    enqueued for every destination domain (decision mimid-1wgh.6.17).
//!    The write is queued under the room's lock and waited for after it,
//!    so the room's next message is taken while this one's fsync runs;
//!    the answer still waits for the commit.
//!
//! Nothing is written unless every step passes. The ciphertext is never
//! decrypted: the hub reads only the clear `group_id`, `epoch` and
//! `authenticated_data`, and forwards the message bytes as received.
//!
//! # Limitations
//!
//! - The hub cannot authenticate the sender of a PrivateMessage. The `From`
//!   check holds `sendingUri` to the provider that sent it, which the
//!   `mimid` binary authenticates ([`crate::provider_auth`]; decision
//!   mimid-1wgh.6.9, as revised 2026-12-06); only receivers bind
//!   `sendingUri` to the MLS sender, through the frank (decision
//!   mimid-1wgh.6.3).
//! - protocol-07 §5.3 says the hub must withhold application messages from
//!   the clients of a user being removed while the removal is pending. The
//!   hub cannot tell which client sent a PrivateMessage, so it does not.
//! - A room with a malformed policy component refuses every message
//!   (decision mimid-1wgh.6.51); [`Hub::create_room`] already refuses such
//!   a group, so this is defence in depth. A room without a
//!   `base_room_policy` is an open room (decision mimid-1wgh.52).
//! - A retried request's response is rebuilt from the logged acceptance
//!   time rather than stored. It is byte-identical because `server_frank`
//!   is an HMAC and Ed25519 signatures are deterministic (RFC 8032 §5.1.6;
//!   decision mimid-1wgh.6.50).
//! - A retry that arrives while the first copy's write is queued but not
//!   yet committed cannot be answered from the log: it is refused
//!   [`HubError::Busy`] (`429`, or `rateLimited` on the live stream) with
//!   a `Retry-After` of 1 or 2 seconds
//!   ([`crate::admission::in_flight_retry_after`]), and the next try gets
//!   the logged answer (bead mimid-1wgh.6.94). The room keeps the hash of
//!   each such write in memory until its commit is known.
//! - Destinations are the domains of current members' credential
//!   identities, plus the origin. An identity that is not a `mimi://` URI
//!   with a valid domain gets no delivery.

use std::cmp::Ordering;
use std::collections::BTreeSet;

use mimi_mls::observer::Observer;
use mimi_mls::tls_codec::{self, Deserialize, Serialize, VLBytes};
use mimi_mls::wire::CipherSuite;
use mimi_protocol::component_id::FRANK_AAD;
use mimi_protocol::{
    FanoutEvent, FanoutMessage, Frank, FrankAad, FrankingIntegrityTbs, IdentifierUri, Protocol,
    ServerFrankingContext, SubmitMessageRequest, SubmitMessageResponse, SubmitResult,
};
use mimi_room_policy::component_id::ComponentID;
use sha2::{Digest, Sha256};

use super::policy;
use super::registry::Uncommitted;
use super::room;
use super::state::{member_domains, room_state, user_domain};
use super::{Hub, HubError, Room};
use crate::config::Domain;
use crate::store::{EventKind, NewEvent, OutboxEntry, StoreError};

/// Runs [`Hub::submit_message`].
pub(super) async fn submit_message(
    hub: &Hub,
    room_id: &str,
    from: &Domain,
    request: &[u8],
) -> Result<Vec<u8>, HubError> {
    let _gate = hub.gate.read().await;
    // A `&Room` must not live across an await: the Observer's MLS store is
    // not `Sync`. The room is borrowed from `held` again after each await.
    let mut held = hub.hold_for_write(room_id).await?;
    let decoded =
        SubmitMessageRequest::tls_deserialize_exact(request).map_err(HubError::InvalidRequest)?;
    let hash: [u8; 32] = Sha256::digest(request).into();

    // A copy of this request whose write is queued and not yet committed:
    // its answer is not in the log yet, and a second write would collide
    // with it. Busy, with a short Retry-After, so the next try finds the
    // logged answer (bead mimid-1wgh.6.94). Read before the log: see
    // `RoomSlot::is_uncommitted`.
    if held.slot.is_uncommitted(&hash) {
        return Err(retry_in_flight(room_id));
    }

    // Retries are answered before the From check, with the rebuilt response
    // (decision mimid-1wgh.6.50).
    if let Some(accepted_at) = hub
        .store
        .event_accepted_at(room_id, EventKind::Application, &hash)
        .await?
    {
        let room = held.get()?;
        // In a franked room only messages with a frank_aad item are ever
        // accepted; in a room without franking none were franked (decision
        // mimid-1wgh.52). Whether the room is franked is read now: a room
        // that changed its Safe AAD since would answer a retry differently.
        // One without a frank_aad item was accepted by the peer's
        // posture (crate::peer_posture), whatever it is now.
        let frank = if room::is_franked(&room.observer)? {
            match frank_aad(&decoded) {
                Ok(franking_tag) => Some(frank(
                    hub,
                    room,
                    room_id,
                    &decoded.sending_uri,
                    &franking_tag,
                    accepted_at,
                )?),
                Err(NO_FRANK_AAD) => None,
                Err(_) => {
                    return Err(HubError::Store(StoreError::Corrupt(
                        "logged message has no frank_aad",
                    )));
                }
            }
        } else {
            None
        };
        tracing::debug!(room_id, "submitMessage retry answered from the log");
        return respond(SubmitResult::Accepted {
            accepted_timestamp: accepted_at,
            frank,
        });
    }

    let room = held.room()?;
    // docs/design/peer-posture.md §4.1: a frank_aad item that decodes,
    // in any room, shows the peer's clients frank.
    let franks = frank_aad(&decoded).is_ok();
    let mut unfranked = None;
    let accepted = match check(hub, room, room_id, from, &decoded, &mut unfranked)? {
        Checked::Refused(response) => {
            drop(held);
            note_posture(hub, room_id, from, franks, unfranked).await;
            return Ok(response);
        }
        Checked::Accepted(accepted) => accepted,
    };
    let outbox: Vec<_> = accepted
        .destinations
        .iter()
        .map(|domain| OutboxEntry {
            domain,
            body: &accepted.fanout_body,
        })
        .collect();
    // Queued under the room's lock, so the room's messages are stored in
    // the order they were stamped, and waited for after it is let go: a
    // message changes nothing in the room's MLS state, only its stamp
    // floor, which a failed write leaves harmlessly raised, so the room's
    // next message need not wait for this one's fsync and the two can
    // share one (`store::group`; bead mimid-1wgh.6.85).
    let mark = Uncommitted::mark(&held.slot, hash);
    let queued = hub
        .store
        .queue_event(
            &NewEvent {
                room_id,
                epoch: accepted.epoch,
                accepted_at: accepted.accepted_at,
                kind: EventKind::Application,
                hash: &hash,
            },
            &outbox,
        )
        .await?;
    drop(held);
    // The mark goes when the commit is known, even if this request is
    // dropped first: a retry after a lost answer must not miss a write
    // that is still on its way.
    let appended = tokio::spawn(async move {
        let appended = queued.committed().await;
        drop(mark);
        appended
    })
    .await
    .map_err(|_| StoreError::NotCommitted)??;
    super::fanout::report_shed(room_id, &appended.shed);
    let seq = appended.seq;
    tracing::info!(
        name: "message_accepted",
        room_id,
        seq,
        epoch = accepted.epoch,
        destinations = outbox.len(),
        "application message accepted"
    );
    hub.wake_fanout();
    note_posture(hub, room_id, from, franks, unfranked).await;
    Ok(accepted.response)
}

/// Records what a submitMessage showed of its peer: a pin when it carried
/// a `frank_aad` item that decodes, and the observation of an unfranked
/// message in a franked room, of `unfranked`'s class (decision
/// mimid-1wgh.371). After the room's lock is let go.
async fn note_posture(
    hub: &Hub,
    room_id: &str,
    from: &Domain,
    franks: bool,
    unfranked: Option<mimid_telemetry::peer_deviation::Class>,
) {
    if franks {
        hub.posture.pin(from).await;
    }
    if let Some(class) = unfranked {
        hub.posture
            .observe(
                from,
                mimid_telemetry::peer_deviation::Kind::UnfrankedInFrankedRoom,
                class,
                Some(room_id),
            )
            .await;
    }
}

/// The [`HubError::Busy`] of a retry that found its first copy's write
/// queued and not yet committed (bead mimid-1wgh.6.94), with
/// [`crate::admission::in_flight_retry_after`]. Counted as an admission
/// refusal of the queue `retry` and logged at DEBUG: the first copy was
/// accepted, and the next try will find its answer.
fn retry_in_flight(room_id: &str) -> HubError {
    let retry_after_s = crate::admission::in_flight_retry_after();
    crate::metrics::instruments()
        .admission_refusals
        .add(1, &[opentelemetry::KeyValue::new("queue", "retry")]);
    tracing::debug!(
        room_id,
        retry_after_s,
        "submitMessage retry refused: the first copy's write is not yet committed"
    );
    HubError::Busy { retry_after_s }
}

/// The outcome of [`check`].
enum Checked {
    /// The encoded `epochTooOld` or `notAllowed` response.
    Refused(Vec<u8>),
    /// The message passed every check.
    Accepted(Accepted),
}

/// What to write and answer for an accepted message.
struct Accepted {
    epoch: u64,
    accepted_at: u64,
    /// The encoded FanoutMessage for every destination.
    fanout_body: Vec<u8>,
    destinations: BTreeSet<String>,
    /// The encoded `accepted` response.
    response: Vec<u8>,
}

/// Runs steps 3 to 6 of the module documentation and, if all pass, franks
/// the message and builds its FanoutMessage. An unfranked message in a
/// franked room sets `unfranked` to its observation's class, accepted or
/// not.
fn check(
    hub: &Hub,
    room: &mut Room,
    room_id: &str,
    from: &Domain,
    request: &SubmitMessageRequest,
    unfranked: &mut Option<mimid_telemetry::peer_deviation::Class>,
) -> Result<Checked, HubError> {
    let observer = &room.observer;
    let message = &request.app_message;
    if message.group_id() != Some(observer.group_id()) {
        return refuse(room_id, "group_id is not the room's group");
    }
    let current_epoch = observer.epoch();
    // protocol-07 §5.4: an older epoch is epochTooOld, a newer one notAllowed.
    match message.epoch().map(|epoch| epoch.cmp(&current_epoch)) {
        Some(Ordering::Equal) => {}
        Some(Ordering::Less) => {
            tracing::debug!(room_id, current_epoch, "submitMessage epoch too old");
            return respond(SubmitResult::EpochTooOld { current_epoch }).map(Checked::Refused);
        }
        Some(Ordering::Greater) | None => {
            return refuse(room_id, "epoch is newer than the room's");
        }
    }

    // Decision mimid-1wgh.6.9: checked before any write; a mismatch is a
    // 200 notAllowed (decision mimid-1wgh.6.52).
    let sending_uri = request.sending_uri.as_str();
    if user_domain(sending_uri) != Some(from.as_str()) {
        return refuse(room_id, "From domain is not the sendingUri domain");
    }

    // A malformed policy component is refused at creation, so this is
    // defence in depth (decision mimid-1wgh.6.51); a missing one makes an
    // open room (decision mimid-1wgh.52).
    let state = match room_state(observer, room_id) {
        Ok(state) => state,
        Err(error) => {
            tracing::warn!(
                name: "submit_policy_unusable",
                room_id,
                error = &error as &dyn std::error::Error,
                "room policy state unusable; message refused"
            );
            return respond(SubmitResult::NotAllowed).map(Checked::Refused);
        }
    };
    if let Err(denied) = policy::authorize_send(&state, sending_uri.as_bytes()) {
        tracing::debug!(
            room_id,
            denied = &denied as &dyn std::error::Error,
            "submitMessage refused by room policy"
        );
        return respond(SubmitResult::NotAllowed).map(Checked::Refused);
    }

    // The hub franks every message with a frank_aad item in a franked
    // room, one whose Safe AAD requires frank_aad; a malformed item is
    // refused, and a message with none is the peer's posture's to decide
    // (decision mimid-1wgh.371, in place of decision mimid-1wgh.6.3's
    // refusal). In a room without franking, messages are accepted
    // unfranked: franking is a SHOULD (decision mimid-1wgh.52).
    // Bug mimid-7n7n.35, decision mimid-1wgh.244: after the room's last event.
    let accepted_at = room.stamp(hub.clock.now_ms());
    let observer = &room.observer;
    let frank = if room::is_franked(observer)? {
        match frank_aad(request) {
            Ok(franking_tag) => Some(frank(
                hub,
                room,
                room_id,
                &request.sending_uri,
                &franking_tag,
                accepted_at,
            )?),
            // The peer's posture decides (docs/design/peer-posture.md §4;
            // decision mimid-1wgh.371): delivered unfranked, or refused.
            // A malformed item is refused in every mode, below.
            // INVENTED, NOT FROM SPEC.
            Err(NO_FRANK_AAD) => {
                let decision = hub.posture.unfranked(from);
                *unfranked = Some(decision.class);
                if !decision.accepted {
                    return refuse(room_id, "no frank_aad item, refused by the peer's posture");
                }
                tracing::debug!(room_id, peer = %from, "submitMessage accepted unfranked by the peer's posture");
                None
            }
            Err(reason) => return refuse(room_id, reason),
        }
    } else {
        None
    };
    let fanout_body = FanoutMessage {
        timestamp: accepted_at,
        event: FanoutEvent::Application {
            message: message.clone(),
            frank: frank.clone(),
        },
    }
    .tls_serialize_detached()
    .map_err(HubError::Encode)?;
    Ok(Checked::Accepted(Accepted {
        epoch: current_epoch,
        accepted_at,
        fanout_body,
        destinations: destinations(observer, room_id, from),
        response: respond(SubmitResult::Accepted {
            accepted_timestamp: accepted_at,
            frank,
        })?,
    }))
}

/// Encodes a response.
fn respond(result: SubmitResult) -> Result<Vec<u8>, HubError> {
    SubmitMessageResponse {
        protocol: Protocol::Mls10,
        result,
    }
    .tls_serialize_detached()
    .map_err(HubError::Encode)
}

/// Logs why a request is refused and answers `notAllowed`.
fn refuse(room_id: &str, reason: &str) -> Result<Checked, HubError> {
    tracing::debug!(room_id, reason, "submitMessage refused");
    respond(SubmitResult::NotAllowed).map(Checked::Refused)
}

/// [`frank_aad`]'s reason for a message with no `frank_aad` item at all,
/// which the peer's posture may accept, unlike a malformed one.
const NO_FRANK_AAD: &str = "no frank_aad item";

/// The `franking_tag` of the request's `frank_aad` Safe AAD item
/// (protocol-07 §5.4.1, §10.1).
///
/// The whole `authenticated_data` is a SafeAAD struct (mls-extensions-11
/// §4.9; decision mimid-1wgh.4.17), decoded strictly: items in strictly
/// ascending component order, canonical lengths, no trailing bytes.
fn frank_aad(request: &SubmitMessageRequest) -> Result<[u8; 32], &'static str> {
    let aad = request
        .app_message
        .authenticated_data()
        .ok_or("not a PrivateMessage")?;
    let items = safe_aad_items(aad).map_err(|_| "authenticated_data is not a canonical SafeAAD")?;
    let (_, data) = items
        .iter()
        .find(|(component_id, _)| *component_id == FRANK_AAD)
        .ok_or(NO_FRANK_AAD)?;
    FrankAad::tls_deserialize_exact(data.as_slice())
        .map(|frank_aad| frank_aad.franking_tag)
        .map_err(|_| "malformed frank_aad item")
}

/// Decodes `struct { SafeAADItem aad_items<V>; } SafeAAD` with
/// `struct { ComponentID component_id; opaque aad_item_data<V>; }
/// SafeAADItem` (mls-extensions-11 §4.9).
///
/// The items are re-encoded and compared with the input, which rejects
/// non-minimal length encodings (RFC 9420 §2.1.2).
fn safe_aad_items(aad: &[u8]) -> Result<Vec<(ComponentID, VLBytes)>, tls_codec::Error> {
    let list = VLBytes::tls_deserialize_exact(aad)?;
    let mut rest = list.as_slice();
    let mut items: Vec<(ComponentID, VLBytes)> = Vec::new();
    while !rest.is_empty() {
        let component_id = ComponentID::tls_deserialize(&mut rest)?;
        let data = VLBytes::tls_deserialize(&mut rest)?;
        if items.last().is_some_and(|(last, _)| *last >= component_id) {
            return Err(tls_codec::Error::DecodingError(
                "SafeAAD items are not in strictly ascending order".to_owned(),
            ));
        }
        items.push((component_id, data));
    }
    let mut encoded = Vec::with_capacity(list.as_slice().len());
    for (component_id, data) in &items {
        component_id.tls_serialize(&mut encoded)?;
        data.tls_serialize(&mut encoded)?;
    }
    if VLBytes::new(encoded).tls_serialize_detached()? != aad {
        return Err(tls_codec::Error::DecodingError(
            "non-canonical SafeAAD".to_owned(),
        ));
    }
    Ok(items)
}

/// Computes the frank for a message accepted at `accepted_at`
/// (protocol-07 §5.4.1.2).
fn frank(
    hub: &Hub,
    room: &Room,
    room_id: &str,
    sending_uri: &IdentifierUri,
    franking_tag: &[u8; 32],
    accepted_at: u64,
) -> Result<Frank, HubError> {
    let context = ServerFrankingContext {
        sender_uri: sending_uri.clone(),
        room_uri: IdentifierUri::new(room_id).map_err(HubError::Franking)?,
        accepted_timestamp: accepted_at,
    };
    let server_frank =
        mimi_protocol::server_frank(hub.signing_key.hub_key(), franking_tag, &context)
            .map_err(HubError::Franking)?;
    hub.signing_key.sign_frank(&FrankingIntegrityTbs {
        server_frank,
        franking_signature_ciphersuite: cipher_suite(&room.observer)?,
        context,
    })
}

/// The group's ciphersuite, read from the start of its GroupContext
/// (RFC 9420 §8.1: `ProtocolVersion version; CipherSuite cipher_suite;`).
/// The input is the Observer's own encoding of a verified GroupContext.
pub(super) fn cipher_suite(observer: &Observer) -> Result<CipherSuite, HubError> {
    let group_context = observer.group_context().map_err(HubError::Mls)?;
    let mut reader = group_context.as_slice();
    u16::tls_deserialize(&mut reader).map_err(HubError::GroupContext)?; // version
    CipherSuite::tls_deserialize(&mut reader).map_err(HubError::GroupContext)
}

/// The destination domains of an application message: the members'
/// domains and the origin `from` (decision mimid-1wgh.6.17).
fn destinations(observer: &Observer, room_id: &str, from: &Domain) -> BTreeSet<String> {
    let mut domains = member_domains(observer, room_id);
    domains.insert(from.as_str().to_owned());
    domains
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SafeAAD structs hand-encoded from mls-extensions-11 §4.9.
    #[test]
    fn safe_aad_decoding_is_strict() {
        let tag = [0xab; 32];
        let mut frank_item = vec![0x00, 0x20, 0x20]; // component_id 0x0020, data<V>: 32 bytes
        frank_item.extend(tag);
        let grease = [0x0a, 0x0a, 0x01, 0x07]; // component_id 0x0a0a, data<V>: [0x07]
        let wrap = |items: &[u8]| {
            let mut aad = vec![u8::try_from(items.len()).unwrap()]; // aad_items<V>
            aad.extend(items);
            aad
        };

        let ok = wrap(&[&frank_item[..], &grease].concat());
        let items = safe_aad_items(&ok).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].0, 0x0020);
        assert_eq!(items[0].1.as_slice(), tag);
        assert_eq!(items[1].0, 0x0a0a);

        assert!(safe_aad_items(&[0x00]).unwrap().is_empty());
        for bad in [
            // Descending order.
            wrap(&[&grease[..], &frank_item].concat()),
            // Duplicate component.
            wrap(&[&grease[..], &grease].concat()),
            // Trailing byte after the struct.
            [&ok[..], &[0x00]].concat(),
            // Item data runs past the list.
            wrap(&[0x00, 0x20, 0x05, 0x01]),
            // Non-minimal two-byte length for an empty list.
            vec![0x40, 0x00],
            // Non-minimal two-byte length for an item's data.
            wrap(&[0x0a, 0x0a, 0x40, 0x01, 0x07]),
            vec![],
        ] {
            assert!(safe_aad_items(&bad).is_err(), "{bad:02x?}");
        }
    }
}
