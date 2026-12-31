//! protocol-07 §5.2 `POST /keyMaterial/{targetUser}`, proxied by the hub
//! for a hosted room and a target user at another provider (protocol-07
//! §3.3; decision mimid-1wgh.6.20).
//!
//! The steps:
//!
//! 1. Decode the [`KeyMaterialRequest`]. The body size cap is
//!    [`crate::http::MAX_BODY_LEN`], enforced before the body reaches the
//!    hub.
//! 2. `targetUser` must equal the `{targetUser}` path value.
//! 3. The signature must verify ([`KeyMaterialRequest::verify`]).
//! 4. `requestingUser` must equal the BasicCredential identity of
//!    `requesterCredential` (decision mimid-1wgh.6.1), and the `From`
//!    domain must be that identity's domain (decision mimid-1wgh.6.9).
//! 5. `roomId` must name a room hosted here; otherwise, absent `roomId`
//!    included, the request gets [`HubError::NoSuchRoom`] (decision
//!    mimid-1wgh.6.63).
//! 6. Room policy must let `requestingUser` add participants
//!    ([`policy::authorize_key_material`]).
//! 7. The required components are the ones the room's current
//!    GroupContext requires in its `app_components` list
//!    (mls-extensions-11 §5), with any the request already named
//!    ([`Hub::key_material_requiring`]): INVENTED, NOT FROM SPEC, decision
//!    mimid-1wgh.355. Over [`MAX_REQUIRED_COMPONENTS`] none are asked for.
//! 8. A target user at this provider is served in-process by the
//!    [`LocalKeyMaterial`] the hub was given ([`Hub::with_local_key_material`]),
//!    with the hub's domain as `From` and the required components, and its
//!    response is returned as is (decision mimid-1wgh.7.11). A hub given
//!    none answers [`HubError::NotConfigured`] (decision mimid-1wgh.6.64).
//! 9. The request bytes, as received, go to the target user's provider
//!    ([`PeerClient::key_material`](crate::peer::PeerClient::key_material)),
//!    with the required components in its #190 extensions if that peer
//!    speaks that profile; its `200` body must decode as a
//!    [`KeyMaterialResponse`] and is returned as received.
//!
//! A request refused at steps 2 to 4, 6 or 7 (a room whose required
//! components cannot be read) gets a `noConsent` response
//! with no clients: §5.2 defines no code for a refusal by the hub, and
//! `noConsent` is its catch-all (decision mimid-1wgh.6.62). Nothing is
//! written. A failure of the target provider is [`HubError::Peer`] or
//! [`HubError::InvalidPeerResponse`] (decision mimid-1wgh.6.64).
//!
//! # Limitations
//!
//! - The credential is a BasicCredential that nothing binds to the
//!   signature key, so the requester is whoever its provider says. `From`
//!   is authenticated in the `mimid` binary ([`crate::provider_auth`]), so
//!   only a user's own provider can claim to be that user; a peer set to
//!   `observe`, or a spoofed DNS key with `require_dnssec` off, gets past
//!   that (decision mimid-1wgh.6.9, as revised 2026-12-06).
//! - The hub does not record the KeyPackageRefs it relays (§4.3.1);
//!   Welcomes are routed by the domains of added users instead (decision
//!   mimid-1wgh.6.10).
//! - Key material for users of this provider is served only if the hub
//!   was given a [`LocalKeyMaterial`].
//! - The relayed response is checked to decode, not to answer for the
//!   target user, and its KeyPackages are not verified, nor checked
//!   against the required components.
//! - A protocol-07 peer is not told the required components, and the
//!   room's `safe_aad` requirement is told to nobody (decision
//!   mimid-1wgh.355).

use std::future::Future;
use std::pin::Pin;

use mimi_mls::tls_codec::{Deserialize, Serialize};
use mimi_protocol::{
    IdentifierUri, KeyMaterialRequest, KeyMaterialResponse, KeyMaterialUserCode,
    MAX_REQUIRED_COMPONENTS, Protocol, RequiredComponents,
};
use mimid_telemetry::refusals::Refusal;

use super::policy;
use super::state::{identity_domain, room_state};
use super::{Hub, HubError};
use crate::config::Domain;
use crate::peer::PeerError;

/// Why a [`LocalKeyMaterial`] failed.
pub type LocalKeyMaterialError = Box<dyn std::error::Error + Send + Sync>;

/// The future a [`LocalKeyMaterial`] returns.
pub type LocalKeyMaterialFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Vec<u8>, LocalKeyMaterialError>> + Send + 'a>>;

/// Serves keyMaterial for users of the hub's own provider: the follower
/// side of the same server (decision mimid-1wgh.7.11).
pub trait LocalKeyMaterial: Send + Sync {
    /// Answers the TLS-encoded `KeyMaterialRequest` `request` for
    /// `target_user`, a user of this provider, as if it had arrived from
    /// `from`, serving only KeyPackages whose LeafNode lists every
    /// component in `required_components` (decision mimid-1wgh.355).
    /// Returns the TLS-encoded `KeyMaterialResponse`.
    fn key_material<'a>(
        &'a self,
        target_user: &'a str,
        from: &'a Domain,
        request: &'a [u8],
        required_components: &'a [u16],
    ) -> LocalKeyMaterialFuture<'a>;
}

/// Runs [`Hub::key_material`].
pub(super) async fn key_material(
    hub: &Hub,
    target_user: &str,
    from: &Domain,
    request: &[u8],
    requested: &[u16],
) -> Result<Vec<u8>, HubError> {
    let decoded =
        KeyMaterialRequest::tls_deserialize_exact(request).map_err(HubError::InvalidRequest)?;
    let tbs = decoded.tbs();
    if tbs.target_user.as_str() != target_user {
        return refuse(target_user, "targetUser is not the request path's");
    }
    if decoded.verify().is_err() {
        return refuse(target_user, "signature does not verify");
    }
    let Some(identity) = tbs.requester_credential.identity() else {
        return refuse(target_user, "requesterCredential is not a BasicCredential");
    };
    // Decision mimid-1wgh.6.1.
    if identity != tbs.requesting_user.as_str().as_bytes() {
        return refuse(target_user, "requestingUser is not the credential identity");
    }
    // Decision mimid-1wgh.6.9 as revised: `from` is the authenticated
    // provider (crate::provider_auth).
    if identity_domain(identity).as_ref() != Some(from) {
        return refuse(target_user, "From domain is not the requester's domain");
    }
    crate::hub::note_non_user_uri("requestingUser", identity);

    let required = {
        // A `&Room` must not live across an await, and neither the room
        // nor the gate may be held across the request to the peer.
        let _gate = hub.gate.read().await;
        // An absent roomId names no hosted room (decision mimid-1wgh.6.63).
        let held = hub.hold(tbs.room_id.as_str()).await?;
        let room = held.get()?;
        let state = match room_state(&room.observer, tbs.room_id.as_str()) {
            Ok(state) => state,
            Err(error) => {
                tracing::warn!(
                    name: "key_material_policy_unusable",
                    room_id = tbs.room_id.as_str(),
                    error = &error as &dyn std::error::Error,
                    "room policy state unusable; keyMaterial refused"
                );
                return refuse(target_user, "room policy state unusable");
            }
        };
        if let Err(denied) = policy::authorize_key_material(&state, identity) {
            tracing::debug!(
                room_id = tbs.room_id.as_str(),
                denied = &denied as &dyn std::error::Error,
                "keyMaterial refused by room policy"
            );
            return no_consent(target_user);
        }
        // Decision mimid-1wgh.355.
        let room_requires = match room.observer.required_app_components() {
            Ok(ids) => ids,
            Err(error) => {
                tracing::warn!(
                    name: "key_material_components_unusable",
                    room_id = tbs.room_id.as_str(),
                    error = &error as &dyn std::error::Error,
                    "room's required components unreadable; keyMaterial refused"
                );
                return refuse(target_user, "room's required components unreadable");
            }
        };
        required_components(tbs.room_id.as_str(), requested, &room_requires)
    };

    // Routed by the RFC 3986 §6.2.2 normal form, so an uppercase host still
    // reaches its provider (decision mimid-1wgh.52); the path keeps the
    // signed form, which the target's provider checks byte for byte.
    let Some(target_domain) =
        identity_domain(super::state::normalized_for_lookup(target_user, "targetUser").as_bytes())
    else {
        return refuse(target_user, "targetUser names no provider domain");
    };
    if target_domain == hub.domain {
        // Decision mimid-1wgh.7.11; without a server, decision
        // mimid-1wgh.6.64.
        let local = hub
            .local_key_material
            .as_ref()
            .ok_or(HubError::NotConfigured("keyMaterial for local users"))?;
        let response = local
            .key_material(target_user, &hub.domain, request, &required)
            .await
            .map_err(HubError::LocalKeyMaterial)?;
        tracing::info!(
            name: "key_material_served_locally",
            room_id = tbs.room_id.as_str(),
            "keyMaterial served locally"
        );
        return Ok(response);
    }
    let peers = hub
        .peers
        .as_ref()
        .ok_or_else(|| HubError::Peer(PeerError::UnknownPeer(target_domain.clone())))?;
    let response = peers
        .key_material(&target_domain, target_user, request.to_vec(), &required)
        .await
        .map_err(HubError::Peer)?;
    // Read as the requester does (bead mimid-1wgh.46.1.7.1): a known
    // peer divergence is relayed as sent, and noted.
    let (relayed, divergence) = KeyMaterialResponse::decode_for_requester(response.as_slice())
        .map_err(HubError::InvalidPeerResponse)?;
    if let Some(divergence) = divergence {
        // One line per window: a target provider can answer any number
        // of keyMaterial requests this way (bead mimid-hehk.199). Not
        // `peer_deviation`: the peer-posture catalogue has no kind for
        // this, and the event's name is what an operator alerts on.
        if let Some(suppressed) = Refusal::KeyMaterialPeerDivergence.count() {
            tracing::warn!(
                name: "key_material_peer_divergence",
                room_id = tbs.room_id.as_str(),
                target_domain = %target_domain,
                ?divergence,
                suppressed,
                "keyMaterial answer departs from protocol-07 §5.2; relayed as sent"
            );
        }
    }
    tracing::info!(
        name: "key_material_relayed",
        room_id = tbs.room_id.as_str(),
        target_domain = %target_domain,
        user_status = ?relayed.user_status,
        clients = relayed.clients.len(),
        "keyMaterial relayed"
    );
    if *from == hub.domain
        && matches!(
            relayed.user_status,
            KeyMaterialUserCode::Success | KeyMaterialUserCode::PartialSuccess
        )
    {
        note_consent(
            hub,
            &target_domain,
            tbs.requesting_user.as_str(),
            target_user,
        )
        .await;
    }
    Ok(response)
}

/// docs/design/peer-posture.md §6 `consent_granted_without_update`: the
/// peer `target_domain` served KeyPackages of `target_user` to this
/// provider's `requester`, who had asked the target's consent
/// (protocol-07 §5.7 requestConsent) and was sent no updateConsent grant
/// for it. The drafts allow consent by other means (§8), so it is
/// *surprising*. A store failure leaves it unobserved.
async fn note_consent(hub: &Hub, target_domain: &Domain, requester: &str, target_user: &str) {
    use mimid_telemetry::peer_deviation::Kind;
    let requester = super::state::normalized_for_lookup(requester, "requestingUser");
    let target = super::state::normalized_for_lookup(target_user, "targetUser");
    let records = match hub.store.consent_records(&requester).await {
        Ok(records) => records,
        Err(error) => {
            tracing::debug!(
                error = &error as &dyn std::error::Error,
                "consent records unreadable; consent not compared"
            );
            return;
        }
    };
    let pair: Vec<_> = records
        .iter()
        .filter(|record| record.requester_uri == *requester && record.target_uri == *target)
        .collect();
    let asked = pair.iter().any(|record| record.requested);
    let granted = pair
        .iter()
        .any(|record| record.decision == Some(crate::store::ConsentDecision::Grant));
    if asked && !granted {
        let kind = Kind::ConsentGrantedWithoutUpdate;
        hub.posture
            .observe(target_domain, kind, kind.class(), None)
            .await;
    }
}

/// The components to ask the target for: those the room requires and
/// those the request named, sorted, or none if they are more than
/// [`MAX_REQUIRED_COMPONENTS`] (decision mimid-1wgh.355). Asking for none
/// leaves the room's own validation of the Add to refuse an unfit
/// KeyPackage, as under protocol-07.
fn required_components(room_id: &str, requested: &[u16], room_requires: &[u16]) -> Vec<u16> {
    let ids = requested.iter().chain(room_requires).copied();
    match RequiredComponents::new(ids) {
        Ok(required) => required.components().to_vec(),
        Err(_) if requested.is_empty() && room_requires.is_empty() => Vec::new(),
        Err(_) => {
            tracing::warn!(
                name: "key_material_components_over_cap",
                room_id,
                requested = requested.len(),
                room_requires = room_requires.len(),
                cap = MAX_REQUIRED_COMPONENTS,
                "too many required components to ask for; asking for none"
            );
            Vec::new()
        }
    }
}

/// Logs why a request is refused and answers `noConsent` (decision
/// mimid-1wgh.6.62).
fn refuse(target_user: &str, reason: &str) -> Result<Vec<u8>, HubError> {
    tracing::debug!(reason, "keyMaterial refused");
    no_consent(target_user)
}

/// The encoded `noConsent` response for `target_user`, with no clients
/// (protocol-07 §5.2: "MUST NOT populate the clients list").
fn no_consent(target_user: &str) -> Result<Vec<u8>, HubError> {
    // An unparsable path value is answered with an empty userUri.
    let user_uri = IdentifierUri::new(target_user).unwrap_or_default();
    KeyMaterialResponse {
        protocol: Protocol::Mls10,
        user_status: KeyMaterialUserCode::NoConsent,
        user_uri,
        clients: Vec::new(),
    }
    .tls_serialize_detached()
    .map_err(HubError::Encode)
}
