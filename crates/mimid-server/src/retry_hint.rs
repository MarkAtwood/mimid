//! The retry hint a target provider gives for a client with no key
//! material left, both ways (bead mimid-1wgh.55.7; decision
//! mimid-1wgh.356, INVENTED, NOT FROM SPEC).
//!
//! The hint is a [`RetryHint`] in a `keyMaterialExhausted` client's #190
//! `client_key_material_extensions` (decision mimid-1wgh.353), sent only
//! to a peer configured for [`WireProfile::Extensions190`]:
//!
//! - Serving: [`hinted`] puts [`KEY_MATERIAL_RETRY_AFTER_S`] on every
//!   exhausted client of an answer this provider gives about its own
//!   users.
//! - Asking: [`RetryHolds`], which [`crate::peer::PeerClient`] keeps,
//!   holds an answer whose every client is exhausted and hinted until the
//!   earliest hint runs out, and answers the same request with it
//!   without asking the peer. A request is per user, not per client, so
//!   that is the only time waiting saves a request.
//!
//! # Limitations
//!
//! - The hint sent is a constant, not an estimate for the client: the
//!   follower that serves keyMaterial does not see whether the client's
//!   agent is connected (decision mimid-1wgh.356).
//! - A hub relaying a third provider's answer does not pass that
//!   provider's hints on, nor a hold's remaining time.
//! - Holds live in memory and are lost on restart, which only costs a
//!   request each.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use mimi_mls::wire::AppDataDictionary;
use mimi_protocol::{
    ClientKeyMaterial, KeyMaterialRequest, KeyMaterialResponse, ReceivedExtensions, RetryHint,
    WireProfile,
};

use crate::config::Domain;
use crate::hub::{Clock, SystemClock};

/// The seconds this provider tells a #190 requester to wait before asking
/// again for a client of its own that has no KeyPackage left (INVENTED,
/// NOT FROM SPEC; decision mimid-1wgh.356).
///
/// An online client hears this provider's KeyPackage change notice on its
/// live stream and tops its KeyPackages up after its next sync round,
/// and runs a round at least every `sync_interval_ms` without one
/// (mimid-agent's default, 30 s). Sixty seconds is two such intervals,
/// with room for the publish. For an offline client nothing predicts its
/// return; the hint then only limits how often a requester asks.
pub const KEY_MATERIAL_RETRY_AFTER_S: u32 = 60;

/// The most answers a [`RetryHolds`] keeps (INVENTED, NOT FROM SPEC;
/// decision mimid-1wgh.356). When full, expired holds are dropped first;
/// if it is still full, a new answer is not held, and its request is
/// asked again next time, as under protocol-07.
pub const MAX_HELD_RETRY_HINTS: usize = 1024;

/// The longest answer a [`RetryHolds`] keeps, in bytes (INVENTED, NOT
/// FROM SPEC; decision mimid-1wgh.356). An answer whose clients are all
/// exhausted carries no KeyPackage, so an honest one is far shorter; a
/// longer one is not held.
pub const MAX_HELD_ANSWER_LEN: usize = 16 * 1024;

/// `answer`, this provider's protocol-07 keyMaterial response about its
/// own user, encoded for a requester speaking `profile`, with a
/// [`RetryHint`] of [`KEY_MATERIAL_RETRY_AFTER_S`] on every
/// `keyMaterialExhausted` client when that profile carries one (decision
/// mimid-1wgh.356).
///
/// # Errors
///
/// A tls_codec error if `answer` does not decode or the result cannot be
/// encoded.
pub fn hinted(answer: &[u8], profile: WireProfile) -> Result<Vec<u8>, mimi_mls::tls_codec::Error> {
    // HavenDiv12 has no #190 extension dictionaries, so it carries no
    // retry hint either (decision mimid-1wgh.389).
    if !profile.has_extension_fields() {
        return Ok(answer.to_vec());
    }
    let (response, _) = KeyMaterialResponse::decode(WireProfile::Draft07, answer)?;
    let exhausted = |client: &ClientKeyMaterial| {
        matches!(client, ClientKeyMaterial::KeyMaterialExhausted { .. })
    };
    if !response.clients.iter().any(exhausted) {
        return response.encode(profile, &[]);
    }
    let hint = RetryHint::new(KEY_MATERIAL_RETRY_AFTER_S)
        .map_err(|error| mimi_mls::tls_codec::Error::EncodingError(error.to_string()))?
        .to_dictionary()?;
    let extensions: Vec<AppDataDictionary> = response
        .clients
        .iter()
        .map(|client| {
            if exhausted(client) {
                hint.clone()
            } else {
                AppDataDictionary::default()
            }
        })
        .collect();
    response.encode(profile, &extensions)
}

/// Whom a held answer is for: consent is per requester and per room
/// (protocol-07 §5.2 `noConsent`, `noConsentForThisRoom`), so an answer
/// held for one must not reach another.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct HoldKey {
    peer: Domain,
    target_user: String,
    requesting_user: String,
    room_id: String,
}

#[derive(Debug)]
struct Hold {
    /// When the peer may be asked again, in [`Clock`] milliseconds.
    until_ms: u64,
    /// The answer, protocol-07 bytes, as the caller got it.
    answer: Vec<u8>,
}

/// The answers held because a peer said when to ask again (decision
/// mimid-1wgh.356).
pub struct RetryHolds {
    clock: Arc<dyn Clock>,
    holds: Mutex<BTreeMap<HoldKey, Hold>>,
}

impl std::fmt::Debug for RetryHolds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let held = self
            .holds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("RetryHolds").field("held", &held).finish()
    }
}

impl Default for RetryHolds {
    fn default() -> Self {
        Self::new(Arc::new(SystemClock))
    }
}

impl RetryHolds {
    /// No holds, timed by `clock`.
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            holds: Mutex::new(BTreeMap::new()),
        }
    }

    fn key(peer: &Domain, request: &KeyMaterialRequest) -> HoldKey {
        let tbs = request.tbs();
        HoldKey {
            peer: peer.clone(),
            target_user: tbs.target_user.as_str().to_owned(),
            requesting_user: tbs.requesting_user.as_str().to_owned(),
            room_id: tbs.room_id.as_str().to_owned(),
        }
    }

    /// The answer held for `request` to `peer`, if its hint has not run
    /// out: the caller answers with it and does not ask the peer.
    pub fn held(&self, peer: &Domain, request: &KeyMaterialRequest) -> Option<Vec<u8>> {
        let key = Self::key(peer, request);
        let now = self.clock.now_ms();
        let mut holds = self.holds.lock().unwrap_or_else(PoisonError::into_inner);
        match holds.get(&key) {
            Some(hold) if now < hold.until_ms => Some(hold.answer.clone()),
            Some(_) => {
                holds.remove(&key);
                None
            }
            None => None,
        }
    }

    /// Notes `answer`, the protocol-07 bytes `peer` answered `request`
    /// with, and `extensions`, each client's as received: held if it
    /// lists at least one client, every one `keyMaterialExhausted` with a
    /// valid [`RetryHint`], until the earliest hint runs out; any other
    /// answer clears the request's hold. A malformed hint is logged and
    /// counts as none. Returns the seconds held for, if held.
    pub fn record(
        &self,
        peer: &Domain,
        request: &KeyMaterialRequest,
        answer: &[u8],
        extensions: &[ReceivedExtensions],
    ) -> Option<u32> {
        let key = Self::key(peer, request);
        let wait = earliest_hint(peer, answer, extensions);
        let mut holds = self.holds.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(seconds) = wait else {
            holds.remove(&key);
            return None;
        };
        if answer.len() > MAX_HELD_ANSWER_LEN {
            holds.remove(&key);
            tracing::debug!(
                peer = %peer,
                answer_len = answer.len(),
                max = MAX_HELD_ANSWER_LEN,
                "peer's hinted keyMaterial answer is too long to hold; not held"
            );
            return None;
        }
        let now = self.clock.now_ms();
        if !holds.contains_key(&key) && holds.len() >= MAX_HELD_RETRY_HINTS {
            holds.retain(|_, hold| now < hold.until_ms);
            if holds.len() >= MAX_HELD_RETRY_HINTS {
                tracing::debug!(
                    peer = %peer,
                    max = MAX_HELD_RETRY_HINTS,
                    "too many keyMaterial answers held; not held"
                );
                return None;
            }
        }
        let until_ms = now.saturating_add(u64::from(seconds) * 1000);
        holds.insert(
            key,
            Hold {
                until_ms,
                answer: answer.to_vec(),
            },
        );
        Some(seconds)
    }
}

/// The earliest retry hint in `answer`, if it lists at least one client
/// and every one is `keyMaterialExhausted` with a valid hint.
fn earliest_hint(peer: &Domain, answer: &[u8], extensions: &[ReceivedExtensions]) -> Option<u32> {
    // Read as the requester does: Haven's partialSuccess with no client
    // served (bead mimid-1wgh.46.1.7.1) holds like noCompatibleMaterial.
    let (response, _) = KeyMaterialResponse::decode_for_requester(answer).ok()?;
    if response.clients.is_empty() || response.clients.len() != extensions.len() {
        return None;
    }
    let mut earliest: Option<u32> = None;
    for (client, received) in response.clients.iter().zip(extensions) {
        let hint = match RetryHint::from_dictionary(received.dictionary()) {
            None => None,
            Some(Ok(hint)) => Some(hint),
            Some(Err(error)) => {
                tracing::debug!(
                    peer = %peer,
                    client_uri = client.client_uri().as_str(),
                    error = &error as &dyn std::error::Error,
                    "peer sent a malformed retry hint; ignored"
                );
                None
            }
        };
        let exhausted = matches!(client, ClientKeyMaterial::KeyMaterialExhausted { .. });
        let (true, Some(hint)) = (exhausted, hint) else {
            return None;
        };
        earliest = Some(earliest.map_or(hint.retry_after(), |e| e.min(hint.retry_after())));
    }
    earliest
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use mimi_mls::label::SignatureKeyPair;
    use mimi_mls::tls_codec::Deserialize as _;
    use mimi_mls::wire::{CipherSuite, Credential, RequiredCapabilities, SignaturePublicKey};
    use mimi_protocol::{IdentifierUri, KeyMaterialRequestTbs, KeyMaterialUserCode, Protocol};

    use super::*;

    const T0: u64 = 1_700_000_000_000;
    const CATHY: &str = "mimi://c.example/u/cathy";

    #[derive(Debug)]
    struct TestClock(AtomicU64);

    impl TestClock {
        fn new(now_ms: u64) -> Self {
            Self(AtomicU64::new(now_ms))
        }

        fn set(&self, now_ms: u64) {
            self.0.store(now_ms, Ordering::SeqCst);
        }
    }

    impl Clock for TestClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    fn domain(name: &str) -> Domain {
        Domain::try_from(name.to_owned()).unwrap()
    }

    fn uri(text: &str) -> IdentifierUri {
        IdentifierUri::new(text).unwrap()
    }

    /// A signed request from alice for cathy in `room`. `record` reads
    /// only its TBS, so the key is fresh.
    fn request(room: &str) -> KeyMaterialRequest {
        let requester = b"mimi://a.example/u/alice";
        let pair = SignatureKeyPair::generate().unwrap();
        let opaque =
            |bytes: &[u8]| [vec![u8::try_from(bytes.len()).unwrap()], bytes.to_vec()].concat();
        let key =
            SignaturePublicKey::tls_deserialize_exact(opaque(pair.verification_key())).unwrap();
        let credential =
            Credential::tls_deserialize_exact([&[0x00, 0x01][..], &opaque(requester)].concat())
                .unwrap();
        KeyMaterialRequestTbs {
            protocol: Protocol::Mls10,
            requesting_user: uri(std::str::from_utf8(requester).unwrap()),
            target_user: uri(CATHY),
            room_id: uri(room),
            acceptable_ciphersuites: vec![
                CipherSuite::tls_deserialize_exact([0x00, 0x01]).unwrap(),
            ],
            required_capabilities: RequiredCapabilities::tls_deserialize_exact([0, 0, 0]).unwrap(),
            requester_signature_key: key,
            requester_credential: credential,
        }
        .sign(&pair)
        .unwrap()
    }

    /// A protocol-07 answer whose one client is exhausted, with its URI
    /// padded by `padding` octets.
    fn answer_with_padding(padding: usize) -> Vec<u8> {
        let response = KeyMaterialResponse {
            protocol: Protocol::Mls10,
            user_status: KeyMaterialUserCode::NoCompatibleMaterial,
            user_uri: uri(CATHY),
            clients: vec![ClientKeyMaterial::KeyMaterialExhausted {
                client_uri: uri(&format!("mimi://c.example/u/{}", "a".repeat(padding))),
            }],
        };
        response.encode(WireProfile::Draft07, &[]).unwrap()
    }

    /// A valid answer of exactly `target` octets.
    fn answer_of_len(target: usize) -> Vec<u8> {
        for padding in target.saturating_sub(128)..=target {
            let answer = answer_with_padding(padding);
            if answer.len() == target {
                return answer;
            }
        }
        panic!("no valid {target}-octet answer found");
    }

    fn hints(seconds: u32) -> Vec<ReceivedExtensions> {
        vec![
            RetryHint::new(seconds)
                .unwrap()
                .to_dictionary()
                .unwrap()
                .into(),
        ]
    }

    #[test]
    fn an_answer_at_the_length_limit_is_held_and_a_longer_one_is_not() {
        let holds = RetryHolds::new(Arc::new(TestClock::new(T0)));
        let request = request("mimi://a.example/r/one");
        let peer = domain("b.example");

        let at = answer_of_len(MAX_HELD_ANSWER_LEN);
        assert!(KeyMaterialResponse::decode_for_requester(&at).is_ok());
        assert_eq!(holds.record(&peer, &request, &at, &hints(60)), Some(60));
        assert_eq!(holds.held(&peer, &request), Some(at));

        let past = answer_of_len(MAX_HELD_ANSWER_LEN + 1);
        assert!(KeyMaterialResponse::decode_for_requester(&past).is_ok());
        assert_eq!(holds.record(&peer, &request, &past, &hints(60)), None);
        assert!(holds.held(&peer, &request).is_none());
        assert!(holds.holds.lock().unwrap().is_empty());
    }

    #[test]
    fn a_full_hold_table_refuses_a_new_answer_and_keeps_the_old_ones() {
        let holds = RetryHolds::new(Arc::new(TestClock::new(T0)));
        let request = request("mimi://a.example/r/one");
        let answer = answer_with_padding(100);
        for i in 0..MAX_HELD_RETRY_HINTS {
            let peer = domain(&format!("p{i}.example"));
            assert_eq!(holds.record(&peer, &request, &answer, &hints(60)), Some(60));
        }
        assert_eq!(holds.holds.lock().unwrap().len(), MAX_HELD_RETRY_HINTS);

        let extra = domain("extra.example");
        assert_eq!(holds.record(&extra, &request, &answer, &hints(60)), None);
        assert_eq!(holds.holds.lock().unwrap().len(), MAX_HELD_RETRY_HINTS);
        assert!(holds.held(&extra, &request).is_none());
        assert!(
            holds.held(&domain("p0.example"), &request).is_some(),
            "an unexpired hold is not evicted"
        );
    }

    #[test]
    fn expired_holds_are_dropped_before_a_new_answer_is_refused() {
        let clock = Arc::new(TestClock::new(T0));
        let holds = RetryHolds::new(clock.clone());
        let request = request("mimi://a.example/r/one");
        let answer = answer_with_padding(100);
        assert_eq!(
            holds.record(&domain("p0.example"), &request, &answer, &hints(1)),
            Some(1)
        );
        for i in 1..MAX_HELD_RETRY_HINTS {
            let peer = domain(&format!("p{i}.example"));
            assert_eq!(holds.record(&peer, &request, &answer, &hints(60)), Some(60));
        }
        assert_eq!(holds.holds.lock().unwrap().len(), MAX_HELD_RETRY_HINTS);

        // p0's one-second hint has run out; the rest have not.
        clock.set(T0 + 1_000);
        let extra = domain("extra.example");
        assert_eq!(
            holds.record(&extra, &request, &answer, &hints(60)),
            Some(60),
            "the expired hold is dropped and the new one fits"
        );
        assert_eq!(holds.holds.lock().unwrap().len(), MAX_HELD_RETRY_HINTS);
        assert!(holds.held(&domain("p0.example"), &request).is_none());
        assert!(holds.held(&domain("p1.example"), &request).is_some());
        assert!(holds.held(&extra, &request).is_some());

        // Still full of unexpired holds: another new one is refused.
        let another = domain("another.example");
        assert_eq!(holds.record(&another, &request, &answer, &hints(60)), None);
        assert_eq!(holds.holds.lock().unwrap().len(), MAX_HELD_RETRY_HINTS);
        assert!(holds.held(&another, &request).is_none());
    }
}
