//! Received attachments whose fetch failed for a reason that may pass
//! (bead mimid-1wgh.14.5), retried on later syncs.
//!
//! A message is stored, and the agent's delivery acknowledged, even when
//! an attachment of it cannot be fetched: the message cannot be decrypted
//! again, and its text should not wait for a file. The ExternalPart (its
//! URL, key, nonce and hash: everything needed to fetch and open it) is
//! kept as a [`PendingAttachment`], in the plaintext store beside the
//! messages, and each sync retries the ones that are due, after its
//! rounds and without the agent's lock ([`crate::sync`]). A fetch that
//! succeeds adds the attachment to its message. One that fails for good
//! (refused, not found, expired, or content that does not open) is given
//! up, as is one still failing after [`MAX_ATTEMPTS`].
//!
//! The wait before the next attempt is drawn from `[c / 2, c]`, `c`
//! doubling from [`FIRST_DELAY_SECS`] to [`MAX_DELAY_SECS`] with each
//! failed attempt, or is the server's `retryAfter` if that is longer
//! ([`delay_after`]).
//!
//! Which failures may pass: the live stream to the server failed or timed
//! out, or the server answered `serverFail`, `serverUnavailable` or
//! `rateLimited` (it, the provider or the hub behind it was down or
//! busy) or `unauthorized` (the token failed, which a new one mends, as
//! `AgentError::request_outcome` reads it; bead mimid-hehk.264), or the
//! blob store could not be written. Everything else is final.
//!
//! The ExternalPart holds the attachment's key, so it is never logged; it
//! lives only in the 0600 plaintext store, which already holds the
//! messages it decrypts.
//!
//! The entries are bounded per room as well as in all (bead
//! mimid-hehk.296): one room's share is [`per_room`] of the rooms the
//! user is in, and the total is at most [`MAX_PENDING`]. When a failed
//! fetch of another room would pass the total, the newest entry of the
//! room holding the most is dropped instead of the new one, so a room
//! whose members keep failing cannot make every other room's fetches be
//! given up. A room holding the most keeps its entries and its own new
//! failures are given up, which is the one-room behaviour.
//!
//! # Limitations
//!
//! - Retries happen only when the agent syncs: an idle agent does not
//!   retry.
//! - At most [`MAX_PENDING`] are kept, each room's fair share
//!   ([`per_room`]) computed from the rooms the user is in; past that a
//!   failed fetch is given up at once, unless another room holds more,
//!   whose newest entry it replaces.
//! - A retried attachment is appended to its message's attachments, so
//!   the order can differ from the sender's.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mimid_agent_core::backoff::Backoff;
use mimid_agent_core::{AgentError, ExternalPart, code};
use serde::{Deserialize, Serialize};

/// The most fetch attempts for one attachment, the first included.
/// INVENTED, NOT FROM SPEC.
pub const MAX_ATTEMPTS: u32 = 12;

/// The ceiling of the wait after the first failed attempt; it doubles
/// after each ([`delay_after`]). INVENTED, NOT FROM SPEC.
pub const FIRST_DELAY_SECS: u64 = 30;

/// The longest ceiling of the wait between attempts. INVENTED, NOT FROM
/// SPEC.
pub const MAX_DELAY_SECS: u64 = 3600;

/// The schedule of waits between attempts.
const BACKOFF: Backoff = Backoff::new(
    Duration::from_secs(FIRST_DELAY_SECS),
    Duration::from_secs(MAX_DELAY_SECS),
);

/// The most attachments kept for retry. INVENTED, NOT FROM SPEC.
pub const MAX_PENDING: usize = 256;

/// One room's fair share of [`MAX_PENDING`] when the user is in `rooms`
/// rooms: the total divided by the rooms, rounded up so that the shares
/// cover it, at least one, and never more than the single-room limit.
/// INVENTED, NOT FROM SPEC (bead mimid-hehk.296).
#[must_use]
pub fn per_room(rooms: usize) -> usize {
    MAX_PENDING.div_ceil(rooms.max(1))
}

/// The most attachments kept for retry in all, for a user in `rooms`
/// rooms: the rooms' shares, but never more than [`MAX_PENDING`], the
/// existing limit where it is tighter. One room keeps the behaviour it
/// had: [`MAX_PENDING`]. INVENTED, NOT FROM SPEC (bead mimid-hehk.296).
#[must_use]
pub fn max_pending(rooms: usize) -> usize {
    per_room(rooms)
        .saturating_mul(rooms.max(1))
        .min(MAX_PENDING)
}

/// The most retries one sync makes. INVENTED, NOT FROM SPEC.
pub const MAX_RETRIES_PER_SYNC: usize = 8;

/// Whether a failed fetch may succeed later (see the module
/// documentation).
#[must_use]
pub fn may_pass(error: &AgentError) -> bool {
    match error {
        // The stream to the server failed or timed out.
        AgentError::Stream { .. } => true,
        // The server, or the provider it asked, failed or was busy (the
        // codes the server gives where a 5xx, 408 or 429 came back), or
        // the token failed, which a new one mends (bead mimid-hehk.264).
        AgentError::Method { kind, .. } => matches!(
            kind.as_str(),
            code::SERVER_FAIL | code::SERVER_UNAVAILABLE | code::RATE_LIMITED | code::UNAUTHORIZED
        ),
        _ => false,
    }
}

/// Seconds since the UNIX epoch.
#[must_use]
pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The wait, in seconds, after `attempts` failed attempts, the last
/// answered with `retry_after` (a server's `retryAfter`, in seconds):
/// drawn from `[ceiling / 2, ceiling]`, the ceiling doubling from
/// [`FIRST_DELAY_SECS`] up to [`MAX_DELAY_SECS`], and at least
/// `retry_after` ([`mimid_agent_core::backoff`]).
#[must_use]
pub fn delay_after(attempts: u32, retry_after: Option<u64>) -> u64 {
    BACKOFF
        .delay(attempts, retry_after.map(Duration::from_secs))
        .as_secs()
}

/// The `retryAfter` the server gave with `error`, in seconds.
#[must_use]
pub fn retry_after(error: &AgentError) -> Option<u64> {
    match error {
        AgentError::Method { retry_after, .. } => *retry_after,
        _ => None,
    }
}

/// An attachment waiting for another fetch.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingAttachment {
    /// The id of the message it belongs to (its JMAP Message id in
    /// mimid-agent-jmap's store).
    pub message: String,
    /// The room the message came from.
    pub room: String,
    /// Its position among the message's attachments, from 1, for reports.
    pub number: u32,
    /// The ExternalPart.
    pub part: StoredPart,
    /// The attempts so far.
    pub attempts: u32,
    /// When the next attempt is due, in seconds since the UNIX epoch.
    pub next_try: u64,
    /// AV metadata hint for the fetched attachment
    /// (draft-mahy-mimi-av-metadata-02 §3), kept so a retry applies the
    /// same hints the first fetch would have.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u64>,
    /// AV metadata hint: the image or video height in pixels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u64>,
    /// AV metadata hint: the audio or video duration in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration: Option<u64>,
    /// AV metadata hint: the accessibility text for the media.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alt: Option<String>,
}

impl std::fmt::Debug for PendingAttachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Not the part: it holds the key.
        f.debug_struct("PendingAttachment")
            .field("message", &self.message)
            .field("number", &self.number)
            .field("attempts", &self.attempts)
            .field("next_try", &self.next_try)
            .finish_non_exhaustive()
    }
}

impl PendingAttachment {
    /// A new entry for `part`, after its first failed attempt.
    #[must_use]
    pub fn new(message: String, room: String, number: u32, part: &ExternalPart) -> Self {
        Self {
            message,
            room,
            number,
            part: StoredPart::from(part),
            attempts: 1,
            next_try: now_secs().saturating_add(delay_after(1, None)),
            width: None,
            height: None,
            duration: None,
            alt: None,
        }
    }
}

/// An ExternalPart (mimi-content-10 §4.5) as JSON; octet strings in hex.
/// It holds the attachment's key, so it has no `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredPart {
    content_type: String,
    url: String,
    expires: u32,
    size: u64,
    enc_alg: u16,
    key: String,
    nonce: String,
    aad: String,
    hash_alg: u8,
    content_hash: String,
    description: String,
    filename: String,
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

impl From<&ExternalPart> for StoredPart {
    fn from(part: &ExternalPart) -> Self {
        Self {
            content_type: part.content_type.clone(),
            url: part.url.clone(),
            expires: part.expires,
            size: part.size,
            enc_alg: part.enc_alg,
            key: to_hex(&part.key),
            nonce: to_hex(&part.nonce),
            aad: to_hex(&part.aad),
            hash_alg: part.hash_alg,
            content_hash: to_hex(&part.content_hash),
            description: part.description.clone(),
            filename: part.filename.clone(),
        }
    }
}

impl StoredPart {
    /// The ExternalPart back, or `None` if a hex field was altered.
    #[must_use]
    pub fn external_part(&self) -> Option<ExternalPart> {
        Some(ExternalPart {
            content_type: self.content_type.clone(),
            url: self.url.clone(),
            expires: self.expires,
            size: self.size,
            enc_alg: self.enc_alg,
            key: from_hex(&self.key)?,
            nonce: from_hex(&self.nonce)?,
            aad: from_hex(&self.aad)?,
            hash_alg: self.hash_alg,
            content_hash: from_hex(&self.content_hash)?,
            description: self.description.clone(),
            filename: self.filename.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bead mimid-1wgh.177.1.40.8 (regression): the wait after a failed
    /// attempt is drawn from `[ceiling / 2, ceiling]`, the ceiling
    /// doubling from [`FIRST_DELAY_SECS`] up to [`MAX_DELAY_SECS`], so
    /// the agents of a provider that comes back do not all retry at
    /// once. Before, it was the ceiling itself, every time.
    #[test]
    fn the_wait_is_jittered_and_doubles_from_thirty_seconds_up_to_an_hour() {
        let ceilings = [30, 60, 120, 240, 480, 960, 1920, 3600, 3600];
        for (attempts, ceiling) in (1..).zip(ceilings) {
            let waits: Vec<u64> = (0..64).map(|_| delay_after(attempts, None)).collect();
            for wait in &waits {
                assert!(
                    (ceiling / 2..=ceiling).contains(wait),
                    "attempt {attempts}: {wait} not in [{}, {ceiling}]",
                    ceiling / 2
                );
            }
            assert!(
                waits.iter().any(|w| *w != waits[0]),
                "attempt {attempts}: every wait was {}",
                waits[0]
            );
        }
        assert!(delay_after(u32::MAX, None) <= MAX_DELAY_SECS);
    }

    /// Bead mimid-1wgh.177.1.40.8: a server's `retryAfter` longer than
    /// the drawn wait is the wait; a shorter one changes nothing.
    #[test]
    fn a_longer_retry_after_is_honoured() {
        assert_eq!(delay_after(1, Some(7200)), 7200);
        assert!((15..=30).contains(&delay_after(1, Some(1))));
        let limited = AgentError::Method {
            method: "FetchAsset".into(),
            kind: "rateLimited".into(),
            description: String::new(),
            retry_after: Some(90),
        };
        assert_eq!(retry_after(&limited), Some(90));
    }

    /// Bead mimid-hehk.264 (regression): `unauthorized` may pass, as a
    /// new token mends it (`AgentError::request_outcome`); before, it
    /// was final and a transient credential problem lost the attachment.
    #[test]
    fn only_unreachable_server_side_and_unauthorized_failures_may_pass() {
        let refused = |kind: &str| AgentError::Method {
            method: "FetchAsset".into(),
            kind: kind.into(),
            description: String::new(),
            retry_after: None,
        };
        for passing in [
            "serverFail",
            "serverUnavailable",
            "rateLimited",
            "unauthorized",
        ] {
            assert!(may_pass(&refused(passing)), "{passing}");
        }
        for fin in ["invalidArguments", "forbidden", "notFound", "tooLarge"] {
            assert!(!may_pass(&refused(fin)), "{fin}");
        }
        assert!(may_pass(&AgentError::Stream {
            what: "FetchAsset".into(),
            detail: "timed out".into(),
        }));
        assert!(!may_pass(&AgentError::Invalid(
            "the attachment has expired".into()
        )));
        assert!(!may_pass(&AgentError::Asset(
            mimid_agent_core::asset::AssetError::HashMismatch
        )));
    }

    #[test]
    fn a_stored_part_round_trips_and_altered_hex_is_refused() {
        let part = ExternalPart {
            content_type: "image/png".into(),
            url: "https://b.example/assets/x".into(),
            expires: 7,
            size: 48,
            enc_alg: 1,
            key: vec![0xab; 16],
            nonce: vec![0x01; 12],
            aad: vec![],
            hash_alg: 1,
            content_hash: vec![0x5a; 32],
            description: "d".into(),
            filename: "f.png".into(),
        };
        let stored = StoredPart::from(&part);
        let json = serde_json::to_value(&stored).unwrap();
        assert_eq!(json["key"], serde_json::json!("ab".repeat(16)));
        let back: StoredPart = serde_json::from_value(json).unwrap();
        assert_eq!(back.external_part(), Some(part));
        let mut altered = back;
        altered.nonce = "zz".into();
        assert_eq!(altered.external_part(), None);
    }

    #[test]
    fn the_debug_form_does_not_show_the_key() {
        let part = ExternalPart {
            content_type: String::new(),
            url: String::new(),
            expires: 0,
            size: 0,
            enc_alg: 1,
            key: vec![0xab; 16],
            nonce: vec![],
            aad: vec![],
            hash_alg: 0,
            content_hash: vec![],
            description: String::new(),
            filename: String::new(),
        };
        let pending = PendingAttachment::new("m".into(), "r".into(), 1, &part);
        assert!(!format!("{pending:?}").contains("abab"));
    }
}

#[cfg(test)]
mod av_hint_tests {
    use super::*;

    fn part() -> ExternalPart {
        ExternalPart {
            content_type: "image/png".to_owned(),
            url: String::new(),
            expires: 0,
            size: 0,
            enc_alg: 1,
            key: vec![0; 16],
            nonce: vec![],
            aad: vec![],
            hash_alg: 0,
            content_hash: vec![],
            description: String::new(),
            filename: String::new(),
        }
    }

    /// Hints persist with a retry entry, and an entry written before AV
    /// hints existed loads with none (decision mimid-1wgh.44.46).
    #[test]
    fn hints_round_trip_and_default_for_old_entries() {
        let mut pending = PendingAttachment::new("m".into(), "r".into(), 1, &part());
        pending.width = Some(1920);
        pending.height = Some(1080);
        pending.duration = Some(37_000);
        pending.alt = Some("two puppies".to_owned());
        let json = serde_json::to_value(&pending).unwrap();
        assert_eq!(json["width"], 1920);
        assert_eq!(json["height"], 1080);
        assert_eq!(json["duration"], 37_000);
        assert_eq!(json["alt"], "two puppies");
        let decoded: PendingAttachment = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(decoded, pending);

        let object = json.as_object().unwrap();
        let old: serde_json::Value = object
            .iter()
            .filter(|(key, _)| !matches!(key.as_str(), "width" | "height" | "duration" | "alt"))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect::<serde_json::Map<_, _>>()
            .into();
        let decoded: PendingAttachment = serde_json::from_value(old).unwrap();
        assert_eq!(
            (decoded.width, decoded.height, decoded.duration, decoded.alt),
            (None, None, None, None)
        );
    }
}
