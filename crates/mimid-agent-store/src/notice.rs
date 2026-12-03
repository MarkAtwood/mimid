//! The agent's own notices in a room (INVENTED, NOT FROM SPEC): their
//! keys, which make each one idempotent across journal replays, and their
//! texts. A front end shows a notice its own way; these are the words.
//!
//! - The identity notice: a contact's did:webvh SCID changed
//!   (`Event::IdentityChanged`; bead mimid-1wgh.4.81.27).
//! - The removal notice: a client of a member was removed because its app
//!   lacks AppDataUpdate (`Event::RemovedWithoutAppDataUpdate`; bead
//!   mimid-4lp4.4).
//! - The lost-messages notice: messages of the room could not be
//!   delivered, because the provider no longer had what this device
//!   missed (`Event::MessagesLost`; decision mimid-1wgh.83).
//! - The certificate notice: a member's X.509 certificate does not
//!   validate against the agent's anchors, and the member stays
//!   (`Event::CertificateUnverified`; decisions mimid-1wgh.189,
//!   mimid-1wgh.190).
//! - The new-device notice: a device not seen before appeared for a
//!   person who already had one, or for the user
//!   (docs/design/identity-trust.md §5.4; decision mimid-1wgh.209).
//!
//! The notices that the provider cannot be reached, and that it is back,
//! are [`crate::reachability`]'s: the sync loop makes them, not a journal
//! event.
//!
//! # Limitations
//!
//! - The texts are English only.

use sha2::{Digest, Sha256};

use crate::convert::MessageRef;

/// The reference octets (the random part of `senderMsgId`) of the identity
/// notice for one mismatch: the first 10 octets of SHA-256 over a label and
/// the room, user, pinned SCID and presented SCID (`basic` for a
/// BasicCredential leaf), each ended by a NUL. INVENTED, NOT FROM SPEC.
#[must_use]
pub fn notice_ref(room: &str, user: &str, pinned: &str, presented: Option<&str>) -> MessageRef {
    let mut hash = Sha256::new();
    for part in [
        "mimid identity-changed notice",
        room,
        user,
        pinned,
        presented.unwrap_or("basic"),
    ] {
        hash.update(part.as_bytes());
        hash.update([0]);
    }
    let digest = hash.finalize();
    let mut out = [0u8; 10];
    out.copy_from_slice(&digest[..10]);
    out
}

/// The [`MessageRef`] of the removal notice for a client of `user` removed
/// in `room` at `epoch` (bead mimid-4lp4.4): the first 10 octets of
/// SHA-256 over the parts, each ended by a NUL.
#[must_use]
pub fn removal_notice_ref(room: &str, user: &str, epoch: u64) -> MessageRef {
    let mut hash = Sha256::new();
    for part in [
        "mimid removed-without-app-data-update notice",
        room,
        user,
        &epoch.to_string(),
    ] {
        hash.update(part.as_bytes());
        hash.update([0]);
    }
    let digest = hash.finalize();
    let mut out = [0u8; 10];
    out.copy_from_slice(&digest[..10]);
    out
}

/// The [`MessageRef`] of the lost-messages notice for the gap in `room`
/// that ends at `to` (decision mimid-1wgh.83): the first 10 octets of
/// SHA-256 over the parts, each ended by a NUL.
#[must_use]
pub fn lost_notice_ref(room: &str, to: u64) -> MessageRef {
    let mut hash = Sha256::new();
    for part in ["mimid messages-lost notice", room, &to.to_string()] {
        hash.update(part.as_bytes());
        hash.update([0]);
    }
    let digest = hash.finalize();
    let mut out = [0u8; 10];
    out.copy_from_slice(&digest[..10]);
    out
}

/// The text of a lost-messages notice for the messages between `from`
/// and `to`, hub acceptance times in milliseconds since the UNIX epoch,
/// shown as UTC (decision mimid-1wgh.83).
#[must_use]
pub fn lost_notice(from: Option<u64>, to: u64) -> String {
    let to = crate::convert::utc_date(to);
    match from {
        Some(from) => format!(
            "Notice from your mimid agent: messages from {} to {to} could not be delivered. \
             Your server no longer had them when this device came back.",
            crate::convert::utc_date(from)
        ),
        None => format!(
            "Notice from your mimid agent: messages up to {to} could not be delivered. \
             Your server no longer had them when this device came back."
        ),
    }
}

/// The [`MessageRef`] of the certificate notice for `user`'s end-entity
/// certificate `certificate` (its SHA-256, hex) in `room`, for `problem`:
/// the first 10 octets of SHA-256 over the parts, each ended by a NUL. A
/// problem reported again at the next check makes no second notice; a
/// new one (the same certificate, now expired) does.
#[must_use]
pub fn certificate_notice_ref(
    room: &str,
    user: &str,
    certificate: &str,
    problem: &str,
) -> MessageRef {
    let mut hash = Sha256::new();
    for part in [
        "mimid certificate-unverified notice",
        room,
        user,
        certificate,
        problem,
    ] {
        hash.update(part.as_bytes());
        hash.update([0]);
    }
    let digest = hash.finalize();
    let mut out = [0u8; 10];
    out.copy_from_slice(&digest[..10]);
    out
}

/// The text of a certificate notice for `name`, the user the certificate
/// names (unverified), with `problem` from the agent: it names the
/// certificate by `certificate`, its SHA-256 in hex, and the device by
/// `fingerprint`, its 30 digits, when the device's leaf was found
/// (docs/design/identity-trust.md §5.4).
#[must_use]
pub fn certificate_notice(
    name: &str,
    expired: bool,
    problem: &str,
    certificate: &str,
    fingerprint: Option<&str>,
) -> String {
    let what = if expired {
        "has expired".to_owned()
    } else {
        format!("could not be verified ({problem})")
    };
    let device = match fingerprint {
        Some(digits) => format!(" The device's fingerprint is {}.", grouped(digits)),
        None => String::new(),
    };
    format!(
        "Security notice from your mimid agent, not from {name}: the X.509 certificate a \
         device of {name} presents in this chat {what}. The device stays in the chat. Verify \
         it with {name} by other means before you trust messages from that device. The \
         certificate's SHA-256 is {certificate}.{device}"
    )
}

/// The [`MessageRef`] of the new-device notice for device `client` (its
/// [`crate::record::Client`] key) of `user` in `room`: the first 10
/// octets of SHA-256 over a label and the parts, each ended by a NUL. A
/// device is announced once per room, however often its leaves are read
/// again. INVENTED, NOT FROM SPEC (decision mimid-1wgh.209).
#[must_use]
pub fn new_device_notice_ref(room: &str, user: &str, client: &str) -> MessageRef {
    let mut hash = Sha256::new();
    for part in ["mimid new-device notice", room, user, client] {
        hash.update(part.as_bytes());
        hash.update([0]);
    }
    let digest = hash.finalize();
    let mut out = [0u8; 10];
    out.copy_from_slice(&digest[..10]);
    out
}

/// The text of a new-device notice (docs/design/identity-trust.md §5.4;
/// decision mimid-1wgh.209): for contact `name`'s device, or with `own`
/// for one of the user's own. `fingerprint` is the device's 30 digits, of
/// which the first group is shown, as a device is named in commands.
#[must_use]
pub fn new_device_notice(name: &str, fingerprint: Option<&str>, own: bool) -> String {
    let device = match fingerprint {
        Some(digits) => format!("fingerprint {} ...", digits.get(..5).unwrap_or(digits)),
        None => "no fingerprint can be shown for its key".to_owned(),
    };
    if own {
        format!(
            "Security notice from your mimid agent: a new device was added to your identity \
             ({device}). If this wasn't you, your identity key may be compromised: find the \
             device with /msg mimid devices and remove it with forget-device."
        )
    } else {
        format!(
            "Security notice from your mimid agent, not from {name}: {name} has a device not \
             seen before ({device}). Their provider can add devices for them. If {name} did \
             not just add one, verify it with {name} in person or by a call you trust: /msg \
             mimid identity {name}."
        )
    }
}

/// `digits` in groups of five, separated by spaces, as
/// [`mimid_agent_core::fingerprint::Half`] displays them.
fn grouped(digits: &str) -> String {
    let mut out = String::with_capacity(digits.len() + digits.len() / 5);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && i % 5 == 0 {
            out.push(' ');
        }
        out.push(c);
    }
    out
}

/// The text of a removal notice for `name` (bead mimid-4lp4.4).
#[must_use]
pub fn removal_notice(name: &str) -> String {
    format!(
        "Notice from your mimid agent: a device of {name} was removed from this chat. Its app \
         could not take part in a security update of the chat (it does not support MLS \
         AppDataUpdate). {name} is still a participant and can rejoin from an app that \
         supports it."
    )
}

/// The text of an identity notice for contact `name`. Only public values:
/// the name and the SCIDs.
#[must_use]
pub fn identity_notice(name: &str, pinned: &str, presented: Option<&str>) -> String {
    let change = match presented {
        Some(presented) => format!(
            "A device of {name} now presents a different did:webvh identity (SCID {presented}) \
             from the one first seen for them (SCID {pinned})."
        ),
        None => format!(
            "A device of {name} presents no did:webvh credential, but {name} was first seen \
             with one (SCID {pinned})."
        ),
    };
    format!(
        "Security notice from your mimid agent, not from {name}: the identity of {name} \
         changed. {change} Verify the new identity with {name} by other means before you \
         trust messages from that device."
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // Oracle: Python, hashlib.sha256(b"mimid removed-without-app-data-update
    // notice\0mimi://a.example/r/one\0mimi://b.example/u/erin\05\0")
    // .digest()[:10].hex().
    const REMOVAL_KEY: &str = "571a45c0fb47ce2bb9b1";

    // Oracle: Python, hashlib.sha256(b"mimid messages-lost notice\0
    // mimi://a.example/r/one\01700000100123\0").digest()[:10].hex(); the
    // dates from datetime.fromtimestamp(ms / 1000, timezone.utc).
    #[test]
    fn lost_notices_are_keyed_by_room_and_end_and_name_both_times() {
        let key = lost_notice_ref("mimi://a.example/r/one", 1_700_000_100_123);
        assert_eq!(
            key,
            [0x68, 0x94, 0xed, 0xe7, 0xd4, 0xd6, 0xac, 0x97, 0xa9, 0xb8]
        );
        assert_ne!(
            key,
            lost_notice_ref("mimi://a.example/r/one", 1_700_000_100_124)
        );
        let text = lost_notice(Some(1_700_000_000_001), 1_700_000_100_123);
        assert!(
            text.contains("messages from 2023-11-14T22:13:20.001Z to 2023-11-14T22:15:00.123Z could not be delivered"),
            "{text}"
        );
        let text = lost_notice(None, 1_700_000_100_123);
        assert!(
            text.contains("messages up to 2023-11-14T22:15:00.123Z could not be delivered"),
            "{text}"
        );
    }

    // Oracle: Python, hashlib.sha256(b"mimid certificate-unverified notice\0
    // mimi://a.example/r/one\0mimi://a.example/u/carol\000ff\0certificate 0
    // of the path has expired\0").digest()[:10].hex().
    #[test]
    fn certificate_notices_are_keyed_by_room_user_certificate_and_problem() {
        let room = "mimi://a.example/r/one";
        let carol = "mimi://a.example/u/carol";
        let expired = "certificate 0 of the path has expired";
        let key = certificate_notice_ref(room, carol, "00ff", expired);
        assert_eq!(hex::encode(key), "2b7e7e61b13e97d6c68b");
        // The same problem again is the same notice; a new problem for the
        // same certificate, or another certificate, is another.
        assert_eq!(key, certificate_notice_ref(room, carol, "00ff", expired));
        assert_ne!(
            key,
            certificate_notice_ref(room, carol, "00ff", "untrusted")
        );
        assert_ne!(key, certificate_notice_ref(room, carol, "00fe", expired));
        let digits = "012345678901234567890123456789";
        let text = certificate_notice(carol, true, expired, "00ff", Some(digits));
        assert!(text.contains("has expired"), "{text}");
        assert!(text.contains("not from mimi://a.example/u/carol"), "{text}");
        assert!(
            text.contains("The certificate's SHA-256 is 00ff."),
            "{text}"
        );
        assert!(
            text.contains("fingerprint is 01234 56789 01234 56789 01234 56789."),
            "{text}"
        );
        let text = certificate_notice(carol, false, "no valid path", "00ff", None);
        assert!(
            text.contains("could not be verified (no valid path)"),
            "{text}"
        );
        assert!(text.ends_with("SHA-256 is 00ff."), "{text}");
    }

    // Oracle: Python, hashlib.sha256(b"mimid new-device notice\0
    // mimi://a.example/r/one\0mimi://a.example/u/alice\0
    // abcdefghijklmnopqrstuvwxyz\0").digest()[:10].hex().
    #[test]
    fn new_device_notices_are_keyed_by_room_user_and_client() {
        let room = "mimi://a.example/r/one";
        let alice = "mimi://a.example/u/alice";
        let client = "abcdefghijklmnopqrstuvwxyz";
        let key = new_device_notice_ref(room, alice, client);
        assert_eq!(hex::encode(key), "b146bf083471ea1b9ada");
        assert_ne!(
            key,
            new_device_notice_ref("mimi://a.example/r/two", alice, client)
        );
        assert_ne!(
            key,
            new_device_notice_ref(room, alice, "abcdefghijklmnopqrstuvwxy2")
        );
        assert_ne!(key, notice_ref(room, alice, client, None));
    }

    #[test]
    fn new_device_notices_name_the_device_and_who_is_told() {
        let digits = "987654321098765432109876543210";
        let text = new_device_notice("Alice", Some(digits), false);
        assert!(
            text.contains("not from Alice: Alice has a device not seen before"),
            "{text}"
        );
        assert!(text.contains("(fingerprint 98765 ...)"), "{text}");
        assert!(text.contains("Their provider can add devices"), "{text}");
        assert!(text.contains("/msg mimid identity Alice"), "{text}");
        let own = new_device_notice("Zed", Some(digits), true);
        assert!(
            own.contains("a new device was added to your identity (fingerprint 98765 ...)"),
            "{own}"
        );
        assert!(
            own.contains("If this wasn't you, your identity key may be compromised"),
            "{own}"
        );
        assert!(!own.contains("Zed"), "the own variant names no one: {own}");
        let text = new_device_notice("Alice", None, false);
        assert!(text.contains("no fingerprint can be shown"), "{text}");
    }

    #[test]
    fn removal_notices_are_keyed_by_room_user_and_epoch() {
        let key = removal_notice_ref("mimi://a.example/r/one", "mimi://b.example/u/erin", 5);
        assert_eq!(hex::encode(key), REMOVAL_KEY);
        assert_ne!(
            key,
            removal_notice_ref("mimi://a.example/r/one", "mimi://b.example/u/erin", 6)
        );
        assert_ne!(
            key,
            notice_ref(
                "mimi://a.example/r/one",
                "mimi://b.example/u/erin",
                "5",
                None
            )
        );
        let text = removal_notice("Erin");
        assert!(text.contains("a device of Erin was removed"), "{text}");
        assert!(text.contains("AppDataUpdate"), "{text}");
        assert!(text.contains("can rejoin"), "{text}");
    }
}
