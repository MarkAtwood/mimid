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
//!   (docs/design/identity-trust.md §5.4; decision mimid-1wgh.209); for
//!   the user's own, with how many devices they now have
//!   (docs/design/self-room.md §8.2; decision mimid-1wgh.249).
//! - The own-identity notice: under did:webvh, a leaf of the user's own
//!   in their self room does not carry this device's SCID, and its
//!   changes to their shared state are ignored (docs/design/self-room.md
//!   §8.1; decision mimid-1wgh.249).
//! - The identity-accepted notice: the user accepted a contact's changed
//!   did:webvh identity, or accepted them without one, with a warning
//!   (decision mimid-1wgh.210).
//! - The verification notice: the user verified or unverified a person
//!   or a device (decision mimid-1wgh.207).
//! - The change-refused notice: an edit, reaction, take-back of a
//!   reaction or retraction that the agent queued was refused by the hub
//!   when sent again, and is undone here ([`crate::queued`]; bead
//!   mimid-7n7n.30).
//! - The self-state-full notice: changes to blocks, contact names or read
//!   positions from the user's other devices were not kept, because the
//!   self-state table holds the most it may and none of it can be evicted
//!   ([`crate::self_state::apply`]; decisions mimid-1wgh.242 item 6, mimid-1wgh.247).
//! - The name-replaced notice: a contact name this device gave, and sent
//!   when it first joined or made the self room, was replaced by the name
//!   another of the user's devices gave the same contact; raised once,
//!   on the device whose name lost ([`crate::self_state::migrate`];
//!   decisions mimid-1wgh.238, mimid-1wgh.256).
//! - The text-too-long notice: a received message's text, or its edit's,
//!   was past [`crate::content::MAX_RECEIVED_TEXT_LEN`] and was not kept
//!   (decision mimid-1wgh.381).
//!
//! The notices that the provider cannot be reached, and that it is back,
//! are [`crate::reachability`]'s: the sync loop makes them, not a journal
//! event.
//!
//! # Where a notice goes
//!
//! A notice about one room (the removal notice, the lost-messages
//! notice, the change-refused notice, the text-too-long notice) goes
//! into that room. Every other
//! kind is about the account, this agent or a person
//! ([`NoticeKind::is_account_level`]; decision mimid-1wgh.202, Mark's
//! B): it is stored once, however many rooms its event came from, keyed
//! without a room, in the system Chat ([`SystemChat`]; bead
//! mimid-7n7n.28, step 2; draft-atwood-jmap-chat-00 §The System Chat),
//! which `Store::store_account_notice` makes if there is none. The system
//! Chat is never an MLS room and nothing in it is sent. JMAP shows it as
//! the account's system Chat (`systemChatId`), IRC as NOTICEs from the
//! `*mimid` service nick. Account-level notices stored in rooms before it
//! existed stay there (Mark, 2026-12-03, 3A).
//!
//! # Limitations
//!
//! - The texts are English only.
//! - An account-level notice stored before bead mimid-7n7n.28 was keyed
//!   by its room, so the same event delivered again after an upgrade
//!   stores one more, keyed without one.
//! - Whether a notice was stored already is found by reading every
//!   room's index and every tombstone, once per notice.
//! - A notice deleted by the user, or deleted with the system Chat, is
//!   kept from coming back only until the agent's delivery is next
//!   acknowledged, as any message deleted here is
//!   ([`crate::State::clear_message_tombstones`]); notices are made once
//!   per event, so none comes back in practice.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

use crate::change::Change;
use crate::convert::MessageRef;
use crate::record::{Delivery, Key, Message, NoticeKind, Octets, Sender, SystemChat, Tombstone};
use crate::state::State;
use crate::store::Store;
use crate::sync::now_ms;

/// The reference octets (the random part of `senderMsgId`) of the identity
/// notice for one mismatch: the first 10 octets of SHA-256 over a label and
/// the user, pinned SCID and presented SCID (`basic` for a BasicCredential
/// leaf), each ended by a NUL. No room: the mismatch reported in several
/// rooms is one notice (bead mimid-7n7n.28). INVENTED, NOT FROM SPEC.
#[must_use]
pub fn notice_ref(user: &str, pinned: &str, presented: Option<&str>) -> MessageRef {
    hashed_ref(&[
        "mimid identity-changed notice",
        user,
        pinned,
        presented.unwrap_or("basic"),
    ])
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
/// certificate `certificate` (its SHA-256, hex), for `problem`: the first
/// 10 octets of SHA-256 over the parts, each ended by a NUL. A problem
/// reported again at the next check, or in another room, makes no second
/// notice (bead mimid-7n7n.28); a new one (the same certificate, now
/// expired) does.
#[must_use]
pub fn certificate_notice_ref(user: &str, certificate: &str, problem: &str) -> MessageRef {
    hashed_ref(&[
        "mimid certificate-unverified notice",
        user,
        certificate,
        problem,
    ])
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
         device of {name} presents {what}. The device stays in the chat. Verify \
         it with {name} by other means before you trust messages from that device. The \
         certificate's SHA-256 is {certificate}.{device}"
    )
}

/// The [`MessageRef`] of the new-device notice for device `client` (its
/// [`crate::record::Client`] key) of `user`: the first 10 octets of
/// SHA-256 over a label and the parts, each ended by a NUL. A device is
/// announced once, however many rooms it is in and however often its
/// leaves are read again (bead mimid-7n7n.28). INVENTED, NOT FROM SPEC
/// (decision mimid-1wgh.209).
#[must_use]
pub fn new_device_notice_ref(user: &str, client: &str) -> MessageRef {
    hashed_ref(&["mimid new-device notice", user, client])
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
             device with /msg *mimid devices and remove it with forget-device."
        )
    } else {
        format!(
            "Security notice from your mimid agent, not from {name}: {name} has a device not \
             seen before ({device}). Their provider can add devices for them. If {name} did \
             not just add one, verify it with {name} in person or by a call you trust: /msg \
             *mimid identity {name}."
        )
    }
}

/// The text of a new-device notice for one of the user's own devices
/// ([`new_device_notice`] with `own`), followed by `devices`, how many
/// devices the user now has in the rooms this device is in
/// (docs/design/self-room.md §8.2: a count that a device the user did
/// not add makes stand out; decision mimid-1wgh.249).
#[must_use]
pub fn own_new_device_notice(fingerprint: Option<&str>, devices: u32) -> String {
    let count = match devices {
        1 => "1 device".to_owned(),
        n => format!("{n} devices"),
    };
    format!(
        "{} You now have {count}.",
        new_device_notice("", fingerprint, true)
    )
}

/// The [`MessageRef`] of the own-identity notice for the user `user`'s
/// device `client` (its [`crate::record::Client`] key), which presents
/// `presented` (`basic` for another credential) where this device has
/// `scid`: the first 10 octets of SHA-256 over a label and the parts,
/// each ended by a NUL. One notice per device and SCID, however many
/// syncs read its leaf. INVENTED, NOT FROM SPEC (decision
/// mimid-1wgh.249).
#[must_use]
pub fn own_identity_notice_ref(
    user: &str,
    client: &str,
    scid: &str,
    presented: Option<&str>,
) -> MessageRef {
    hashed_ref(&[
        "mimid own-identity-changed notice",
        user,
        client,
        scid,
        presented.unwrap_or("basic"),
    ])
}

/// The text of the own-identity notice (docs/design/self-room.md §8.1;
/// decision mimid-1wgh.249): a device of the user's own presents
/// `presented` (`None`: no did:webvh credential) rather than their
/// did:webvh identity `scid`. `fingerprint` is the device's 30 digits,
/// of which the first group is shown. Only public values.
#[must_use]
pub fn own_identity_notice(
    scid: &str,
    presented: Option<&str>,
    fingerprint: Option<&str>,
) -> String {
    let device = match fingerprint {
        Some(digits) => format!("fingerprint {} ...", digits.get(..5).unwrap_or(digits)),
        None => "no fingerprint can be shown for its key".to_owned(),
    };
    let what = match presented {
        Some(presented) => format!("a different did:webvh identity (SCID {presented})"),
        None => "no did:webvh credential".to_owned(),
    };
    format!(
        "Security notice from your mimid agent: a device on your account ({device}) presents \
         {what}, not your own (SCID {scid}). Changes it makes to your blocks, contact names \
         and read positions are ignored. Syncing to your account's other devices is paused \
         until the device is removed. If you did not add it, your provider may have: find \
         the device with /msg *mimid devices and remove it with forget-device."
    )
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

/// The first 10 octets of SHA-256 over `parts`, each ended by a NUL.
fn hashed_ref(parts: &[&str]) -> MessageRef {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update(part.as_bytes());
        hash.update([0]);
    }
    let digest = hash.finalize();
    let mut out = [0u8; 10];
    out.copy_from_slice(&digest[..10]);
    out
}

/// The [`MessageRef`] of the notice that the user accepted contact
/// `user`'s identity at `at` (milliseconds), moving the pin from
/// `previous` to `accepted` (`basic` for none, the downgrade): the first
/// 10 octets of SHA-256 over a label and the parts, each ended by a NUL.
/// The time is in it so that accepting the same change again later, after
/// the pin moved back, is a notice of its own. INVENTED, NOT FROM SPEC
/// (decision mimid-1wgh.210).
#[must_use]
pub fn identity_accepted_notice_ref(
    user: &str,
    previous: Option<&str>,
    accepted: Option<&str>,
    at: u64,
) -> MessageRef {
    hashed_ref(&[
        "mimid identity-accepted notice",
        user,
        previous.unwrap_or(""),
        accepted.unwrap_or("basic"),
        &at.to_string(),
    ])
}

/// The text of the notice that the user accepted contact `name`'s
/// identity: pinned now to `accepted`, or, for `None`, the downgrade,
/// with its warning (decision mimid-1wgh.210, Mark's Q5 A).
#[must_use]
pub fn identity_accepted_notice(name: &str, accepted: Option<&str>) -> String {
    match accepted {
        Some(scid) => format!(
            "Notice from your mimid agent: you accepted the new did:webvh identity of {name} \
             (SCID {scid}). Accepting is not verifying: compare the comparison code with {name} \
             to verify it."
        ),
        None => format!(
            "Security warning from your mimid agent: you accepted {name} without a did:webvh \
             identity. {name}'s provider can now add devices for {name} that this agent will \
             not report as a change, which is exactly what the identity guarded against. Verify \
             each device of {name}'s by its fingerprint."
        ),
    }
}

/// The [`MessageRef`] of the notice that the user verified (`verified`)
/// or unverified person `user`, or their device `client` (a
/// [`crate::record::Client`] key; empty for the person), at `at`
/// (milliseconds): the first 10 octets of SHA-256 over a label and the
/// parts, each ended by a NUL. INVENTED, NOT FROM SPEC (decision
/// mimid-1wgh.207).
#[must_use]
pub fn verification_notice_ref(
    user: &str,
    client: Option<&str>,
    verified: bool,
    at: u64,
) -> MessageRef {
    hashed_ref(&[
        "mimid verification-changed notice",
        user,
        client.unwrap_or(""),
        if verified { "verified" } else { "unverified" },
        &at.to_string(),
    ])
}

/// The text of the notice that the user verified (`verified`) or
/// unverified `name`: their did:webvh identity, or with `device` the
/// device whose fingerprint's first group that is.
#[must_use]
pub fn verification_notice(name: &str, device: Option<&str>, verified: bool) -> String {
    let what = match device {
        Some(group) => format!("the device of {name} with fingerprint {group} ..."),
        None => format!("the identity of {name}"),
    };
    if verified {
        // A device's group ends in an ellipsis, which ends the sentence
        // (bead mimid-hehk.330).
        let stop = if device.is_some() { "" } else { "." };
        format!("Notice from your mimid agent: you verified {what}{stop}")
    } else {
        format!("Notice from your mimid agent: you marked {what} as not verified.")
    }
}

/// The label of a one-sided comparison code: only contact `name` has a
/// did:webvh identity, so the 30 digits shown are theirs alone (decision
/// mimid-1wgh.207, Mark's Q2 A).
#[must_use]
pub fn one_sided_label(name: &str) -> String {
    format!("Verifies {name} only. {name} can't verify you until you set up did:webvh.")
}

/// What a front end says when asked to verify contact `name`, who has no
/// did:webvh identity: there is nothing per user to verify, only devices
/// (docs/design/identity-trust.md §5.2).
#[must_use]
pub fn no_user_identity(name: &str) -> String {
    format!(
        "{name} has no did:webvh identity, so there is nothing per-user to verify. Verify each \
         of {name}'s devices by its fingerprint instead."
    )
}

/// The [`MessageRef`] of the self-state-full notice: the first 10 octets
/// of SHA-256 over its label, ended by a NUL. One key, so the notice is
/// stored once while it is kept, however many merges refuse an entry;
/// deleted, it comes again at the next refusal. INVENTED, NOT FROM SPEC
/// (bead mimid-7n7n.23.7).
#[must_use]
pub fn self_state_full_notice_ref() -> MessageRef {
    hashed_ref(&["mimid self-state-full notice"])
}

/// The text of the self-state-full notice.
#[must_use]
pub fn self_state_full_notice() -> String {
    format!(
        "Notice from your mimid agent: a change to your blocks, contact names or read \
         positions made on another of your devices was not kept on this device, which \
         already holds the most it can ({}). Changes to what it holds still apply.",
        crate::self_state::merge::MAX_SELF_STATE_ENTRIES
    )
}

/// The [`MessageRef`] of the notice that the name `replaced` this device
/// gave contact `user` (normalized) was replaced by `by`: the first 10
/// octets of SHA-256 over a label and the parts, each ended by a NUL.
/// INVENTED, NOT FROM SPEC (decision mimid-1wgh.256).
#[must_use]
pub fn name_replaced_notice_ref(user: &str, replaced: &str, by: &str) -> MessageRef {
    hashed_ref(&["mimid name-replaced notice", user, replaced, by])
}

/// The text of the notice that the name `replaced` this device gave
/// contact `user` was replaced by `by`, another device's name for them,
/// when the user's devices first shared their contacts
/// (docs/design/self-room.md §9; decision mimid-1wgh.256). Each name is
/// quoted with its control characters as spaces; the contact is named by
/// URI, since both names are theirs.
#[must_use]
pub fn name_replaced_notice(user: &str, replaced: &str, by: &str) -> String {
    let quoted = |name: &str| -> String {
        name.chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect()
    };
    format!(
        "Notice from your mimid agent: your devices named {user} differently. The name \
         \"{}\" given on this device was replaced by \"{}\", the name another of your devices \
         gave them, and every device now shows that one.",
        quoted(replaced),
        quoted(by)
    )
}

/// How many characters of a message's text a change-refused notice
/// quotes. INVENTED VALUE, NOT FROM SPEC.
pub const NOTICE_EXCERPT_CHARS: usize = 40;

/// The [`MessageRef`] of the notice that the queued change whose MIMI
/// message ID is `change` (hex) was refused in `room`: the first 10
/// octets of SHA-256 over a label and the parts, each ended by a NUL.
/// INVENTED, NOT FROM SPEC (bead mimid-7n7n.30).
#[must_use]
pub fn change_refused_notice_ref(room: &str, change: &str) -> MessageRef {
    hashed_ref(&["mimid change-refused notice", room, change])
}

/// The text of the notice that a change of `kind` to the message whose
/// text is now `body` was refused by the room and is undone here; for a
/// reaction or its take-back, `reaction` is the reaction (bead
/// mimid-7n7n.30). The text is quoted up to [`NOTICE_EXCERPT_CHARS`]
/// characters, each control character a space.
#[must_use]
pub fn change_refused_notice(
    kind: crate::record::RefusedChange,
    reaction: Option<&str>,
    body: &str,
) -> String {
    use crate::record::RefusedChange;
    let mut excerpt: String = body
        .chars()
        .take(NOTICE_EXCERPT_CHARS)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if body.chars().nth(NOTICE_EXCERPT_CHARS).is_some() {
        excerpt.push_str("...");
    }
    let message = if excerpt.trim().is_empty() {
        "a message without text".to_owned()
    } else {
        format!("\"{excerpt}\"")
    };
    let reaction = reaction.map_or_else(String::new, |r| format!(" {r}"));
    let (what, undone) = match kind {
        RefusedChange::Edit => (
            format!("your edit of {message}"),
            "the message is shown as the room has it",
        ),
        RefusedChange::Retraction => (
            format!("your retraction of {message}"),
            "the message is shown again",
        ),
        RefusedChange::Reaction => (
            format!("your reaction{reaction} to {message}"),
            "the reaction is taken off here",
        ),
        RefusedChange::Unreaction => (
            format!("taking back your reaction{reaction} to {message}"),
            "the reaction is shown again",
        ),
    };
    format!(
        "Notice from your mimid agent: {what} was refused by the room and was not delivered; \
         {undone}."
    )
}

/// The [`MessageRef`] of the notice that the text of the version of a
/// message in `room` whose MIMI message ID is `version` (hex) was too
/// long to keep: the first 10 octets of SHA-256 over a label and the
/// parts, each ended by a NUL. INVENTED, NOT FROM SPEC (decision
/// mimid-1wgh.381).
#[must_use]
pub fn too_long_notice_ref(room: &str, version: &str) -> MessageRef {
    hashed_ref(&["mimid text-too-long notice", room, version])
}

/// The text of the notice that `name` sent a message, or an edit of one
/// when `edit`, whose text of `octets` octets was past
/// [`crate::content::MAX_RECEIVED_TEXT_LEN`] and was not kept (decision
/// mimid-1wgh.381). The size is in KiB, rounded up, so a text one octet
/// past the limit never reads as at it.
#[must_use]
pub fn too_long_notice(name: &str, octets: u64, edit: bool) -> String {
    let what = if edit {
        "an edit of a message"
    } else {
        "a message"
    };
    format!(
        "Notice from your mimid agent: {name} sent {what} of {} KiB, too long to show here \
         (the most kept is {} KiB); its text was not kept.",
        octets.div_ceil(1024),
        crate::content::MAX_RECEIVED_TEXT_LEN / 1024
    )
}

/// Whether an agent's notice keyed `reference` is in any room or in the
/// system Chat, or was deleted from one since the last acknowledgement,
/// a system Chat deleted since included.
fn notice_stored(state: &State, reference: &MessageRef) -> bool {
    let in_room = |room: &str| state.message_of_ref(room, reference).is_some();
    state.rooms().keys().any(|room| in_room(room))
        || state.system_chat.as_ref().is_some_and(|c| in_room(&c.key))
        || state
            .tombstones()
            .iter()
            .any(|t| matches!(t, Tombstone::Message { reference: Octets(r), .. } if r == reference))
}

/// The record of a notice of the agent's ([`Sender::Agent`]): `body` of
/// `kind`, in `room`, made at `at`, its `senderMsgId` a ULID of `at`
/// whose last 10 octets are `reference`.
pub(crate) fn agent_notice(
    key: Key,
    room: Key,
    seq: u64,
    at: u64,
    reference: &MessageRef,
    body: String,
    kind: NoticeKind,
) -> Message {
    let mut random = [0u8; 16];
    random[6..].copy_from_slice(reference);
    Message {
        key,
        room,
        seq,
        sender: Sender::Agent,
        mimi_id: None,
        aliases: Vec::new(),
        accepted_at: at,
        received_at: at,
        sender_msg_id: ulid::Ulid::from_parts(at, u128::from_be_bytes(random)).to_string(),
        body,
        body_type: crate::content::BodyType::Plain,
        in_reply_to: None,
        in_reply_to_id: None,
        topic_id: None,
        attachments: Vec::new(),
        extensions: Vec::new(),
        reactions: Vec::new(),
        calls: Vec::new(),
        edit_history: Vec::new(),
        edited_at: None,
        deleted: None,
        kept_frank: None,
        sender_client: None,
        sender_trust: None,
        notice: Some(kind),
        withheld: None,
        expiry: Default::default(),
        read_at: None,
        read_disposition: None,
        delivery: Delivery::Delivered,
        delivery_receipts: BTreeMap::new(),
        ext: BTreeMap::new(),
    }
}

impl Store {
    /// Stores an account-level notice of `kind` about `user` (empty for
    /// none), its text `body` of the user's display name (or URI; "a
    /// member" for an empty `user`), keyed by `reference`, a key without
    /// a room, in the system Chat, made now if there is none, unless a
    /// notice of that key is in any room or the system Chat already, or
    /// was deleted from one: an event delivered again, or reported for
    /// several rooms, stores one (module documentation). `near`, the agent
    /// and the URI of the room the event came from, makes that room's
    /// record first if there is none, as a room-level notice would.
    /// Returns whether a notice was stored.
    pub(crate) fn store_account_notice(
        &self,
        near: Option<(&mimid_agent_core::Agent, &str)>,
        user: &str,
        reference: MessageRef,
        kind: NoticeKind,
        changes: &mut Vec<Change>,
        body: impl FnOnce(&str) -> String,
    ) -> bool {
        debug_assert!(kind.is_account_level(), "{kind:?}");
        if let Some((agent, uri)) = near {
            let _ = self.room_for(agent, uri, changes);
        }
        let mut state = self.state();
        if notice_stored(&state, &reference) {
            return false;
        }
        let name = if user.is_empty() {
            "a member".to_owned()
        } else {
            let person = self.person_for(&mut state, user, changes);
            state
                .people()
                .get(&person)
                .and_then(|p| p.display_name.clone())
                .filter(|name| !name.trim().is_empty())
                .unwrap_or_else(|| user.to_owned())
        };
        let at = now_ms();
        let room = match &state.system_chat {
            Some(chat) => chat.key.clone(),
            None => {
                let chat = SystemChat {
                    key: self.mint(),
                    contact: self.mint(),
                    created_at: at,
                    ext: BTreeMap::new(),
                    contact_ext: BTreeMap::new(),
                };
                let key = chat.key.clone();
                state.system_chat = Some(chat);
                changes.push(Change::SystemChatAdded(key.clone()));
                key
            }
        };
        let key = self.mint();
        let seq = state.take_seq();
        state.insert_message(agent_notice(
            key.clone(),
            room,
            seq,
            at,
            &reference,
            body(&name),
            kind,
        ));
        changes.push(Change::MessageAdded(key));
        true
    }

    /// Stores in room `room` (URI `uri`) the notice that message
    /// `message` from `sender` is kept without its text of `octets`
    /// octets, the text of its version `version` (an edit when `edit`),
    /// unless that notice is there already or was deleted from it: a
    /// delivery again stores none (decision mimid-1wgh.381).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn store_too_long_notice(
        &self,
        state: &mut State,
        room: &Key,
        uri: &str,
        message: &Key,
        version: &mimi_content::MessageId,
        sender: &str,
        octets: u64,
        edit: bool,
        changes: &mut Vec<Change>,
    ) {
        let reference = too_long_notice_ref(uri, &crate::blobs::hex(&version.0));
        if state.message_of_ref(room, &reference).is_some() || state.is_deleted(room, &reference) {
            return;
        }
        let name = state
            .person_of_user(sender)
            .and_then(|person| state.people().get(person))
            .and_then(|p| p.display_name.clone())
            .filter(|name| !name.trim().is_empty())
            .unwrap_or_else(|| sender.to_owned());
        tracing::info!(
            name: "store_text_too_long",
            room_id = %uri,
            octets = octets,
            "a received text too long to keep is not kept"
        );
        let at = now_ms();
        let key = self.mint();
        let seq = state.take_seq();
        state.insert_message(agent_notice(
            key.clone(),
            room.clone(),
            seq,
            at,
            &reference,
            too_long_notice(&name, octets, edit),
            NoticeKind::TextTooLong {
                message: message.clone(),
                octets,
            },
        ));
        changes.push(Change::MessageAdded(key));
    }

    /// The system Chat, if there is one now (bead mimid-7n7n.28, step 2).
    #[must_use]
    pub fn system_chat(&self) -> Option<SystemChat> {
        self.state().system_chat.clone()
    }

    /// Deletes the system Chat with its notices, as the user asked
    /// (draft-atwood-jmap-chat-00 §The System Chat: the server "MAY
    /// create the system Chat again after the owner destroys it"; Mark,
    /// 2026-12-03, 4A): the next account-level notice makes a new one,
    /// under new keys. Nothing is sent. Returns the key it had, or `None`
    /// if there was none.
    pub fn forget_system_chat(&self) -> Option<Key> {
        let (chat, messages) = self.state().remove_system_chat()?;
        let key = chat.key.clone();
        self.record([Change::SystemChatForgotten {
            key: chat.key,
            contact: chat.contact,
            messages,
        }]);
        Some(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::RefusedChange;

    #[test]
    fn change_refused_notices_name_the_change_and_quote_the_text_safely() {
        let text = change_refused_notice(RefusedChange::Edit, None, "hello");
        assert!(
            text.contains("your edit of \"hello\" was refused by the room and was not delivered"),
            "{text}"
        );
        let text = change_refused_notice(RefusedChange::Unreaction, Some("👍"), "hi");
        assert!(
            text.contains("taking back your reaction 👍 to \"hi\""),
            "{text}"
        );
        let text = change_refused_notice(RefusedChange::Reaction, Some("🎉"), "");
        assert!(
            text.contains("your reaction 🎉 to a message without text"),
            "{text}"
        );
        // At the limit, quoted whole; past it, cut with an ellipsis.
        let at = "x".repeat(NOTICE_EXCERPT_CHARS);
        let text = change_refused_notice(RefusedChange::Retraction, None, &at);
        assert!(text.contains(&format!("\"{at}\"")), "{text}");
        let past = "y".repeat(NOTICE_EXCERPT_CHARS + 1);
        let text = change_refused_notice(RefusedChange::Retraction, None, &past);
        assert!(
            text.contains(&format!("\"{}...\"", &past[..NOTICE_EXCERPT_CHARS])),
            "{text}"
        );
        // Control characters, a null among them, become spaces; text of
        // control characters only is no text.
        let text = change_refused_notice(RefusedChange::Edit, None, "a\nb\0c\u{1b}");
        assert!(text.contains("\"a b c \""), "{text}");
        assert!(!text.contains('\n') && !text.contains('\0'), "{text}");
        let text = change_refused_notice(RefusedChange::Edit, None, "\n\t");
        assert!(text.contains("a message without text"), "{text}");
    }

    #[test]
    fn change_refused_notices_are_keyed_by_room_and_change() {
        let key = change_refused_notice_ref("mimi://a.example/r/one", "00ff");
        assert_eq!(
            key,
            change_refused_notice_ref("mimi://a.example/r/one", "00ff")
        );
        assert_ne!(
            key,
            change_refused_notice_ref("mimi://a.example/r/one", "00fe")
        );
        assert_ne!(
            key,
            change_refused_notice_ref("mimi://a.example/r/two", "00ff")
        );
    }

    // Oracle: Python, hashlib.sha256(b"mimid identity-accepted notice\0
    // mimi://a.example/u/alice\0QmPrevious\0basic\01700000000000\0")
    // .digest()[:10].hex(), and the same with "mimid
    // verification-changed notice", the user, "c1", "verified" and
    // 1700000000000.
    const ACCEPTED_KEY: &str = "cd7a3f19903a282becc0";
    const VERIFIED_KEY: &str = "6c7c22929b4e0bdc1f1a";

    #[test]
    fn accepted_and_verification_notices_are_keyed_by_the_decision() {
        let alice = "mimi://a.example/u/alice";
        let at = 1_700_000_000_000;
        let key = identity_accepted_notice_ref(alice, Some("QmPrevious"), None, at);
        assert_eq!(hex::encode(key), ACCEPTED_KEY);
        assert_ne!(
            key,
            identity_accepted_notice_ref(alice, Some("QmPrevious"), None, at + 1)
        );
        assert_ne!(
            key,
            identity_accepted_notice_ref(alice, Some("QmPrevious"), Some("basic2"), at)
        );
        let key = verification_notice_ref(alice, Some("c1"), true, at);
        assert_eq!(hex::encode(key), VERIFIED_KEY);
        assert_ne!(key, verification_notice_ref(alice, Some("c1"), false, at));
        assert_ne!(key, verification_notice_ref(alice, None, true, at));
    }

    /// A device's fingerprint group ends in an ellipsis, which ends the
    /// sentence without a full stop after it (bead mimid-hehk.330).
    #[test]
    fn a_verification_notice_ends_once() {
        assert_eq!(
            verification_notice("Alice", Some("61930"), true),
            "Notice from your mimid agent: you verified the device of Alice with \
             fingerprint 61930 ..."
        );
        assert_eq!(
            verification_notice("Alice", Some("61930"), false),
            "Notice from your mimid agent: you marked the device of Alice with \
             fingerprint 61930 ... as not verified."
        );
        assert_eq!(
            verification_notice("Alice", None, true),
            "Notice from your mimid agent: you verified the identity of Alice."
        );
    }

    #[test]
    fn the_downgrade_notice_warns_and_the_accept_notice_does_not() {
        let text = identity_accepted_notice("Alice", Some("QmNew"));
        assert!(text.contains("accepted the new did:webvh identity of Alice (SCID QmNew)"));
        assert!(!text.contains("warning"), "{text}");
        let text = identity_accepted_notice("Alice", None);
        assert!(text.starts_with("Security warning"), "{text}");
        assert!(text.contains("without a did:webvh identity"), "{text}");
        assert!(
            text.contains("Alice's provider can now add devices"),
            "{text}"
        );
        assert_eq!(
            one_sided_label("Bob"),
            "Verifies Bob only. Bob can't verify you until you set up did:webvh."
        );
        assert!(verification_notice("Bob", Some("12345"), true).contains("fingerprint 12345"));
        assert!(verification_notice("Bob", None, false).contains("as not verified"));
    }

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
    // mimi://a.example/u/carol\000ff\0certificate 0 of the path has
    // expired\0").digest()[:10].hex().
    #[test]
    fn certificate_notices_are_keyed_by_user_certificate_and_problem() {
        let carol = "mimi://a.example/u/carol";
        let expired = "certificate 0 of the path has expired";
        let key = certificate_notice_ref(carol, "00ff", expired);
        assert_eq!(hex::encode(key), "fbe881eb36206b66d7a8");
        // The same problem again is the same notice; a new problem for the
        // same certificate, or another certificate, is another.
        assert_eq!(key, certificate_notice_ref(carol, "00ff", expired));
        assert_ne!(key, certificate_notice_ref(carol, "00ff", "untrusted"));
        assert_ne!(key, certificate_notice_ref(carol, "00fe", expired));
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
    // mimi://a.example/u/alice\0abcdefghijklmnopqrstuvwxyz\0")
    // .digest()[:10].hex(); and b"mimid identity-changed notice\0
    // mimi://a.example/u/alice\0QmPinned\0basic\0" for the identity
    // notice.
    #[test]
    fn name_replaced_notices_are_keyed_by_contact_and_both_names() {
        let bob = "mimi://a.example/u/bob";
        let key = name_replaced_notice_ref(bob, "Robert", "Bobby");
        assert_eq!(key, name_replaced_notice_ref(bob, "Robert", "Bobby"));
        assert_ne!(key, name_replaced_notice_ref(bob, "Bobby", "Robert"));
        assert_ne!(key, name_replaced_notice_ref(bob, "Robert", "Bob"));
        assert_ne!(
            key,
            name_replaced_notice_ref("mimi://a.example/u/carol", "Robert", "Bobby")
        );
        // The NUL after each part keeps the parts apart.
        assert_ne!(
            name_replaced_notice_ref(bob, "ab", "c"),
            name_replaced_notice_ref(bob, "a", "bc")
        );
        let text = name_replaced_notice(bob, "Rob\nert", "Bob\u{1b}by");
        assert!(text.contains("\"Rob ert\""), "{text}");
        assert!(text.contains("\"Bob by\""), "{text}");
        assert!(text.contains(bob));
        assert!(!text.chars().any(char::is_control));
        assert!(
            text.find("Rob ert").unwrap() < text.find("Bob by").unwrap(),
            "which replaced which: {text}"
        );
    }

    #[test]
    fn new_device_and_identity_notices_are_keyed_without_a_room() {
        let alice = "mimi://a.example/u/alice";
        let client = "abcdefghijklmnopqrstuvwxyz";
        let key = new_device_notice_ref(alice, client);
        assert_eq!(hex::encode(key), "d458cdb1926293ee395e");
        assert_ne!(
            key,
            new_device_notice_ref(alice, "abcdefghijklmnopqrstuvwxy2")
        );
        assert_ne!(key, notice_ref(alice, client, None));
        assert_eq!(
            hex::encode(notice_ref(alice, "QmPinned", None)),
            "e326ae3610c932275687"
        );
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
        assert!(text.contains("/msg *mimid identity Alice"), "{text}");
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

    /// docs/design/self-room.md §8.2: the user's own new device comes
    /// with the count.
    #[test]
    fn an_own_new_device_notice_gives_the_device_count() {
        let digits = "987654321098765432109876543210";
        let text = own_new_device_notice(Some(digits), 3);
        assert!(
            text.starts_with(&new_device_notice("", Some(digits), true)),
            "{text}"
        );
        assert!(text.ends_with(" You now have 3 devices."), "{text}");
        let one = own_new_device_notice(None, 1);
        assert!(one.ends_with(" You now have 1 device."), "{one}");
    }

    /// Oracle: SHA-256 by Python's `hashlib` over the label and parts,
    /// each ended by a NUL, first 10 octets.
    #[test]
    fn own_identity_notices_are_keyed_by_device_and_scids() {
        let alice = "mimi://a.example/u/alice";
        let client = "abcdefghijklmnopqrstuvwxyz";
        let key = own_identity_notice_ref(alice, client, "QmOwn", None);
        assert_eq!(hex::encode(key), "cf023e7426c73fde1c4c");
        assert_ne!(key, own_identity_notice_ref(alice, "other", "QmOwn", None));
        assert_ne!(
            key,
            own_identity_notice_ref(alice, client, "QmOwn", Some("QmOther"))
        );
        assert_ne!(key, notice_ref(alice, "QmOwn", None), "not a contact's");
    }

    #[test]
    fn own_identity_notices_say_what_the_device_presents() {
        let digits = "987654321098765432109876543210";
        let basic = own_identity_notice("QmOwn", None, Some(digits));
        assert!(
            basic.contains("a device on your account (fingerprint 98765 ...) presents no did:webvh credential, not your own (SCID QmOwn)"),
            "{basic}"
        );
        assert!(basic.contains("are ignored"), "{basic}");
        assert!(basic.contains("forget-device"), "{basic}");
        // Decision mimid-1wgh.249 A: this device holds what it would send.
        assert!(
            basic.contains(
                "Syncing to your account's other devices is paused until the device is removed."
            ),
            "{basic}"
        );
        let other = own_identity_notice("QmOwn", Some("QmOther"), None);
        assert!(
            other.contains("presents a different did:webvh identity (SCID QmOther)"),
            "{other}"
        );
        assert!(other.contains("no fingerprint can be shown"), "{other}");
    }

    #[test]
    fn removal_notices_are_keyed_by_room_user_and_epoch() {
        let key = removal_notice_ref("mimi://a.example/r/one", "mimi://b.example/u/erin", 5);
        assert_eq!(hex::encode(key), REMOVAL_KEY);
        assert_ne!(
            key,
            removal_notice_ref("mimi://a.example/r/one", "mimi://b.example/u/erin", 6)
        );
        assert_ne!(key, notice_ref("mimi://b.example/u/erin", "5", None));
        let text = removal_notice("Erin");
        assert!(text.contains("a device of Erin was removed"), "{text}");
        assert!(text.contains("AppDataUpdate"), "{text}");
        assert!(text.contains("can rejoin"), "{text}");
    }
}
