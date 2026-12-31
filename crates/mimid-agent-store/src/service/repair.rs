//! `key-packages [publish <n>]`, `did-webvh refresh`, `epoch <room>` and
//! `resync <room>` (INVENTED, NOT FROM SPEC; bead mimid-1wgh.138.11):
//! what the agent can say of its MLS state and do to repair it, which no
//! front end reached before.
//!
//! - `key-packages` lists the account's KeyPackages at the provider now
//!   and says how many of this device's are still there
//!   ([`Store::count_key_packages`]); `key-packages publish <n>` publishes
//!   `n` more at once, whatever the stock
//!   ([`Store::publish_key_packages`]). `status` ends with the stock as
//!   last counted, without asking the provider.
//! - `did-webvh refresh` reads the configured did:webvh log file now and
//!   takes it, as the daemon's watch of the file does
//!   ([`Store::refresh_did_webvh`]): a newer log is committed to every
//!   room this device is in.
//! - `epoch <room>` says the room's MLS epoch at this device and its
//!   epoch authenticator (RFC 9420 §8.7), for members to read to each
//!   other: the same epoch with a different authenticator means the two
//!   devices are not in the same group state ([`Store::epoch`]).
//! - `resync <room>` rejoins by external Commit a room whose group this
//!   device holds out of sync or that is behind a gap ([`Store::resync`]):
//!   decision mimid-1wgh.4.60's recovery, "a fresh Member via
//!   join_external", which the agent otherwise makes only for a gap, at
//!   each sync. The name is RFC 9420 §12.4.3.2's for an external Commit
//!   that replaces the joiner's own old leaf, and is none of `plug`'s
//!   (back after `unplug`) or `join`'s (a room of the catalogue).
//!
//! # Limitations
//!
//! - `key-packages publish` takes at most [`MAX_PUBLISH_KEY_PACKAGES`]
//!   at a time; the provider refuses past its own `maxKeyPackages`.
//! - `resync` refuses a group in sync: a resync Commit replaces this
//!   device's leaf, which a healthy group has no need of.
//!
//! [`Store::count_key_packages`]: crate::Store::count_key_packages
//! [`Store::publish_key_packages`]: crate::Store::publish_key_packages
//! [`Store::refresh_did_webvh`]: crate::Store::refresh_did_webvh
//! [`Store::epoch`]: crate::Store::epoch
//! [`Store::resync`]: crate::Store::resync

use mimid_agent_core::with_causes;

use super::Caller;
use super::catalogue::label;
use super::leave::{Named, active_room};
use crate::action::Outcome;

/// The most KeyPackages one `key-packages publish` publishes. INVENTED
/// VALUE, NOT FROM SPEC: the most mimid-agent's `key_packages` setting
/// keeps outstanding, below mimid-server's default `maxKeyPackages` of 97.
pub const MAX_PUBLISH_KEY_PACKAGES: u32 = 64;

/// The usage of `key-packages`.
pub const KEY_PACKAGES_USAGE: &str = "usage: key-packages, to count yours at the provider now, or key-packages publish <n>, \
     to publish n more (1 to 64)";

/// The usage of `did-webvh`.
pub const DID_WEBVH_USAGE: &str =
    "usage: did-webvh refresh, to read the configured did:webvh log file now and take it";

/// What `key-packages` was asked to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyPackagesVerb {
    /// Count this device's KeyPackages at the provider.
    Count,
    /// Publish this many more.
    Publish(u32),
}

/// `key-packages [publish <n>]` as typed after the command word.
pub(super) fn parse_key_packages<'a>(
    mut words: impl Iterator<Item = &'a str>,
) -> Option<KeyPackagesVerb> {
    match (words.next(), words.next(), words.next()) {
        (None, _, _) => Some(KeyPackagesVerb::Count),
        (Some(sub), Some(n), None) if sub.eq_ignore_ascii_case("publish") => {
            // Digits only: `parse` would take a sign.
            if n.is_empty() || n.len() > 3 || !n.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let n: u32 = n.parse().ok()?;
            (1..=MAX_PUBLISH_KEY_PACKAGES)
                .contains(&n)
                .then_some(KeyPackagesVerb::Publish(n))
        }
        _ => None,
    }
}

fn plural<'a>(count: u32, one: &'a str, many: &'a str) -> &'a str {
    if count == 1 { one } else { many }
}

/// `key-packages [publish <n>]`.
pub(super) async fn key_packages<C: Caller + Send>(caller: &mut C, verb: KeyPackagesVerb) {
    let store = caller.store();
    if let KeyPackagesVerb::Publish(n) = verb {
        let (published, result) = store.publish_key_packages(n).await;
        match result {
            Ok(()) => caller.say(&format!(
                "published {published} {}",
                plural(published, "KeyPackage", "KeyPackages")
            )),
            Err(error) => caller.say(&format!(
                "published {published} of {n} KeyPackages, then: {}",
                with_causes(&error)
            )),
        }
    }
    match store.count_key_packages().await {
        Ok(count) => caller.say(&format!(
            "key packages: {count} of this device's at the provider, not yet handed out \
             (listed now); each invite of this device takes one"
        )),
        Err(error) => {
            let last = store
                .backlog()
                .map(|backlog| format!("; {} as last counted", backlog.key_packages))
                .unwrap_or_default();
            caller.say(&format!(
                "the provider could not be asked for the KeyPackages: {}{last}",
                with_causes(&error)
            ));
        }
    }
}

/// `did-webvh refresh`.
pub(super) async fn did_webvh_refresh<C: Caller + Send>(caller: &mut C) {
    match caller.store().refresh_did_webvh().await {
        Ok(None) => caller.say(
            "no did:webvh log file is configured ([did_webvh] log_file); this agent takes a \
             new log only from a POST to its did:webvh endpoint",
        ),
        Ok(Some(applied)) if applied.unchanged => caller.say(&format!(
            "the did:webvh log file holds version {}, the log this agent holds: nothing changed",
            applied.version
        )),
        Ok(Some(applied)) => {
            caller.say(&format!(
                "took the did:webvh log file at version {}: committed to {} {}, proposed in {}",
                applied.version,
                applied.committed.len(),
                if applied.committed.len() == 1 {
                    "room"
                } else {
                    "rooms"
                },
                applied.proposed.len(),
            ));
            for (room, reason) in &applied.failed {
                let room = label(caller, room);
                caller.say(&format!("  not offered in {room}: {reason}"));
            }
        }
        Err(error) => caller.say(&format!(
            "the did:webvh log file was not taken, and nothing changed: {}",
            with_causes(&error)
        )),
    }
}

/// The epoch authenticator in groups of eight hex digits, to read out.
fn grouped(bytes: &[u8]) -> String {
    let hex = crate::blobs::hex(bytes);
    hex.as_bytes()
        .chunks(8)
        .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

/// `epoch <room>`.
pub(super) async fn epoch<C: Caller + Send>(caller: &mut C, name: &str) {
    let Some((key, uri)) = active_room(caller, name, Named::RoomOrOtherUser) else {
        return;
    };
    let room = label(caller, &uri);
    match caller.store().epoch(&key).await {
        Ok((epoch, authenticator)) => {
            caller.say(&format!("{room}: epoch {epoch}"));
            caller.say(&format!(
                "  epoch authenticator {}",
                grouped(&authenticator)
            ));
            caller.say(
                "  read both to another member out of band: at the same epoch the authenticators \
                 match only if your devices are in the same group (RFC 9420 §8.7)",
            );
        }
        Err(error) => caller.say(&format!(
            "{room} has no epoch here: {}",
            with_causes(&error)
        )),
    }
}

/// `resync <room>`.
pub(super) async fn resync<C: Caller + Send>(caller: &mut C, name: &str) {
    let Some((key, uri)) = active_room(caller, name, Named::RoomOrOtherUser) else {
        return;
    };
    let room = label(caller, &uri);
    match caller.store().resync(&key).await {
        Ok(Outcome::Queued) => caller.say(&format!(
            "not sent yet: this device's rejoin of {room} is queued and is sent when your \
             provider can be reached"
        )),
        Ok(_) => {
            let epoch = caller
                .store()
                .epoch(&key)
                .await
                .map(|(epoch, _)| format!(" at epoch {epoch}"))
                .unwrap_or_default();
            caller.say(&format!(
                "resynced {room}: this device rejoined it by external Commit{epoch}, replacing \
                 its old leaf (RFC 9420 §12.4.3.2). The other members see that Commit. What was \
                 sent while the group was stuck is not read here"
            ));
        }
        Err(error) => caller.say(&format!("{room} was not resynced: {}", with_causes(&error))),
    }
}
