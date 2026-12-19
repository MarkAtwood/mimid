//! `push` and `push drop <id>` (INVENTED, NOT FROM SPEC; beads
//! mimid-hehk.254 and mimid-hehk.326, as Mark approved them): the user's
//! Web Push subscriptions ([`crate::push`]), listed and dropped one at a
//! time, so that a device the user suspects can stop getting pushes
//! without its app password being revoked.
//!
//! `push` lists every subscription of the user's, oldest first
//! ([`PushSubscriptions::list_all`]), each named by a short stable id
//! derived from its stored id: the endpoint, by which its row is keyed
//! (`push_subscriptions`, [`crate::push`]). The id is the first
//! [`SHORT_ID_HEX`] hex digits of a SHA-256 over a domain separator and
//! the stored id, lengthened only while another listed subscription
//! shares its prefix (`short_ids`); a full id is [`FULL_ID_HEX`] digits.
//! An endpoint is a capability to push to the device, and the keys
//! decrypt what is pushed, so neither is shown: only the id, the front end
//! that took it, the credential that registered it, when it was made and
//! the push service's host, quoted with `{:?}` so a control, bidi or
//! zero-width character in it is shown escaped, as data.
//!
//! `push drop <id>` resolves `<id>` as a prefix of the full ids as they
//! are then, not as a place in a listing, and drops the one it names
//! through [`PushSubscriptions::unregister`], naming it. No match says
//! so; more than one is refused as ambiguous. A registration between
//! `push` and `push drop` therefore cannot move an id to another
//! subscription: the id is stable across re-registration and list order,
//! and an id that has become ambiguous is refused, not guessed.
//!
//! # Limitations
//!
//! - An id is a prefix of a hash, not a permanent name. While the
//!   subscription it names is there it stays the same; a new subscription
//!   whose full id shares the whole prefix the user kept would answer to
//!   it once the old one is gone. [`SHORT_ID_HEX`] digits make that
//!   unlikely, and an id a current listing lengthened is refused when it
//!   is ambiguous.
//! - Out of the agent's process the IRC front end (`mimid-irc`) keeps its
//!   own subscriptions in its own file and answers both commands from
//!   there; the agent's, the JMAP client's, are listed by the system Chat.

use std::sync::Arc;

use mimid_agent_core::with_causes;
use sha2::{Digest, Sha256};

use super::Caller;
use crate::credentials::{CredentialId, Credentials};
use crate::push::{PushSubscriptions, Subscription};

/// The usage line of `push`.
pub const PUSH_USAGE: &str = "usage: push, or push drop <id> with an id push printed";

/// The answer where the front end was given no subscriptions.
pub const NO_PUSH: &str = "this front end was given no push subscriptions: its Web Push is off";

/// The fewest hex digits of a subscription's id that `push` prints: the
/// first of its full id, unless another subscription listed with it
/// shares them.
pub const SHORT_ID_HEX: usize = 8;

/// The most: a SHA-256 in lowercase hex.
pub const FULL_ID_HEX: usize = 64;

/// Domain separation for the ids, so that a digest computed here is not
/// one computed for another purpose over the same endpoint.
const ID_DOMAIN: &[u8] = b"mimid push subscription id v1\0";

/// The stored id of `subscription`: its endpoint, which is the key of
/// its row (`push_subscriptions` has `PRIMARY KEY (user_id, endpoint)`).
/// Re-registering an endpoint replaces that row, so this is what stays
/// the same across re-registration; the listing's order does not enter
/// it.
#[must_use]
pub fn stored_id(subscription: &Subscription) -> &str {
    &subscription.endpoint
}

/// The full id of the subscription stored under `stored_id`: a SHA-256
/// over `ID_DOMAIN`, the stored id's length and its bytes, as
/// [`FULL_ID_HEX`] lowercase hex digits. One-way: the endpoint is a
/// capability and is never shown.
#[must_use]
pub fn full_id(stored_id: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(ID_DOMAIN);
    hash.update((stored_id.len() as u64).to_be_bytes());
    hash.update(stored_id.as_bytes());
    crate::blobs::hex(&hash.finalize())
}

/// The short id of the subscription stored under `stored_id`: the first
/// [`SHORT_ID_HEX`] digits of [`full_id`]. A listing lengthens it when
/// another subscription listed there shares it (`short_ids`).
#[must_use]
pub fn short_id(stored_id: &str) -> String {
    full_id(stored_id)[..SHORT_ID_HEX].to_owned()
}

/// The short id at `at` of `full_ids`: [`SHORT_ID_HEX`] digits, or the
/// shortest longer prefix no other full id shares, at most the full id.
/// Two equal full ids stay equal at their full length and are ambiguous.
fn short_id_at(full_ids: &[String], at: usize) -> String {
    let full = &full_ids[at];
    let mut len = SHORT_ID_HEX.min(full.len());
    while len < full.len() {
        let prefix = &full.as_bytes()[..len];
        let shared = full_ids.iter().enumerate().any(|(other_at, other)| {
            other_at != at
                && other
                    .as_bytes()
                    .get(..len)
                    .is_some_and(|other| other == prefix)
        });
        if !shared {
            break;
        }
        len += 1;
    }
    full[..len].to_owned()
}

/// The short id of every full id, in the same order. A collision is
/// resolved by lengthening only the ids that share a prefix, so an
/// unrelated subscription keeps its id whatever else is listed and in
/// whatever order.
#[must_use]
fn short_ids(full_ids: &[String]) -> Vec<String> {
    (0..full_ids.len())
        .map(|at| short_id_at(full_ids, at))
        .collect()
}

/// What an id given to `push drop` names among the subscriptions there
/// are now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IdMatch {
    /// No subscription's full id starts with it.
    None,
    /// Exactly one, at this index.
    One(usize),
    /// This many subscriptions' full ids start with it.
    Ambiguous(usize),
}

/// `id`, ASCII case-insensitively, against each full id as a prefix.
fn match_id(full_ids: &[String], id: &str) -> IdMatch {
    let id = id.to_ascii_lowercase();
    let mut matching = full_ids
        .iter()
        .enumerate()
        .filter(|(_, full)| full.starts_with(&id));
    match (matching.next(), matching.next()) {
        (None, _) => IdMatch::None,
        (Some((at, _)), None) => IdMatch::One(at),
        (Some(_), Some(_)) => IdMatch::Ambiguous(2 + matching.count()),
    }
}

/// What `push` answers: one line per subscription, oldest first, each
/// with its short stable id, or one line saying there are none.
/// `credential` says what to call a subscription's credential
/// ([`credential_label`]).
#[must_use]
pub fn listing(
    subscriptions: &[Subscription],
    credential: impl Fn(CredentialId) -> String,
) -> Vec<String> {
    if subscriptions.is_empty() {
        return vec!["no push subscriptions".to_owned()];
    }
    let full_ids: Vec<String> = subscriptions
        .iter()
        .map(|subscription| full_id(stored_id(subscription)))
        .collect();
    let ids = short_ids(&full_ids);
    subscriptions
        .iter()
        .zip(ids)
        .map(|(subscription, id)| describe(&id, subscription, &credential))
        .collect()
}

/// One line of [`listing`]: `id`, the front end, the credential, when it
/// was made, and the push service's host, quoted as data.
fn describe(
    id: &str,
    subscription: &Subscription,
    credential: impl Fn(CredentialId) -> String,
) -> String {
    format!(
        "{id}  {}  {}  made {}  push service {:?}",
        subscription.front_end,
        credential(subscription.credential),
        crate::convert::utc_date(subscription.created_at / 1000 * 1000),
        host(&subscription.endpoint),
    )
}

/// The host (and port) of `endpoint`, without userinfo, path, query or
/// fragment; empty for one with no `://`, which no front end takes. The
/// rest of the endpoint is a capability and is never shown.
#[must_use]
pub fn host(endpoint: &str) -> &str {
    let Some((_, rest)) = endpoint.split_once("://") else {
        return "";
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host)
}

/// `push drop <id>`: drops the subscription whose full id `id` is a
/// prefix of, and says which, or why none was.
pub async fn drop_id(
    push: &PushSubscriptions,
    id: &str,
    credential: impl Fn(CredentialId) -> String,
) -> String {
    let all = match push.list_all() {
        Ok(all) => all,
        Err(error) => return format!("push drop failed: {}", with_causes(&error)),
    };
    let full_ids: Vec<String> = all
        .iter()
        .map(|subscription| full_id(stored_id(subscription)))
        .collect();
    drop_from(push, &all, &full_ids, id, credential).await
}

/// [`drop_id`] over the subscriptions `all`, whose full ids are
/// `full_ids`: the resolution and the drop, with the ids given, so a
/// collision can be tested without finding two endpoints whose hashes
/// share a prefix.
async fn drop_from(
    push: &PushSubscriptions,
    all: &[Subscription],
    full_ids: &[String],
    id: &str,
    credential: impl Fn(CredentialId) -> String,
) -> String {
    if all.is_empty() {
        return "there are no push subscriptions to drop".to_owned();
    }
    let at = match match_id(full_ids, id) {
        IdMatch::None => return format!("there is no push subscription {id}"),
        IdMatch::Ambiguous(count) => {
            return format!(
                "push subscription {id} is ambiguous: {count} subscriptions have that id; \
                 use the longer id push prints"
            );
        }
        IdMatch::One(at) => at,
    };
    let subscription = &all[at];
    let line = describe(&short_id_at(full_ids, at), subscription, credential);
    match push
        .unregister(&subscription.front_end, &subscription.endpoint)
        .await
    {
        Ok(true) => format!("dropped {line}"),
        // Unregistered, or registered again, between the two reads.
        Ok(false) => format!("not dropped: {line} was gone already; push lists them again"),
        Err(error) => format!("push drop failed: {}", with_causes(&error)),
    }
}

/// What to call credential `id` in an answer, from `credentials`: its
/// name, marked if revoked (its subscriptions are dropped at the next
/// push), or its number for one the table does not list.
#[must_use]
pub fn credential_label(credentials: Option<&Credentials>, id: CredentialId) -> String {
    let info = credentials.and_then(|c| c.list().into_iter().find(|info| info.id == id));
    match info {
        Some(info) if info.revoked_at.is_some() => format!("{} (revoked)", info.name),
        Some(info) => info.name,
        None => format!("credential {}", id.0),
    }
}

/// `push`, for a [`Caller`].
pub(super) fn list<C: Caller>(caller: &mut C) {
    let Some(push) = caller.push_subscriptions() else {
        caller.say(NO_PUSH);
        return;
    };
    let credentials = caller.credentials();
    let lines = match push.list_all() {
        Ok(all) => listing(&all, |id| credential_label(credentials.as_deref(), id)),
        Err(error) => vec![format!("push failed: {}", with_causes(&error))],
    };
    for line in lines {
        caller.say(&line);
    }
}

/// `push drop <id>`, for a [`Caller`].
pub(super) async fn drop<C: Caller + Send>(caller: &mut C, id: &str) {
    let Some(push): Option<Arc<PushSubscriptions>> = caller.push_subscriptions() else {
        caller.say(NO_PUSH);
        return;
    };
    let credentials = caller.credentials();
    let line = drop_id(&push, id, |id| credential_label(credentials.as_deref(), id)).await;
    caller.say(&line);
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    /// Runs `future` to its end on a runtime of its own.
    fn now<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(future)
    }

    fn subscription(front_end: &str, endpoint: &str, created_at: u64) -> Subscription {
        let mut subscription = Subscription::new(
            front_end,
            endpoint,
            BTreeMap::from([("auth".to_owned(), "secret-auth".to_owned())]),
            serde_json::Value::Null,
            CredentialId(7),
        );
        subscription.created_at = created_at;
        subscription
    }

    fn label(id: CredentialId) -> String {
        credential_label(None, id)
    }

    /// The short ids `push` prints for `subscriptions`, in their order.
    fn ids_of(subscriptions: &[Subscription]) -> Vec<String> {
        let full: Vec<String> = subscriptions
            .iter()
            .map(|subscription| full_id(stored_id(subscription)))
            .collect();
        short_ids(&full)
    }

    /// Oracle: RFC 3986 §3.2, authority = [ userinfo "@" ] host [ ":"
    /// port ], ended by "/", "?" or "#". Only that host and port are
    /// shown; userinfo, path, query and fragment never.
    #[test]
    fn only_the_host_of_an_endpoint_is_shown() {
        assert_eq!(
            host("https://fcm.googleapis.com/fcm/send/cap"),
            "fcm.googleapis.com"
        );
        assert_eq!(host("https://push.example:8443/cap"), "push.example:8443");
        assert_eq!(host("https://user:pw@push.example/cap"), "push.example");
        assert_eq!(host("https://push.example?cap"), "push.example");
        assert_eq!(host("https://push.example#cap"), "push.example");
        assert_eq!(host("https://[::1]:8080/cap"), "[::1]:8080");
        assert_eq!(host("https://push.example"), "push.example");
        assert_eq!(host("no-scheme-capability"), "", "no :// shows nothing");
        assert_eq!(host(""), "");
    }

    /// Oracle: bead mimid-hehk.254 as Mark approved it: the short stable
    /// id, front end, credential, when made, host only; a host's bidi and
    /// zero-width characters are escaped (AGENTS.md "Test hostile
    /// input"). The id is hex and says nothing of the endpoint.
    #[test]
    fn the_listing_shows_no_capability_and_quotes_the_host() {
        let all = [
            subscription("irc", "https://push.example/cap-one", 1_000),
            subscription(
                "jmap",
                "https://u:p@\u{202e}moc.evil\u{200b}.example/cap-two",
                2_000,
            ),
        ];
        let ids = ids_of(&all);
        assert_eq!(ids.len(), 2);
        for id in &ids {
            assert_eq!(id.len(), SHORT_ID_HEX, "{id}");
            assert!(id.bytes().all(|b| b.is_ascii_hexdigit()), "{id}");
        }
        assert_ne!(ids[0], ids[1]);
        let lines = listing(&all, label);
        assert_eq!(
            lines,
            [
                format!(
                    "{}  irc  credential 7  made 1970-01-01T00:00:01Z  push service \"push.example\"",
                    ids[0]
                ),
                format!(
                    "{}  jmap  credential 7  made 1970-01-01T00:00:02Z  push service \
                     \"\\u{{202e}}moc.evil\\u{{200b}}.example\"",
                    ids[1]
                ),
            ]
        );
        let all_text = lines.join("\n");
        for secret in ["cap-", "secret-auth", "u:p", "\u{202e}", "\u{200b}"] {
            assert!(!all_text.contains(secret), "{secret:?} in {all_text}");
        }
        assert_eq!(listing(&[], label), ["no push subscriptions"]);
    }

    /// `push drop <id>` takes the subscription the id names, not the one
    /// at its old place, and refuses an id that names none or more than
    /// one.
    #[test]
    fn drop_takes_the_subscription_with_that_id_and_refuses_others() {
        let dir = tempfile::tempdir().unwrap();
        let push = PushSubscriptions::open_front_end_file(&dir.path().join("f.sqlite")).unwrap();
        let unknown = full_id("https://absent.example/cap");
        assert_eq!(
            now(drop_id(&push, &unknown, label)),
            "there are no push subscriptions to drop"
        );
        now(push.register(&subscription("jmap", "https://b.example/z", 1_000))).unwrap();
        now(push.register(&subscription("irc", "https://a.example/y", 2_000))).unwrap();
        let all = push.list_all().unwrap();
        let ids = ids_of(&all);
        assert_eq!(
            now(drop_id(&push, &unknown, label)),
            format!("there is no push subscription {unknown}")
        );
        assert_eq!(push.list_all().unwrap().len(), 2, "nothing dropped");
        let line = listing(&all, label)[0].clone();
        assert_eq!(
            now(drop_id(&push, &ids[0], label)),
            format!("dropped {line}")
        );
        let left = push.list_all().unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].endpoint, "https://a.example/y");
    }

    /// The same endpoint keeps its id across re-registration, even with
    /// another front end and a new time, and across a listing whose order
    /// a new subscription changes.
    #[test]
    fn ids_are_stable_across_re_registration_and_list_order() {
        let dir = tempfile::tempdir().unwrap();
        let push = PushSubscriptions::open_front_end_file(&dir.path().join("f.sqlite")).unwrap();
        now(push.register(&subscription("irc", "https://a.example/cap", 1_000))).unwrap();
        now(push.register(&subscription("jmap", "https://b.example/cap", 2_000))).unwrap();
        let all = push.list_all().unwrap();
        let ids = ids_of(&all);
        let (a_id, b_id) = (ids[0].clone(), ids[1].clone());

        // The same endpoint again, as Goguma does at every connection:
        // new front end and time, same id.
        now(push.register(&subscription("jmap", "https://a.example/cap", 3_000))).unwrap();
        let all = push.list_all().unwrap();
        assert_eq!(
            all.iter().map(|s| s.endpoint.as_str()).collect::<Vec<_>>(),
            ["https://b.example/cap", "https://a.example/cap"],
            "the re-registration moved to the end"
        );
        assert_eq!(ids_of(&all), [b_id.clone(), a_id.clone()]);

        // A new subscription that sorts first changes every position,
        // not one id.
        now(push.register(&subscription("irc", "https://c.example/cap", 0))).unwrap();
        let all = push.list_all().unwrap();
        assert_eq!(
            all.iter().map(|s| s.endpoint.as_str()).collect::<Vec<_>>(),
            [
                "https://c.example/cap",
                "https://b.example/cap",
                "https://a.example/cap"
            ]
        );
        let ids = ids_of(&all);
        assert_eq!(ids[1], b_id);
        assert_eq!(ids[2], a_id);
    }

    /// Collision handling: only the ids that share a prefix are
    /// lengthened, and only as far as tells them apart; an unrelated id
    /// is untouched, whatever the order.
    #[test]
    fn short_ids_extend_only_for_collisions() {
        let full = vec![
            format!("aaaaaaaa{}", "1".repeat(56)),
            format!("aaaaaaaa{}", "2".repeat(56)),
            format!("bbbbbbbb{}", "3".repeat(56)),
            format!("abcdef012345{}", "6".repeat(52)),
            format!("abcdef012345{}", "7".repeat(52)),
        ];
        let ids = short_ids(&full);
        assert_eq!(
            ids,
            [
                "aaaaaaaa1",
                "aaaaaaaa2",
                "bbbbbbbb",
                "abcdef0123456",
                "abcdef0123457",
            ]
        );
        // Order does not decide the ids.
        let mut reordered = full.clone();
        reordered.swap(0, 2);
        reordered.swap(1, 4);
        assert_eq!(
            short_ids(&reordered),
            [
                ids[2].clone(),
                ids[4].clone(),
                ids[0].clone(),
                ids[3].clone(),
                ids[1].clone()
            ]
        );
        // Equal full ids cannot be told apart at any length.
        let duplicate = vec![full[0].clone(), full[0].clone()];
        assert_eq!(short_ids(&duplicate), [full[0].clone(), full[0].clone()]);
    }

    /// The resolution refuses an ambiguous id, ASCII case-insensitively,
    /// and takes a unique prefix, shorter than the listing prints.
    #[test]
    fn ambiguous_ids_are_refused() {
        let full = vec![
            format!("aaaaaaaa{}", "1".repeat(56)),
            format!("aaaaaaaa{}", "2".repeat(56)),
        ];
        assert_eq!(match_id(&full, "aaaaaaaa"), IdMatch::Ambiguous(2));
        assert_eq!(match_id(&full, "AAAAAAAA"), IdMatch::Ambiguous(2));
        assert_eq!(match_id(&full, "aaaaaaaa1"), IdMatch::One(0));
        assert_eq!(match_id(&full, "aaaaaaaa2"), IdMatch::One(1));
        assert_eq!(match_id(&full, "aaaaaaab"), IdMatch::None);

        let dir = tempfile::tempdir().unwrap();
        let push = PushSubscriptions::open_front_end_file(&dir.path().join("f.sqlite")).unwrap();
        now(push.register(&subscription("jmap", "https://a.example/cap", 1_000))).unwrap();
        now(push.register(&subscription("irc", "https://b.example/cap", 2_000))).unwrap();
        let all = push.list_all().unwrap();
        assert_eq!(
            now(drop_from(&push, &all, &full, "aaaaaaaa", label)),
            "push subscription aaaaaaaa is ambiguous: 2 subscriptions have that id; \
             use the longer id push prints"
        );
        assert_eq!(push.list_all().unwrap().len(), 2, "nothing dropped");
        let dropped = now(drop_from(&push, &all, &full, "aaaaaaaa1", label));
        assert!(
            dropped.starts_with("dropped aaaaaaaa1  jmap  credential 7"),
            "{dropped}"
        );
        assert_eq!(push.list_all().unwrap().len(), 1);
    }

    /// The regression for the position bug: a registration between
    /// `push` and `push drop` (here concurrent with the drop, and one
    /// that sorts before the listed subscriptions, as a re-registration
    /// with a new time moves one to the end) leaves the listed id naming
    /// the subscription it named in the listing.
    #[test]
    fn a_concurrent_registration_cannot_move_a_listed_id() {
        let dir = tempfile::tempdir().unwrap();
        let push = PushSubscriptions::open_front_end_file(&dir.path().join("f.sqlite")).unwrap();
        let a = subscription("irc", "https://a.example/cap", 1_000);
        for row in [
            &a,
            &subscription("jmap", "https://b.example/cap", 2_000),
            &subscription("irc", "https://c.example/cap", 3_000),
        ] {
            now(push.register(row)).unwrap();
        }
        let all = push.list_all().unwrap();
        let ids = ids_of(&all);
        let (a_id, b_id, c_id) = (ids[0].clone(), ids[1].clone(), ids[2].clone());

        // Goguma registers again at every connection: same endpoint, a
        // new time, so it moves to the end, but its id is unchanged.
        let mut a_again = a.clone();
        a_again.created_at = 4_000;
        now(push.register(&a_again)).unwrap();
        let all = push.list_all().unwrap();
        assert_eq!(ids_of(&all), [b_id.clone(), c_id.clone(), a_id.clone()]);

        // A new device registers while the drop runs. Whether it is in
        // the drop's read or not, the old id names a and nothing else.
        let new = subscription("jmap", "https://d.example/cap", 0);
        let (dropped, registered) =
            now(async { tokio::join!(drop_id(&push, &a_id, label), push.register(&new)) });
        registered.unwrap();
        assert!(
            dropped.starts_with(&format!("dropped {a_id}  irc  credential 7")),
            "{dropped}"
        );
        let left = push.list_all().unwrap();
        assert_eq!(
            left.iter().map(|s| s.endpoint.as_str()).collect::<Vec<_>>(),
            [
                "https://d.example/cap",
                "https://b.example/cap",
                "https://c.example/cap"
            ],
            "only a was dropped"
        );
    }

    #[test]
    fn a_credential_the_table_does_not_list_is_named_by_number() {
        assert_eq!(credential_label(None, CredentialId(42)), "credential 42");
    }
}
