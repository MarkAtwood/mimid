//! `push` and `push drop <n>` (INVENTED, NOT FROM SPEC; bead
//! mimid-hehk.254, as Mark approved it on 2026-12-12): the user's Web
//! Push subscriptions ([`crate::push`]), listed and dropped one at a
//! time, so that a device the user suspects can stop getting pushes
//! without its app password being revoked.
//!
//! `push` numbers every subscription of the user's, oldest first
//! ([`PushSubscriptions::list_all`]), and shows for each the front end
//! that took it, the credential that registered it, when it was made and
//! the push service's host. Never the endpoint's path or the keys: the
//! endpoint is a capability to push to the device, and the keys decrypt
//! what is pushed. The host is quoted with `{:?}`, so a control, bidi or
//! zero-width character in it is shown escaped, as data.
//!
//! `push drop <n>` drops the subscription `push` numbered `n`, through
//! [`PushSubscriptions::unregister`], and names the one it dropped.
//!
//! # Limitations
//!
//! - The numbers are positions in the listing as it is when each command
//!   runs, not kept from the last `push`. A client that registers between
//!   `push` and `push drop` moves its subscription to the end, which can
//!   shift the numbers after it; the answer names what was dropped, so a
//!   wrong one is seen.
//! - Out of the agent's process the IRC front end (`mimid-irc`) keeps its
//!   own subscriptions in its own file and answers both commands from
//!   there; the agent's, the JMAP client's, are listed by the system Chat.

use std::sync::Arc;

use mimid_agent_core::with_causes;

use super::Caller;
use crate::credentials::{CredentialId, Credentials};
use crate::push::{PushSubscriptions, Subscription};

/// The usage line of `push`.
pub const PUSH_USAGE: &str = "usage: push, or push drop <n> with a number push printed";

/// The answer where the front end was given no subscriptions.
pub const NO_PUSH: &str = "this front end was given no push subscriptions: its Web Push is off";

/// What `push` answers: one line per subscription, numbered from 1, or
/// one line saying there are none. `credential` says what to call a
/// subscription's credential ([`credential_label`]).
#[must_use]
pub fn listing(
    subscriptions: &[Subscription],
    credential: impl Fn(CredentialId) -> String,
) -> Vec<String> {
    if subscriptions.is_empty() {
        return vec!["no push subscriptions".to_owned()];
    }
    subscriptions
        .iter()
        .enumerate()
        .map(|(at, subscription)| describe(at + 1, subscription, &credential))
        .collect()
}

/// One line of [`listing`]: `n`, the front end, the credential, when it
/// was made, and the push service's host, quoted as data.
fn describe(
    n: usize,
    subscription: &Subscription,
    credential: impl Fn(CredentialId) -> String,
) -> String {
    format!(
        "{n}  {}  {}  made {}  push service {:?}",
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

/// `push drop <n>`: drops the subscription [`listing`] numbers `n` now,
/// and says which, or why none was.
pub async fn drop_numbered(
    push: &PushSubscriptions,
    n: usize,
    credential: impl Fn(CredentialId) -> String,
) -> String {
    // ponytail: numbered again now, not from the caller's last listing; a
    // registration in between can shift the numbers (module Limitations).
    // Upgrade: keep the listed endpoints per caller, as `catalogue` keeps
    // its numbers (Caller::keep_numbers).
    let all = match push.list_all() {
        Ok(all) => all,
        Err(error) => return format!("push drop failed: {}", with_causes(&error)),
    };
    let Some(subscription) = n.checked_sub(1).and_then(|at| all.get(at)) else {
        return match all.len() {
            0 => "there are no push subscriptions to drop".to_owned(),
            count => format!("there is no push subscription {n}: push numbers 1 to {count}"),
        };
    };
    let line = describe(n, subscription, credential);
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

/// `push drop <n>`, for a [`Caller`].
pub(super) async fn drop<C: Caller + Send>(caller: &mut C, n: usize) {
    let Some(push): Option<Arc<PushSubscriptions>> = caller.push_subscriptions() else {
        caller.say(NO_PUSH);
        return;
    };
    let credentials = caller.credentials();
    let line = drop_numbered(&push, n, |id| credential_label(credentials.as_deref(), id)).await;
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

    /// Oracle: bead mimid-hehk.254 as Mark approved it: numbered from 1,
    /// front end, credential, when made, host only; a host's bidi and
    /// zero-width characters are escaped (AGENTS.md "Test hostile
    /// input").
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
        let lines = listing(&all, label);
        assert_eq!(
            lines,
            [
                "1  irc  credential 7  made 1970-01-01T00:00:01Z  push service \"push.example\"",
                "2  jmap  credential 7  made 1970-01-01T00:00:02Z  push service \
                 \"\\u{202e}moc.evil\\u{200b}.example\"",
            ]
        );
        let all_text = lines.join("\n");
        for secret in ["cap-", "secret-auth", "u:p", "\u{202e}", "\u{200b}"] {
            assert!(!all_text.contains(secret), "{secret:?} in {all_text}");
        }
        assert_eq!(listing(&[], label), ["no push subscriptions"]);
    }

    /// `push drop <n>` at and past both ends of the listing, on an empty
    /// one, and for the one it names: oldest first, whatever the endpoint
    /// or front end sorts as.
    #[test]
    fn drop_takes_the_numbered_subscription_and_refuses_others() {
        let dir = tempfile::tempdir().unwrap();
        let push = PushSubscriptions::open_front_end_file(&dir.path().join("f.sqlite")).unwrap();
        assert_eq!(
            now(drop_numbered(&push, 1, label)),
            "there are no push subscriptions to drop"
        );
        now(push.register(&subscription("jmap", "https://b.example/z", 1_000))).unwrap();
        now(push.register(&subscription("irc", "https://a.example/y", 2_000))).unwrap();
        for n in [0, 3, usize::MAX] {
            assert_eq!(
                now(drop_numbered(&push, n, label)),
                format!("there is no push subscription {n}: push numbers 1 to 2")
            );
        }
        assert_eq!(push.list_all().unwrap().len(), 2, "nothing dropped");
        assert_eq!(
            now(drop_numbered(&push, 1, label)),
            "dropped 1  jmap  credential 7  made 1970-01-01T00:00:01Z  push service \"b.example\""
        );
        let left = push.list_all().unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].endpoint, "https://a.example/y");
    }

    #[test]
    fn a_credential_the_table_does_not_list_is_named_by_number() {
        assert_eq!(credential_label(None, CredentialId(42)), "credential 42");
    }
}
