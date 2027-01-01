//! Delivering `ChatMessagePush` to a subscribed client
//! (draft-atwood-jmap-chat-push-00 §Delivery; bead mimid-1wgh.99).
//!
//! The subscription half is [`crate::push`]. This is the half that wakes
//! a phone: a loop over the store's change feed that, for each new
//! inbound message, builds the payload with crate-jmap's
//! `jmap_chat_server::push` and sends it encrypted to every subscription
//! whose `chatPush` covers the account.
//!
//! What each side owns:
//!
//! - **crate-jmap** decides everything the draft specifies:
//!   `should_push` applies §Delivery's suppression rules (the owner's own
//!   message, a Chat left, a muted Chat, a blocked contact),
//!   `build_chat_message_push` derives the entry and its urgency, and
//!   `fit_chat_message_push` splits a payload that would exceed the push
//!   service's size limit.
//! - **this module** supplies the records those functions read, and does
//!   the RFC 8291 encryption and the POST, with
//!   [`mimid_agent_store::push_crypto`].
//!
//! The agent holds plaintext, so unlike the provider it can fill
//! `bodySnippet`, `hasMention` and `mentionScopes`: the draft's §e2ee
//! case is the provider's, not this one's
//! (docs/design/purple-mimi.md §12.1 on who sees plaintext).
//!
//! # Limitations
//!
//! - A push is sent after the message is stored, not inside the same
//!   transaction. crate-jmap's `should_push` documents that a caller
//!   "MUST read the set of subscriptions under the same lock or
//!   transaction as the message write"; mimid reads them afterwards from
//!   the change feed, so a subscription created in the same instant as a
//!   message may or may not receive it. The draft's own first SHOULD NOT
//!   ("the message was stored before the `PushSubscription` was
//!   created") covers the direction that matters.
//! - Only `Change::MessageAdded` pushes. An edit, a reaction and a
//!   deletion do not, which matches the draft: `ChatMessagePush` stands
//!   in for the `StateChange` of new messages only, and every other
//!   change is announced by an ordinary `StateChange`.
//! - A new message that a subscription's `ChatPushConfig`, a mute, a
//!   block or its being the owner's own keeps out of a `ChatMessagePush`,
//!   and one whose entry does not fit [`MAX_BODY_BYTES`] even without
//!   its `bodySnippet`, is announced to that subscription by an RFC 8620
//!   §7.1 `StateChange` for `Message` instead
//!   (draft-atwood-jmap-chat-push-00 §`PushSubscription` Extension,
//!   §Batching and Retry), when its `types` covers `Message`. Nothing
//!   else pushes a `StateChange` over Web Push: not an edit, a
//!   reaction, a deletion or another type's change, and nothing to a
//!   subscription without `chatPush`. The agent's EventSource serves a
//!   connected client.
//! - A new message whose sender has no ChatContact to build a
//!   `ChatMessageEntry` from is announced the same way: the owner's own
//!   messages, whose sender is the accountId, and one whose sender's
//!   contact was forgotten after it was stored (bead mimid-hehk.135).
//! - `ChatMessagePush.state` is the account's `Message` state read after
//!   the message was stored, as §ChatMessagePush requires; it may
//!   already cover later changes, which the draft allows for.
//! - The `unreadCount` badge is not filled. `owner_unread_count` exists
//!   in crate-jmap and wants a ReadPosition projection this endpoint
//!   does not keep yet (bead mimid-1wgh.11.11.1).
//! - A subscription whose credential is no longer active is dropped, not
//!   pushed to (RFC 8620 §7.2; bead mimid-hehk.118): at the loop's start,
//!   on each change of the credential table, and before each message's
//!   pushes. Until one of those, its row stays in the database.
//! - A subscription past its RFC 8620 §7.2 `expires` is treated the same
//!   way: no request is made to it and its row is dropped when the loop
//!   next reads subscriptions, and again before each POST. Expiry is
//!   compared with the agent's clock. There is no timer at the expiry
//!   instant, so the row of an otherwise quiet agent stays until the
//!   next read.
//! - A failing endpoint is not retried. A 404 or 410 unregisters it, as
//!   RFC 8030 intends; any other failure is logged and the push is lost.
//!   One attempt is bounded by [`PUSH_TIMEOUT`], and redirects are not
//!   followed: a redirect could steer the POST away from the https URL
//!   registration required (RFC 8620 §7.2).

use std::collections::HashMap;
use std::sync::Arc;

use jmap_chat_server::{OwnerFlags, PushItem, build_chat_message_push, fit_chat_message_push};
use jmap_chat_types::{Chat, ChatContact, ChatPushConfig, Message};
use jmap_server::{Id, JmapReads, State};
use jmap_types::StateChange;
use mimid_agent_store::Change;
use mimid_agent_store::api::Authenticator;
use mimid_agent_store::push::Subscription;
use mimid_agent_store::push_crypto::{self, ClientKeys, SecretKey};
use mimid_telemetry::refusals::Refusal;
use tokio::sync::{broadcast, watch};

use crate::backend::AgentChat;
use crate::push::{CHAT_PUSH_PROPERTY, FRONT_END};

/// How long a push service should hold an undelivered push, seconds. The
/// IRC front end's value, for the same reason: a week covers a phone
/// that is off over a holiday.
const TTL_SECONDS: u64 = 7 * 24 * 3600;

/// How long one push may take. The IRC front end's `PUSH_TIMEOUT`, for
/// the same job: an endpoint that never answers must not stop every
/// later push.
const PUSH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// How long a VAPID token stays valid, seconds (RFC 8292 caps it at 24
/// hours).
const VAPID_LIFETIME_SECONDS: u64 = 12 * 3600;

/// Payloads are padded to this many octets before encryption, so their
/// length tells the push service less about the message.
const PAD_TO: usize = 1024;

/// The name the agent's VAPID key is kept under, shared with the IRC
/// front end: one provider identity per agent, whichever front end
/// pushes (RFC 8292 §2, the `aud` claim is the push service).
const VAPID_KEY: &str = "vapid";

/// The most octets in one push body. RFC 8030 sets no value and services
/// differ; 4096 is the common floor. INVENTED, NOT FROM SPEC.
const MAX_BODY_BYTES: usize = 4096;

/// Follows the store's change feed and pushes each new inbound message
/// to every subscription that asked for it and whose credential
/// `credentials` says is active, until `stop`. A revoked credential's
/// subscriptions are dropped at the start, on each change of the
/// credential table and before each message's pushes.
pub(crate) async fn run(
    chat: Arc<AgentChat>,
    credentials: Arc<dyn Authenticator>,
    mut stop: watch::Receiver<bool>,
) {
    let Some(subscriptions) = chat.push_store().cloned() else {
        return;
    };
    // One VAPID key per agent, made on first use and kept.
    let vapid = match subscriptions
        .key(VAPID_KEY, || {
            push_crypto::random_secret()
                .map(|key| key.to_bytes().to_vec())
                .map_err(|e| e.to_string())
        })
        .await
    {
        Ok(bytes) => match SecretKey::from_slice(&bytes) {
            Ok(key) => key,
            Err(_) => {
                tracing::warn!(
                    name: "agent_jmap_push_key_unusable",
                    "the stored VAPID key is not a P-256 secret; push is off"
                );
                return;
            }
        },
        Err(error) => {
            tracing::warn!(
                name: "agent_jmap_push_key_failed",
                error = &error as &dyn std::error::Error,
                "the VAPID key could not be read; push is off"
            );
            return;
        }
    };
    let client = match reqwest::Client::builder()
        .timeout(PUSH_TIMEOUT)
        // A redirect could steer the POST away from the https URL
        // registration required, to plain HTTP or a loopback address
        // (RFC 8620 §7.2).
        .redirect(reqwest::redirect::Policy::none())
        .build()
    {
        Ok(client) => client,
        Err(error) => {
            tracing::warn!(
                name: "agent_jmap_push_client_failed",
                error = &error as &dyn std::error::Error,
                "the push client could not be built; push is off"
            );
            return;
        }
    };
    let store = Arc::clone(chat.store());
    let mut feed = store.subscribe();
    let mut mark = store.last_seq();
    // Subscribed before the first look, so a revocation in between is not
    // missed.
    let mut revocations = credentials.changes();
    let mut watching = true;
    configs(&chat, &*credentials).await;
    loop {
        tokio::select! {
            _ = stop.changed() => {
                if *stop.borrow() {
                    return;
                }
            }
            changed = revocations.changed(), if watching => {
                // A table that went away changes no more; the check
                // before each push still runs.
                watching = changed.is_ok();
                if watching {
                    configs(&chat, &*credentials).await;
                }
                continue;
            }
            woken = feed.recv() => match woken {
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => return,
            },
        }
        let changes = match store.changes_since(mark) {
            Ok(changes) => changes,
            // Fell behind the log: skip to the present rather than push
            // a backlog a phone has no use for.
            Err(_too_old) => {
                mark = store.last_seq();
                continue;
            }
        };
        let mut added = Vec::new();
        for (seq, change) in changes {
            mark = seq;
            if let Change::MessageAdded(key) = change {
                added.push(key);
            }
        }
        for key in added {
            deliver(&chat, &*credentials, &client, &vapid, key.as_ref()).await;
        }
    }
}

/// Builds and sends the pushes one new message calls for.
async fn deliver(
    chat: &Arc<AgentChat>,
    credentials: &dyn Authenticator,
    client: &reqwest::Client,
    vapid: &SecretKey,
    key: &str,
) {
    let id = Id::from(key);
    let Some(message) = object::<Message>(chat, &id).await else {
        return;
    };
    let sender_id = message.sender_id.clone();
    let chat_id = message.chat_id.clone();
    let Some(room) = object::<Chat>(chat, &chat_id).await else {
        return;
    };
    let sender = object::<ChatContact>(chat, &sender_id).await;
    // §ChatMessagePush `state`: "The server MUST set this field to the
    // post-delivery state", the account's Message state, read here,
    // after the message was stored.
    // Through the endpoint, not its MemoryBackend, so the state is one
    // `Message/changes` takes (bead mimid-hehk.119).
    let state = match chat
        .get_state::<Message>(chat.account_id(), chat.account_id())
        .await
    {
        Ok(state) => state,
        Err(error) => {
            tracing::warn!(
                name: "agent_jmap_push_state_unreadable",
                error = &error as &dyn std::error::Error,
                "the Message state a push carries could not be read; not pushing"
            );
            return;
        }
    };
    let caps = std::iter::once((chat.account_id().clone(), AgentChat::chat_push_capability()))
        .collect::<HashMap<_, _>>();
    // Both predicates are the deployment's to define
    // (draft §ChatMessageEntry on `here` and `admins`). The agent serves
    // one user, who is present whenever their client is: `active` is
    // true, and `admin` is left to the room's roles, which this endpoint
    // does not read, so false.
    let owner = OwnerFlags::new(true, false);

    for (subscription, config) in configs(chat, credentials).await {
        // The sender is the account (the user's own message, from any of
        // their devices) or their ChatContact is gone: no
        // ChatMessageEntry can be built, but the Message state moved.
        // §`PushSubscription` Extension still announces it by a standard
        // StateChange (bead mimid-hehk.135).
        let Some(sender) = &sender else {
            state_change(chat, client, vapid, &subscription, &state).await;
            continue;
        };
        let allowed = jmap_chat_server::should_push(
            chat.as_ref(),
            chat.account_id(),
            chat.account_id(),
            &config,
            &caps,
            &message,
            owner,
        )
        .await;
        match allowed {
            Ok(true) => {}
            // §`PushSubscription` Extension: the owner's own messages, and
            // those "excluded by `ChatPushConfig`, mute, or block", are
            // "still announced by a standard `StateChange`".
            Ok(false) => {
                state_change(chat, client, vapid, &subscription, &state).await;
                continue;
            }
            Err(error) => {
                tracing::warn!(
                    name: "agent_jmap_push_undecided",
                    error = &error as &dyn std::error::Error,
                    "whether to push could not be decided; not pushing"
                );
                continue;
            }
        }
        let built = build_chat_message_push(
            chat.account_id(),
            state.clone(),
            &config,
            &AgentChat::chat_push_capability(),
            owner,
            // PushItem is #[non_exhaustive]; `sender_member` stays
            // unset because this endpoint keeps no SpaceMember
            // projection, so a channel nick falls back to the
            // ChatContact's display name (draft §ChatMessageEntry).
            PushItem::new(&message, &room, sender),
            // The badge count needs a ReadPosition projection this
            // endpoint does not keep (bead mimid-1wgh.11.11.1).
            None,
        );
        let urgency = serde_json::to_value(built.urgency)
            .ok()
            .and_then(|value| value.as_str().map(str::to_owned))
            .unwrap_or_else(|| "normal".to_owned());
        // A payload too large for the service is split, and an entry
        // still too large loses its `bodySnippet`; a `None` is an entry
        // that does not fit even so, which §Batching and Retry answers
        // with "a `StateChange` for the `Message` data type in place of
        // a `ChatMessagePush` for that message".
        for part in fit_chat_message_push(built.payload, MAX_BODY_BYTES) {
            let Some(part) = part else {
                // One line per window, however many messages arrive
                // (bead mimid-sami).
                if let Some(suppressed) = Refusal::AgentJmapPushTooLarge.count() {
                    tracing::warn!(
                        name: "agent_jmap_push_too_large",
                        suppressed,
                        "an entry does not fit a push body; a StateChange goes in its place"
                    );
                }
                state_change(chat, client, vapid, &subscription, &state).await;
                continue;
            };
            let Ok(body) = serde_json::to_vec(&part) else {
                continue;
            };
            send(chat, client, vapid, &subscription, &body, &urgency).await;
        }
    }
}

/// Sends `subscription` an RFC 8620 §7.1 `StateChange` naming this
/// account's `Message` state, unless its `types` leaves `Message` out
/// (RFC 8620 §7.2: "A list of data type names this subscription is
/// interested in"; null is every type).
async fn state_change(
    chat: &Arc<AgentChat>,
    client: &reqwest::Client,
    vapid: &SecretKey,
    subscription: &Subscription,
    state: &State,
) {
    if let Some(types) = subscription.ext.get("types").and_then(|t| t.as_array())
        && !types.iter().any(|t| t.as_str() == Some("Message"))
    {
        return;
    }
    let changed = std::iter::once((
        chat.account_id().clone(),
        std::iter::once(("Message".to_owned(), state.clone())).collect(),
    ))
    .collect();
    let Ok(body) = serde_json::to_vec(&StateChange::new(changed)) else {
        return;
    };
    send(chat, client, vapid, subscription, &body, "normal").await;
}

/// One projected object of this account, or `None` if it is missing or
/// unreadable.
async fn object<O>(chat: &Arc<AgentChat>, id: &Id) -> Option<O>
where
    O: jmap_server::GetObject + Send + Sync,
{
    match chat
        .inner
        .get_objects::<O>(
            chat.account_id(),
            chat.account_id(),
            Some(std::slice::from_ref(id)),
            None,
        )
        .await
    {
        Ok((mut found, _)) => found.pop(),
        Err(error) => {
            tracing::warn!(
                name: "agent_jmap_push_object_unreadable",
                error = &error as &dyn std::error::Error,
                "a record a push needs could not be read"
            );
            None
        }
    }
}

/// The agent's clock as whole seconds since the UNIX epoch, for the
/// `expires` comparison. RFC 8620 §7.2 lets a push at exactly `expires`;
/// crate-jmap's `is_deliverable` takes whole seconds too.
fn now_seconds() -> i64 {
    i64::try_from(mimid_agent_store::sync::now_ms() / 1000).unwrap_or(i64::MAX)
}

/// Whether `subscription` is past its RFC 8620 §7.2 `expires` at
/// `now_secs`. An absent or null `expires` never expires. An unreadable
/// one is treated as expired: it cannot be shown to still be in the
/// future, and crate-jmap's `is_deliverable` reads it the same way.
fn expired(subscription: &Subscription, now_secs: i64) -> bool {
    let Some(value) = subscription.ext.get("expires") else {
        return false;
    };
    if value.is_null() {
        return false;
    }
    serde_json::from_value::<jmap_types::UTCDate>(value.clone())
        .ok()
        .and_then(|expires| expires.to_epoch_seconds().ok())
        .is_none_or(|expires| now_secs > expires)
}

/// Drops an expired subscription. Failure is logged; delivery skips the
/// row either way, so a full disk cannot make the push go out.
async fn drop_expired(chat: &AgentChat, subscription: &Subscription) {
    let Some(store) = chat.push_store() else {
        return;
    };
    if let Err(error) = store.unregister(FRONT_END, &subscription.endpoint).await {
        tracing::warn!(
            name: "agent_jmap_push_expired_drop_failed",
            error = &error as &dyn std::error::Error,
            "an expired push subscription could not be dropped"
        );
    }
}

/// Each stored subscription with a `chatPush` config for this account
/// whose credential is active and whose RFC 8620 §7.2 `expires` has not
/// passed; the others are dropped first
/// ([`mimid_agent_store::push::PushSubscriptions::list_active`]).
async fn configs(
    chat: &Arc<AgentChat>,
    credentials: &dyn Authenticator,
) -> Vec<(Subscription, ChatPushConfig)> {
    let Some(store) = chat.push_store() else {
        return Vec::new();
    };
    let rows = match store
        .list_active(FRONT_END, |id| credentials.is_active(id))
        .await
    {
        Ok(rows) => rows,
        Err(error) => {
            tracing::warn!(
                name: "agent_push_subscriptions_unreadable",
                error = &error as &dyn std::error::Error,
                "the push subscriptions could not be read"
            );
            return Vec::new();
        }
    };
    let now = now_seconds();
    let mut live = Vec::new();
    for row in rows {
        if expired(&row, now) {
            drop_expired(chat, &row).await;
        } else {
            live.push(row);
        }
    }
    let account = chat.account_id().as_ref().to_owned();
    live.into_iter()
        .filter_map(|row| {
            let config = row
                .ext
                .get("extra")?
                .get(CHAT_PUSH_PROPERTY)?
                .get(&account)?
                .clone();
            serde_json::from_value::<ChatPushConfig>(config)
                .ok()
                .map(|config| (row, config))
        })
        .collect()
}

/// The `agent_push_failed` line with a `cause` of `"refused"`, rate
/// limited (bead mimid-hehk.199): one window for the event, not one per
/// subscription, since a user can register many subscriptions and a
/// window each would multiply the lines by however many they register.
/// IRC shares the window (bead mimid-hehk.211.2).
fn log_refused(host: &str, status: u16) {
    mimid_telemetry::push::failed(FRONT_END, "refused");
    if let Some(suppressed) = Refusal::AgentPushFailed.count() {
        tracing::info!(
            name: "agent_push_failed",
            front_end = FRONT_END,
            cause = "refused",
            host = %host,
            status,
            suppressed,
            "a push service refused a push"
        );
    }
}

/// The `agent_push_failed` line with a `cause` of `"unreachable"`,
/// rate limited as [`log_refused`] is (bead mimid-hehk.199).
fn log_unreachable(host: &str, error: &(dyn std::error::Error + 'static)) {
    mimid_telemetry::push::failed(FRONT_END, "unreachable");
    if let Some(suppressed) = Refusal::AgentPushFailed.count() {
        tracing::info!(
            name: "agent_push_failed",
            front_end = FRONT_END,
            cause = "unreachable",
            host = %host,
            error,
            suppressed,
            "a push service could not be reached"
        );
    }
}

/// POSTs one encrypted push to a subscription's endpoint.
async fn send(
    chat: &Arc<AgentChat>,
    client: &reqwest::Client,
    vapid: &SecretKey,
    subscription: &Subscription,
    body: &[u8],
    urgency: &str,
) {
    // The row may have expired while an earlier subscription's push was
    // in flight. Do not send to it now.
    if expired(subscription, now_seconds()) {
        drop_expired(chat, subscription).await;
        return;
    }
    let (Some(p256dh), Some(auth)) = (
        subscription.keys.get("p256dh"),
        subscription.keys.get("auth"),
    ) else {
        return;
    };
    let Some(keys) = ClientKeys::parse(p256dh, auth) else {
        return;
    };
    let Ok(url) = reqwest::Url::parse(&subscription.endpoint) else {
        return;
    };
    // A row stored before the endpoint check, or written straight into
    // the database, may name another scheme: a nested `blob:` URL used
    // to reach RUSTSEC-2026-0592's recursion in `Url::origin()`. Check
    // before the origin is computed (bead mimid-t1np).
    if !crate::push::endpoint_url_allowed(&url) {
        return;
    }
    let host = url.host_str().unwrap_or("?").to_owned();
    let encrypted = match push_crypto::encrypt(body, &keys, PAD_TO) {
        Ok(encrypted) => encrypted,
        Err(error) => {
            mimid_telemetry::push::failed(FRONT_END, "encrypt");
            tracing::info!(
                name: "agent_push_failed",
                front_end = FRONT_END,
                cause = "encrypt",
                host = %host,
                error = &error as &dyn std::error::Error,
                "a push was not encrypted"
            );
            return;
        }
    };
    let expires = mimid_agent_store::sync::now_ms() / 1000 + VAPID_LIFETIME_SECONDS;
    let authorization =
        push_crypto::vapid_authorization(vapid, &url.origin().ascii_serialization(), expires);
    let sent = client
        .post(url)
        .header("TTL", TTL_SECONDS.to_string())
        .header("Urgency", urgency)
        .header("Content-Encoding", "aes128gcm")
        .header("Content-Type", "application/octet-stream")
        .header("Authorization", authorization)
        .body(encrypted)
        .send()
        .await;
    match sent {
        Ok(response) if response.status().is_success() => {
            tracing::debug!(host = %host, "pushed to a subscription");
        }
        // RFC 8030 §7: the subscription is gone for good.
        Ok(response) if matches!(response.status().as_u16(), 404 | 410) => {
            tracing::info!(
                name: "agent_push_gone",
                front_end = FRONT_END,
                host = %host,
                status = response.status().as_u16(),
                "a push endpoint is gone; the subscription is dropped"
            );
            if let Some(store) = chat.push_store()
                && let Err(error) = store.unregister(FRONT_END, &subscription.endpoint).await
            {
                // The line above says the subscription is dropped. It
                // was not, so say that too, or the log is wrong and the
                // row comes back on the next round (bead mimid-hehk.224;
                // IRC's webpush does the same).
                tracing::warn!(
                    name: "agent_jmap_push_gone_drop_failed",
                    host = %host,
                    error = &error as &dyn std::error::Error,
                    "a push subscription that is gone was not dropped"
                );
            }
        }
        Ok(response) => log_refused(&host, response.status().as_u16()),
        Err(error) => {
            // The endpoint is a capability: `reqwest::Error`'s Display
            // appends the URL, path included. The host is logged beside
            // it, which is all the log needs.
            log_unreachable(&host, &error.without_url());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, thiserror::Error)]
    #[error("unreachable for the test")]
    struct Unreachable;

    /// A burst of push failures writes one line per window and counts
    /// every one (bead mimid-hehk.199), and the causes SHARE that
    /// window: one name, one window, so a storm of one cause hides the
    /// others from the log while `mimid.refusals` still counts them
    /// (bead mimid-hehk.211.2). The windows are process-global, so this
    /// is the only test in this binary that provokes them, as nextest
    /// runs it.
    #[test]
    fn push_failures_are_one_line_per_window_across_causes() {
        let failed_before = Refusal::AgentPushFailed.total();
        let unreachable_before = mimid_telemetry::push::total(FRONT_END, "unreachable");
        let refused_before = mimid_telemetry::push::total(FRONT_END, "refused");
        mimid_telemetry::refusals::reset_test_clock();
        let captured = mimid_telemetry::logging::testing::lines(|| {
            for _ in 0..1_000 {
                log_refused("push.example", 500);
                log_unreachable("push.example", &Unreachable);
            }
            mimid_telemetry::refusals::advance_test_clock(mimid_telemetry::refusals::WINDOW);
            log_refused("push.example", 500);
            log_unreachable("push.example", &Unreachable);
        });
        mimid_telemetry::refusals::reset_test_clock();
        // Both causes count against the one window: 2_000 in the
        // burst, then two more after it.
        assert_eq!(Refusal::AgentPushFailed.total() - failed_before, 2_002);
        let failed: Vec<_> = captured
            .iter()
            .filter(|line| line["event"] == "agent_push_failed")
            .collect();
        assert_eq!(failed.len(), 2, "{captured:#?}");
        for line in &failed {
            assert_eq!(line["level"], "INFO");
            assert_eq!(line["fields"]["host"], "push.example");
            assert_eq!(line["fields"]["front_end"], FRONT_END);
        }
        // The first caller of the window writes; the other cause is
        // suppressed rather than given a line of its own.
        assert_eq!(failed[0]["fields"]["cause"], "refused");
        assert_eq!(failed[0]["fields"]["suppressed"], 0);
        assert_eq!(failed[1]["fields"]["cause"], "refused");
        assert_eq!(failed[1]["fields"]["suppressed"], 1_999);
        // What the suppressed lines cost the log, the counter keeps:
        // "unreachable" wrote no line at all in this burst and is still
        // counted, which is the whole reason the counter is labelled by
        // cause (decision mimid-1wgh.408).
        assert_eq!(
            mimid_telemetry::push::total(FRONT_END, "unreachable") - unreachable_before,
            1_001
        );
        assert_eq!(
            mimid_telemetry::push::total(FRONT_END, "refused") - refused_before,
            1_001
        );
    }
}
