//! RFC 8620 §7.2 push subscriptions on the agent's own JMAP endpoint,
//! with the `chatPush` extension of draft-atwood-jmap-chat-push-00 (bead
//! mimid-1wgh.99).
//!
//! The draft and the RFC are implemented by crate-jmap:
//! `jmap_server::push` serves `PushSubscription/get` and `/set` over the
//! [`PushSubscriptionBackend`] trait, and
//! `jmap_chat_server::validate_chat_push` checks the `chatPush`
//! property. This module is the storage half of that trait, over
//! [`mimid_agent_store::push`], which the IRC front end's
//! `soju.im/webpush` already uses: rows are keyed by front end, so JMAP's
//! subscriptions sit beside IRC's in the agent's database under
//! [`FRONT_END`] without a schema change.
//!
//! A subscription is the credential's that the request creating it
//! logged in with (RFC 8620 §7.2): `PushSubscription/get`, `/set` update
//! and destroy see only that credential's, and once it is revoked, or
//! the agent token replaced, delivery drops it before it sends anything
//! ([`mimid_agent_store::push::PushSubscriptions::list_active`]). The
//! dispatcher's caller context is the account, not the login, so the
//! methods are registered per request with the request's credential
//! ([`AgentChat::register_push`]; bead mimid-hehk.118).
//!
//! A [`mimid_agent_store::push::Subscription`] holds the endpoint, the
//! client's keys and a free `ext` for "the front end's own fields". The
//! RFC 8620 properties that have nowhere else to live (`id`,
//! `deviceClientId`, `expires`, `types`), the verification code mimid
//! expects, and the `chatPush` map all go in `ext` as this module's
//! private `Stored`.
//!
//! # Limitations
//!
//! - Push is offered only when the daemon hands the endpoint a
//!   subscription store ([`AgentChat::enable_push`]); without one,
//!   `PushSubscription/get` and `/set` are not registered at all, as
//!   decision mimid-1wgh.12.30 had it for every endpoint before this
//!   draft.
//! - A subscription is keyed in the database by its endpoint URL, so a
//!   client that registers the same URL twice replaces its own earlier
//!   subscription rather than holding two. RFC 8620 does not forbid two,
//!   but a client has no reason to want them.
//! - This is the subscription half. The delivery half, which sends
//!   each `ChatMessagePush` and the `StateChange` that stands in for
//!   one, is `push_deliver`, run by [`deliver`].
//! - `PushVerification` is not sent. RFC 8620 §7.2.2 has the server POST
//!   one to the endpoint and the client echo its code; mimid stores a
//!   code of the required strength and will accept it, but sends none,
//!   so a subscription stays unverified, and delivery does not wait for
//!   verification.
//! - `expires` is enforced by [`deliver`]'s delivery loop: when it next
//!   reads a subscription at or after that time, it drops the row before
//!   any request, and it checks again before each POST. There is no
//!   timer at the expiry instant, so a quiet agent keeps the row until
//!   its next read.
//! - An endpoint is an `https` URL, or `http` to a loopback address, the
//!   IRC front end's rule (bead mimid-t1np). RFC 8620 §7.2 already makes
//!   crate-jmap refuse a non-`https` URL at the handler; this module
//!   checks again for a row stored before the check or written straight
//!   into the store, and delivery skips one that fails it.

use std::collections::BTreeMap;
use std::sync::Arc;

use jmap_chat_server::memory::MemoryError;
use jmap_chat_types::ChatPushCapability;
use jmap_server::{BackendSetError, Dispatcher, SetError, SetErrorType};
use jmap_server::{DelegateJmapAccounts, DelegateJmapReads};
use jmap_server::{PushSubscriptionBackend, StoredPushSubscription};
use jmap_types::{Id, PushSubscription};
use mimid_agent_core::with_causes;
use mimid_agent_store::credentials::CredentialId;
use mimid_agent_store::push::{PushError, PushSubscriptions, Subscription};
use serde::{Deserialize, Serialize};

use crate::backend::AgentChat;

/// The `front_end` value JMAP's subscriptions are stored under, beside
/// the IRC front end's own (`irc`).
pub const FRONT_END: &str = "jmap";

/// The `PushSubscription` property the draft adds, and the key it is
/// stored under inside a row's `ext.extra`.
pub const CHAT_PUSH_PROPERTY: &str = "chatPush";

/// The capability a request must name in `using` to get or set
/// `chatPush` (draft-atwood-jmap-chat-push-00 §capability).
pub const CHAT_PUSH_CAPABILITY: &str = "urn:ietf:params:jmap:chat:push";

/// Octets of CSPRNG output in a verification code. RFC 8620 §7.2.2: the
/// code "MUST contain sufficient entropy to avoid the client being able
/// to guess the code via brute force"; 32 octets is 256 bits, over the
/// 128 the trait requires.
const CODE_OCTETS: usize = 32;

/// The longest `bodySnippet` this endpoint sends, advertised as
/// `maxSnippetBytes`. INVENTED, NOT FROM SPEC: the draft sets no value.
/// 200 octets is about two lines on a phone.
const MAX_SNIPPET_BYTES: u64 = 200;

/// The most `ChatMessageEntry` objects in one payload, advertised as
/// `maxMessagesPerPush`. INVENTED, NOT FROM SPEC. Web Push bodies are
/// commonly capped near 4 KB, which a handful of entries fits.
const MAX_MESSAGES_PER_PUSH: u64 = 8;

/// Whether `endpoint` may be pushed to: an `https` URL, or `http` to a
/// loopback address, the IRC front end's `soju.im/webpush` rule
/// (`mimid_agent_irc::webpush::endpoint_allowed`; bead mimid-t1np).
/// INVENTED, NOT FROM SPEC: RFC 8620 §7.2 requires `https`, and its SSRF
/// warning asks for an externally resolvable URL; this is the agent's
/// backstop for a row that reached the store another way, keeping plain
/// HTTP on this host.
pub(crate) fn endpoint_allowed(endpoint: &str) -> bool {
    reqwest::Url::parse(endpoint).is_ok_and(|url| endpoint_url_allowed(&url))
}

/// [`endpoint_allowed`] for a URL already parsed.
pub(crate) fn endpoint_url_allowed(url: &reqwest::Url) -> bool {
    let host = url.host_str().unwrap_or_default();
    match url.scheme() {
        "https" => !host.is_empty(),
        "http" => {
            host == "localhost"
                || host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        }
        _ => false,
    }
}

/// The `SetError` for a `url` [`endpoint_allowed`] refuses.
fn invalid_endpoint() -> BackendSetError<MemoryError> {
    BackendSetError::SetError(Box::new(
        SetError::new(SetErrorType::InvalidProperties).with_properties(["url".to_owned()]),
    ))
}

/// What JMAP keeps in a stored subscription's `ext`: the RFC 8620
/// properties the store has no column for, and the code mimid expects
/// back from the client.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Stored {
    /// The JMAP id. The store keys rows by endpoint, so the id lives
    /// here and a lookup scans the front end's rows.
    id: String,
    /// RFC 8620 §7.2 `deviceClientId`.
    device_client_id: String,
    /// RFC 8620 §7.2 `expires`, as the client sent it or as the handler
    /// limited it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires: Option<jmap_types::UTCDate>,
    /// RFC 8620 §7.2 `types`; absent means every type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    types: Option<Vec<String>>,
    /// The code mimid expects in `verificationCode`.
    expected_code: String,
    /// True once the client has echoed [`Stored::expected_code`].
    #[serde(default)]
    verified: bool,
    /// Extension properties, `chatPush` among them, as validated.
    #[serde(default, skip_serializing_if = "serde_json::Map::is_empty")]
    extra: serde_json::Map<String, serde_json::Value>,
}

/// A fresh subscription id: 16 octets of CSPRNG output as hex, so two
/// clients cannot collide and an id reveals nothing.
fn fresh_id() -> Result<String, BackendSetError<MemoryError>> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|e| BackendSetError::Other(MemoryError::new(e.to_string())))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Test only: makes [`os_random`] fail, so the mapping is tested
/// without an OS that fails.
#[cfg(test)]
mod rng_hook {
    use std::cell::Cell;

    thread_local! {
        static FAILS: Cell<bool> = const { Cell::new(false) };
    }

    pub(super) fn fails() -> bool {
        FAILS.with(Cell::get)
    }

    pub(super) fn set(fail: bool) {
        FAILS.with(|fails| fails.set(fail));
    }
}

/// `bytes` from the OS RNG.
fn os_random(bytes: &mut [u8]) -> Result<(), getrandom::Error> {
    #[cfg(test)]
    if rng_hook::fails() {
        return Err(getrandom::Error::UNSUPPORTED);
    }
    getrandom::fill(bytes)
}

/// A verification code of [`CODE_OCTETS`] from the system CSPRNG, hex.
fn code() -> Result<String, PushError> {
    let mut bytes = [0u8; CODE_OCTETS];
    os_random(&mut bytes).map_err(|_| PushError::Random)?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// `error` as the answer a `/set` should give: a SetError for the two
/// cases RFC 8620 names, and the backend's own error for anything else,
/// which the handler reports as a method-level failure rather than
/// pretending the client's object was at fault.
fn set_error(error: PushError) -> BackendSetError<MemoryError> {
    match error {
        // RFC 8620 §7.2.2: "The server MUST limit the number of push
        // subscriptions any one user may have."
        PushError::TooMany => {
            BackendSetError::SetError(Box::new(SetError::new(SetErrorType::OverQuota)))
        }
        PushError::TooLong => BackendSetError::SetError(Box::new(
            SetError::new(SetErrorType::InvalidProperties).with_properties(["url".to_owned()]),
        )),
        other => BackendSetError::Other(MemoryError::new(with_causes(&other))),
    }
}

/// Runs the delivery loop until `stop` is set: each new inbound message
/// becomes a `ChatMessagePush` to every subscription whose `chatPush`
/// covers the account and whose credential `credentials` says is still
/// active; the others are dropped, at the start, on each change of the
/// credential table and before each push (RFC 8620 §7.2). Returns at
/// once when push is not enabled.
pub async fn deliver(
    chat: Arc<AgentChat>,
    credentials: Arc<dyn mimid_agent_store::api::Authenticator>,
    stop: tokio::sync::watch::Receiver<bool>,
) {
    crate::push_deliver::run(chat, credentials, stop).await;
}

/// The `PushSubscription` methods' backend for one credential: the
/// account's subscriptions that `credential` created, as RFC 8620 §7.2
/// scopes them. Everything but push is [`AgentChat`]'s.
struct PushBackend {
    chat: Arc<AgentChat>,
    credential: CredentialId,
}

impl DelegateJmapAccounts for PushBackend {
    type Target = AgentChat;

    fn jmap_accounts(&self) -> &AgentChat {
        &self.chat
    }
}

impl DelegateJmapReads for PushBackend {
    type Target = AgentChat;

    fn jmap_reads(&self) -> &AgentChat {
        &self.chat
    }
}

impl AgentChat {
    /// Registers `PushSubscription/get` and `/set` on `dispatcher` for a
    /// request that logged in with `credential`: they see and make only
    /// that credential's subscriptions (RFC 8620 §7.2.1). Registers
    /// nothing without a subscription store ([`AgentChat::enable_push`]),
    /// so a client sees the type as unsupported rather than as present
    /// and failing.
    pub fn register_push(
        this: &Arc<Self>,
        credential: CredentialId,
        dispatcher: &mut Dispatcher<Id>,
    ) {
        if this.push.is_some() {
            jmap_server::register_push_subscription_handlers(
                dispatcher,
                Arc::new(PushBackend {
                    chat: Arc::clone(this),
                    credential,
                }),
            );
        }
    }

    /// The subscription store, when the daemon gave this endpoint one
    /// ([`AgentChat::enable_push`]). The daemon reads it to decide
    /// whether to spawn [`deliver`].
    pub fn push_store(&self) -> Option<&Arc<PushSubscriptions>> {
        self.push.as_ref()
    }

    /// This endpoint's `urn:ietf:params:jmap:chat:push` capability, which
    /// bounds what a `ChatPushConfig` may ask for.
    pub fn chat_push_capability() -> ChatPushCapability {
        // Built through serde: crate-jmap's types are
        // #[non_exhaustive] and AGENTS.md says not to reach for a
        // constructor. supportedUrgencyValues must hold at least
        // "normal" and "high" (§capability).
        serde_json::from_value(serde_json::json!({
            "maxSnippetBytes": MAX_SNIPPET_BYTES,
            "supportedUrgencyValues": ["very-low", "low", "normal", "high"],
            "maxMessagesPerPush": MAX_MESSAGES_PER_PUSH,
        }))
        .expect("the capability object is built from literals")
    }

    /// `extra`'s `chatPush` against this account's capability
    /// (`jmap_chat_server::validate_chat_push`).
    fn check_chat_push(
        &self,
        extra: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<(), Box<SetError>> {
        let caps = std::iter::once((self.account_id().clone(), Self::chat_push_capability()))
            .collect::<std::collections::HashMap<_, _>>();
        jmap_chat_server::validate_chat_push(extra, &caps)
    }

    /// Every stored subscription of this endpoint that `credential`
    /// created, newest id last.
    fn push_rows(
        &self,
        credential: CredentialId,
    ) -> Result<Vec<(Subscription, Stored)>, PushError> {
        let Some(store) = self.push_store() else {
            return Ok(Vec::new());
        };
        let mut found = Vec::new();
        for subscription in store.list(FRONT_END)? {
            // RFC 8620 §7.2.1: only "push subscriptions that were created
            // using the same authentication credentials".
            if subscription.credential != credential {
                continue;
            }
            // A row whose ext is not ours is skipped rather than failing
            // the call: another front end's row, or one from an older
            // shape, must not make /get fail.
            if let Ok(stored) = serde_json::from_value::<Stored>(subscription.ext.clone()) {
                found.push((subscription, stored));
            }
        }
        found.sort_by(|a, b| a.1.id.cmp(&b.1.id));
        Ok(found)
    }

    /// The `PushSubscription` a row stands for, or serde's reason it is
    /// none: a row whose `extra` names a standard property with another
    /// type, which this version does not write (bead mimid-hehk.170).
    fn as_jmap(
        subscription: &Subscription,
        stored: &Stored,
    ) -> Result<PushSubscription, serde_json::Error> {
        // Through serde, as for every crate-jmap type (AGENTS.md).
        let mut object = serde_json::json!({
            "id": stored.id,
            "deviceClientId": stored.device_client_id,
            "url": subscription.endpoint,
        });
        let map = object
            .as_object_mut()
            .expect("json! built an object just above");
        if !subscription.keys.is_empty() {
            map.insert("keys".to_owned(), serde_json::json!(subscription.keys));
        }
        if let Some(expires) = &stored.expires {
            map.insert("expires".to_owned(), serde_json::json!(expires));
        }
        if let Some(types) = &stored.types {
            map.insert("types".to_owned(), serde_json::json!(types));
        }
        for (name, value) in &stored.extra {
            map.insert(name.clone(), value.clone());
        }
        serde_json::from_value(object)
    }

    /// The row for `id` that `credential` created, or `None`.
    fn row_of(
        &self,
        credential: CredentialId,
        id: &Id,
    ) -> Result<Option<(Subscription, Stored)>, PushError> {
        Ok(self
            .push_rows(credential)?
            .into_iter()
            .find(|(_, stored)| stored.id == id.as_ref()))
    }

    /// Stores `push` under [`FRONT_END`] as `credential`'s, keeping
    /// `stored` in its `ext`.
    async fn put(
        &self,
        credential: CredentialId,
        push: &PushSubscription,
        stored: &Stored,
    ) -> Result<(), PushError> {
        let Some(store) = self.push_store() else {
            return Err(PushError::Malformed("push is not enabled".to_owned()));
        };
        // PushKeys is typed; the store keeps the same two names the
        // `aes128gcm` coding uses, so the mapping is by name.
        let mut keys: BTreeMap<String, String> = BTreeMap::new();
        if let Some(sent) = &push.keys {
            keys.insert("p256dh".to_owned(), sent.p256dh.clone());
            keys.insert("auth".to_owned(), sent.auth.clone());
            for (name, value) in &sent.extra {
                if let Some(text) = value.as_str() {
                    keys.insert(name.clone(), text.to_owned());
                }
            }
        }
        let url = push.url.clone().unwrap_or_default();
        let ext = serde_json::to_value(stored).map_err(|e| PushError::Malformed(e.to_string()))?;
        store
            .register(&Subscription::new(FRONT_END, &url, keys, ext, credential))
            .await
    }
}

impl PushSubscriptionBackend for PushBackend {
    /// `chatPush` is gated on the capability rather than always valid, so
    /// a request that does not name it in `using` neither reads nor
    /// writes the property (draft-atwood-jmap-chat-push-00 §capability).
    const PUSH_SUBSCRIPTION_EXTENSION_CAPABILITIES: &'static [(&'static str, &'static str)] =
        &[("chatPush", CHAT_PUSH_CAPABILITY)];

    async fn list_push_subscriptions(
        &self,
        _caller: &Self::CallerCtx,
    ) -> Result<Vec<StoredPushSubscription>, Self::Error> {
        // A store failure is not an empty subscription list: give it to the
        // handler, which answers serverFail (RFC 8620 §3.6.2), rather
        // than telling the client it may register again.
        let rows = self.chat.push_rows(self.credential).map_err(|error| {
            tracing::warn!(
                name: "agent_push_subscriptions_unreadable",
                error = &error as &dyn std::error::Error,
                "the push subscriptions could not be read"
            );
            MemoryError::new(with_causes(&error))
        })?;
        // A row that is no PushSubscription is left out, as push_rows
        // leaves out one whose ext is not ours, and logged.
        Ok(rows
            .iter()
            .filter_map(
                |(subscription, stored)| match AgentChat::as_jmap(subscription, stored) {
                    Ok(jmap) => Some(StoredPushSubscription {
                        subscription: jmap,
                        expected_code: stored.expected_code.clone(),
                    }),
                    Err(error) => {
                        tracing::warn!(
                            name: "agent_push_subscription_unreadable",
                            error = &error as &dyn std::error::Error,
                            "a stored push subscription is not a PushSubscription; left out"
                        );
                        None
                    }
                },
            )
            .collect())
    }

    async fn create_push_subscription(
        &self,
        _caller: &Self::CallerCtx,
        new: PushSubscription,
    ) -> Result<StoredPushSubscription, BackendSetError<Self::Error>> {
        // RFC 8620 §7.2 requires https; this also refuses anything else
        // a caller other than the handler might hand over (bead
        // mimid-t1np).
        if !endpoint_allowed(new.url.as_deref().unwrap_or_default()) {
            return Err(invalid_endpoint());
        }
        // The extension properties are validated here, in the same call
        // as the store, as the trait requires.
        self.chat
            .check_chat_push(&new.extra)
            .map_err(BackendSetError::SetError)?;
        let expected_code = code().map_err(set_error)?;
        let stored = Stored {
            id: fresh_id()?,
            device_client_id: new.device_client_id.clone(),
            expires: new.expires.clone(),
            types: new.types.clone(),
            expected_code: expected_code.clone(),
            verified: false,
            extra: new.extra.clone(),
        };
        self.chat
            .put(self.credential, &new, &stored)
            .await
            .map_err(set_error)?;
        // The handler echoes the id from what the backend returns.
        let subscription = AgentChat::as_jmap(
            &Subscription::new(
                FRONT_END,
                new.url.clone().unwrap_or_default(),
                BTreeMap::new(),
                serde_json::Value::Null,
                self.credential,
            ),
            &stored,
        )
        .map_err(|e| set_error(PushError::Malformed(e.to_string())))?;
        Ok(StoredPushSubscription {
            subscription,
            expected_code,
        })
    }

    async fn update_push_subscription(
        &self,
        _caller: &Self::CallerCtx,
        sub: PushSubscription,
    ) -> Result<PushSubscription, BackendSetError<Self::Error>> {
        // The url is immutable through the handler, but a row stored
        // before the endpoint check keeps its URL on update; make sure
        // it is one delivery may use (bead mimid-t1np).
        if !endpoint_allowed(sub.url.as_deref().unwrap_or_default()) {
            return Err(invalid_endpoint());
        }
        self.chat
            .check_chat_push(&sub.extra)
            .map_err(BackendSetError::SetError)?;
        let Some(id) = sub.id.clone() else {
            return Err(BackendSetError::SetError(Box::new(SetError::new(
                SetErrorType::NotFound,
            ))));
        };
        let Some((previous, mut stored)) =
            self.chat.row_of(self.credential, &id).map_err(set_error)?
        else {
            return Err(BackendSetError::SetError(Box::new(SetError::new(
                SetErrorType::NotFound,
            ))));
        };
        // A client that echoes the code verifies the subscription.
        if sub
            .verification_code
            .as_deref()
            .is_some_and(|code| code == stored.expected_code)
        {
            stored.verified = true;
        }
        stored.expires = sub.expires.clone();
        stored.types = sub.types.clone();
        stored.extra = sub.extra.clone();
        // The url is immutable, which the handler has already checked, so
        // the row keeps its key; drop the old one if it moved anyway.
        if Some(&previous.endpoint) != sub.url.as_ref()
            && let Some(store) = self.chat.push_store()
        {
            store
                .unregister(FRONT_END, &previous.endpoint)
                .await
                .map_err(set_error)?;
        }
        self.chat
            .put(self.credential, &sub, &stored)
            .await
            .map_err(set_error)?;
        Ok(sub)
    }

    async fn destroy_push_subscription(
        &self,
        _caller: &Self::CallerCtx,
        id: &Id,
    ) -> Result<(), BackendSetError<Self::Error>> {
        let Some((subscription, _)) = self.chat.row_of(self.credential, id).map_err(set_error)?
        else {
            return Err(BackendSetError::SetError(Box::new(SetError::new(
                SetErrorType::NotFound,
            ))));
        };
        let Some(store) = self.chat.push_store() else {
            return Err(BackendSetError::SetError(Box::new(SetError::new(
                SetErrorType::NotFound,
            ))));
        };
        store
            .unregister(FRONT_END, &subscription.endpoint)
            .await
            .map_err(set_error)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An OS RNG failure is not the client's malformed subscription: no
    /// verification code can be made, so the push is unavailable.
    #[test]
    fn an_os_rng_failure_is_not_a_malformed_push() {
        rng_hook::set(true);
        let result = code();
        rng_hook::set(false);
        assert!(matches!(result, Err(PushError::Random)), "{result:?}");
    }

    /// Oracle: the IRC front end's `soju.im/webpush` rule, which JMAP
    /// takes (bead mimid-t1np): https anywhere, http only to loopback.
    /// A nested `blob:` URL is the RUSTSEC-2026-0592 input and is no
    /// endpoint at all.
    #[test]
    fn endpoints_are_https_or_loopback() {
        for allowed in [
            "https://pushgarden.emersion.fr/x",
            "https://127.0.0.1:1/never",
            "http://127.0.0.1:8080/push",
            "http://127.1.2.3/push",
            "http://[::1]/push",
            "http://localhost/push",
        ] {
            assert!(endpoint_allowed(allowed), "{allowed}");
        }
        let nested_blob = format!("{}https://push.example/x", "blob:".repeat(10_000));
        for refused in [
            nested_blob.as_str(),
            "blob:https://push.example/x",
            "http://push.example/x",
            "http://10.0.0.1/x",
            "http://127.0.0.1.example/x",
            "ftp://push.example/x",
            "not a url",
            "",
        ] {
            assert!(!endpoint_allowed(refused), "{refused}");
        }
    }
}
