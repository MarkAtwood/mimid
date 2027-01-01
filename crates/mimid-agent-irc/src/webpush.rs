//! soju.im/webpush (docs/design/client-survey.md §10 S4;
//! docs/design/agent-frontends.md §7.35): the client registers a Web Push
//! subscription, and the agent pushes it one IRC line, encrypted to the
//! client's keys (RFC 8291, [`mimid_agent_store::push_crypto`]) and signed with the
//! agent's VAPID key (RFC 8292), for each message the user would want to
//! be woken for.
//!
//! - **Offered** only with the front end's push switched on
//!   ([`crate::IrcFrontEnd::enable_web_push`]; `[irc] webpush`, on by
//!   default): the `soju.im/webpush` capability, and ISUPPORT `VAPID`, the
//!   agent's P-256 public key, made once and kept in the agent's database
//!   ([`mimid_agent_store::push`]).
//! - **`WEBPUSH REGISTER <endpoint> <keys>`** keeps the subscription,
//!   replacing one with the same endpoint, and answers `WEBPUSH REGISTER
//!   <endpoint>`; `<keys>` is in the message-tag format, with `p256dh` and
//!   `auth` in base64url, padded or not. The endpoint must be `https`, or
//!   `http` to a loopback address. The subscription is the credential's
//!   the connection logged in with, and lasts no longer than it does
//!   (docs/design/frontend-auth.md §3.7): once that app password is
//!   revoked, or that agent token replaced, nothing more is pushed to it
//!   and it is dropped ([`PushSubscriptions::list_active`]).
//!   **`WEBPUSH UNREGISTER <endpoint>`**
//!   drops it, and is echoed whether or not there was one. Errors are
//!   `FAIL WEBPUSH INVALID_PARAMS` or `INTERNAL_ERROR`.
//! - **What is pushed**, to every subscription, whether or not a client is
//!   connected (Goguma shows no notification of its own for a line it
//!   reads live once it has a push subscription, goguma 5aa7baa5
//!   `lib/client_controller.dart:1137-1141`): a message from another user
//!   in a private query; a channel message from another user that names
//!   the user's nick or replies to the user's message; a pending invite;
//!   and a moved read marker, so the client clears the notifications of
//!   what was read elsewhere. Each is one line, as the client's
//!   connection would show it, with only `msgid` and `time` as tags if
//!   the registering connection had message-tags and server-time; the
//!   text is the message's first line.
//! - **What the push service sees**: the endpoint, the time, a body of
//!   fixed size (the plaintext is padded to [`PAD_TO`] octets), the
//!   urgency, the TTL and the VAPID public key. Not the text, the sender
//!   or the room.
//! - A push service's 404 or 410 drops the subscription (RFC 8030 §7.3);
//!   other failures are logged and the line is not pushed again.
//!
//! # Limitations
//!
//! - At most [`MAX_PUSHES_PER_ROUND`] lines per subscription for the
//!   changes of one save; a long sync after downtime pushes its latest.
//! - A mention is an inline Markdown link whose target is the user's
//!   URI (mimi-content-10 §5.4), or else the user's nick as a whole
//!   word, ASCII case folded; the user's display name is not looked for.
//! - Pushes are not retried; a line a push service refused is lost to
//!   that device until it reads history. Each subscription has one
//!   sender and a queue of at most [`QUEUED_ROUNDS_PER_SUBSCRIPTION`]
//!   round waiting for it, so a slow push service delays its later
//!   pushes in order rather than running them side by side or piling
//!   them up, and the delivery loop waits for room in the queue.
//! - A revoked credential's subscriptions are dropped at the front end's
//!   start, on each change of the credential table and before each round
//!   of pushes. Out of process (the `mimid-irc` program) the front end
//!   asks the agent about each subscription's credential at each
//!   connection to it (`CredentialActive`; decision mimid-1wgh.382), and
//!   then knows the revocations the agent pushes. Against an agent of
//!   protocol version 1, which cannot be asked, a credential revoked
//!   while the front end was not connected still gets pushes
//!   ([`mimid_agent_store::push`]'s limitations).

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use mimid_agent_store::Change;
use mimid_agent_store::content::{BodyType, mention_links};
use mimid_agent_store::push::{PushError, PushSubscriptions, Subscription};
use mimid_agent_store::record::{Message, Reply, RoomStatus, Sender};

use serde_json::json;
use tokio::sync::{broadcast, mpsc, watch};
use tokio::task::JoinSet;

use crate::conn::{Agent, Session, Shared, Wire, stopped};
use crate::line::{Line, Out, unescape_tag_value};
use crate::render::{data, no_ctcp, no_dcc, render_mentions, server_time};
use mimid_agent_store::push_crypto::{self, ClientKeys, SecretKey};
use mimid_telemetry::refusals::Refusal;

/// The front end's name on its subscriptions.
pub(crate) const FRONT_END: &str = "irc";

/// The name of the VAPID key in the push tables.
const VAPID_KEY: &str = "irc-vapid";

/// How long a push service keeps an undelivered push: 7 days, as soju
/// does (`server.go`). INVENTED VALUE, NOT FROM SPEC.
pub const TTL_SECONDS: u64 = 7 * 24 * 3600;

/// How long a VAPID token is valid: 12 hours, under RFC 8292 §2's 24.
const VAPID_LIFETIME_SECONDS: u64 = 12 * 3600;

/// The plaintext every push is padded to, so that its size tells nothing
/// (RFC 8291 §4 allows padding). A line of the most text with `msgid` and
/// `time` fits. INVENTED VALUE, NOT FROM SPEC.
pub const PAD_TO: usize = 1024;

/// The most lines pushed to one subscription for one save's changes.
/// INVENTED VALUE, NOT FROM SPEC.
pub const MAX_PUSHES_PER_ROUND: usize = 20;

/// How long one push may take.
const PUSH_TIMEOUT: Duration = Duration::from_secs(30);

/// The most rounds of pushes waiting for one subscription while its
/// push service is slow: one is being sent, and this many wait. A round
/// is at most [`MAX_PUSHES_PER_ROUND`] lines. INVENTED, NOT FROM SPEC.
const QUEUED_ROUNDS_PER_SUBSCRIPTION: usize = 1;

/// The most text of a message a push carries, in octets.
const MAX_TEXT: usize = 400;

/// The agent's Web Push sender.
pub(crate) struct WebPush {
    pub(crate) subscriptions: Arc<PushSubscriptions>,
    vapid: SecretKey,
    /// The VAPID public key, base64url, for ISUPPORT.
    pub(crate) vapid_public: String,
    client: reqwest::Client,
}

impl std::fmt::Debug for WebPush {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebPush")
            .field("vapid_public", &self.vapid_public)
            .finish_non_exhaustive()
    }
}

/// Why pushing could not be set up.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WebPushError {
    /// The push tables failed.
    #[error("the IRC front end's push subscriptions")]
    Subscriptions(#[from] PushError),
    /// The kept VAPID key is not a P-256 key.
    #[error("the IRC front end's VAPID key is malformed")]
    BadKey,
    /// The HTTP client could not be made.
    #[error("the IRC front end's push client")]
    Client(#[source] reqwest::Error),
}

/// The `agent_push_failed` line: a push that did not reach its
/// subscriber, whatever stopped it. `cause` is which step failed, and
/// is what an operator groups by; the message says it in words.
///
/// INFO, not WARN, and one name for every cause (decision
/// mimid-1wgh.408, bead mimid-hehk.211.2). A subscriber controls its
/// own endpoint, so these are unbounded and routine -- a flat phone
/// makes them -- and a level that pages someone for one of them is
/// wrong. The aggregate is `mimid.refusals`, which counts every one
/// including the lines the window suppresses.
///
/// One window per push event, not one per subscription: a user can
/// register many subscriptions, and a window each would multiply the
/// lines by however many they register. JMAP shares this window, since
/// a push that is failing is one fact however many front ends see it.
fn push_failed(
    cause: &'static str,
    host: Option<&str>,
    error: &(dyn std::error::Error + 'static),
    message: &'static str,
) {
    mimid_telemetry::push::failed(FRONT_END, cause);
    if let Some(suppressed) = Refusal::AgentPushFailed.count() {
        match host {
            Some(host) => tracing::info!(
                name: "agent_push_failed",
                front_end = FRONT_END,
                cause,
                host = %host,
                error,
                suppressed,
                "{message}"
            ),
            None => tracing::info!(
                name: "agent_push_failed",
                front_end = FRONT_END,
                cause,
                error,
                suppressed,
                "{message}"
            ),
        }
    }
}

/// The `agent_push_gone` line, rate limited as [`push_failed`]. Not a
/// failure: RFC 8030 §7 makes 404 and 410 the subscriber's way of
/// saying stop, so the subscription is dropped and nothing is wrong.
fn push_gone(host: &str, status: u16) {
    if let Some(suppressed) = Refusal::AgentPushGone.count() {
        tracing::info!(
            name: "agent_push_gone",
            front_end = FRONT_END,
            host = %host,
            status,
            suppressed,
            "a push subscription is gone; dropped"
        );
    }
}

/// A push service's refusal, as [`push_failed`] with `cause` of
/// `"refused"`: it carries a status rather than an error, which is why
/// it is written out here instead of calling that function.
fn push_refused(host: &str, status: u16) {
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

impl WebPush {
    /// The sender over `subscriptions`, with the VAPID key kept in the
    /// file, made now if there is none. The key is the process's and no
    /// user's ([`PushSubscriptions::server_key`](mimid_agent_store::push::PushSubscriptions::server_key)): `CAP LS` and ISUPPORT
    /// advertise it before a login picks the user, so every user's sender
    /// signs with the one key (docs/design/multi-user-agent.md §5; bead
    /// mimid-vc8m.6, for Mark to confirm), while each user's subscriptions
    /// stay that user's.
    pub(crate) async fn new(subscriptions: Arc<PushSubscriptions>) -> Result<Self, WebPushError> {
        let key = subscriptions
            .server_key(VAPID_KEY, || {
                push_crypto::random_secret()
                    .map(|k| k.to_bytes().to_vec())
                    .map_err(|e| e.to_string())
            })
            .await?;
        let vapid = SecretKey::from_slice(&key).map_err(|_| WebPushError::BadKey)?;
        let vapid_public = push_crypto::b64url(&push_crypto::point(&vapid.public_key()));
        let client = reqwest::Client::builder()
            .timeout(PUSH_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(WebPushError::Client)?;
        Ok(Self {
            subscriptions,
            vapid,
            vapid_public,
            client,
        })
    }

    /// Pushes `line` to `subscription` with `urgency` (RFC 8030 §5.3);
    /// drops the subscription if the push service says it is gone.
    async fn push(&self, subscription: &Subscription, line: &str, urgency: &str) {
        let host = reqwest::Url::parse(&subscription.endpoint)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .unwrap_or_default();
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
        let body = match push_crypto::encrypt(line.as_bytes(), &keys, PAD_TO) {
            Ok(body) => body,
            Err(error) => {
                push_failed("encrypt", Some(&host), &error, "a push was not encrypted");
                return;
            }
        };
        let expires = mimid_agent_store::sync::now_ms() / 1000 + VAPID_LIFETIME_SECONDS;
        let authorization = push_crypto::vapid_authorization(
            &self.vapid,
            &url.origin().ascii_serialization(),
            expires,
        );
        let sent = self
            .client
            .post(url)
            .header("TTL", TTL_SECONDS.to_string())
            .header("Urgency", urgency)
            .header("Content-Encoding", "aes128gcm")
            .header("Content-Type", "application/octet-stream")
            .header("Authorization", authorization)
            .body(body)
            .send()
            .await;
        match sent {
            Ok(response) if response.status().is_success() => {
                tracing::debug!(host = %host, "pushed a line");
            }
            Ok(response) if matches!(response.status().as_u16(), 404 | 410) => {
                push_gone(&host, response.status().as_u16());
                if let Err(error) = self
                    .subscriptions
                    .unregister(FRONT_END, &subscription.endpoint)
                    .await
                {
                    push_failed(
                        "subscription-write",
                        None,
                        &error,
                        "a push subscription that is gone was not dropped",
                    );
                }
            }
            Ok(response) => push_refused(&host, response.status().as_u16()),
            Err(error) => {
                // The endpoint is a capability: `reqwest::Error`'s
                // Display appends the URL, path included. The host is
                // logged beside it, which is all the log needs.
                let error = error.without_url();
                push_failed(
                    "unreachable",
                    Some(&host),
                    &error,
                    "a push did not reach its push service",
                );
            }
        }
    }
}

/// Whether `endpoint` may be pushed to: an `https` URL, or `http` to a
/// loopback address. INVENTED, NOT FROM SPEC: the agent POSTs to what the
/// client names, so plain HTTP goes nowhere but this host.
fn endpoint_allowed(endpoint: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(endpoint) else {
        return false;
    };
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

/// Whether `text` names `nick` as a whole word, ASCII case folded.
fn mentions(text: &str, nick: &str) -> bool {
    let (text, nick) = (text.to_ascii_lowercase(), nick.to_ascii_lowercase());
    let word =
        |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    text.match_indices(&nick).any(|(at, _)| {
        !word(text[..at].chars().next_back()) && !word(text[at + nick.len()..].chars().next())
    })
}

/// Whether `text` has an inline mention link (mimi-content-10 §5.4)
/// whose target is exactly `uri`, the deterministic form of a mention
/// ([`mentions`] is the whole-word fallback for a client that cannot
/// make one).
fn mentions_uri(text: &str, uri: &str) -> bool {
    mention_links(text).iter().any(|link| link.uri == uri)
}

impl Session {
    /// `FAIL WEBPUSH <code> <context...> :<description>`.
    fn webpush_fail(&mut self, code: &str, context: &[&str], description: &str) {
        let mut params = vec!["WEBPUSH".to_owned(), code.to_owned()];
        params.extend(context.iter().map(|c| (*c).to_owned()));
        params.push(description.to_owned());
        let server = self.shared.server.clone();
        self.send_cut(Out::new(&server, "FAIL", params));
    }

    /// `WEBPUSH REGISTER|UNREGISTER`.
    pub(crate) async fn webpush(&mut self, line: &Line) {
        let Some(push) = self.shared.web_push() else {
            self.numeric("421", &["WEBPUSH", "Unknown command"]);
            return;
        };
        let sub = line.param(0).unwrap_or_default().to_ascii_uppercase();
        let Some(endpoint) = line.param(1).map(str::to_owned) else {
            self.webpush_fail("INVALID_PARAMS", &[&sub], "Insufficient parameters");
            return;
        };
        let server = self.shared.server.clone();
        match sub.as_str() {
            "REGISTER" => {
                // Bead mimid-hehk.118: a subscription ends with its
                // credential, so a connection with none cannot make one.
                let Some(credential) = self.login.as_ref().map(|login| login.id) else {
                    self.webpush_fail(
                        "INVALID_PARAMS",
                        &[&sub, &endpoint],
                        "Web Push needs a login with a password",
                    );
                    return;
                };
                let Some(raw) = line.param(2) else {
                    self.webpush_fail(
                        "INVALID_PARAMS",
                        &[&sub, &endpoint],
                        "Insufficient parameters",
                    );
                    return;
                };
                if !endpoint_allowed(&endpoint) {
                    self.webpush_fail(
                        "INVALID_PARAMS",
                        &[&sub, &endpoint],
                        "The endpoint must be an https URL",
                    );
                    return;
                }
                let keys: std::collections::BTreeMap<String, String> = raw
                    .split(';')
                    .filter(|item| !item.is_empty())
                    .filter_map(|item| {
                        let (k, v) = item.split_once('=')?;
                        Some((k.to_owned(), unescape_tag_value(v)))
                    })
                    .collect();
                let valid = matches!(
                    (keys.get("p256dh"), keys.get("auth")),
                    (Some(p), Some(a)) if ClientKeys::parse(p, a).is_some()
                );
                if !valid {
                    self.webpush_fail(
                        "INVALID_PARAMS",
                        &[&sub, &endpoint],
                        "The keys must hold a P-256 p256dh and a 16-octet auth",
                    );
                    return;
                }
                let ext = json!({
                    "messageTags": self.caps.message_tags,
                    "serverTime": self.caps.server_time,
                });
                let subscription =
                    Subscription::new(FRONT_END, endpoint.clone(), keys, ext, credential);
                match push.subscriptions.register(&subscription).await {
                    Ok(()) => {
                        self.send(&Out::new(
                            &server,
                            "WEBPUSH",
                            vec!["REGISTER".into(), endpoint],
                        ));
                    }
                    Err(error @ (PushError::TooMany | PushError::TooLong)) => {
                        self.webpush_fail("INVALID_PARAMS", &[&sub, &endpoint], &error.to_string());
                    }
                    Err(error) => {
                        push_failed(
                            "subscription-write",
                            None,
                            &error,
                            "a push subscription was not kept",
                        );
                        self.webpush_fail(
                            "INTERNAL_ERROR",
                            &[&sub, &endpoint],
                            "The subscription could not be kept",
                        );
                    }
                }
            }
            "UNREGISTER" => match push.subscriptions.unregister(FRONT_END, &endpoint).await {
                Ok(_) => {
                    self.send(&Out::new(
                        &server,
                        "WEBPUSH",
                        vec!["UNREGISTER".into(), endpoint],
                    ));
                }
                Err(_) => self.webpush_fail(
                    "INTERNAL_ERROR",
                    &[&sub, &endpoint],
                    "The subscription could not be dropped",
                ),
            },
            _ => self.webpush_fail("INVALID_PARAMS", &[&sub], "Unknown subcommand"),
        }
    }
}

/// A line to push, as the client would see it, and its urgency.
struct Pushed {
    /// The line without its tags.
    out: Out,
    /// `msgid`, if any.
    msgid: Option<String>,
    /// The hub's time, if any.
    time: Option<u64>,
    urgency: &'static str,
}

impl Pushed {
    /// The line on the wire, without CR-LF, with the tags a client that
    /// registered with `ext` takes.
    fn wire(&self, ext: &serde_json::Value) -> String {
        let mut out = self.out.clone();
        if ext["messageTags"].as_bool() == Some(true) {
            if let Some(msgid) = &self.msgid {
                out = out.tag("msgid", msgid);
            }
            if ext["serverTime"].as_bool() == Some(true)
                && let Some(time) = self.time
            {
                out = out.tag("time", &server_time(time));
            }
        }
        out.to_wire(true).trim_end_matches("\r\n").to_owned()
    }
}

/// The line for message `m`, if the user would be woken for it: from
/// another user, in a query, or naming the user or replying to them in a
/// channel.
fn message_line(shared: &Shared, m: &Message) -> Option<Pushed> {
    let Sender::User(sender) = &m.sender else {
        return None;
    };
    let me = shared.names().own().clone();
    if *sender == me.uri || m.deleted.is_some() {
        return None;
    }
    let (target, direct, replies_to_me) = {
        let state = shared.store.state();
        let room = state.rooms().get(&m.room)?;
        if room.status != RoomStatus::Active {
            return None;
        }
        let replies_to_me = matches!(&m.in_reply_to, Some(Reply::Message(k))
            if state.messages().get(k).is_some_and(|t| t.sender == Sender::User(me.uri.clone())));
        let direct = room.direct_peer(&me.uri) == Some(sender.as_str());
        // A second one-to-one room with the sender is a channel (bead
        // mimid-7n7n.22): pushed as a one-to-one message is, under the
        // channel's name.
        let target = match shared.names().channel(&m.room) {
            Some(channel) => channel.to_owned(),
            None if direct => me.nick.clone(),
            None => return None,
        };
        (target, direct, replies_to_me)
    };
    let body = if m.body_type == BodyType::Markdown {
        let mut names = shared.names();
        render_mentions(&m.body, |uri| names.may_name(uri).then(|| names.nick(uri)))
    } else {
        m.body.clone()
    };
    let first = data(body.lines().find(|l| !l.trim().is_empty())?);
    let first = no_dcc(&first);
    let mentioned = m.body_type == BodyType::Markdown && mentions_uri(&m.body, &me.uri);
    if !direct && !replies_to_me && !mentioned && !mentions(&body, &me.nick) {
        return None;
    }
    // The mark a marked message's first line has (docs/design/
    // identity-trust.md §6.1; bead mimid-hehk.126).
    let prefix = crate::identity::trust_prefix(m.sender_trust);
    let mut text = match first.strip_prefix("/me ") {
        // A raw `\x01` in an ACTION's body closes it and starts a
        // second CTCP (command.rs's `errmsg` comment), so the `/me`
        // text is shown with all its delimiters before wrapping.
        Some(action) => {
            let action = no_ctcp(action);
            format!("\x01ACTION {prefix}{action}\x01")
        }
        None => format!("{prefix}{first}"),
    };
    if text.len() > MAX_TEXT {
        let mut end = MAX_TEXT;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    let who = shared.names().identity(sender);
    Some(Pushed {
        out: Out::new(&who.mask(), "PRIVMSG", vec![target, text]),
        msgid: Some(m.sender_msg_id.clone()),
        time: Some(m.accepted_at),
        urgency: "high",
    })
}

/// The lines `change` pushes.
fn lines_of(shared: &Shared, change: &Change) -> Option<Pushed> {
    match change {
        Change::MessageAdded(key) => {
            let m = shared.store.state().messages().get(key)?.clone();
            message_line(shared, &m)
        }
        Change::InvitePending(number) => {
            let invite = shared
                .store
                .state()
                .invites
                .iter()
                .find(|i| i.number == *number)?
                .clone();
            let me = shared.names().own().clone();
            let (source, channel) = {
                let mut names = shared.names();
                let source = match &invite.inviter {
                    Some(uri) => names.identity(uri).mask(),
                    None => shared.server.clone(),
                };
                (source, names.invite_channel(&invite))
            };
            Some(Pushed {
                out: Out::new(&source, "INVITE", vec![me.nick, channel]),
                msgid: None,
                time: None,
                urgency: "high",
            })
        }
        Change::ReadPositionMoved(key) => {
            let me = shared.names().own().clone();
            let (target, at) = {
                let state = shared.store.state();
                let position = state.read_positions().get(key)?;
                let at = state
                    .messages()
                    .get(position.message.as_ref()?)?
                    .accepted_at;
                let room = state.rooms().get(&position.room)?;
                let shown = shared.names().channel(&position.room).is_some();
                let target = match room.direct_peer(&me.uri) {
                    Some(peer) if !shown => peer.to_owned(),
                    _ => String::new(),
                };
                (target, at)
            };
            let target = if target.is_empty() {
                // The room read before the names are locked: the state
                // comes first ([`crate::locks`]; bead mimid-1wgh.201).
                let room = shared.store.state().read_positions().get(key)?.room.clone();
                shared.names().channel(&room)?.to_owned()
            } else {
                shared.names().nick(&target)
            };
            Some(Pushed {
                out: Out::new(
                    &shared.server,
                    "MARKREAD",
                    vec![target, format!("timestamp={}", server_time(at))],
                ),
                msgid: None,
                time: None,
                urgency: "normal",
            })
        }
        _ => None,
    }
}

/// The subscriptions whose credential is still active, the others
/// dropped ([`PushSubscriptions::list_active`]); `None`, logged, if the
/// table could not be read or written.
async fn active(shared: &Shared, push: &WebPush) -> Option<Vec<Subscription>> {
    let credentials = &shared.credentials;
    match push
        .subscriptions
        .list_active(FRONT_END, |id| credentials.is_active(id))
        .await
    {
        Ok(subscriptions) => Some(subscriptions),
        Err(error) => {
            push_failed(
                "subscription-read",
                None,
                &error,
                "the push subscriptions could not be read",
            );
            None
        }
    }
}

/// Out of the agent's process: asks the agent whether the credential of
/// each stored subscription is still active
/// ([`mimid_frontend_client::Client::credential_active`]), since it
/// pushes no revocation of a credential this connection was not told of
/// (bead mimid-hehk.255; decision mimid-1wgh.382). The client's
/// `is_active` then answers `false` for one that is not, so [`active`]
/// drops its subscriptions. Against an agent that cannot be asked (protocol
/// version 1, which the client logs) nothing changes.
async fn ask_agent(client: &mimid_frontend_client::Client, push: &WebPush) {
    let credentials: std::collections::BTreeSet<_> = match push.subscriptions.list(FRONT_END) {
        Ok(subscriptions) => subscriptions.iter().map(|s| s.credential).collect(),
        Err(error) => {
            push_failed(
                "subscription-read",
                None,
                &error,
                "the push subscriptions could not be read",
            );
            return;
        }
    };
    for id in credentials {
        match client.credential_active(id).await {
            Ok(Some(_)) => {}
            Ok(None) => return,
            Err(error) => {
                // The connection ended: the next one asks again.
                tracing::debug!(
                    error = &error as &dyn std::error::Error,
                    "a push subscription's credential could not be checked at the agent"
                );
                return;
            }
        }
    }
}

/// Resolves when the connection to the agent is up again; never in the
/// agent's process, nor once the client is gone.
async fn reconnected(status: &mut Option<watch::Receiver<mimid_frontend_client::Status>>) {
    loop {
        let Some(receiver) = status.as_mut() else {
            return std::future::pending().await;
        };
        if receiver.changed().await.is_err() {
            *status = None;
        } else if matches!(
            *receiver.borrow_and_update(),
            mimid_frontend_client::Status::Up { .. }
        ) {
            return;
        }
    }
}

/// One round of lines for one subscription, as its worker takes them.
struct Delivery {
    subscription: Subscription,
    lines: Vec<(String, &'static str)>,
}

/// One subscription's worker: its bounded queue and how to stop it.
struct Worker {
    queue: mpsc::Sender<Delivery>,
    abort: tokio::task::AbortHandle,
}

/// What a worker does with one subscription's lines: [`WebPush::push`]
/// in [`run`], a fake push service in the tests.
type PushFn = dyn Fn(Subscription, Vec<(String, &'static str)>) -> Pin<Box<dyn Future<Output = ()> + Send>>
    + Send
    + Sync;

/// The Web Push senders [`run`] owns: one worker per subscription, each
/// fed by a bounded queue, so a slow push service cannot reorder or
/// accumulate a user's pushes. [`Pushers::shutdown`] aborts every worker
/// and waits for it, so no worker writes after `run`.
struct Pushers {
    push: Arc<PushFn>,
    workers: HashMap<String, Worker>,
    tasks: JoinSet<()>,
}

impl Pushers {
    fn new(push: Arc<PushFn>) -> Self {
        Self {
            push,
            workers: HashMap::new(),
            tasks: JoinSet::new(),
        }
    }

    /// Reaps the workers that have ended.
    fn reap(&mut self) {
        while self.tasks.try_join_next().is_some() {}
    }

    /// Stops the workers of subscriptions no longer in `subscriptions`.
    fn keep(&mut self, subscriptions: &[Subscription]) {
        let active: BTreeSet<&str> = subscriptions
            .iter()
            .map(|subscription| subscription.endpoint.as_str())
            .collect();
        let gone: Vec<String> = self
            .workers
            .keys()
            .filter(|endpoint| !active.contains(endpoint.as_str()))
            .cloned()
            .collect();
        for endpoint in gone {
            if let Some(worker) = self.workers.remove(&endpoint) {
                worker.abort.abort();
            }
        }
        self.reap();
    }

    /// Queues `lines` for each of `subscriptions`, in order, and waits
    /// for every queue to take them; false if `stop` came first. A queue
    /// that is full waits, so a slow service holds up the rounds rather
    /// than accumulating them. Within a round the queues are filled
    /// side by side; a later round waits for every queue to take this
    /// one, which is the bound.
    async fn send_round(
        &mut self,
        subscriptions: Vec<Subscription>,
        lines: &[Pushed],
        stop: &mut watch::Receiver<bool>,
    ) -> bool {
        self.keep(&subscriptions);
        let mut sends: JoinSet<(String, bool)> = JoinSet::new();
        for subscription in subscriptions {
            let endpoint = subscription.endpoint.clone();
            let queue = match self.workers.get(&endpoint) {
                Some(worker) => worker.queue.clone(),
                None => {
                    let (queue, deliveries) = mpsc::channel(QUEUED_ROUNDS_PER_SUBSCRIPTION);
                    let abort = self
                        .tasks
                        .spawn(deliver(Arc::clone(&self.push), deliveries));
                    self.workers.insert(
                        endpoint.clone(),
                        Worker {
                            queue: queue.clone(),
                            abort,
                        },
                    );
                    queue
                }
            };
            let delivery = Delivery {
                lines: lines
                    .iter()
                    .map(|line| (line.wire(&subscription.ext), line.urgency))
                    .collect(),
                subscription,
            };
            sends.spawn(async move {
                let sent = queue.send(delivery).await;
                (endpoint, sent.is_ok())
            });
        }
        loop {
            tokio::select! {
                biased;
                () = stopped(stop) => {
                    sends.abort_all();
                    while sends.join_next().await.is_some() {}
                    return false;
                }
                done = sends.join_next() => match done {
                    // The worker ended (or panicked): its queue is
                    // closed. Drop it; the next round starts a new one.
                    Some(Ok((endpoint, false))) => {
                        if let Some(worker) = self.workers.remove(&endpoint) {
                            worker.abort.abort();
                        }
                    }
                    Some(_) => {}
                    None => return true,
                },
            }
        }
    }

    /// Aborts every worker and waits for it, so no push, and no
    /// unregister its answer would have made, happens after this.
    async fn shutdown(mut self) {
        self.tasks.abort_all();
        self.workers.clear();
        while self.tasks.join_next().await.is_some() {}
    }
}

/// Sends one subscription's deliveries in the order they were queued.
async fn deliver(push: Arc<PushFn>, mut queue: mpsc::Receiver<Delivery>) {
    while let Some(Delivery {
        subscription,
        lines,
    }) = queue.recv().await
    {
        push(subscription, lines).await;
    }
}

/// Follows the store's change feed until `stop`, pushing what
/// [`lines_of`] gives to every subscription whose credential is active.
/// A revoked credential's subscriptions are dropped at the start, on
/// each change of the credential table, and before each round of pushes
/// (docs/design/frontend-auth.md §3.7; bead mimid-hehk.118). Out of the
/// agent's process the agent is asked about every subscription's
/// credential first, at the start and at each reconnection, before
/// anything that connection brings is pushed ([`ask_agent`]).
///
/// The sends are owned here: one worker per subscription, each fed by a
/// bounded queue, and all of them are aborted and reaped before this
/// returns (bead mimid-hehk.131).
pub(crate) async fn run(shared: Arc<Shared>, push: Arc<WebPush>, mut stop: watch::Receiver<bool>) {
    let push_fn: Arc<PushFn> = {
        let push = Arc::clone(&push);
        Arc::new(move |subscription, lines| {
            let push = Arc::clone(&push);
            Box::pin(async move {
                for (wire, urgency) in lines {
                    push.push(&subscription, &wire, urgency).await;
                }
            })
        })
    };
    let mut pushers = Pushers::new(push_fn);
    follow(&shared, &push, &mut stop, &mut pushers).await;
    pushers.shutdown().await;
}

/// [`run`]'s loop; [`run`] stops the senders when this returns.
async fn follow(
    shared: &Arc<Shared>,
    push: &Arc<WebPush>,
    stop: &mut watch::Receiver<bool>,
    pushers: &mut Pushers,
) {
    let store = Arc::clone(&shared.store);
    let mut feed = store.subscribe();
    let mut mark = store.last_seq();
    // Subscribed before the first look, so a revocation in between is
    // not missed.
    let mut credentials = shared.credentials.changes();
    let mut watching = true;
    let remote = match &shared.agent {
        Agent::Remote(client) => Some(client),
        Agent::InProcess { .. } => None,
    };
    // Taken before the first question, so a reconnection after it is
    // seen; the client sets the status up before it applies anything
    // the new connection brings.
    let mut status = remote.map(|client| {
        let mut status = client.status();
        status.borrow_and_update();
        status
    });
    if let Some(client) = remote {
        ask_agent(client, push).await;
    }
    active(shared, push).await;
    loop {
        pushers.reap();
        tokio::select! {
            biased;
            () = stopped(stop) => return,
            () = reconnected(&mut status) => {
                if let Some(client) = remote {
                    ask_agent(client, push).await;
                }
                active(shared, push).await;
                continue;
            }
            changed = credentials.changed(), if watching => {
                // A table that went away changes no more; the check
                // before each round still runs.
                watching = changed.is_ok();
                if watching {
                    active(shared, push).await;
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
            Err(_too_old) => {
                mark = store.last_seq();
                continue;
            }
        };
        let mut lines = Vec::new();
        for (seq, change) in changes {
            mark = seq;
            if let Some(line) = lines_of(shared, &change) {
                lines.push(line);
            }
        }
        if lines.is_empty() {
            continue;
        }
        let from = lines.len().saturating_sub(MAX_PUSHES_PER_ROUND);
        let lines = &lines[from..];
        let Some(subscriptions) = active(shared, push).await else {
            continue;
        };
        if !pushers.send_round(subscriptions, lines, stop).await {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Oracle: the IRC custom of a highlight: the nick as a word, any
    /// case, not inside a longer nick.
    #[test]
    fn a_mention_is_the_nick_as_a_word() {
        assert!(mentions("alice-a: hi", "alice-a"));
        assert!(mentions("hi ALICE-A!", "alice-a"));
        assert!(mentions("ping alice-a", "alice-a"));
        assert!(!mentions("alice-ab: hi", "alice-a"));
        assert!(!mentions("xalice-a", "alice-a"));
        assert!(!mentions("hello", "alice-a"));
    }

    /// Oracle: mimi-content-10 §5.4: a mention is a link to the user URI,
    /// so the exact target is the deterministic test; the nick as a word
    /// stays for a client that cannot send one.
    #[test]
    fn a_mention_is_a_link_whose_target_is_the_reader() {
        let body = "Kudos to [@Alice](mimi://example.com/u/alice)!";
        assert!(mentions_uri(body, "mimi://example.com/u/alice"));
        assert!(!mentions_uri(body, "mimi://example.com/u/alice-smith"));
        assert!(!mentions_uri(body, "mimi://example.com/u/bob"));
        assert!(!mentions_uri(
            "![Alice](mimi://example.com/u/alice)",
            "mimi://example.com/u/alice"
        ));
        assert!(!mentions_uri(
            "mimi://example.com/u/alice",
            "mimi://example.com/u/alice"
        ));
    }

    fn subscription(endpoint: &str) -> Subscription {
        Subscription::new(
            FRONT_END,
            endpoint,
            Default::default(),
            json!({}),
            mimid_agent_store::credentials::CredentialId(1),
        )
    }

    fn pushed(text: &str) -> Pushed {
        Pushed {
            out: Out::new(
                "alice!a@a.example",
                "PRIVMSG",
                vec!["bob".to_owned(), text.to_owned()],
            ),
            msgid: None,
            time: None,
            urgency: "high",
        }
    }

    /// Bead mimid-hehk.131: a push service slower than the rounds keeps
    /// one delivery in flight and at most one waiting; the rounds reach
    /// it in order, never side by side.
    #[tokio::test]
    async fn a_slow_subscription_takes_rounds_in_order_with_one_waiting() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let active = Arc::new(AtomicUsize::new(0));
        let most_active = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let (started_tx, mut started_rx) = mpsc::unbounded_channel();
        let push: Arc<PushFn> = {
            let seen = Arc::clone(&seen);
            let active = Arc::clone(&active);
            let most_active = Arc::clone(&most_active);
            let release = Arc::clone(&release);
            Arc::new(move |_subscription, lines| {
                let seen = Arc::clone(&seen);
                let active = Arc::clone(&active);
                let most_active = Arc::clone(&most_active);
                let release = Arc::clone(&release);
                let started = started_tx.clone();
                Box::pin(async move {
                    let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                    most_active.fetch_max(now, Ordering::SeqCst);
                    for (line, _) in lines {
                        let text = line.rsplit(' ').next().unwrap_or(&line).to_owned();
                        seen.lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push(text);
                        let _ = started.send(());
                        release
                            .acquire()
                            .await
                            .expect("the test holds the permits")
                            .forget();
                    }
                    active.fetch_sub(1, Ordering::SeqCst);
                })
            })
        };
        let (commands_tx, mut commands_rx) = mpsc::unbounded_channel::<(Vec<Pushed>, usize)>();
        let (trying_tx, mut trying_rx) = mpsc::unbounded_channel();
        let (done_tx, mut done_rx) = mpsc::unbounded_channel();
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let driver = tokio::spawn(async move {
            let mut pushers = Pushers::new(push);
            while let Some((lines, round)) = commands_rx.recv().await {
                let _ = trying_tx.send(round);
                if !pushers
                    .send_round(
                        vec![subscription("https://push.example/phone")],
                        &lines,
                        &mut stop_rx,
                    )
                    .await
                {
                    break;
                }
                let _ = done_tx.send(round);
            }
            pushers.shutdown().await;
        });

        commands_tx.send((vec![pushed("one")], 1)).unwrap();
        assert_eq!(trying_rx.recv().await, Some(1));
        assert_eq!(done_rx.recv().await, Some(1));
        started_rx.recv().await.expect("the first delivery started");

        commands_tx.send((vec![pushed("two")], 2)).unwrap();
        assert_eq!(trying_rx.recv().await, Some(2));
        assert_eq!(done_rx.recv().await, Some(2));
        commands_tx.send((vec![pushed("three")], 3)).unwrap();
        assert_eq!(trying_rx.recv().await, Some(3));
        // The driver is now offering the third round to a full queue:
        // one delivery is in flight and one waits. It cannot queue more.
        tokio::task::yield_now().await;
        assert!(
            done_rx.try_recv().is_err(),
            "a round was queued past the bound"
        );
        assert!(
            started_rx.try_recv().is_err(),
            "a second round reached the push service side by side"
        );

        release.add_permits(3);
        assert_eq!(done_rx.recv().await, Some(3));
        started_rx
            .recv()
            .await
            .expect("the second delivery started");
        started_rx.recv().await.expect("the third delivery started");
        drop(commands_tx);
        stop_tx.send_replace(true);
        driver.await.unwrap();

        assert_eq!(
            seen.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .join(" "),
            "one two three"
        );
        assert_eq!(
            most_active.load(Ordering::SeqCst),
            1,
            "two deliveries of one subscription ran at once"
        );
    }

    /// A burst of push outcomes writes one line per event, the first,
    /// and counts every one; the line after the window carries the
    /// suppressed count (bead mimid-hehk.199). The windows are
    /// process-global, so this is the only test in this binary that
    /// provokes them, as nextest runs it.
    #[test]
    fn push_events_are_one_line_per_window() {
        let failed_before = Refusal::AgentPushFailed.total();
        let gone_before = Refusal::AgentPushGone.total();
        let error = std::io::Error::other("push failed");
        mimid_telemetry::refusals::reset_test_clock();
        let captured = mimid_telemetry::logging::testing::lines(|| {
            for _ in 0..1_000 {
                push_failed(
                    "unreachable",
                    Some("push.example"),
                    &error,
                    "a push did not reach its push service",
                );
                push_failed(
                    "encrypt",
                    Some("push.example"),
                    &error,
                    "a push was not encrypted",
                );
                push_gone("push.example", 410);
                push_refused("push.example", 500);
            }
            mimid_telemetry::refusals::advance_test_clock(mimid_telemetry::refusals::WINDOW);
            push_failed(
                "unreachable",
                Some("push.example"),
                &error,
                "a push did not reach its push service",
            );
            push_gone("push.example", 410);
            push_refused("push.example", 500);
        });
        mimid_telemetry::refusals::reset_test_clock();
        // Three causes share the one window -- unreachable, encrypt and
        // refused -- so the failure count is three rounds of 1_000 plus
        // the two after the window, the unreachable one and the refusal.
        assert_eq!(Refusal::AgentPushFailed.total() - failed_before, 3_002);
        assert_eq!(Refusal::AgentPushGone.total() - gone_before, 1_001);
        for (event, suppressed) in [("agent_push_failed", 2_999), ("agent_push_gone", 999)] {
            let lines: Vec<_> = captured
                .iter()
                .filter(|line| line["event"] == event)
                .collect();
            assert_eq!(lines.len(), 2, "{event}: {captured:#?}");
            assert_eq!(lines[0]["level"], "INFO", "{event}");
            assert_eq!(lines[0]["fields"]["suppressed"], 0, "{event}");
            assert_eq!(lines[1]["fields"]["suppressed"], suppressed, "{event}");
        }
        // The cause is what tells the merged causes apart, and the
        // front end is on every line (bead mimid-hehk.211.2).
        let first_failure = captured
            .iter()
            .find(|line| line["event"] == "agent_push_failed")
            .expect("a failure line");
        assert_eq!(first_failure["fields"]["cause"], "unreachable");
        assert_eq!(first_failure["fields"]["front_end"], FRONT_END);
    }

    /// Bead mimid-hehk.131: `run`'s shutdown aborts and reaps a send
    /// that is still waiting for its push service, so it cannot go on
    /// to write the subscription's row after the user's stop.
    #[tokio::test]
    async fn shutdown_aborts_a_send_before_it_can_write() {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct OnDrop(Arc<AtomicBool>);
        impl Drop for OnDrop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let entered = Arc::new(tokio::sync::Notify::new());
        let proceed = Arc::new(tokio::sync::Notify::new());
        let dropped = Arc::new(AtomicBool::new(false));
        let wrote = Arc::new(AtomicBool::new(false));
        let push: Arc<PushFn> = {
            let entered = Arc::clone(&entered);
            let proceed = Arc::clone(&proceed);
            let dropped = Arc::clone(&dropped);
            let wrote = Arc::clone(&wrote);
            Arc::new(move |_subscription, _lines| {
                let entered = Arc::clone(&entered);
                let proceed = Arc::clone(&proceed);
                let on_drop = OnDrop(Arc::clone(&dropped));
                let wrote = Arc::clone(&wrote);
                Box::pin(async move {
                    let _on_drop = on_drop;
                    entered.notify_one();
                    proceed.notified().await;
                    wrote.store(true, Ordering::SeqCst);
                })
            })
        };
        let mut pushers = Pushers::new(push);
        let (_stop_tx, mut stop) = watch::channel(false);
        assert!(
            pushers
                .send_round(
                    vec![subscription("https://push.example/phone")],
                    &[pushed("one")],
                    &mut stop
                )
                .await
        );
        entered.notified().await;
        pushers.shutdown().await;
        assert!(
            dropped.load(Ordering::SeqCst),
            "the send was not reaped by shutdown"
        );
        // The answer that would have made the push unregister arrives
        // after the stop: the send is gone, so nothing writes.
        proceed.notify_waiters();
        tokio::task::yield_now().await;
        assert!(!wrote.load(Ordering::SeqCst), "a send wrote after shutdown");
    }

    /// Oracle: §7.35's rule: https anywhere, http only to loopback.
    #[test]
    fn endpoints_are_https_or_loopback() {
        assert!(endpoint_allowed("https://pushgarden.emersion.fr/x"));
        assert!(endpoint_allowed("http://127.0.0.1:8080/push"));
        assert!(endpoint_allowed("http://[::1]/push"));
        assert!(endpoint_allowed("http://localhost/push"));
        assert!(!endpoint_allowed("http://push.example/x"));
        assert!(!endpoint_allowed("http://10.0.0.1/x"));
        assert!(!endpoint_allowed("ftp://push.example/x"));
        assert!(!endpoint_allowed("not a url"));
    }
}
