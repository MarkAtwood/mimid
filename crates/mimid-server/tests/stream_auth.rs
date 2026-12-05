//! Bearer-token authentication of the live stream (mimid-1wgh.11.1;
//! decision mimid-1wgh.73): [`Authenticator::authenticate_token`], the
//! stream's only authorization point, directly and through a
//! `ClientHello`; what the `ProviderHello` states; `Debug` redaction and a
//! TRACE-level log canary.
//!
//! Oracles: malformed tokens are derived by hand from valid ones so that
//! a lenient base64 decoder would accept them; the hub's ExternalSender
//! is encoded by hand from RFC 9420 §5.1.1, §5.3 and §12.1.8.1.

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/live.rs"]
mod live;

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::{FixedClock, assert_secret_absent, capture_logs, domain, open_hub};
use live::{Listener, Live};
use mimid_live::code;
use mimid_server::config::BaseUrl;
use mimid_server::follower::Follower;
use mimid_server::store::{BearerToken, Store};
use mimid_server::stream::auth::{AuthRejection, Authenticator};
use mimid_server::stream::{self, StreamOptions};

const ALICE: &str = "mimi://a.example/u/alice";
const BOB: &str = "mimi://a.example/u/bob";

/// base64url of the bytes 0..32: well formed, never issued.
const NEVER_ISSUED: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

struct Fixture {
    _dir: tempfile::TempDir,
    store: Store,
    authenticator: Authenticator,
    alice_id: String,
    alice_token: BearerToken,
    bob_id: String,
    bob_token: BearerToken,
}

async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open_without_fsync(&dir.path().join("mimid.sqlite"), &domain())
        .await
        .unwrap();
    let alice_id = store.create_account(&domain(), ALICE, 1).await.unwrap();
    let alice_token = store.issue_token(&alice_id, 2).await.unwrap();
    let bob_id = store.create_account(&domain(), BOB, 3).await.unwrap();
    let bob_token = store.issue_token(&bob_id, 4).await.unwrap();
    Fixture {
        _dir: dir,
        authenticator: Authenticator::new(store.clone(), domain()),
        store,
        alice_id,
        alice_token,
        bob_id,
        bob_token,
    }
}

/// The account id and user `text` authenticates, or the refusal.
async fn who(authenticator: &Authenticator, text: &str) -> Result<(String, String), AuthRejection> {
    authenticator.authenticate_token(text).await.map(|account| {
        (
            account.account_id().to_owned(),
            account.user().as_str().to_owned(),
        )
    })
}

#[tokio::test]
async fn valid_token_authenticates_its_own_account() {
    let f = fixture().await;
    assert_eq!(
        who(&f.authenticator, &f.alice_token.expose_secret()).await,
        Ok((f.alice_id.clone(), ALICE.to_owned()))
    );
    assert_eq!(
        who(&f.authenticator, &f.bob_token.expose_secret()).await,
        Ok((f.bob_id.clone(), BOB.to_owned()))
    );
    f.store.close().await;
}

#[tokio::test]
async fn wrong_token_is_rejected() {
    let f = fixture().await;
    assert_eq!(
        who(&f.authenticator, NEVER_ISSUED).await,
        Err(AuthRejection::Unauthorized),
        "never issued"
    );
    let other_store_dir = tempfile::tempdir().unwrap();
    let other = Store::open_without_fsync(&other_store_dir.path().join("mimid.sqlite"), &domain())
        .await
        .unwrap();
    let id = other.create_account(&domain(), ALICE, 1).await.unwrap();
    let foreign = other.issue_token(&id, 2).await.unwrap();
    assert_eq!(
        who(&f.authenticator, &foreign.expose_secret()).await,
        Err(AuthRejection::Unauthorized),
        "issued by another store"
    );
    other.close().await;
    f.store.close().await;
}

#[tokio::test]
async fn revoked_token_is_rejected() {
    let f = fixture().await;
    assert!(f.store.revoke_token(&f.alice_token, 10).await.unwrap());
    assert_eq!(
        who(&f.authenticator, &f.alice_token.expose_secret()).await,
        Err(AuthRejection::Unauthorized),
        "revoked"
    );
    assert!(
        who(&f.authenticator, &f.bob_token.expose_secret())
            .await
            .is_ok(),
        "bob's token is unaffected"
    );
    f.store.close().await;
}

/// Bead mimid-v9co: a check records its token's last use with the
/// authenticator's clock, and a revocation by id holds for the very next
/// check (nothing caches a token's validity); the account names the
/// token that authenticated it.
#[tokio::test]
async fn last_use_is_recorded_and_revocation_by_id_holds_at_once() {
    let f = fixture().await;
    let authenticator =
        Authenticator::new(f.store.clone(), domain()).with_clock(Arc::new(FixedClock(123_456)));
    let token_id = authenticator
        .authenticate_token(&f.alice_token.expose_secret())
        .await
        .unwrap()
        .token_id()
        .to_owned();
    let listed = f.store.tokens_of_user(ALICE).await.unwrap().unwrap();
    assert_eq!(listed[0].id, token_id);
    assert_eq!(listed[0].last_used_at, Some(123_456));
    let bob = f.store.tokens_of_user(BOB).await.unwrap().unwrap();
    assert_eq!(bob[0].last_used_at, None, "only the token used");

    f.store.revoke_token_id(&token_id, 10).await.unwrap();
    assert_eq!(
        who(&authenticator, &f.alice_token.expose_secret()).await,
        Err(AuthRejection::Unauthorized),
        "revoked by id"
    );
    f.store.close().await;
}

/// The base64url alphabet (RFC 4648 §5), in value order.
const BASE64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64url_value(c: u8) -> u8 {
    BASE64URL.iter().position(|&a| a == c).unwrap() as u8
}

/// Decodes base64url, ignoring trailing bits, as a lenient decoder would.
fn lenient_decode(text: &str) -> Vec<u8> {
    let mut bits = 0u32;
    let mut count = 0;
    let mut out = Vec::new();
    for c in text.bytes() {
        bits = (bits << 6) | u32::from(base64url_value(c));
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    out
}

#[tokio::test]
async fn malformed_tokens_are_rejected() {
    let f = fixture().await;
    let token = f.alice_token.expose_secret();
    // 43 characters carry 258 bits; a lenient decoder ignores the last two.
    let mut trailing = token.clone().into_bytes();
    trailing[42] = BASE64URL[usize::from(base64url_value(trailing[42]) | 1)];
    let trailing = String::from_utf8(trailing).unwrap();
    assert_eq!(
        lenient_decode(&trailing),
        URL_SAFE_NO_PAD.decode(&token).unwrap(),
        "the case differs only in trailing bits"
    );

    let cases = [
        ("empty", String::new()),
        ("with a scheme", format!("Bearer {token}")),
        ("leading space", format!(" {token}")),
        ("padded", format!("{token}=")),
        ("too short", token[..42].to_owned()),
        ("too long", format!("{token}A")),
        ("bad character", format!("{}!", &token[..42])),
        ("non-zero trailing bits", trailing),
        ("null byte", format!("{}\0", &token[..42])),
    ];
    for (case, text) in cases {
        assert_eq!(
            who(&f.authenticator, &text).await,
            Err(AuthRejection::Unauthorized),
            "{case}"
        );
    }
    f.store.close().await;
}

/// A token in the standard base64 alphabet (`+`, `/`) is refused even when
/// it spells the same bytes as a valid base64url token.
#[tokio::test]
async fn standard_alphabet_is_rejected() {
    let f = fixture().await;
    // About 75% of random tokens contain `-` or `_`; issue until one does.
    let mut token = None;
    for now in 100..200 {
        let candidate = f.store.issue_token(&f.alice_id, now).await.unwrap();
        if candidate.expose_secret().contains(['-', '_']) {
            token = Some(candidate);
            break;
        }
    }
    let token = token.expect("a token containing - or _");
    assert!(
        who(&f.authenticator, &token.expose_secret()).await.is_ok(),
        "control"
    );
    let standard = token.expose_secret().replace('-', "+").replace('_', "/");
    assert_eq!(
        who(&f.authenticator, &standard).await,
        Err(AuthRejection::Unauthorized),
        "standard alphabet"
    );
    f.store.close().await;
}

#[tokio::test]
async fn token_debug_is_redacted() {
    let f = fixture().await;
    let raw = URL_SAFE_NO_PAD
        .decode(f.alice_token.expose_secret())
        .unwrap();
    let account = f
        .authenticator
        .authenticate_token(&f.alice_token.expose_secret())
        .await
        .unwrap();
    for text in [
        format!("{:?}", f.alice_token),
        format!("{:#?}", f.alice_token),
        format!("{:?}", f.authenticator),
        format!("{account:?}"),
    ] {
        assert_secret_absent(&text, &raw, "token");
    }
    assert_eq!(format!("{:?}", f.alice_token), "BearerToken(<redacted>)");
    f.store.close().await;
}

/// A served stream for the hello tests, with `options`; the base URL,
/// the store, the hub's key and Alice's and Bob's tokens.
struct Served {
    _dir: tempfile::TempDir,
    base: String,
    store: Store,
    hub_key: [u8; 32],
    alice_token: BearerToken,
    bob_token: BearerToken,
}

async fn served(options: StreamOptions) -> Served {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    let alice_id = store.create_account(&domain(), ALICE, 1).await.unwrap();
    let alice_token = store.issue_token(&alice_id, 2).await.unwrap();
    let bob_id = store.create_account(&domain(), BOB, 3).await.unwrap();
    let bob_token = store.issue_token(&bob_id, 4).await.unwrap();
    let hub_key = *hub.signature_public_key();
    let follower = Follower::new(domain(), store.clone(), Arc::new(FixedClock(5)));
    let listener = Listener::bind().await;
    let app = stream::router(
        &BaseUrl::try_from(listener.base.clone()).unwrap(),
        store.clone(),
        Arc::new(hub),
        Arc::new(follower),
        options,
    )
    .unwrap();
    let base = listener.serve(app);
    Served {
        _dir: dir,
        base,
        store,
        hub_key,
        alice_token,
        bob_token,
    }
}

/// The hub's ExternalSender (RFC 9420 §12.1.8.1), encoded by hand.
fn hub_sender(key: &[u8; 32]) -> Vec<u8> {
    let mut sender = Vec::new();
    // §5.1.1 SignaturePublicKey: opaque signature_key<V>, a one-octet
    // varint length 0x20 and the 32-octet Ed25519 key.
    sender.push(0x20);
    sender.extend_from_slice(key);
    // §5.3 Credential: credential_type basic = 0x0001, then opaque
    // identity<V>: length 0x10 (16) and "mimi://a.example" (decision
    // mimid-1wgh.6.35).
    sender.extend_from_slice(&[0x00, 0x01, 0x10]);
    sender.extend_from_slice(b"mimi://a.example");
    sender
}

/// The `ProviderHello` names the token's own user, states the hub's
/// ExternalSender as encoded by hand, and `maxKeyPackages` as the options
/// give it; a hello with another user's token names that user, and one
/// with a token never issued is `unauthorized` (the stream's row of the
/// AGENTS.md boundary table).
#[tokio::test]
async fn the_hello_names_the_tokens_user_and_states_the_options() {
    let mut options = StreamOptions::default();
    options.max_key_packages = 7;
    let s = served(options).await;
    let alice = Live::open(&s.base, &s.alice_token.expose_secret()).await;
    assert_eq!(alice.hello.user_uri, ALICE);
    assert_eq!(alice.hello.hub_sender, hub_sender(&s.hub_key));
    assert_eq!(alice.hello.max_key_packages, 7);
    let bob = Live::open(&s.base, &s.bob_token.expose_secret()).await;
    assert_eq!(bob.hello.user_uri, BOB);
    let refused = Live::try_open(&s.base, NEVER_ISSUED).await;
    assert!(
        matches!(&refused, Err(error) if error.code == code::UNAUTHORIZED),
        "{:?}",
        refused.err()
    );
    s.store.close().await;
}

#[tokio::test]
async fn hub_sender_is_the_external_sender_encoding() {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    assert_eq!(
        hub.hub_sender().unwrap(),
        hub_sender(hub.signature_public_key())
    );
    common::close_hub(store, hub).await;
}

/// The captured log as its events, each with the lines that continue it,
/// leaving out those of the WebSocket crates: tungstenite writes every
/// frame's payload at TRACE, the `ClientHello` and its token included
/// (see [`trace_logs_of_the_websocket_layer_carry_the_hello_token`]).
fn own_events(text: &str) -> String {
    let mut events: Vec<String> = Vec::new();
    for line in text.lines() {
        // An event starts with its RFC 3339 timestamp.
        if line.len() > 4 && line.as_bytes()[..4].iter().all(u8::is_ascii_digit) {
            events.push(line.to_owned());
        } else if let Some(last) = events.last_mut() {
            last.push('\n');
            last.push_str(line);
        }
    }
    events
        .into_iter()
        .filter(|event| !event.contains(" tungstenite") && !event.contains(" tokio_tungstenite"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The canary's traffic: authenticating (accepted and refused, directly
/// and through a `ClientHello`) and revoking.
async fn canary_traffic(s: &Served) {
    let alice = s.alice_token.expose_secret();
    let mut live = Live::open(&s.base, &alice).await;
    live.ok(live::Op::ListChats).await;
    assert!(Live::try_open(&s.base, &format!("{alice}=")).await.is_err());
    assert!(s.store.revoke_token(&s.alice_token, 10).await.unwrap());
    assert!(Live::try_open(&s.base, &alice).await.is_err());
    let authenticator = Authenticator::new(s.store.clone(), domain());
    assert!(authenticator.authenticate_token(&alice).await.is_err());
}

/// Every `tracing` event of mimid's own at TRACE, over issuing,
/// authenticating (accepted and refused, directly and through a
/// `ClientHello`) and revoking, is free of the tokens.
#[tokio::test]
async fn trace_logs_never_contain_tokens() {
    let logs = capture_logs();
    let s = served(StreamOptions::default()).await;
    canary_traffic(&s).await;
    let text = own_events(&logs.contents());
    assert!(
        text.contains("request authenticated"),
        "capture works: {text}"
    );
    assert!(
        text.contains("authentication refused"),
        "capture works: {text}"
    );
    for token in [&s.alice_token, &s.bob_token] {
        let raw = URL_SAFE_NO_PAD.decode(token.expose_secret()).unwrap();
        assert_secret_absent(&text, &raw, "token");
    }
    s.store.close().await;
}

/// The same canary over every event, the WebSocket crates' included,
/// under the filter the binaries make of `RUST_LOG=trace`. tungstenite
/// logs each frame's payload in hex at TRACE (`tungstenite::protocol::frame`,
/// "received frame"), on the server's side as on the client's, so a
/// `ClientHello` would put its token in the log; the binaries cap those
/// targets at DEBUG (`mimid_telemetry::logging::cap_secret_bearing`; found
/// by bead mimid-1wgh.177.1.2). This failed before the cap.
#[tokio::test]
async fn trace_logs_of_the_websocket_layer_are_free_of_the_hello_token() {
    let logs = capture_logs();
    let s = served(StreamOptions::default()).await;
    canary_traffic(&s).await;
    let text = logs.contents();
    for token in [&s.alice_token, &s.bob_token] {
        let raw = URL_SAFE_NO_PAD.decode(token.expose_secret()).unwrap();
        assert_secret_absent(&text, &raw, "token");
    }
    s.store.close().await;
}
