//! erin: the smallest Haven-side member client, for the latency run
//! (tools/interop/haven/README, "Latency run"). Nothing Haven ships at
//! the pinned commit can be one: its app is not in the interop
//! repository; examples/ and tools/ hold codecs and vector generators;
//! and mimihubd/examples/mls_lab.rs, the MLS client its lab walks drive
//! over stdin, does no networking, has no operation that processes a
//! received message, and joins only from a Welcome that carries the
//! ratchet tree, which mimid's does not (see `HAVEN-ONLY` below). So this
//! is one, built from what Haven does ship:
//!
//! - the client lane of mimihubd (`mimihubd-api`: its request types and
//!   its RFC 9421 signatures), as a provider's own client-facing service
//!   uses it: publishKeyPackages, consent, submitMessage, and the provider
//!   event stream by pull (`events/wait`, `events/fetch`, `events/ack`);
//! - Haven's content codec (`mimi-core::content`);
//! - upstream OpenMLS at the revision Haven pins, with `extensions-draft`
//!   as mimihubd builds it.
//!
//! It plays the client-facing service and the client at once: one lane
//! key, held here, signs both the provider-level stream requests and the
//! user's own.
//!
//! Usage:
//!   haven-latency-erin keygen <seed file> <lane keys file>
//!   haven-latency-erin run
//!
//! `run` reads, from the environment: LANE (the lane's origin, as the hub
//! sees it addressed, `https://localhost:8445`), LANE_SEED (the seed file),
//! LANE_CA (PEM roots for the lane's certificate), ERIN and ALICE (user
//! URIs), TREE_CMD (see `HAVEN-ONLY` below) and KEY_PACKAGES (how many to
//! publish, default 4). It writes one JSON object per line on standard
//! output, each stamped with the wall clock in microseconds since the
//! Unix epoch (`CLOCK_REALTIME`, the clock the other processes of the run
//! stamp with), and errors on standard error.
//!
//! Each application message from the peer whose text is `ping <n>` is
//! answered with `pong <n>` at once. Nothing here sleeps: the loop is
//! driven by the lane's long poll.
//!
//! # Limitations
//!
//! - One room, the first it is welcomed to; one peer; one device. It
//!   creates no room, adds no one and makes no Commit of its own.
//! - A Commit it receives is merged as OpenMLS stages it; one carrying
//!   AppDataUpdate proposals (which OpenMLS hands back unresolved) is
//!   reported and not applied, so the room's later epochs are lost to it.
//! - Every failure panics: it is a measuring tool, run under the
//!   orchestrator, which reports a process that stops.

#![forbid(unsafe_code)]

use std::io::Read as _;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use mimi_core::content::{
    from_content08_cbor, to_content08_cbor, Disposition, MimiContent, NestedPart, PartBody,
};
use mimihubd_api::sign::{fresh_nonce, Acting, SigningKey};
use mimihubd_api::wire::{
    AckRequest, DecideConsentRequest, EventBatch, EventKind, FetchRequest, PublishRequest,
    SubmitMessageRequest, WaitAnswer, WaitRequest,
};
use mimihubd_api::LANE_PATH_PREFIX;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::signatures::{Signer, SignerError};
use openmls_traits::OpenMlsProvider;
use serde_json::json;
use sha2::Sha256;

const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
/// The lane key's id: `<keyid>._mimi.client-lane` in mimihubd's MIMI_LANE_KEYS.
const KEYID: &str = "latency";
/// mls-extensions-11 §5 `app_components`, the leaf's list of components.
const APP_COMPONENTS: u16 = 0x0001;
/// mls-extensions-11 §4.9 `safe_aad`, the leaf's list of Safe AAD components.
const SAFE_AAD: u16 = 0x0002;
/// The components a mimid room's GroupContext names (frank_aad,
/// franking_agent, participant_list, room_metadata, roles_list,
/// base_room_policy), which every member's leaf must list: what Haven's
/// own clients list since 0b56881 (mimid bead mimid-1wgh.46.18).
const LEAF_COMPONENTS: [u16; 6] = [0x0020, 0x0021, 0x0022, 0x0023, 0x0025, 0x0027];
/// protocol-07 §5.4.1 `frank_aad`, a Safe AAD item (mls-extensions-11 §4.9).
const FRANK_AAD: u16 = 0x0020;
/// The lane's long-poll bound (mimihubd MAX_WAIT_MS).
const WAIT_MS: u64 = 25_000;

fn now_us() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after 1970")
        .as_micros()
}

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

struct MemorySigner(Vec<u8>);

impl Signer for MemorySigner {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        OpenMlsRustCrypto::default()
            .crypto()
            .sign(SignatureScheme::ED25519, payload, &self.0)
            .map_err(|_| SignerError::SigningError)
    }
    fn signature_scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

/// The client lane, signed with the one lane key.
struct Lane {
    origin: String,
    key: SigningKey,
    agent: ureq::Agent,
    user: Acting,
}

impl Lane {
    fn new() -> Self {
        let seed = B64
            .decode(
                std::fs::read_to_string(env("LANE_SEED"))
                    .expect("seed")
                    .trim(),
            )
            .expect("seed is base64");
        let key = SigningKey::from_seed(&seed, KEYID).expect("seed");
        let pem = std::fs::read(env("LANE_CA")).expect("LANE_CA");
        let roots: Vec<ureq::tls::Certificate<'static>> = rustls_pemfile::certs(&mut &pem[..])
            .map(|c| ureq::tls::Certificate::from_der(c.expect("PEM").as_ref()).to_owned())
            .collect();
        let tls = ureq::tls::TlsConfig::builder()
            .root_certs(ureq::tls::RootCerts::new_with_certs(&roots))
            .build();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_millis(WAIT_MS + 10_000)))
            .build()
            .into();
        Self {
            origin: env("LANE"),
            key,
            agent,
            user: Acting::User {
                user: env("ERIN"),
                device: "erin-latency".to_owned(),
            },
        }
    }

    /// POSTs `body` to `route`, acting as `acting`; the status and body.
    fn post(&self, route: &str, acting: &Acting, body: &serde_json::Value) -> (u16, Vec<u8>) {
        let body = serde_json::to_vec(body).expect("JSON");
        let target = format!("{}{LANE_PATH_PREFIX}{route}", self.origin);
        let created = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("after 1970")
            .as_secs();
        let nonce = fresh_nonce().expect("nonce");
        let mut request = self
            .agent
            .post(&target)
            .header("content-type", "application/json");
        for (name, value) in self.key.sign_lane(&target, &body, acting, created, &nonce) {
            request = request.header(name, value);
        }
        let mut response = request
            .send(&body[..])
            .unwrap_or_else(|e| panic!("{route}: {e}"));
        let status = response.status().as_u16();
        let mut answer = Vec::new();
        response
            .body_mut()
            .as_reader()
            .read_to_end(&mut answer)
            .expect("body");
        (status, answer)
    }

    fn user_post(&self, route: &str, body: serde_json::Value) -> (u16, Vec<u8>) {
        self.post(route, &self.user, &body)
    }

    fn provider_post<T: serde::de::DeserializeOwned>(
        &self,
        route: &str,
        body: serde_json::Value,
    ) -> T {
        let (status, answer) = self.post(route, &Acting::Provider, &body);
        assert!(
            (200..300).contains(&status),
            "{route}: {status} {}",
            String::from_utf8_lossy(&answer)
        );
        serde_json::from_slice(&answer).expect("lane answer")
    }
}

fn emit(value: serde_json::Value) {
    println!("{value}");
}

/// Erin's MLS state: her key, her credential, and the group once joined.
struct Erin {
    provider: OpenMlsRustCrypto,
    signer: MemorySigner,
    credential: CredentialWithKey,
    uri: String,
    peer: String,
    group: Option<(String, MlsGroup)>,
}

impl Erin {
    fn new() -> Self {
        let provider = OpenMlsRustCrypto::default();
        let (private, public) = provider
            .crypto()
            .signature_key_gen(SignatureScheme::ED25519)
            .expect("key");
        let uri = env("ERIN");
        let credential = CredentialWithKey {
            credential: BasicCredential::new(uri.as_bytes().to_vec()).into(),
            signature_key: SignaturePublicKey::from(public),
        };
        Self {
            provider,
            signer: MemorySigner(private),
            credential,
            uri,
            peer: env("ALICE"),
            group: None,
        }
    }

    fn capabilities() -> Capabilities {
        Capabilities::new(
            None,
            Some(&[SUITE]),
            Some(&[ExtensionType::AppDataDictionary]),
            Some(&[ProposalType::AppDataUpdate]),
            Some(&[CredentialType::Basic]),
        )
    }

    /// A KeyPackage whose leaf lists the room components, its private
    /// keys kept in this provider for the Welcome.
    fn key_package(&self) -> Vec<u8> {
        let mut list = vec![u8::try_from(2 * LEAF_COMPONENTS.len()).expect("short")];
        for id in LEAF_COMPONENTS {
            list.extend_from_slice(&id.to_be_bytes());
        }
        let mut dictionary = AppDataDictionary::new();
        let _ = dictionary.insert(APP_COMPONENTS, list);
        // The Safe AAD components the leaf supports: frank_aad, which a
        // mimid room's GroupContext `safe_aad` requires of every member
        // (mls-extensions-11 §5).
        let mut safe_aad = vec![2];
        safe_aad.extend_from_slice(&FRANK_AAD.to_be_bytes());
        let _ = dictionary.insert(SAFE_AAD, safe_aad);
        KeyPackage::builder()
            .leaf_node_capabilities(Self::capabilities())
            .leaf_node_extensions(
                Extensions::single(Extension::AppDataDictionary(
                    AppDataDictionaryExtension::new(dictionary),
                ))
                .expect("extensions"),
            )
            .build(SUITE, &self.provider, &self.signer, self.credential.clone())
            .expect("KeyPackage")
            .key_package()
            .tls_serialize_detached()
            .expect("encode")
    }

    fn join_config() -> MlsGroupJoinConfig {
        MlsGroupJoinConfig::builder()
            .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
            .build()
    }

    fn join(&mut self, room: &str, welcome: &[u8]) {
        let message = MlsMessageIn::tls_deserialize_exact(welcome).expect("Welcome");
        let MlsMessageBodyIn::Welcome(welcome) = message.extract() else {
            panic!("not a Welcome");
        };
        // HAVEN-ONLY: the ratchet tree. mimid's Welcome carries no
        // ratchet_tree extension (protocol-07 §5.3: the tree travels in
        // the bundle's RatchetTreeOption), and mimid's hub sends the tree
        // as a `full` RatchetTreeOption in the Welcome's FanoutMessage
        // (§5.5). mimihubd c1a0e33 queues only the bare Welcome for its
        // user (`welcome_new_members` cuts the FanoutMessage's tail), so
        // its lane gives a client no tree, and has no route to fetch one
        // (§5.6 groupInfo is a provider route). TREE_CMD stands in for
        // the tail Haven dropped: it prints, as hex, the room's tree from
        // mimid's hub store, the tree that FanoutMessage carried (bead
        // mimid-1wgh.46.24). It runs once, at the join, outside the
        // measured exchanges.
        let cmd = env("TREE_CMD");
        let mut words = cmd.split_whitespace();
        let output = Command::new(words.next().expect("TREE_CMD"))
            .args(words)
            .arg(room)
            .output()
            .expect("TREE_CMD runs");
        assert!(
            output.status.success(),
            "TREE_CMD: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let hex = String::from_utf8(output.stdout).expect("hex");
        let tree = (0..hex.trim().len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex.trim()[i..i + 2], 16).expect("hex"))
            .collect::<Vec<u8>>();
        let tree = RatchetTreeIn::tls_deserialize_exact(&tree[..]).expect("RatchetTree");
        let group = StagedWelcome::new_from_welcome(
            &self.provider,
            &Self::join_config(),
            welcome,
            Some(tree),
        )
        .expect("the Welcome stages")
        .into_group(&self.provider)
        .expect("the group");
        emit(json!({"ev": "joined", "room": room, "epoch": group.epoch().as_u64(), "t": now_us()}));
        self.group = Some((room.to_owned(), group));
    }
}

type HmacSha256 = Hmac<Sha256>;

/// CBOR text, one item.
fn cbor_text(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(&ciborium::Value::Text(text.to_owned()), &mut out).expect("CBOR");
    out
}

/// The reply to `content`: `text`, with its mimiExtensions copied and the
/// sender's URI made erin's (mimid's receivers check `senderUri` and
/// `roomUri` against the MLS sender and the room when the room franks,
/// protocol-07 §5.4.1.3).
fn reply(content: &MimiContent, peer: &str, me: &str, text: &str) -> (MimiContent, Vec<u8>) {
    let mut salt = [0u8; 16];
    getrandom::getrandom(&mut salt).expect("random");
    let (peer, me) = (cbor_text(peer), cbor_text(me));
    let mimi_extensions = content
        .mimi_extensions
        .iter()
        .map(|(k, v)| (k.clone(), if *v == peer { me.clone() } else { v.clone() }))
        .collect();
    let answer = MimiContent {
        salt,
        replaces: None,
        topic_id: Vec::new(),
        expires: None,
        in_reply_to: None,
        mimi_extensions,
        nested_part: NestedPart {
            disposition: Disposition::Render,
            language: String::new(),
            body: PartBody::Single {
                content_type: "text/plain;charset=utf-8".to_owned(),
                content: text.as_bytes().to_vec(),
            },
        },
    };
    let bytes = to_content08_cbor(&answer).expect("content");
    (answer, bytes)
}

/// The Safe AAD item of a franked message (mls-extensions-11 §4.9;
/// protocol-07 §5.4.1.1): frank_aad, `HMAC_SHA256(salt,
/// application_data)`. OpenMLS frames it as the SafeAAD struct.
fn frank_aad(salt: &[u8; 16], data: &[u8]) -> SafeAadItem {
    let mut mac = HmacSha256::new_from_slice(salt).expect("HMAC key");
    mac.update(data);
    SafeAadItem::new(FRANK_AAD, mac.finalize().into_bytes().to_vec())
}

fn run() {
    let lane = Lane::new();
    let mut erin = Erin::new();
    let count: usize = std::env::var("KEY_PACKAGES")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(4);
    let key_packages = (0..count)
        .map(|_| B64.encode(erin.key_package()))
        .collect::<Vec<_>>();
    let publish = PublishRequest {
        key_packages,
        client: None,
    };
    let (status, answer) = lane.user_post(
        "publishKeyPackages",
        serde_json::to_value(&publish).expect("JSON"),
    );
    assert_eq!(status, 200, "publish: {}", String::from_utf8_lossy(&answer));
    // protocol-07 §8: erin lets alice fetch her KeyPackages, for any room.
    let grant = DecideConsentRequest {
        requester: Some(erin.peer.clone()),
        provider: None,
        room: None,
        decision: "grant".to_owned(),
    };
    let (status, answer) = lane.user_post("consent", serde_json::to_value(&grant).expect("JSON"));
    assert_eq!(status, 200, "consent: {}", String::from_utf8_lossy(&answer));
    emit(
        json!({"ev": "ready", "published": count, "consent": String::from_utf8_lossy(&answer), "t": now_us()}),
    );

    let mut after: i64 = 0;
    loop {
        let wait: WaitAnswer = lane.provider_post(
            "events/wait",
            serde_json::to_value(WaitRequest {
                after_seq: after,
                timeout_ms: WAIT_MS,
            })
            .expect("JSON"),
        );
        let t_wait = now_us();
        if wait.latest_seq <= after {
            continue;
        }
        let batch: EventBatch = lane.provider_post(
            "events/fetch",
            serde_json::to_value(FetchRequest {
                after_seq: after,
                limit: 256,
            })
            .expect("JSON"),
        );
        let t_fetched = now_us();
        for event in &batch.events {
            after = after.max(event.seq);
            let bytes = event
                .bytes
                .as_deref()
                .map(|b| B64.decode(b).expect("base64"));
            match (event.kind, bytes, event.room.as_deref()) {
                (EventKind::Welcome, Some(welcome), Some(room)) => erin.join(room, &welcome),
                (EventKind::Message, Some(message), Some(room)) => handle(
                    &lane,
                    &mut erin,
                    room,
                    &message,
                    t_wait,
                    t_fetched,
                    event.received_at,
                ),
                (kind, _, _) => emit(
                    json!({"ev": "event", "kind": format!("{kind:?}"), "seq": event.seq, "t": now_us()}),
                ),
            }
        }
        let _: serde_json::Value = lane.provider_post(
            "events/ack",
            serde_json::to_value(AckRequest { up_to_seq: after }).expect("JSON"),
        );
    }
}

fn handle(
    lane: &Lane,
    erin: &mut Erin,
    room: &str,
    message: &[u8],
    t_wait: u128,
    t_fetched: u128,
    received_at: i64,
) {
    let Some((joined, group)) = erin.group.as_mut() else {
        emit(json!({"ev": "message-before-join", "t": now_us()}));
        return;
    };
    if joined != room {
        return;
    }
    let message = MlsMessageIn::tls_deserialize_exact(message).expect("MLSMessage");
    let protocol = match message.extract() {
        MlsMessageBodyIn::PrivateMessage(m) => ProtocolMessage::from(m),
        MlsMessageBodyIn::PublicMessage(m) => ProtocolMessage::from(m),
        _ => {
            emit(json!({"ev": "other", "t": now_us()}));
            return;
        }
    };
    let processed = match group.process_message(&erin.provider, protocol) {
        Ok(processed) => processed,
        Err(error) => {
            emit(json!({"ev": "undecrypted", "error": format!("{error:?}"), "t": now_us()}));
            return;
        }
    };
    let franked = processed.safe_aad_item(FRANK_AAD).is_some();
    match processed.into_content() {
        ProcessedMessageContent::ApplicationMessage(application) => {
            let t_decrypted = now_us();
            let data = application.into_bytes();
            let content = from_content08_cbor(&data).expect("mimiContent");
            let text = match &content.nested_part.body {
                PartBody::Single { content, .. } => String::from_utf8_lossy(content).into_owned(),
                _ => String::new(),
            };
            let Some(n) = text.strip_prefix("ping ") else {
                emit(json!({"ev": "text", "text": text, "t": t_decrypted}));
                return;
            };
            let (answer, bytes) = reply(&content, &erin.peer, &erin.uri, &format!("pong {n}"));
            if !franked {
                emit(json!({"ev": "unfranked-ping", "t": now_us()}));
            }
            group
                .set_safe_aad(vec![frank_aad(&answer.salt, &bytes)])
                .expect("one Safe AAD item");
            let out = group
                .create_message(&erin.provider, &erin.signer, &bytes)
                .expect("encrypt")
                .tls_serialize_detached()
                .expect("encode");
            let t_send = now_us();
            let (status, body) = lane.user_post(
                "submitMessage",
                serde_json::to_value(SubmitMessageRequest {
                    room: room.to_owned(),
                    message: B64.encode(&out),
                })
                .expect("JSON"),
            );
            let t_sent = now_us();
            emit(json!({
                "ev": "ping", "n": n, "received_at": received_at,
                "t_wait": t_wait, "t_fetched": t_fetched, "t_decrypted": t_decrypted,
                "t_send": t_send, "t_sent": t_sent, "status": status,
                "answer": String::from_utf8_lossy(&body),
            }));
        }
        ProcessedMessageContent::StagedCommitMessage(staged) => {
            group
                .merge_staged_commit(&erin.provider, *staged)
                .expect("merge");
            emit(json!({"ev": "commit", "epoch": group.epoch().as_u64(), "t": now_us()}));
        }
        // Her own reply, back in the hub's fanout to her provider: the
        // hub sends every message to every member's provider, the
        // sender's too, and OpenMLS recognizes it as her own.
        other if format!("{other:?}").starts_with("OwnPrivateMessage") => {
            emit(json!({"ev": "own", "t": now_us()}));
        }
        other => emit(
            json!({"ev": "unhandled", "what": format!("{other:?}").chars().take(200).collect::<String>(), "t": now_us()}),
        ),
    }
}

fn keygen(seed_file: &str, keys_file: &str) {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).expect("random");
    let key = SigningKey::from_seed(&seed, KEYID).expect("seed");
    std::fs::write(seed_file, B64.encode(seed)).expect("seed file");
    let keys = json!({ format!("{KEYID}._mimi.client-lane"): B64.encode(key.public_key()) });
    std::fs::write(keys_file, keys.to_string()).expect("keys file");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("keygen") if args.len() == 4 => keygen(&args[2], &args[3]),
        Some("run") => run(),
        _ => {
            eprintln!("usage: haven-latency-erin keygen <seed file> <keys file> | run");
            std::process::exit(2);
        }
    }
}
