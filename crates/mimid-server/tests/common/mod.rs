//! Helpers shared by the hub integration tests: a fixed clock, hub start-up,
//! groups built by mimi-mls Members, encoders for the protocol-07
//! components, and a TRACE-level log capture for secret canaries.

use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use mimi_mls::member::{ComponentOp, ExternalSender, Member};
use mimi_mls::tls_codec::{Deserialize, Serialize, VLBytes};
use mimi_mls::wire::{Credential, SignaturePublicKey};
use mimi_mls::{ErrorSource, Identity, KeyPackageKind};
use mimi_protocol::{FrankingAgentData, ParticipantListData, UserRolePair, component_id};
use mimi_room_policy::BaseRoomPolicy;
use mimi_room_policy::component_id::{BASE_ROOM_POLICY, PREAUTH_LIST, ROLES_LIST};
use mimid_server::config::Domain;
use mimid_server::hub::{Clock, Hub};
use mimid_server::store::{ConsentDecision, ConsentKey, ConsentPatch, Store};

pub const DOMAIN: &str = "a.example";
pub const ROOM_ID: &str = "mimi://a.example/r/one";
/// [`ROOM_ID`] percent-encoded by hand (RFC 3986 §2.1; decision
/// mimid-1wgh.5.18).
pub const ROOM_ID_ENCODED: &str = "mimi%3A%2F%2Fa.example%2Fr%2Fone";
/// protocol-07 §7.6 `RoomMetaData` naming [`ROOM_ID`] as its `room_uri`
/// (decision mimid-1wgh.351) with every other field empty, encoded by
/// hand: each field is a variable-length vector with a one-octet length
/// (RFC 9420 §2.1.2).
pub const ROOM_ID_METADATA: [u8; 28] = [
    // room_uri<V>: 22 octets, "mimi://a.example/r/one".
    0x16, b'm', b'i', b'm', b'i', b':', b'/', b'/', b'a', b'.', b'e', b'x', b'a', b'm', b'p', b'l',
    b'e', b'/', b'r', b'/', b'o', b'n', b'e',
    // room_name<V>, room_descriptions<V>, room_avatar<V>, room_subject<V>,
    // room_mood<V>: empty.
    0x00, 0x00, 0x00, 0x00, 0x00,
];
pub const ALICE: &[u8] = b"mimi://a.example/u/alice";
pub const BOB: &[u8] = b"mimi://b.example/u/bob";
/// The hub's BasicCredential identity, `mimi://<hub domain>` (decision
/// mimid-1wgh.6.35).
pub const HUB_IDENTITY: &[u8] = b"mimi://a.example";

/// mls-extensions-11 §4.6 component id `safe_aad` (0x0002): the
/// GroupContext list of required Safe AAD components.
pub const SAFE_AAD: u16 = 0x0002;
/// mls-extensions-11 §5 `ComponentsList` naming only `frank_aad` (0x0020),
/// hand-encoded: `component_ids<V>` of 2 bytes, then 0x0020. A room the
/// hub hosts must require frank_aad (bead mimid-1wgh.6.74).
pub const FRANK_AAD_ONLY: [u8; 3] = [0x02, 0x00, 0x20];

/// mls-extensions-11 §4.6 component id `app_components` (0x0001).
pub const APP_COMPONENTS: u16 = 0x0001;
/// mls-extensions-11 §5 `ComponentsList` naming the MIMI components
/// 0x0021 to 0x0029, hand-encoded: the GroupContext `app_components` list
/// of a test room, so that its state for franking_agent, participant_list,
/// roles_list, base_room_policy and the like is listed (mls-extensions-11 §5). Every mimid leaf lists these (decision
/// mimid-krmn.12).
pub const ROOM_APP_COMPONENTS: [u8; 19] = [
    0x12, // ComponentID component_ids<V>: 18 bytes
    0x00, 0x21, // franking_agent
    0x00, 0x22, // participant_list
    0x00, 0x23, // room_metadata
    0x00, 0x24, // mls_operational_policy
    0x00, 0x25, // roles_list
    0x00, 0x26, // preauth_list
    0x00, 0x27, // base_room_policy
    0x00, 0x28, // status_notification_policy
    0x00, 0x29, // join_link_policy
];

/// A clock stuck at one instant.
pub struct FixedClock(pub u64);

impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

pub fn domain() -> Domain {
    Domain::try_from(DOMAIN.to_owned()).unwrap()
}

/// Gives the local `target` an account if it has none and records the
/// target-side consent `decision` for `requester` in `room` (any room
/// when `None`), leaving any other scope alone (decision
/// mimid-1wgh.369). For tests whose subject is not consent but which
/// still need an explicit account to be allowed.
pub async fn set_consent_decision(
    store: &Store,
    provider: &Domain,
    target: &str,
    requester: &str,
    room: Option<&str>,
    decision: ConsentDecision,
    now_ms: u64,
) {
    if store.account_of_user(target).await.unwrap().is_none() {
        store
            .create_account(provider, target, now_ms)
            .await
            .unwrap();
    }
    let key = ConsentKey {
        requester_uri: requester,
        target_uri: target,
        room_id: room,
    };
    store
        .upsert_consent_record(
            target,
            &key,
            ConsentPatch {
                decision: Some(Some(decision)),
                ..ConsentPatch::default()
            },
            false,
            now_ms,
        )
        .await
        .unwrap()
        .unwrap();
}

/// Opens the store at `path` and starts a hub on it.
pub async fn open_hub(path: &Path) -> (Store, Hub) {
    let store = Store::open_without_fsync(path, &domain()).await.unwrap();
    let hub = Hub::open(
        store.clone(),
        domain(),
        Arc::new(FixedClock(1_700_000_000_000)),
    )
    .await
    .unwrap();
    (store, hub)
}

/// As [`open_hub`], for a deployment whose operator allows rooms without
/// a `base_room_policy` (`require_room_policy = false`; bead mimid-jf20).
#[allow(
    dead_code,
    reason = "not every test binary that includes common uses it"
)]
pub async fn open_hub_allowing_open_rooms(path: &Path) -> (Store, Hub) {
    let (store, hub) = open_hub(path).await;
    let hub = hub.with_requirements(mimid_server::hub::HubRequirements::new(false, false));
    (store, hub)
}

/// Stops a hub and closes its store, as a process exit would.
pub async fn close_hub(store: Store, hub: Hub) {
    drop(hub);
    store.close().await;
}

/// An `apply` function for Commits that carry no AppDataUpdate.
pub fn no_components(
    component_id: u16,
    _current: Option<&[u8]>,
    _op: ComponentOp<'_>,
) -> Result<Option<Vec<u8>>, ErrorSource> {
    Err(format!("unexpected AppDataUpdate for {component_id:#06x}").into())
}

/// `FrankingAgentData` (protocol-07 §5.4.1) for `key`, with a
/// BasicCredential for `identity`.
pub fn franking_agent(key: &[u8; 32], identity: &[u8]) -> Vec<u8> {
    // RFC 9420 §5.1.1: opaque SignaturePublicKey<V>.
    let mut signature_key = vec![0x20];
    signature_key.extend_from_slice(key);
    // RFC 9420 §5.3: CredentialType basic (0x0001), opaque identity<V>.
    let mut credential = vec![0x00, 0x01];
    credential.push(u8::try_from(identity.len()).unwrap());
    credential.extend_from_slice(identity);
    FrankingAgentData {
        franking_signature_key: SignaturePublicKey::tls_deserialize_exact(&signature_key).unwrap(),
        credential: Credential::tls_deserialize_exact(&credential).unwrap(),
    }
    .tls_serialize_detached()
    .unwrap()
}

/// `ParticipantListData` (protocol-07 §7.5) listing `users`, all with role 0.
pub fn participant_list(users: &[&[u8]]) -> Vec<u8> {
    ParticipantListData {
        participants: users
            .iter()
            .map(|user| UserRolePair {
                user: user.to_vec(),
                role_index: 0,
            })
            .collect(),
    }
    .tls_serialize_detached()
    .unwrap()
}

/// A valid `BaseRoomPolicy` (room-policy-04 §5): open membership, multiple
/// devices, no limits. Every hosted room needs one (decision
/// mimid-1wgh.6.57).
pub fn base_policy() -> BaseRoomPolicy {
    BaseRoomPolicy {
        fixed_membership: false.into(),
        parent_dependant: false.into(),
        parent_room: vec![],
        multi_device: true.into(),
        max_clients: None,
        max_users: None,
        pseudonyms_allowed: false.into(),
        persistent_room: true.into(),
        discoverable: false.into(),
        policy_component_ids: vec![],
    }
}

/// [`base_policy`], encoded.
pub fn base_room_policy() -> Vec<u8> {
    base_policy().tls_serialize_detached().unwrap()
}

/// [`base_policy`] for a parent-dependent room (room-policy-04 §5), with
/// `parent_id` as its parent, encoded.
pub fn child_room_policy(parent_id: &str) -> Vec<u8> {
    BaseRoomPolicy {
        parent_dependant: true.into(),
        parent_room: vec![mimi_room_policy::Uri::new(parent_id).unwrap()],
        ..base_policy()
    }
    .tls_serialize_detached()
    .unwrap()
}

/// mls-extensions-11 §4.6 `ComponentData component_data<V>`, the data of an
/// `app_data_dictionary` extension. `entries` must be in ascending order.
pub fn app_data_dictionary(entries: &[(u16, &[u8])]) -> Vec<u8> {
    let mut list = Vec::new();
    for (component_id, data) in entries {
        list.extend(component_id.to_be_bytes());
        list.extend(
            VLBytes::new(data.to_vec())
                .tls_serialize_detached()
                .unwrap(),
        );
    }
    VLBytes::new(list).tls_serialize_detached().unwrap()
}

/// What a test group's GroupContext carries.
pub struct GroupSpec {
    /// Signature keys of the `external_senders` entries.
    pub external_senders: Vec<[u8; 32]>,
    /// The BasicCredential identity of every `external_senders` entry.
    pub sender_identity: Vec<u8>,
    /// The encoded `franking_agent` component, if any.
    pub franking_agent: Option<Vec<u8>>,
    /// The encoded `participant_list` component, if any.
    pub participant_list: Option<Vec<u8>>,
    /// The encoded `base_room_policy` component, if any.
    pub base_room_policy: Option<Vec<u8>>,
    /// The encoded `roles_list` component (room-policy-04 §3), if any.
    pub roles_list: Option<Vec<u8>>,
    /// The encoded `preauth_list` component (room-policy-04 §4), if any.
    pub preauth_list: Option<Vec<u8>>,
    /// The encoded `safe_aad` component (a `ComponentsList` of the required
    /// Safe AAD components), if any.
    pub safe_aad: Option<Vec<u8>>,
    /// The encoded `external_receivers` component
    /// (semiprivatemessage-08 §3), if any. `None` is a room whose
    /// members send ordinary handshakes, which is every room today.
    pub external_receivers: Option<Vec<u8>>,
    /// The GroupContext's `required_wire_formats` (mls-extensions-11
    /// §7.1.3). Empty leaves the extension out.
    pub required_wire_formats: Vec<u16>,
    /// The encoded `room_metadata` component (protocol-07 §7.6), if any.
    pub room_metadata: Option<Vec<u8>>,
}

impl GroupSpec {
    /// A spec that meets every hub rule for `hub`, listing alice and bob.
    pub fn valid_for(hub: &Hub) -> Self {
        let key = *hub.signature_public_key();
        Self {
            external_senders: vec![key],
            sender_identity: HUB_IDENTITY.to_vec(),
            franking_agent: Some(franking_agent(&key, HUB_IDENTITY)),
            participant_list: Some(participant_list(&[ALICE, BOB])),
            base_room_policy: Some(base_room_policy()),
            roles_list: None,
            preauth_list: None,
            safe_aad: Some(FRANK_AAD_ONLY.to_vec()),
            // No external_receivers: every room today sends ordinary
            // handshakes (semiprivatemessage-08 is bead mimid-1wgh.4.79).
            external_receivers: None,
            required_wire_formats: Vec::new(),
            room_metadata: None,
        }
    }
}

/// A group built by mimi-mls Members, ready for `Hub::create_room`.
pub struct BuiltGroup {
    /// The epoch-1 GroupInfo MLSMessage, without a ratchet_tree extension.
    pub group_info: Vec<u8>,
    /// The epoch-1 ratchet tree, as alice's Member exports it.
    pub ratchet_tree: Vec<u8>,
    /// alice, the creator, for a test that needs to sign as a member.
    /// She is leaf 0.
    pub creator: Identity,
}

/// alice creates `group_id` per `spec` and commits an Add of bob, giving
/// the GroupInfo and tree of epoch 1.
pub fn build_group(spec: &GroupSpec, group_id: &[u8]) -> BuiltGroup {
    // Every leaf must declare support for each component the group lists
    // (mls-extensions-11 §5), so a room with external_receivers needs its
    // members to support 0x0007 as well.
    let extra: &[u16] = if spec.external_receivers.is_some() {
        &[mimi_mls::wire::EXTERNAL_RECEIVERS_COMPONENT]
    } else {
        &[]
    };
    let alice = Identity::generate_with_components(
        ALICE,
        mimi_mls::Store::open_in_memory().unwrap(),
        extra,
    )
    .unwrap();
    let bob =
        Identity::generate_with_components(BOB, mimi_mls::Store::open_in_memory().unwrap(), extra)
            .unwrap();
    let senders: Vec<_> = spec
        .external_senders
        .iter()
        .map(|key| ExternalSender {
            signature_key: key.to_vec(),
            identity: spec.sender_identity.clone(),
        })
        .collect();
    // The room lists its components (mls-extensions-11 §5).
    // mls-extensions-11 §5: a component may carry data only if the group
    // lists it, so a room with external_receivers declares 0x0007 too.
    let app_components = if spec.external_receivers.is_some() {
        let mut ids = ROOM_APP_COMPONENTS[1..].to_vec();
        ids.extend(mimi_mls::wire::EXTERNAL_RECEIVERS_COMPONENT.to_be_bytes());
        let mut listed = vec![u8::try_from(ids.len()).unwrap()];
        listed.extend(ids);
        listed
    } else {
        ROOM_APP_COMPONENTS.to_vec()
    };
    let mut components = vec![(APP_COMPONENTS, app_components)];
    if let Some(data) = &spec.safe_aad {
        components.push((SAFE_AAD, data.clone()));
    }
    if let Some(data) = &spec.franking_agent {
        components.push((component_id::FRANKING_AGENT, data.clone()));
    }
    if let Some(data) = &spec.participant_list {
        components.push((component_id::PARTICIPANT_LIST, data.clone()));
    }
    if let Some(data) = &spec.base_room_policy {
        components.push((BASE_ROOM_POLICY, data.clone()));
    }
    if let Some(data) = &spec.roles_list {
        components.push((ROLES_LIST, data.clone()));
    }
    if let Some(data) = &spec.preauth_list {
        components.push((PREAUTH_LIST, data.clone()));
    }
    if let Some(data) = &spec.external_receivers {
        components.push((mimi_mls::wire::EXTERNAL_RECEIVERS_COMPONENT, data.clone()));
    }
    if let Some(data) = &spec.room_metadata {
        let at = components
            .iter()
            .position(|(id, _)| *id > component_id::ROOM_METADATA)
            .unwrap_or(components.len());
        components.insert(at, (component_id::ROOM_METADATA, data.clone()));
    }
    let mut group = Member::create_requiring(
        &alice,
        group_id,
        &senders,
        &components,
        &spec.required_wire_formats,
    )
    .unwrap();
    let key_package = bob.key_package(KeyPackageKind::OneTime).unwrap();
    let bundle = group
        .commit(&alice, &[&key_package], &[], &[], no_components)
        .unwrap();
    group.merge_pending_commit(&alice).unwrap();
    BuiltGroup {
        group_info: bundle.group_info,
        ratchet_tree: group.ratchet_tree().unwrap(),
        creator: alice,
    }
}

/// The text of every `tracing` event, at every level, from every thread of
/// this test binary since [`capture_logs`] was first called.
pub struct CapturedLogs {
    text: Arc<Mutex<Vec<u8>>>,
    written: Arc<tokio::sync::Notify>,
}

impl CapturedLogs {
    pub fn contents(&self) -> String {
        String::from_utf8_lossy(&self.text.lock().unwrap()).into_owned()
    }

    /// Waits until the capture holds a line containing `what`, and
    /// returns the capture then. The wait is on a write, not a clock.
    pub async fn wait_for(&self, what: &str) -> String {
        loop {
            let written = self.written.notified();
            let text = self.contents();
            if text.contains(what) {
                return text;
            }
            written.await;
        }
    }
}

struct CaptureWriter {
    text: Arc<Mutex<Vec<u8>>>,
    written: Arc<tokio::sync::Notify>,
}

impl Write for CaptureWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.text.lock().unwrap().extend_from_slice(buf);
        self.written.notify_one();
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Installs, once per test binary, a global `tracing` subscriber at TRACE
/// that also receives `log` records, and returns its capture. Its filter
/// is what the binaries make of `RUST_LOG=trace`: TRACE, with the
/// secret-bearing targets capped
/// (`mimid_telemetry::logging::cap_secret_bearing`).
pub fn capture_logs() -> &'static CapturedLogs {
    static CAPTURE: OnceLock<CapturedLogs> = OnceLock::new();
    CAPTURE.get_or_init(|| {
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let written = Arc::new(tokio::sync::Notify::new());
        let writer = Arc::clone(&buffer);
        let writer_notify = Arc::clone(&written);
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new(
                mimid_telemetry::logging::cap_secret_bearing("trace"),
            ))
            .with_ansi(false)
            .with_writer(move || CaptureWriter {
                text: Arc::clone(&writer),
                written: Arc::clone(&writer_notify),
            })
            .try_init()
            .expect("no other global subscriber in this test binary");
        CapturedLogs {
            text: buffer,
            written,
        }
    })
}

/// Asserts that `text` contains none of the usual renderings of `secret`:
/// hex in either case, the four base64 alphabets and paddings, and Rust
/// `Debug` of a byte array, with and without brackets.
pub fn assert_secret_absent(text: &str, secret: &[u8], name: &str) {
    let debug = format!("{secret:?}");
    let forms = [
        secret
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        secret
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<String>(),
        STANDARD.encode(secret),
        STANDARD_NO_PAD.encode(secret),
        URL_SAFE.encode(secret),
        URL_SAFE_NO_PAD.encode(secret),
        debug.trim_matches(['[', ']']).to_owned(),
        debug,
    ];
    for form in forms {
        assert!(!text.contains(&form), "{name} appears as {form:?}");
    }
}

/// The kind of an RFC 9457 problem body mimid sent (bead mimid-1wgh.50):
/// the tail of its `type` URI after [`mimid_server::http::PROBLEM_TYPE_PREFIX`].
/// Panics unless the body is a problem object with only `type` and
/// `status`, so no `title` or `detail` text goes on the wire.
pub fn problem_kind(body: impl AsRef<[u8]>) -> String {
    let value: serde_json::Value =
        serde_json::from_slice(body.as_ref()).expect("problem body is JSON");
    let object = value.as_object().expect("problem body is an object");
    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["status", "type"], "only type and status");
    object["type"]
        .as_str()
        .expect("type is a string")
        .strip_prefix(mimid_server::http::PROBLEM_TYPE_PREFIX)
        .expect("mimid problem type")
        .to_owned()
}
