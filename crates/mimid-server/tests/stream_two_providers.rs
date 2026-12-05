//! Two providers, clients on the live stream only (bead mimid-1wgh.7.1):
//! a.example hosts the room and b.example follows it, each a full
//! provider stack on loopback (`common/providers.rs`, with the stream
//! mounted as `main.rs` mounts it). The MLS clients are mimi-mls Members,
//! and every request they make goes through their own provider's stream
//! (docs/design/binary-live-stream.md): PublishKeyPackage, CreateConsent,
//! CreateRoom, FetchKeyMaterial, Update, Send, FetchGroupInfo, and
//! Subscribe to read what arrives.
//!
//! The scenario:
//!
//! 1. alice@a and bob@b publish KeyPackages; bob consents to alice.
//! 2. alice creates the room (CreateRoom with `room`); epoch 1.
//! 3. alice fetches bob's KeyPackage (FetchKeyMaterial: a's hub asks b),
//!    adds him (Update); bob reads the Welcome from b and joins; epoch 2.
//! 4. alice and bob each send (Send) and each reads the other's message
//!    from their own provider.
//! 5. bob's second client joins by external Commit: FetchGroupInfo at b
//!    (relayed to a's hub), then Update at b; epoch 3.
//! 6. alice leaves (protocol-07 §3.5): her Remove of her own client and the
//!    participant-list update, one Update at a; bob commits them by
//!    reference through b; epoch 4. alice sees her removal.
//!
//! Oracles:
//!
//! - MLS agreement: at every epoch every member has the same
//!   `epoch_authenticator`, exporter output and ratchet tree as a's hub.
//! - Plaintext equality: each receiver decrypts exactly what was sent, from
//!   the right sender.
//! - KeyPackages: the one served through FetchKeyMaterial is the one bob
//!   published.
//! - Removal: alice processes the Commit that removes her and is no
//!   longer active.

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/fanout.rs"]
mod fanout;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/group_info.rs"]
mod group_info;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/key_packages.rs"]
mod key_packages;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/live.rs"]
mod live;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/providers.rs"]
mod providers;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/update.rs"]
mod update;

use std::collections::{BTreeMap, VecDeque};

use common::{
    ALICE, BOB, HUB_IDENTITY, ROOM_APP_COMPONENTS, ROOM_ID, base_policy, franking_agent,
    no_components,
};
use group_info::{GROUP_INFO_HEADER, Requester};
use key_packages::{Ask, NO_REQUIREMENTS};
use live::{Live, Op};
use mimi_mls::member::{AppDataUpdate, ComponentOp, ExternalSender, Incoming, Member};
use mimi_mls::tls_codec::{Deserialize, Serialize};
use mimi_mls::{ErrorSource, Identity, KeyPackageKind};
use mimi_protocol::component_id::{FRANK_AAD, FRANKING_AGENT, PARTICIPANT_LIST};
use mimi_protocol::{
    ClientKeyMaterial, FanoutEvent, FanoutMessage, KeyMaterialResponse, KeyMaterialUserCode,
    ParticipantListData, ParticipantListUpdate, UserRolePair, franking_tag,
};
use mimi_room_policy::component_id::{BASE_ROOM_POLICY, ROLES_LIST};
use mimi_room_policy::{BaseRoomPolicy, Capability, Role, RoleData, SingleSourceRoleChangeTargets};
use mimid_live::{AckResult, ErrorMessage, code};
use mimid_server::config::{BaseUrl, Domain};
use mimid_server::hub::Hub;
use providers::Provider;

/// Role 2: listed users may add participants and their own clients,
/// leave, and send.
const ROLE_MEMBER: u32 = 2;
/// mls-extensions-11 §4.6 component ids `app_components` and `safe_aad`.
const APP_COMPONENTS: u16 = 0x0001;
const SAFE_AAD: u16 = 0x0002;
/// mls-extensions-11 §5 `ComponentsList` naming `frank_aad` (0x0020).
const FRANK_AAD_ONLY: [u8; 3] = [0x02, 0x00, 0x20];
const EXPORTER_LABEL: &str = "mimid stream e2e";

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap()
}

fn memory() -> mimi_mls::Store {
    mimi_mls::Store::open_in_memory().unwrap()
}

fn now_ms() -> u64 {
    key_packages::now_ms()
}

/// Unpadded lowercase RFC 4648 §6 base32.
fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let (mut out, mut buffer, mut bits) = (String::new(), 0u32, 0);
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buffer >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

/// `ParticipantListData` listing `users` with [`ROLE_MEMBER`], in order.
fn participants(users: &[&[u8]]) -> Vec<u8> {
    ParticipantListData {
        participants: users
            .iter()
            .map(|user| UserRolePair {
                user: user.to_vec(),
                role_index: ROLE_MEMBER,
            })
            .collect(),
    }
    .tls_serialize_detached()
    .unwrap()
}

/// Role 1 banned; role 2 may add participants (0 -> 2), add and remove its
/// own clients, leave (2 -> 0) and send; with `open`, role 0 holds
/// `canOpenJoin` and its entry from 0 to role 2 (room-policy-04 §8.1.1),
/// else it has no entry and so no capabilities.
fn roles_list(open: bool) -> Vec<u8> {
    let role = |role_index, role_name: &str, role_capabilities, authorized_role_changes| Role {
        role_index,
        role_name: role_name.to_owned(),
        role_description: String::new(),
        role_capabilities,
        minimum_participants_constraint: 0,
        maximum_participants_constraint: None,
        minimum_active_participants_constraint: 0,
        maximum_active_participants_constraint: None,
        authorized_role_changes,
    };
    let mut roles = Vec::new();
    if open {
        // An open room (room-policy-04 §8.1.1): anyone may join as a
        // member, which step 9's rejoin uses.
        roles.push(role(
            0,
            "no_role",
            vec![Capability::CAN_OPEN_JOIN],
            vec![SingleSourceRoleChangeTargets {
                from_role_index: 0,
                target_role_indexes: vec![ROLE_MEMBER],
            }],
        ));
    }
    roles.extend([
        role(1, "banned", vec![], vec![]),
        role(
            ROLE_MEMBER,
            "member",
            vec![
                Capability::CAN_ADD_PARTICIPANT,
                Capability::CAN_ADD_OWN_CLIENT,
                Capability::CAN_REMOVE_OWN_CLIENT,
                Capability::CAN_REMOVE_SELF,
                Capability::CAN_SEND_MESSAGE,
            ],
            vec![
                SingleSourceRoleChangeTargets {
                    from_role_index: 0,
                    target_role_indexes: vec![ROLE_MEMBER],
                },
                SingleSourceRoleChangeTargets {
                    from_role_index: ROLE_MEMBER,
                    target_role_indexes: vec![0],
                },
            ],
        ),
    ]);
    RoleData { roles }.tls_serialize_detached().unwrap()
}

/// The room's GroupContext components, ascending: an open room, not
/// discoverable.
fn components(hub_key: &[u8; 32]) -> Vec<(u16, Vec<u8>)> {
    access_components(hub_key, true, false)
}

/// [`components`] with open join (`canOpenJoin` on role 0) and
/// `base_room_policy.discoverable` as given (room-policy-04 §5, §8.1.1).
fn access_components(hub_key: &[u8; 32], open: bool, discoverable: bool) -> Vec<(u16, Vec<u8>)> {
    let policy = BaseRoomPolicy {
        discoverable: discoverable.into(),
        ..base_policy()
    };
    let mut components = vec![
        (APP_COMPONENTS, ROOM_APP_COMPONENTS.to_vec()),
        (SAFE_AAD, FRANK_AAD_ONLY.to_vec()),
        (FRANKING_AGENT, franking_agent(hub_key, HUB_IDENTITY)),
        (PARTICIPANT_LIST, participants(&[ALICE])),
        (ROLES_LIST, roles_list(open)),
        (BASE_ROOM_POLICY, policy.tls_serialize_detached().unwrap()),
    ];
    components.sort_by_key(|(component_id, _)| *component_id);
    components
}

type Applied = Result<Option<Vec<u8>>, ErrorSource>;

/// An `apply` function whose participant list update gives `users`.
fn list_becomes(
    users: &'static [&'static [u8]],
) -> impl FnMut(u16, Option<&[u8]>, ComponentOp<'_>) -> Applied {
    move |component_id, _current, op| match (component_id, op) {
        (PARTICIPANT_LIST, ComponentOp::Update(_)) => Ok(Some(participants(users))),
        _ => Err("unexpected AppDataUpdate".into()),
    }
}

fn list_update(removed_indices: Vec<u32>, added: &[&[u8]]) -> AppDataUpdate {
    AppDataUpdate::Update {
        component_id: PARTICIPANT_LIST,
        update: ParticipantListUpdate {
            changed_role_participants: vec![],
            removed_indices,
            added_participants: added
                .iter()
                .map(|user| UserRolePair {
                    user: user.to_vec(),
                    role_index: ROLE_MEMBER,
                })
                .collect(),
        }
        .tls_serialize_detached()
        .unwrap(),
    }
}

/// `identity` encrypts `data` with a `frank_aad` item over it
/// (protocol-07 §5.4.1.1).
fn franked(identity: &Identity, member: &mut Member, data: &[u8]) -> Vec<u8> {
    let salt = mimi_mls::label::random_array::<16>().unwrap();
    let tag = franking_tag(&salt, data);
    member
        .send(identity, data, &[(FRANK_AAD, tag.to_vec())])
        .unwrap()
}

/// One account at one provider, and what it has read so far.
struct Client {
    /// The provider's base URL.
    base: String,
    token: String,
    /// The user, for the log.
    user: String,
    /// The Message state read up to; `None` before the first read.
    state: Option<String>,
    /// FanoutMessages read but not yet taken.
    queue: VecDeque<FanoutMessage>,
    /// The provider's announcement of each event it stores, which is
    /// what [`Client::next`] waits on. The provider's handle, not its
    /// follower's sender: the follower is replaced by the restart of
    /// step 4b, and a reader holding the old sender would wait on a
    /// channel nothing sends to (bead mimid-kb9a).
    appended: providers::Appended,
}

impl Client {
    /// A new account for `user` at `provider`, with a bearer token.
    async fn open(provider: &Provider, user: &[u8]) -> Self {
        let store = &provider.stack().store;
        let account = store
            .create_account(&provider.domain, text(user), now_ms())
            .await
            .unwrap();
        let token = store.issue_token(&account, now_ms()).await.unwrap();
        Self {
            base: provider.base.to_string().trim_end_matches('/').to_owned(),
            token: token.expose_secret().to_owned(),
            user: text(user).to_owned(),
            state: None,
            queue: VecDeque::new(),
            appended: provider.appended(),
        }
    }

    /// A connection of this account. Each request opens its own, so a
    /// provider's restart between two requests costs nothing.
    async fn live(&self) -> Live {
        Live::open(&self.base, &self.token).await
    }

    /// One request; its answer or its `Error`.
    #[allow(clippy::result_large_err, reason = "a test reads each Error at once")]
    async fn call(&self, op: Op) -> Result<AckResult, ErrorMessage> {
        self.live().await.call(op).await
    }

    /// A request that must succeed.
    async fn ok(&self, op: Op) -> AckResult {
        self.live().await.ok(op).await
    }

    /// A request that must fail; its `Error`.
    async fn refused(&self, op: Op) -> ErrorMessage {
        self.live().await.refused(op).await
    }

    async fn publish(&self, identity: &Identity) -> Vec<u8> {
        let key_package = identity.key_package(KeyPackageKind::OneTime).unwrap();
        let answer = self
            .ok(Op::PublishKeyPackage {
                key_package: key_package.clone(),
                last_resort: None,
            })
            .await;
        assert!(
            matches!(answer, AckResult::PublishKeyPackage { .. }),
            "{answer:?}"
        );
        key_package
    }

    /// `Update` of `request`; the hub must accept it.
    async fn update(&self, room_id: &str, request: &[u8]) {
        let answer = self
            .ok(Op::Update {
                room: room_id.to_owned(),
                request: request.to_vec(),
            })
            .await;
        assert!(matches!(answer, AckResult::Update { .. }), "{answer:?}");
    }

    /// `Send` of `message`; the hub must accept it.
    async fn send(&self, room_id: &str, message: &[u8], silent: Option<bool>) {
        let answer = self
            .ok(Op::Send {
                room: room_id.to_owned(),
                message: message.to_vec(),
                silent,
            })
            .await;
        assert!(matches!(answer, AckResult::Send { .. }), "{answer:?}");
    }

    /// `FetchGroupInfo` of `request`; the status and the response.
    async fn group_info(&self, room_id: &str, request: Vec<u8>) -> (String, Vec<u8>) {
        match self
            .ok(Op::FetchGroupInfo {
                room: room_id.to_owned(),
                request,
            })
            .await
        {
            AckResult::FetchGroupInfo { status, response } => (status, response),
            other => panic!("{other:?}"),
        }
    }

    /// Reads the Messages stored since the last read, oldest first: a
    /// `Subscribe` from the state read up to, whose `Deliver`s come
    /// before its `Ack`.
    async fn read(&mut self) {
        let (delivered, state) = self.live().await.subscribe(self.state.as_deref()).await;
        self.state = Some(state);
        for (_, body) in delivered {
            self.queue
                .extend(FanoutMessage::decode_all(&body).expect("a FanoutMessage body"));
        }
    }

    /// The next FanoutMessage stored for this account, waiting for
    /// fanout to bring one.
    ///
    /// Woken by the provider's follower, which announces each event it
    /// stores. The receiver is taken before the read, and from the
    /// provider rather than from one of its followers, so neither an
    /// event stored while the read is in flight nor a restart between
    /// two reads can silence the wait. No deadline: a message that
    /// never arrives hangs the test, where a guessed one could not tell
    /// that from a loaded machine.
    async fn next(&mut self) -> FanoutMessage {
        loop {
            if let Some(message) = self.queue.pop_front() {
                return message;
            }
            let mut appended = self.appended.subscribe();
            self.read().await;
            if !self.queue.is_empty() {
                continue;
            }
            eprintln!("waiting for fanout to reach {}", self.user);
            let _ = appended.recv().await;
        }
    }

    /// Asserts nothing more is stored for this account now.
    async fn assert_empty(&mut self) {
        self.read().await;
        assert!(self.queue.is_empty(), "unexpected: {:?}", self.queue);
    }
}

fn mls_bytes(message: &FanoutMessage) -> &[u8] {
    match &message.event {
        FanoutEvent::Commit { message, .. }
        | FanoutEvent::Proposal { message, .. }
        | FanoutEvent::Application { message, .. } => message.as_bytes(),
        FanoutEvent::Welcome { .. } => panic!("a Welcome is not processed"),
    }
}

fn commit_bytes(message: &FanoutMessage) -> &[u8] {
    match &message.event {
        FanoutEvent::Commit { message, .. } => message.as_bytes(),
        other => panic!("not a Commit: {other:?}"),
    }
}

/// A Member processes a Commit and returns its summary.
fn commit(
    identity: &Identity,
    member: &mut Member,
    message: &FanoutMessage,
    apply: impl FnMut(u16, Option<&[u8]>, ComponentOp<'_>) -> Applied,
) -> mimi_mls::member::CommitSummary {
    match member
        .process(identity, commit_bytes(message), apply)
        .unwrap()
    {
        Incoming::Commit(summary) => summary,
        other => panic!("not a Commit: {other:?}"),
    }
}

/// A Member decrypts an application message: `data` from `sender`.
fn assert_decrypts(
    identity: &Identity,
    member: &mut Member,
    message: &FanoutMessage,
    sender: &[u8],
    data: &[u8],
) {
    match member
        .process(identity, mls_bytes(message), no_components)
        .unwrap()
    {
        Incoming::Application {
            sender_identity,
            data: got,
            ..
        } => {
            assert_eq!(sender_identity, sender);
            assert_eq!(got, data);
        }
        other => panic!("not an application message: {other:?}"),
    }
}

/// Asserts MLS agreement for `epoch` among a's hub and the Members.
async fn assert_agreement(hub: &Hub, room_id: &str, epoch: u64, members: &[(&Identity, &Member)]) {
    let state = hub.public_state(room_id).await.unwrap();
    assert_eq!(state.epoch, epoch);
    let (first_identity, first) = members[0];
    let exported = first
        .export_secret(first_identity, EXPORTER_LABEL, b"", 32)
        .unwrap();
    for (identity, member) in members {
        let name = String::from_utf8_lossy(identity.identity());
        assert_eq!(member.epoch(), epoch, "{name} epoch");
        assert_eq!(
            member.ratchet_tree().unwrap(),
            state.ratchet_tree,
            "{name} tree"
        );
        assert_eq!(
            member.epoch_authenticator(),
            first.epoch_authenticator(),
            "{name} epoch_authenticator"
        );
        assert_eq!(
            member
                .export_secret(identity, EXPORTER_LABEL, b"", 32)
                .unwrap(),
            exported,
            "{name} exporter"
        );
    }
}

fn peers(other: &Provider) -> BTreeMap<Domain, BaseUrl> {
    BTreeMap::from([(other.domain.clone(), other.base.clone())])
}

#[tokio::test]
async fn two_providers_over_the_stream_only() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = Provider::bind("a.example", dir.path()).await;
    let mut b = Provider::bind("b.example", dir.path()).await;
    let (a_peers, b_peers) = (peers(&b), peers(&a));
    a.boot(&a_peers).await;
    b.boot(&b_peers).await;
    let hub = std::sync::Arc::clone(&a.stack().hub);

    // 1. Accounts, KeyPackages, and bob's consent for alice (sent to a).
    let mut alice_client = Client::open(&a, ALICE).await;
    let mut bob_client = Client::open(&b, BOB).await;
    let alice = Identity::generate(ALICE, memory()).unwrap();
    let bob = Identity::generate(BOB, memory()).unwrap();
    alice_client.publish(&alice).await;
    let bob_key_package = bob_client.publish(&bob).await;
    let consent = bob_client
        .ok(Op::CreateConsent {
            requester_uri: text(ALICE).to_owned(),
            target_uri: text(BOB).to_owned(),
            room: None,
            requested: None,
            decision: Some("grant".to_owned()),
        })
        .await;
    assert!(
        matches!(consent, AckResult::CreateConsent { .. }),
        "{consent:?}"
    );

    // 2. Epoch 1: alice builds the group alone and has a host it.
    let room_id = format!(
        "mimi://a.example/r/{}",
        base32(&mimi_mls::label::random_array::<16>().unwrap())
    );
    let hub_key = *hub.signature_public_key();
    let senders = [ExternalSender {
        signature_key: hub_key.to_vec(),
        identity: HUB_IDENTITY.to_vec(),
    }];
    let group_id = mimi_mls::label::random_array::<16>().unwrap();
    let mut alice_group =
        Member::create(&alice, &group_id, &senders, &components(&hub_key)).unwrap();
    let bundle = alice_group
        .commit(&alice, &[], &[], &[], no_components)
        .unwrap();
    alice_group.merge_pending_commit(&alice).unwrap();
    let created = alice_client
        .ok(Op::CreateRoom {
            room: room_id.clone(),
            group_info: bundle.group_info.clone(),
            ratchet_tree: alice_group.ratchet_tree().unwrap(),
        })
        .await;
    assert!(
        matches!(&created, AckResult::CreateRoom { chat_id } if !chat_id.is_empty()),
        "{created:?}"
    );
    assert_agreement(&hub, &room_id, 1, &[(&alice, &alice_group)]).await;
    alice_client.assert_empty().await;

    // 3. Epoch 2: FetchKeyMaterial at a, which asks b; then the Add.
    // binary-live-stream.md §7 (bead mimid-1wgh.177.1.40.4): the
    // KeyPackage b hands out to a's request reaches bob's subscribed
    // connection as a Changed naming KeyPackage, and the Chat his Welcome
    // makes as one naming Chat. Each has a watcher subscribed before it
    // and after the step before.
    let mut bob_watch = bob_client.live().await;
    bob_watch.subscribe(None).await;
    let request = key_packages::request(&Ask {
        requesting_user: text(ALICE),
        credential_identity: text(ALICE),
        target_user: text(BOB),
        room_id: &room_id,
        required_capabilities: NO_REQUIREMENTS,
    });
    let material = match alice_client
        .ok(Op::FetchKeyMaterial {
            room: room_id.clone(),
            request,
        })
        .await
    {
        AckResult::FetchKeyMaterial { response } => {
            KeyMaterialResponse::tls_deserialize_exact(response.as_slice()).unwrap()
        }
        other => panic!("{other:?}"),
    };
    assert_eq!(material.user_status, KeyMaterialUserCode::Success);
    assert_eq!(material.user_uri.as_str(), text(BOB));
    assert_eq!(material.clients.len(), 1, "{material:?}");
    let ClientKeyMaterial::Success { key_package, .. } = &material.clients[0] else {
        panic!("not a success: {material:?}");
    };
    let key_package = key_package.tls_serialize_detached().unwrap();
    assert_eq!(key_package, bob_key_package, "served verbatim, a -> b");
    bob_watch.changed("KeyPackage").await;
    let mut bob_watch = bob_client.live().await;
    bob_watch.subscribe(None).await;
    let bundle = alice_group
        .commit(
            &alice,
            &[&key_package],
            &[],
            &[list_update(vec![], &[BOB])],
            list_becomes(&[ALICE, BOB]),
        )
        .unwrap();
    alice_group.merge_pending_commit(&alice).unwrap();
    alice_client
        .update(
            &room_id,
            &update::commit_request(
                &bundle.commit,
                bundle.welcome.as_deref(),
                &bundle.group_info,
                &alice_group.ratchet_tree().unwrap(),
            ),
        )
        .await;
    assert_eq!(
        commit_bytes(&alice_client.next().await),
        bundle.commit,
        "alice's own Commit is stored for her account"
    );
    let message = bob_client.next().await;
    let FanoutEvent::Welcome {
        message: welcome,
        ratchet_tree_option,
    } = &message.event
    else {
        panic!("bob's first Message is not his Welcome: {message:?}");
    };
    bob_watch.changed("Chat").await;
    let mut bob_group = Member::join_welcome(
        &bob,
        welcome.as_bytes(),
        Some(ratchet_tree_option.ratchet_tree().unwrap()),
    )
    .unwrap()
    .member;
    assert_agreement(
        &hub,
        &room_id,
        2,
        &[(&alice, &alice_group), (&bob, &bob_group)],
    )
    .await;

    // 4. Each sends; each reads the other's message from its own provider.
    let hello = b"hello bob, over the stream";
    let sent = franked(&alice, &mut alice_group, hello);
    alice_client.send(&room_id, &sent, None).await;
    assert_eq!(mls_bytes(&alice_client.next().await), sent, "alice's own");
    assert_decrypts(&bob, &mut bob_group, &bob_client.next().await, ALICE, hello);
    let reply = b"hi alice, from b";
    let sent = franked(&bob, &mut bob_group, reply);
    bob_client.send(&room_id, &sent, None).await;
    assert_eq!(mls_bytes(&bob_client.next().await), sent, "bob's own");
    assert_decrypts(
        &alice,
        &mut alice_group,
        &alice_client.next().await,
        BOB,
        reply,
    );

    // 4. A silent message (docs/design/binary-live-stream.md §8.6;
    // bead mimid-e64f.20): accepted and stored like any other, and the
    // recipient reads it as before (mimid has no push to skip; a
    // subscription still delivers it).
    let quiet = b"an edit, say";
    let sent = franked(&alice, &mut alice_group, quiet);
    alice_client.send(&room_id, &sent, Some(true)).await;
    assert_eq!(mls_bytes(&alice_client.next().await), sent, "alice's own");
    assert_decrypts(&bob, &mut bob_group, &bob_client.next().await, ALICE, quiet);

    // 4a. maxMlsObjectSize (bead mimid-e64f.18): a message of exactly
    // that many octets passes a's relay as a SubmitMessageRequest and
    // reaches b's /notify as a FanoutMessage, each within the protocol
    // routes' body cap; bob decrypts it. One octet more is refused by
    // Send itself.
    let limit = mimid_server::stream::MAX_MLS_OBJECT_SIZE;
    // The ciphertext's overhead does not depend on the plaintext's length
    // in this range (no padding; the same length-prefix widths), so a
    // probe, never sent, measures it.
    let probe_len = limit - 4096;
    let overhead = franked(&alice, &mut alice_group, &vec![b'p'; probe_len]).len() - probe_len;
    let big = vec![b'x'; limit - overhead];
    let sent = franked(&alice, &mut alice_group, &big);
    assert_eq!(sent.len(), limit, "the message is exactly maxMlsObjectSize");
    alice_client.send(&room_id, &sent, None).await;
    assert_eq!(mls_bytes(&alice_client.next().await), sent, "alice's own");
    assert_decrypts(&bob, &mut bob_group, &bob_client.next().await, ALICE, &big);
    let refused = alice_client
        .refused(Op::Send {
            room: room_id.clone(),
            message: vec![0; limit + 1],
            silent: None,
        })
        .await;
    assert_eq!(refused.code, code::INVALID_ARGUMENTS, "{refused:?}");
    assert!(
        refused
            .detail
            .as_deref()
            .is_some_and(|d| d.contains("maxMlsObjectSize")),
        "{refused:?}"
    );

    // 4b. Decision mimid-1wgh.83: the operators delete messages by hand,
    // not a prefix: a's while it runs, b's while it is stopped, before it
    // starts again. A subscription from a state from before cannot
    // resume; read from the current state, everything below goes on as
    // before.
    let operator = |path: std::path::PathBuf| async move {
        sqlx::SqlitePool::connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(path)
                .foreign_keys(false),
        )
        .await
        .unwrap()
    };
    let deleting = [
        "DELETE FROM follower_event WHERE seq % 2 = 0 \
         OR seq = (SELECT MAX(seq) FROM follower_event)",
        "DELETE FROM room_event WHERE seq % 2 = 1",
    ];
    let db = operator(a.path.clone()).await;
    for statement in deleting {
        sqlx::query(statement).execute(&db).await.unwrap();
    }
    db.close().await;
    b.stop().await;
    let db = operator(b.path.clone()).await;
    for statement in deleting {
        sqlx::query(statement).execute(&db).await.unwrap();
    }
    db.close().await;
    b.boot(&b_peers).await;
    for client in [&mut alice_client, &mut bob_client] {
        let old = client.state.clone().unwrap();
        let refused = client
            .refused(Op::Subscribe {
                since: Some(old),
                after: None,
                from_now: None,
            })
            .await;
        assert_eq!(refused.code, code::CANNOT_RESUME, "{refused:?}");
        // The current state: what is left was read before.
        let (_, now) = client.live().await.subscribe(None).await;
        client.state = Some(now);
    }

    // 5. Epoch 3: bob's second client joins by external Commit through b.
    // §7: the key the accepted Commit binds reaches bob's subscribed
    // connection as a Changed naming Client.
    let mut bob_watch = bob_client.live().await;
    bob_watch.subscribe(None).await;
    let requester = Requester::new(BOB);
    let (status, response) = bob_client
        .group_info(&room_id, requester.request(None))
        .await;
    assert_eq!(status, "success");
    let served = group_info::open(&hub, &room_id, &requester, &response);
    let bob2 = Identity::generate(BOB, memory()).unwrap();
    let join = Member::join_external(
        &bob2,
        &[&GROUP_INFO_HEADER[..], served.group_info.as_bytes()].concat(),
        served.ratchet_tree_option.ratchet_tree(),
    )
    .unwrap();
    let mut bob2_group = join.member;
    bob_client
        .update(
            &room_id,
            &update::commit_request(
                &join.commit_bundle.commit,
                None,
                &join.commit_bundle.group_info,
                &bob2_group.ratchet_tree().unwrap(),
            ),
        )
        .await;
    commit(
        &alice,
        &mut alice_group,
        &alice_client.next().await,
        no_components,
    );
    // bob's account stores the Commit once, for both his clients; the
    // first processes it, and the second, which sent it, already merged it.
    let stored = bob_client.next().await;
    assert_eq!(commit_bytes(&stored), join.commit_bundle.commit);
    bob_watch.changed("Client").await;
    commit(&bob, &mut bob_group, &stored, no_components);
    assert_agreement(
        &hub,
        &room_id,
        3,
        &[
            (&alice, &alice_group),
            (&bob, &bob_group),
            (&bob2, &bob2_group),
        ],
    )
    .await;

    // 5a. binary-live-stream.md §8.5, §10 (bead mimid-e64f.22): the
    // accepted external Commit bound bob2's key to bob's account at b, so
    // b lists two Clients for bob. A third client's external Commit is past
    // maxClients (2 here): refused with forbidden before it reaches the
    // hub, whose epoch stays 3.
    let mut keys: Vec<Vec<u8>> = match bob_client.ok(Op::ListClients).await {
        AckResult::ListClients { clients, .. } => {
            clients.into_iter().map(|c| c.signature_key).collect()
        }
        other => panic!("{other:?}"),
    };
    keys.sort();
    // The TLS-encoded SignaturePublicKey: a one-octet length, 32.
    let mut expected: Vec<Vec<u8>> = [&bob, &bob2]
        .iter()
        .map(|id| [&[0x20][..], id.signature_public_key()].concat())
        .collect();
    expected.sort();
    assert_eq!(keys, expected);
    let requester = Requester::new(BOB);
    let (_, response) = bob_client
        .group_info(&room_id, requester.request(None))
        .await;
    let served = group_info::open(&hub, &room_id, &requester, &response);
    let bob3 = Identity::generate(BOB, memory()).unwrap();
    let join3 = Member::join_external(
        &bob3,
        &[&GROUP_INFO_HEADER[..], served.group_info.as_bytes()].concat(),
        served.ratchet_tree_option.ratchet_tree(),
    )
    .unwrap();
    let refused = bob_client
        .refused(Op::Update {
            room: room_id.clone(),
            request: update::commit_request(
                &join3.commit_bundle.commit,
                None,
                &join3.commit_bundle.group_info,
                &join3.member.ratchet_tree().unwrap(),
            ),
        })
        .await;
    assert_eq!(refused.code, code::FORBIDDEN, "{refused:?}");
    assert_eq!(hub.public_state(&room_id).await.unwrap().epoch, 3);

    // 6. Epoch 4: alice leaves (protocol-07 §3.5): her Remove and the
    // participant-list update, one bundle; bob commits them through b.
    let remove = alice_group.propose_self_remove(&alice).unwrap();
    let leave = alice_group
        .propose_app_data_update(&alice, &list_update(vec![0], &[]))
        .unwrap();
    alice_client
        .update(&room_id, &update::proposal_request(&remove, &[&leave]))
        .await;
    let own = alice_client.next().await;
    assert!(
        matches!(own.event, FanoutEvent::Proposal { .. }),
        "alice's own proposals: {own:?}"
    );
    let message = bob_client.next().await;
    let FanoutEvent::Proposal {
        message: first,
        more_proposals,
    } = &message.event
    else {
        panic!("not a proposal fanout: {message:?}");
    };
    assert_eq!(first.as_bytes(), remove);
    for (identity, group) in [(&bob, &mut bob_group), (&bob2, &mut bob2_group)] {
        for proposal in std::iter::once(first).chain(more_proposals) {
            let incoming = group.process(identity, proposal.as_bytes(), no_components);
            assert!(
                matches!(incoming, Ok(Incoming::Proposal { .. })),
                "{incoming:?}"
            );
        }
    }
    let bundle = bob_group
        .commit(&bob, &[], &[], &[], list_becomes(&[BOB]))
        .unwrap();
    bob_group.merge_pending_commit(&bob).unwrap();
    bob_client
        .update(
            &room_id,
            &update::commit_request(
                &bundle.commit,
                None,
                &bundle.group_info,
                &bob_group.ratchet_tree().unwrap(),
            ),
        )
        .await;
    let summary = commit(
        &alice,
        &mut alice_group,
        &alice_client.next().await,
        list_becomes(&[BOB]),
    );
    assert!(summary.self_removed, "alice sees her own removal");
    assert!(!alice_group.is_active());
    let stored = bob_client.next().await;
    assert_eq!(commit_bytes(&stored), bundle.commit);
    commit(&bob2, &mut bob2_group, &stored, list_becomes(&[BOB]));
    assert_agreement(
        &hub,
        &room_id,
        4,
        &[(&bob, &bob_group), (&bob2, &bob2_group)],
    )
    .await;
    alice_client.assert_empty().await;
    bob_client.assert_empty().await;

    // 7. alice, removed, unbinds her Chat (binary-live-stream.md §8.1). With no
    // bound Chat her account may send only an external Commit (bead
    // mimid-1wgh.12.46): a proposal is refused before it reaches the hub.
    assert_eq!(
        alice_client
            .ok(Op::Unbind {
                room: room_id.clone()
            })
            .await,
        AckResult::Done
    );
    let refused = |answer: Result<AckResult, ErrorMessage>| match answer {
        Err(error) => assert_eq!(error.code, code::INVALID_ARGUMENTS, "{error:?}"),
        Ok(result) => panic!("{result:?}"),
    };
    refused(
        alice_client
            .call(Op::Update {
                room: room_id.clone(),
                request: update::proposal_request(&remove, &[]),
            })
            .await,
    );

    // 8. An external Commit must join as the account's own user: bob's
    // account cannot join a client whose credential names alice.
    let bob_requester = Requester::new(BOB);
    let (_, response) = bob_client
        .group_info(&room_id, bob_requester.request(None))
        .await;
    let served = group_info::open(&hub, &room_id, &bob_requester, &response);
    let impostor = Identity::generate(ALICE, memory()).unwrap();
    let forged = Member::join_external(
        &impostor,
        &[&GROUP_INFO_HEADER[..], served.group_info.as_bytes()].concat(),
        served.ratchet_tree_option.ratchet_tree(),
    )
    .unwrap();
    refused(
        bob_client
            .call(Op::Update {
                room: room_id.clone(),
                request: update::commit_request(
                    &forged.commit_bundle.commit,
                    None,
                    &forged.commit_bundle.group_info,
                    &forged.member.ratchet_tree().unwrap(),
                ),
            })
            .await,
    );

    // 9. Epoch 5: alice rejoins the open room with a new client, with no
    // bound Chat (bead mimid-1wgh.12.46): FetchGroupInfo for a room her
    // account is not in (the hub allows it: role 0 holds canOpenJoin),
    // then an external Commit that also adds her to the participant list
    // (Member::join_external_with, bead mimid-1wgh.4.80), at a. The hub's
    // acceptance binds her Chat again.
    let requester = Requester::new(ALICE);
    let (status, response) = alice_client
        .group_info(&room_id, requester.request(None))
        .await;
    assert_eq!(status, "success");
    let served = group_info::open(&hub, &room_id, &requester, &response);
    let alice2 = Identity::generate(ALICE, memory()).unwrap();
    let join = Member::join_external_with(
        &alice2,
        &[&GROUP_INFO_HEADER[..], served.group_info.as_bytes()].concat(),
        served.ratchet_tree_option.ratchet_tree(),
        &[list_update(vec![], &[ALICE])],
        list_becomes(&[BOB, ALICE]),
    )
    .unwrap();
    let mut alice2_group = join.member;
    alice_client
        .update(
            &room_id,
            &update::commit_request(
                &join.commit_bundle.commit,
                None,
                &join.commit_bundle.group_info,
                &alice2_group.ratchet_tree().unwrap(),
            ),
        )
        .await;
    // The Chat is bound to the room again (findings log F4).
    let chats = match alice_client.ok(Op::ListChats).await {
        AckResult::ListChats { chats, .. } => chats,
        other => panic!("{other:?}"),
    };
    assert!(
        chats.iter().any(|chat| chat.room == room_id && chat.bound),
        "alice's Chat is bound again: {chats:?}"
    );
    assert_eq!(
        commit_bytes(&alice_client.next().await),
        join.commit_bundle.commit,
        "alice's own external Commit"
    );
    let stored = bob_client.next().await;
    assert_eq!(commit_bytes(&stored), join.commit_bundle.commit);
    commit(&bob, &mut bob_group, &stored, list_becomes(&[BOB, ALICE]));
    commit(&bob2, &mut bob2_group, &stored, list_becomes(&[BOB, ALICE]));
    assert_agreement(
        &hub,
        &room_id,
        5,
        &[
            (&alice2, &alice2_group),
            (&bob, &bob_group),
            (&bob2, &bob2_group),
        ],
    )
    .await;

    // bob's next message reaches alice's new client.
    let back = b"welcome back, alice";
    let sent = franked(&bob, &mut bob_group, back);
    bob_client.send(&room_id, &sent, None).await;
    assert_eq!(mls_bytes(&bob_client.next().await), sent, "bob's own");
    assert_decrypts(
        &alice2,
        &mut alice2_group,
        &alice_client.next().await,
        BOB,
        back,
    );
    alice_client.assert_empty().await;
    bob_client.assert_empty().await;
}

/// Bead mimid-kb9a: a reader's announcement handle outlives the restart
/// of step 4b, so the restarted provider's follower still wakes it.
///
/// [`Client::next`] reads, and waits on the handle when the read finds
/// nothing. A handle that went deaf at the restart leaves that wait
/// registered on a channel nothing sends to, with everything else idle:
/// the test then hangs for as long as it is given, and whether it hangs
/// at all depends on whether the read happened to overtake the fanout.
///
/// The ordering here is explicit rather than raced. The receiver is
/// taken first, and the delivery has stored and announced the event by
/// the time it returns, so the announcement is already in the receiver:
/// `try_recv` needs no clock and cannot be early.
#[tokio::test]
async fn an_announcement_handle_outlives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let a = Provider::bind("a.example", dir.path()).await;
    let mut b = Provider::bind("b.example", dir.path()).await;
    b.boot(&peers(&a)).await;
    // Taken before the restart, as a reader of the running provider
    // takes it.
    let appended = b.appended();
    b.stop().await;
    b.boot(&peers(&a)).await;

    let mut announced = appended.subscribe();
    let (_, body) = fanout::notify_body(ROOM_ID, 1, &fanout::commit_message());
    b.follower()
        .accept_fanout(ROOM_ID, &a.domain, &body)
        .await
        .unwrap();
    let (room_id, _seq) = announced
        .try_recv()
        .expect("the restarted provider announced the event it stored");
    assert_eq!(room_id, ROOM_ID);
}

/// Bead mimid-1wgh.177.1.28: consent is asked before the target is added,
/// so it cannot wait for the target's KeyPackages. alice@a asks bob@b,
/// who has an account at b but has published nothing; b knows him
/// (protocol-07 §5.7: 404 only when the targetUri is unknown) and takes
/// the request, which bob then sees. A user b has no account or client
/// for is still unknown.
#[tokio::test]
async fn consent_reaches_a_remote_user_with_no_key_packages() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = Provider::bind("a.example", dir.path()).await;
    let mut b = Provider::bind("b.example", dir.path()).await;
    let (a_peers, b_peers) = (peers(&b), peers(&a));
    a.boot(&a_peers).await;
    b.boot(&b_peers).await;
    let alice_client = Client::open(&a, ALICE).await;
    let bob_client = Client::open(&b, BOB).await;
    let request = |target: &str| Op::CreateConsent {
        requester_uri: text(ALICE).to_owned(),
        target_uri: target.to_owned(),
        room: None,
        requested: None,
        decision: None,
    };

    let answer = alice_client
        .call(request(text(BOB)))
        .await
        .expect("b knows bob before he publishes a KeyPackage");
    let AckResult::CreateConsent { record } = answer else {
        panic!("{answer:?}");
    };
    assert!(record.requested, "{record:?}");
    let AckResult::ListConsent { records, .. } = bob_client.ok(Op::ListConsent).await else {
        panic!("ListConsent");
    };
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0].requester_uri, text(ALICE));
    assert_eq!(records[0].target_uri, text(BOB));
    assert!(records[0].requested);
    assert_eq!(records[0].decision, None);

    let refused = alice_client
        .refused(request("mimi://b.example/u/nobody"))
        .await;
    assert_eq!(refused.code, "invalidProperties", "{refused:?}");
    let properties: Vec<&str> = refused
        .properties
        .iter()
        .flatten()
        .map(String::as_str)
        .collect();
    assert_eq!(properties, ["targetUri"]);
}

/// carol, at b.example, in none of alice's rooms and never invited.
const CAROL: &[u8] = b"mimi://b.example/u/carol";

/// alice hosts a new room at a, alone in it, with open join and
/// `discoverable` as given; its ID and her group.
async fn host_room(
    alice_client: &Client,
    alice: &Identity,
    hub: &Hub,
    open: bool,
    discoverable: bool,
) -> (String, Member) {
    let room_id = format!(
        "mimi://a.example/r/{}",
        base32(&mimi_mls::label::random_array::<16>().unwrap())
    );
    let hub_key = *hub.signature_public_key();
    let senders = [ExternalSender {
        signature_key: hub_key.to_vec(),
        identity: HUB_IDENTITY.to_vec(),
    }];
    let group_id = mimi_mls::label::random_array::<16>().unwrap();
    let mut group = Member::create(
        alice,
        &group_id,
        &senders,
        &access_components(&hub_key, open, discoverable),
    )
    .unwrap();
    let bundle = group.commit(alice, &[], &[], &[], no_components).unwrap();
    group.merge_pending_commit(alice).unwrap();
    let created = alice_client
        .ok(Op::CreateRoom {
            room: room_id.clone(),
            group_info: bundle.group_info.clone(),
            ratchet_tree: group.ratchet_tree().unwrap(),
        })
        .await;
    assert!(
        matches!(created, AckResult::CreateRoom { .. }),
        "{created:?}"
    );
    (room_id, group)
}

/// Room catalogue plan step 1, the gate (bead mimid-7n7n.41.1;
/// docs/design/room-catalogue.md §11 item 1): carol@b, a stranger to
/// a room alice hosts at a, joins it through her own provider alone.
///
/// 1. alice hosts three rooms at a: open and discoverable, open and not
///    discoverable, and discoverable but not open (role 0 has no entry,
///    so no `canOpenJoin`; room-policy-04 §8.1.1).
/// 2. carol asks b for each room's GroupInfo (FetchGroupInfo, which b
///    relays to a's hub; protocol-07 §5.6 case (c), "joining an open
///    room"). Both open rooms are served, and each GroupInfo carries the
///    `base_room_policy` alice set: `discoverable` changes nothing about
///    whether or what the hub serves. The closed room is `notAuthorized`,
///    exactly.
/// 3. carol joins the open, discoverable room by external Commit that
///    also adds her to the participant list as a member, the target of
///    role 0's entry (Member::join_external_with; bead mimid-1wgh.4.80),
///    sent as an Update at b with no Chat bound for the room.
/// 4. b binds a Chat for carol's account on the hub's acceptance, and
///    lists it; the Commit reaches alice at a and carol at b, and the
///    two agree on the epoch, the tree and the participant list; each
///    then reads the other's message.
#[tokio::test]
async fn a_stranger_joins_an_open_room_through_her_own_provider() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = Provider::bind("a.example", dir.path()).await;
    let mut b = Provider::bind("b.example", dir.path()).await;
    let (a_peers, b_peers) = (peers(&b), peers(&a));
    a.boot(&a_peers).await;
    b.boot(&b_peers).await;
    let hub = std::sync::Arc::clone(&a.stack().hub);
    let mut alice_client = Client::open(&a, ALICE).await;
    let mut carol_client = Client::open(&b, CAROL).await;
    let alice = Identity::generate(ALICE, memory()).unwrap();
    // Binds alice's key to her account, as CreateRoom requires.
    alice_client.publish(&alice).await;

    // 1. Three rooms at a.
    let (open_room, mut alice_group) = host_room(&alice_client, &alice, &hub, true, true).await;
    let (private_room, _) = host_room(&alice_client, &alice, &hub, true, false).await;
    let (closed_room, _) = host_room(&alice_client, &alice, &hub, false, true).await;
    alice_client.assert_empty().await;
    match carol_client.ok(Op::ListChats).await {
        AckResult::ListChats { chats, .. } => assert!(chats.is_empty(), "{chats:?}"),
        other => panic!("{other:?}"),
    }

    // 2. GroupInfo through b. Each open room's GroupInfo carries the
    // base_room_policy alice made it with.
    let mut served_open = None;
    for (room_id, discoverable) in [(&open_room, true), (&private_room, false)] {
        let requester = Requester::new(CAROL);
        let (status, response) = carol_client
            .group_info(room_id, requester.request(None))
            .await;
        assert_eq!(status, "success", "{room_id}");
        let served = group_info::open(&hub, room_id, &requester, &response);
        // Joined only to read the GroupContext; nothing is sent.
        let probe = Member::join_external(
            &Identity::generate(CAROL, memory()).unwrap(),
            &[&GROUP_INFO_HEADER[..], served.group_info.as_bytes()].concat(),
            served.ratchet_tree_option.ratchet_tree(),
        )
        .unwrap();
        let policy = BaseRoomPolicy::tls_deserialize_exact(
            probe.member.component(BASE_ROOM_POLICY).unwrap(),
        )
        .unwrap();
        assert_eq!(bool::from(policy.discoverable), discoverable, "{room_id}");
        assert_eq!(
            probe.member.component(PARTICIPANT_LIST).unwrap(),
            participants(&[ALICE]),
            "{room_id}"
        );
        if discoverable {
            served_open = Some(served);
        }
    }
    let requester = Requester::new(CAROL);
    let (status, response) = carol_client
        .group_info(&closed_room, requester.request(None))
        .await;
    assert_eq!(status, "notAuthorized");
    group_info::assert_not_authorized(&closed_room, &response);

    // 3. The external Commit that adds carol, sent at b.
    let served = served_open.unwrap();
    let carol = Identity::generate(CAROL, memory()).unwrap();
    let join = Member::join_external_with(
        &carol,
        &[&GROUP_INFO_HEADER[..], served.group_info.as_bytes()].concat(),
        served.ratchet_tree_option.ratchet_tree(),
        &[list_update(vec![], &[CAROL])],
        list_becomes(&[ALICE, CAROL]),
    )
    .unwrap();
    let mut carol_group = join.member;
    carol_client
        .update(
            &open_room,
            &update::commit_request(
                &join.commit_bundle.commit,
                None,
                &join.commit_bundle.group_info,
                &carol_group.ratchet_tree().unwrap(),
            ),
        )
        .await;

    // 4. b bound carol's Chat for the room, and only for that one.
    let chats = match carol_client.ok(Op::ListChats).await {
        AckResult::ListChats { chats, .. } => chats,
        other => panic!("{other:?}"),
    };
    assert_eq!(chats.len(), 1, "{chats:?}");
    assert!(
        chats[0].room == open_room && chats[0].bound,
        "carol's Chat is bound: {chats:?}"
    );
    assert_eq!(
        commit_bytes(&carol_client.next().await),
        join.commit_bundle.commit,
        "carol's own external Commit, stored at b"
    );
    commit(
        &alice,
        &mut alice_group,
        &alice_client.next().await,
        list_becomes(&[ALICE, CAROL]),
    );
    assert_agreement(
        &hub,
        &open_room,
        2,
        &[(&alice, &alice_group), (&carol, &carol_group)],
    )
    .await;
    for group in [&alice_group, &carol_group] {
        assert_eq!(
            group.component(PARTICIPANT_LIST).unwrap(),
            participants(&[ALICE, CAROL])
        );
    }

    let hello = b"welcome, carol";
    let sent = franked(&alice, &mut alice_group, hello);
    alice_client.send(&open_room, &sent, None).await;
    assert_eq!(mls_bytes(&alice_client.next().await), sent, "alice's own");
    assert_decrypts(
        &carol,
        &mut carol_group,
        &carol_client.next().await,
        ALICE,
        hello,
    );
    let reply = b"thanks, alice";
    let sent = franked(&carol, &mut carol_group, reply);
    carol_client.send(&open_room, &sent, None).await;
    assert_eq!(mls_bytes(&carol_client.next().await), sent, "carol's own");
    assert_decrypts(
        &alice,
        &mut alice_group,
        &alice_client.next().await,
        CAROL,
        reply,
    );
    alice_client.assert_empty().await;
    carol_client.assert_empty().await;
}
