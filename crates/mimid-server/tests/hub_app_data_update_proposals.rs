//! The hub refuses a standalone AppDataUpdate proposal that would make the
//! epoch's cached proposals invalid under mls-extensions-11 §4.7 (bead
//! mimid-1wgh.6.73): protocol-07 §3.5 forces cached proposals into the next
//! Commit, and a committer refuses to commit while holding an invalid one
//! (decision mimid-1wgh.4.65), so such a proposal would block the epoch.
//!
//! It refuses, for the same reason, the other standalone proposals that no
//! Commit could include together with the epoch's pending ones (bead
//! mimid-hehk.46): an Add of a client of an unlisted user without its
//! proposer's list addition, a second participant-list change of one user,
//! an AppDataUpdate over a field limit, a `safe_aad` change that drops
//! frank_aad in a franked room, and any proposal past the per-epoch cap.
//! Each of those tests also shows the room's next Commit accepted.
//!
//! The proposer is a plain OpenMLS client, independent of mimid's Member
//! code, which applies no §4.7 checks of its own: mimid's Member refuses to
//! build a remove of absent data. The committer that proves a valid update
//! can be committed is a mimi-mls Member.

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/refusal.rs"]
mod refusal;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/update.rs"]
mod update;

use std::path::Path;

use common::*;
use mimi_mls::member::{AppDataUpdate, ComponentOp, ExternalSender, Member};
use mimi_mls::tls_codec::{Deserialize, Serialize};
use mimi_mls::{ErrorSource, Identity};
use mimi_protocol::component_id::{FRANKING_AGENT, PARTICIPANT_LIST, ROOM_METADATA};
use mimi_protocol::{ParticipantListUpdate, UpdateResult, UserRolePair};
use mimi_room_policy::component_id::{BASE_ROOM_POLICY, ROLES_LIST};
use mimid_server::hub::{Hub, PENDING_PROPOSAL_SLACK};
use mimid_server::store::Store;
use openmls::extensions::{AppDataDictionary, AppDataDictionaryExtension};
use openmls::messages::proposals::AppDataUpdateProposal;
use openmls::prelude::{
    BasicCredential, Capabilities, Ciphersuite, CredentialType, CredentialWithKey,
    Extension as OpenMlsExtension, ExtensionType as OpenMlsExtensionType,
    Extensions as OpenMlsExtensions, KeyPackage, MlsGroup, MlsGroupJoinConfig, MlsMessageBodyIn,
    MlsMessageIn, PURE_PLAINTEXT_WIRE_FORMAT_POLICY, ProposalType as OpenMlsProposalType,
    RatchetTreeIn, StagedWelcome,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use update::*;

const NOW: u64 = 1_700_000_000_000;

/// dave: a listed user of the hub's own provider, so `From: a.example`.
const DAVE: &[u8] = b"mimi://a.example/u/dave";

/// A private-use component (mls-extensions-11 §7.5) no hub logic knows.
const UNKNOWN_COMPONENT: u16 = 0x8001;

/// mls-extensions-11 §5.1: `content_media_types`, a component mimi-mls
/// applies and the hub knows, which these rooms do not have.
const CONTENT_MEDIA_TYPES: u16 = 0x0003;

fn a() -> mimid_server::config::Domain {
    mimid_server::config::Domain::try_from("a.example".to_owned()).unwrap()
}

/// `success` at `accepted_timestamp`: [`NOW`] for a room's first event
/// under the fixed clock, then one millisecond more for each event after
/// it (decision mimid-1wgh.244: a room's stamps are unique).
fn success(accepted_timestamp: u64) -> UpdateResult {
    UpdateResult::Success { accepted_timestamp }
}

/// A plain OpenMLS member.
struct Dave {
    group: MlsGroup,
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
}

impl Dave {
    /// Sends `proposal` on its own, as a PublicMessage, and returns the
    /// TLS-encoded MLSMessage. OpenMLS frames authenticated_data as a
    /// SafeAAD itself, since the room has a safe_aad component
    /// (mls-extensions-11 §4.9).
    fn propose(&mut self, proposal: &AppDataUpdateProposal) -> Vec<u8> {
        let (message, _) = self
            .group
            .propose_app_data_update(
                &self.provider,
                &self.signer,
                proposal.component_id(),
                proposal.operation().clone(),
            )
            .unwrap();
        message.tls_serialize_detached().unwrap()
    }

    /// Sends an Add of `key_package`'s client on its own, as
    /// [`Dave::propose`] does.
    fn propose_add(&mut self, key_package: &KeyPackage) -> Vec<u8> {
        let (message, _) = self
            .group
            .propose_add_member(&self.provider, &self.signer, key_package)
            .unwrap();
        message.tls_serialize_detached().unwrap()
    }
}

struct Room {
    alice: Identity,
    alice_group: Member,
    dave: Dave,
    /// The KeyPackage dave's client joined with, whose keys its leaf holds.
    dave_key_package: KeyPackage,
}

/// mls-extensions-11 §5 `ComponentsList` with an empty `component_ids<V>`:
/// the `safe_aad` of an unfranked room, which requires no Safe AAD
/// component, so a member may remove it.
const NO_SAFE_AAD_COMPONENTS: [u8; 1] = [0x00];

/// A plain OpenMLS client's KeyPackage for `user`, whose leaf lists
/// frank_aad in its safe_aad list (bead mimid-1wgh.6.74) and the room's
/// components in its app_components list (decision mimid-krmn.12), as a
/// hosted room requires, with the client's provider and signer.
fn openmls_key_package(user: &[u8]) -> (KeyPackage, OpenMlsRustCrypto, SignatureKeyPair) {
    let provider = OpenMlsRustCrypto::default();
    let suite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
    let signer = SignatureKeyPair::new(suite.signature_algorithm()).unwrap();
    let credential_with_key = CredentialWithKey {
        credential: BasicCredential::new(user.to_vec()).into(),
        signature_key: signer.to_public_vec().into(),
    };
    let capabilities = Capabilities::builder()
        .ciphersuites(vec![suite])
        .credentials(vec![CredentialType::Basic])
        .extensions(vec![OpenMlsExtensionType::AppDataDictionary])
        .proposals(vec![OpenMlsProposalType::AppDataUpdate])
        .build();
    let mut dictionary = AppDataDictionary::new();
    dictionary.insert(APP_COMPONENTS, ROOM_APP_COMPONENTS.to_vec());
    dictionary.insert(SAFE_AAD, FRANK_AAD_ONLY.to_vec());
    let leaf_extensions = OpenMlsExtensions::single(OpenMlsExtension::AppDataDictionary(
        AppDataDictionaryExtension::new(dictionary),
    ))
    .unwrap();
    let key_package = KeyPackage::builder()
        .leaf_node_capabilities(capabilities)
        .leaf_node_extensions(leaf_extensions)
        .build(suite, &provider, &signer, credential_with_key)
        .unwrap()
        .key_package()
        .clone();
    (key_package, provider, signer)
}

/// alice (a mimi-mls Member) creates a franked room listing alice and
/// dave, with `room_metadata` present when `with_metadata`, adds dave
/// (plain OpenMLS), and hosts it on `hub` as [`ROOM_ID`] in epoch 1.
async fn room(hub: &Hub, group_id: &[u8], with_metadata: bool) -> Room {
    room_with(hub, group_id, with_metadata, &FRANK_AAD_ONLY).await
}

/// [`room`], with `safe_aad` as the room's `safe_aad` component.
async fn room_with(hub: &Hub, group_id: &[u8], with_metadata: bool, safe_aad: &[u8]) -> Room {
    room_of(
        hub,
        group_id,
        with_metadata,
        safe_aad,
        roles_list(),
        base_room_policy(),
        &[ALICE, DAVE],
    )
    .await
}

/// [`room_with`], with `roles` as the room's `roles_list`, `base` as
/// its `base_room_policy` and `listed` (which must start with alice and
/// dave) as its `participant_list`.
async fn room_of(
    hub: &Hub,
    group_id: &[u8],
    with_metadata: bool,
    safe_aad: &[u8],
    roles: Vec<u8>,
    base: Vec<u8>,
    listed: &[&[u8]],
) -> Room {
    let key = *hub.signature_public_key();
    let alice = Identity::generate(ALICE, mimi_mls::Store::open_in_memory().unwrap()).unwrap();
    let senders = [ExternalSender {
        signature_key: key.to_vec(),
        identity: HUB_IDENTITY.to_vec(),
    }];
    let mut components = vec![
        (APP_COMPONENTS, ROOM_APP_COMPONENTS.to_vec()),
        (SAFE_AAD, safe_aad.to_vec()),
        (FRANKING_AGENT, franking_agent(&key, HUB_IDENTITY)),
        (
            PARTICIPANT_LIST,
            members_list(listed).tls_serialize_detached().unwrap(),
        ),
        (ROLES_LIST, roles),
        (BASE_ROOM_POLICY, base),
    ];
    if with_metadata {
        components.push((ROOM_METADATA, ROOM_ID_METADATA.to_vec()));
    }
    let mut alice_group = Member::create(&alice, group_id, &senders, &components).unwrap();

    let (dave_key_package, provider, signer) = openmls_key_package(DAVE);
    let key_package = dave_key_package.tls_serialize_detached().unwrap();
    let bundle = alice_group
        .commit(&alice, &[&key_package], &[], &[], no_components)
        .unwrap();
    alice_group.merge_pending_commit(&alice).unwrap();
    let tree = alice_group.ratchet_tree().unwrap();

    let welcome = MlsMessageIn::tls_deserialize_exact(bundle.welcome.as_deref().unwrap()).unwrap();
    let MlsMessageBodyIn::Welcome(welcome) = welcome.extract() else {
        panic!("not a Welcome");
    };
    let config = MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build();
    let group = StagedWelcome::build_from_welcome(&provider, &config, welcome)
        .unwrap()
        .with_ratchet_tree(RatchetTreeIn::tls_deserialize_exact(&tree).unwrap())
        .build()
        .unwrap()
        .into_group(&provider)
        .unwrap();

    hub.create_room(ROOM_ID, ALICE, &bundle.group_info, &tree)
        .await
        .unwrap();
    Room {
        alice,
        alice_group,
        dave_key_package,
        dave: Dave {
            group,
            provider,
            signer,
        },
    }
}

fn remove(component_id: u16) -> AppDataUpdateProposal {
    AppDataUpdateProposal::remove(component_id)
}

fn update(component_id: u16, data: &[u8]) -> AppDataUpdateProposal {
    AppDataUpdateProposal::update(component_id, data.to_vec())
}

/// Sends `request` from a.example; asserts it is refused with `reason`,
/// that the refusal names `code` to a #190 peer (decision
/// mimid-1wgh.354), and that nothing was written.
async fn assert_refused(
    hub: &Hub,
    store: &Store,
    path: &Path,
    request: &[u8],
    (reason, code): (&str, &str),
) {
    let logs = capture_logs();
    let db = connect(path).await;
    let before = counts(&db).await;
    let refused = hub.update(ROOM_ID, &a(), request).await.unwrap();
    assert_not_allowed(logs, &refused, reason);
    refusal::assert_reason(store, ROOM_ID, &a(), request, code).await;
    assert_eq!(counts(&db).await, before, "nothing stored");
    db.close().await;
}

async fn assert_accepted(hub: &Hub, request: &[u8], accepted_timestamp: u64) {
    let accepted = hub.update(ROOM_ID, &a(), request).await.unwrap();
    assert_eq!(response(&accepted).0, success(accepted_timestamp));
}

/// Each refusal's errorDescription and its reason (decision
/// mimid-1wgh.354).
const UNKNOWN: (&str, &str) = (
    "an AppDataUpdate names a component the hub does not know",
    "app-data-update-unknown-component",
);
const ABSENT: (&str, &str) = (
    "an AppDataUpdate removes data the room does not have",
    "app-data-update-remove-absent",
);
const CONFLICT: (&str, &str) = (
    "an AppDataUpdate conflicts with a pending proposal",
    "app-data-update-conflict",
);

#[tokio::test]
async fn update_of_an_unknown_component_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = open_hub(&path).await;
    let mut room = room(&hub, b"group-unknown", false).await;
    let proposal = room.dave.propose(&update(UNKNOWN_COMPONENT, b"x"));
    assert_refused(
        &hub,
        &store,
        &path,
        &proposal_request(&proposal, &[]),
        UNKNOWN,
    )
    .await;
    close_hub(store, hub).await;
}

#[tokio::test]
async fn remove_of_absent_data_is_refused() {
    // content_media_types is a component the hub knows (mls-extensions-11
    // §5.1), and room policy lets any member remove it; this room has
    // none.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = open_hub(&path).await;
    let mut room = room(&hub, b"group-absent", false).await;
    let proposal = room.dave.propose(&remove(CONTENT_MEDIA_TYPES));
    assert_refused(
        &hub,
        &store,
        &path,
        &proposal_request(&proposal, &[]),
        ABSENT,
    )
    .await;
    close_hub(store, hub).await;
}

/// Decision mimid-1wgh.351: a remove of room_metadata leaves no room_uri,
/// so room policy refuses it, present or absent, before the §4.7 checks.
/// The tests below that need a component a member may remove use
/// `safe_aad` in an unfranked room ([`NO_SAFE_AAD_COMPONENTS`]), which room
/// policy leaves alone: in a franked room the hub refuses its remove for
/// dropping frank_aad (bead mimid-hehk.46).
#[tokio::test]
async fn remove_of_room_metadata_is_refused_by_room_policy() {
    for with_metadata in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mimid.sqlite");
        let (store, hub) = open_hub(&path).await;
        let mut room = room(&hub, b"group-remove-metadata", with_metadata).await;
        let proposal = room.dave.propose(&remove(ROOM_METADATA));
        let request = proposal_request(&proposal, &[]);
        let logs = capture_logs();
        let db = connect(&path).await;
        let before = counts(&db).await;
        let refused = hub.update(ROOM_ID, &a(), &request).await.unwrap();
        assert_not_allowed(logs, &refused, "a proposal is refused by room policy");
        refusal::assert_reason(&store, ROOM_ID, &a(), &request, "room-uri-not-room-id").await;
        let (_, description) = response(&refused);
        assert!(
            description.contains("room_uri is not the room's ID"),
            "{description:?}"
        );
        assert_eq!(counts(&db).await, before, "nothing stored");
        db.close().await;
        close_hub(store, hub).await;
    }
}

#[tokio::test]
async fn update_after_a_cached_remove_of_the_same_component_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = open_hub(&path).await;
    let mut room = room_with(&hub, b"group-remove-update", true, &NO_SAFE_AAD_COMPONENTS).await;
    let first = room.dave.propose(&remove(SAFE_AAD));
    assert_accepted(&hub, &proposal_request(&first, &[]), NOW).await;
    let second = room.dave.propose(&update(SAFE_AAD, &FRANK_AAD_ONLY));
    assert_refused(
        &hub,
        &store,
        &path,
        &proposal_request(&second, &[]),
        CONFLICT,
    )
    .await;
    close_hub(store, hub).await;
}

#[tokio::test]
async fn second_remove_of_the_same_component_is_refused() {
    // dave's second remove in the epoch would be byte-identical to his first
    // (Ed25519 signs the same content), and the hub answers a repeated
    // request as a retry (decision mimid-1wgh.6.50). The second remove comes
    // from alice instead: a Member builds it, since the data is present.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = open_hub(&path).await;
    let mut room = room_with(&hub, b"group-remove-remove", true, &NO_SAFE_AAD_COMPONENTS).await;
    let first = room.dave.propose(&remove(SAFE_AAD));
    assert_accepted(&hub, &proposal_request(&first, &[]), NOW).await;
    let second = room
        .alice_group
        .propose_app_data_update(
            &room.alice,
            &AppDataUpdate::Remove {
                component_id: SAFE_AAD,
            },
        )
        .unwrap();
    assert_refused(
        &hub,
        &store,
        &path,
        &proposal_request(&second, &[]),
        CONFLICT,
    )
    .await;
    close_hub(store, hub).await;
}

#[tokio::test]
async fn remove_and_update_in_one_batch_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = open_hub(&path).await;
    let mut room = room_with(&hub, b"group-batch", true, &NO_SAFE_AAD_COMPONENTS).await;
    let first = room.dave.propose(&update(SAFE_AAD, &FRANK_AAD_ONLY));
    let second = room.dave.propose(&remove(SAFE_AAD));
    assert_refused(
        &hub,
        &store,
        &path,
        &proposal_request(&first, &[&second]),
        CONFLICT,
    )
    .await;
    close_hub(store, hub).await;
}

#[tokio::test]
async fn second_room_metadata_update_in_an_epoch_is_refused() {
    // protocol-07 §7.6: "Only a single Room metadata update is valid per
    // commit", and every cached proposal goes into the next Commit
    // (decision mimid-1wgh.64 item 5). The second update comes from alice:
    // dave's would be byte-identical to his first, a retry (decision
    // mimid-1wgh.6.50).
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = open_hub(&path).await;
    let mut room = room(&hub, b"group-update-update", true).await;
    let first = room.dave.propose(&update(ROOM_METADATA, &ROOM_ID_METADATA));
    assert_accepted(&hub, &proposal_request(&first, &[]), NOW).await;
    let second = room
        .alice_group
        .propose_app_data_update(
            &room.alice,
            &AppDataUpdate::Update {
                component_id: ROOM_METADATA,
                update: ROOM_ID_METADATA.to_vec(),
            },
        )
        .unwrap();
    assert_refused(
        &hub,
        &store,
        &path,
        &proposal_request(&second, &[]),
        CONFLICT,
    )
    .await;
    close_hub(store, hub).await;
}

/// `apply` for alice's Commit: the room_metadata update replaces the data.
fn metadata_apply(
    component_id: u16,
    _current: Option<&[u8]>,
    op: ComponentOp<'_>,
) -> Result<Option<Vec<u8>>, ErrorSource> {
    match (component_id, op) {
        (ROOM_METADATA, ComponentOp::Update(updates)) => {
            Ok(updates.last().map(|update| update.to_vec()))
        }
        _ => Err("unexpected AppDataUpdate".into()),
    }
}

#[tokio::test]
async fn valid_update_is_accepted_and_committable() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = open_hub(&path).await;
    let mut room = room(&hub, b"group-valid", false).await;
    let proposal = room.dave.propose(&update(ROOM_METADATA, &ROOM_ID_METADATA));
    assert_accepted(&hub, &proposal_request(&proposal, &[]), NOW).await;

    room.alice_group
        .process(&room.alice, &proposal, metadata_apply)
        .unwrap();
    let bundle = room
        .alice_group
        .commit(&room.alice, &[], &[], &[], metadata_apply)
        .unwrap();
    room.alice_group.merge_pending_commit(&room.alice).unwrap();
    let tree = room.alice_group.ratchet_tree().unwrap();
    let request = commit_request(&bundle.commit, None, &bundle.group_info, &tree);
    assert_accepted(&hub, &request, NOW + 1).await;
    assert_eq!(hub.public_state(ROOM_ID).await.unwrap().epoch, 2);
    close_hub(store, hub).await;
}

#[tokio::test]
async fn cached_remove_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = open_hub(&path).await;
    let mut room = room_with(&hub, b"group-restart", true, &NO_SAFE_AAD_COMPONENTS).await;
    let first = room.dave.propose(&remove(SAFE_AAD));
    assert_accepted(&hub, &proposal_request(&first, &[]), NOW).await;
    close_hub(store, hub).await;

    let (store, hub) = open_hub(&path).await;
    let second = room.dave.propose(&update(SAFE_AAD, &FRANK_AAD_ONLY));
    assert_refused(
        &hub,
        &store,
        &path,
        &proposal_request(&second, &[]),
        CONFLICT,
    )
    .await;
    close_hub(store, hub).await;
}

// --- Bead mimid-hehk.46: proposals no Commit could include -------------------

/// carol: a user of another provider, not listed in these rooms.
const CAROL: &[u8] = b"mimi://c.example/u/carol";
/// erin: another unlisted user.
const ERIN: &[u8] = b"mimi://c.example/u/erin";

const CLIENT_NOT_AUTHORIZED: (&str, &str) = (
    "a proposal is refused by room policy",
    "client-not-authorized",
);
const USER_CHANGED_TWICE: (&str, &str) = (
    "a proposal is refused by room policy",
    "component-update-invalid",
);
const FIELD_TOO_LONG: (&str, &str) = ("a field is over this hub's size limit", "field-too-long");
const FRANK_AAD_DROPPED: (&str, &str) =
    ("a proposal stops requiring frank_aad", "frank-aad-dropped");
const TOO_MANY_PENDING: (&str, &str) = (
    "too many proposals are pending in this epoch",
    "too-many-pending-proposals",
);

/// A participant_list update (protocol-07 §7.5) adding `users` with
/// [`ROLE_MEMBER`], which the member role may grant.
fn add_users(users: &[&[u8]]) -> AppDataUpdateProposal {
    let update = ParticipantListUpdate {
        changed_role_participants: vec![],
        removed_indices: vec![],
        added_participants: users
            .iter()
            .map(|user| UserRolePair {
                user: user.to_vec(),
                role_index: ROLE_MEMBER,
            })
            .collect(),
    };
    AppDataUpdateProposal::update(PARTICIPANT_LIST, update.tls_serialize_detached().unwrap())
}

/// What an `apply` function returns: the component's new data.
type Applied = Result<Option<Vec<u8>>, ErrorSource>;

/// An `apply` for alice's Commits that change only the participant list:
/// the list after them is alice, dave and `added`, written out here, not
/// computed by the code under test.
fn list_apply(
    added: &[&[u8]],
) -> impl FnMut(u16, Option<&[u8]>, ComponentOp<'_>) -> Applied + use<> {
    let users: Vec<&[u8]> = [ALICE, DAVE]
        .into_iter()
        .chain(added.iter().copied())
        .collect();
    let list = members_list(&users).tls_serialize_detached().unwrap();
    move |component_id, _current, op| match (component_id, op) {
        (PARTICIPANT_LIST, ComponentOp::Update(_)) => Ok(Some(list.clone())),
        _ => Err("unexpected AppDataUpdate".into()),
    }
}

/// alice processes `proposals` (as the hub fanned them out), commits
/// every proposal she holds with `apply`, and sends the Commit, which must
/// be accepted at `accepted_timestamp` and lead to epoch 2.
async fn alice_commits<E: Into<ErrorSource>>(
    hub: &Hub,
    room: &mut Room,
    proposals: &[&[u8]],
    mut apply: impl FnMut(u16, Option<&[u8]>, ComponentOp<'_>) -> Result<Option<Vec<u8>>, E>,
    accepted_timestamp: u64,
) {
    for proposal in proposals {
        room.alice_group
            .process(&room.alice, proposal, &mut apply)
            .unwrap();
    }
    let bundle = room
        .alice_group
        .commit(&room.alice, &[], &[], &[], &mut apply)
        .unwrap();
    room.alice_group.merge_pending_commit(&room.alice).unwrap();
    let tree = room.alice_group.ratchet_tree().unwrap();
    let request = commit_request(
        &bundle.commit,
        bundle.welcome.as_deref(),
        &bundle.group_info,
        &tree,
    );
    assert_accepted(hub, &request, accepted_timestamp).await;
    assert_eq!(hub.public_state(ROOM_ID).await.unwrap().epoch, 2);
}

/// Way 1 of bead mimid-hehk.46: dave proposes an Add of a client of carol,
/// who is not listed, with no list addition of carol of his own. At
/// commit, room policy requires carol's list addition to come from the
/// Add's own proposer (room-policy-04 §8.1.1; decisions mimid-1wgh.6.21,
/// mimid-1wgh.6.45), and every Commit must include every pending proposal
/// (decision mimid-1wgh.6.5), so once accepted no Commit could ever be
/// again. The hub refuses it on arrival; alice's next Commit is accepted.
#[tokio::test]
async fn add_of_an_unlisted_users_client_without_its_list_addition_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = open_hub(&path).await;
    let mut room = room(&hub, b"group-add-unlisted", false).await;
    let (carol, _, _) = openmls_key_package(CAROL);
    let add = room.dave.propose_add(&carol);
    assert_refused(
        &hub,
        &store,
        &path,
        &proposal_request(&add, &[]),
        CLIENT_NOT_AUTHORIZED,
    )
    .await;
    alice_commits(&hub, &mut room, &[], no_components, NOW).await;
    close_hub(store, hub).await;
}

/// The control for way 1 of bead mimid-hehk.46: dave's Add of carol's
/// client is accepted when his own list addition of carol comes in the
/// same request, here after it, and alice's Commit including both by
/// reference is accepted.
#[tokio::test]
async fn add_with_its_proposers_list_addition_is_accepted_and_committable() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = open_hub(&path).await;
    let mut room = room(&hub, b"group-add-listed", false).await;
    let (carol, _, _) = openmls_key_package(CAROL);
    let add = room.dave.propose_add(&carol);
    let listing = room.dave.propose(&add_users(&[CAROL]));
    assert_accepted(&hub, &proposal_request(&add, &[&listing]), NOW).await;
    alice_commits(
        &hub,
        &mut room,
        &[&add, &listing],
        list_apply(&[CAROL]),
        NOW + 1,
    )
    .await;
    close_hub(store, hub).await;
}

/// Way 3 of bead mimid-hehk.46: two pending participant_list updates that
/// both change carol make every Commit invalid ("the commit operates on a
/// participant list user more than once", protocol-07 §7.5), so the hub
/// refuses the second on arrival, and again after a restart, which
/// rebuilds the epoch's pending changes from the stored proposals. alice's
/// Commit of the first is accepted.
#[tokio::test]
async fn second_participant_list_change_of_one_user_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = open_hub(&path).await;
    let mut room = room(&hub, b"group-list-twice", false).await;
    let first = room.dave.propose(&add_users(&[CAROL]));
    assert_accepted(&hub, &proposal_request(&first, &[]), NOW).await;
    // Valid alone, and different bytes from the first.
    let second = room.dave.propose(&add_users(&[ERIN, CAROL]));
    let request = proposal_request(&second, &[]);
    assert_refused(&hub, &store, &path, &request, USER_CHANGED_TWICE).await;
    close_hub(store, hub).await;

    let (store, hub) = open_hub(&path).await;
    assert_refused(&hub, &store, &path, &request, USER_CHANGED_TWICE).await;
    alice_commits(&hub, &mut room, &[&first], list_apply(&[CAROL]), NOW + 1).await;
    close_hub(store, hub).await;
}

/// Way 4 of bead mimid-hehk.46: a room_metadata update whose room_name is
/// over the hub's name limit (bead mimid-1wgh.52.2) would make every Commit
/// that includes it refused, so the hub refuses it on arrival. alice's
/// next Commit is accepted.
#[tokio::test]
async fn app_data_update_over_a_field_limit_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = open_hub(&path).await;
    let mut room = room(&hub, b"group-too-long", true).await;
    // protocol-07 §7.6 RoomMetaData, by hand: ROOM_ID_METADATA's room_uri,
    // then a room_name of 1025 octets, one over the default limit
    // (DEFAULT_MAX_NAME_OCTETS, 1024), its length a two-octet variable-
    // length integer (RFC 9420 §2.1.2: 0x4000 | 1025), then the four other
    // fields empty.
    let mut metadata = ROOM_ID_METADATA[..23].to_vec();
    metadata.extend([0x44, 0x01]);
    metadata.extend([b'n'; 1025]);
    metadata.extend([0x00; 4]);
    let proposal = room.dave.propose(&update(ROOM_METADATA, &metadata));
    assert_refused(
        &hub,
        &store,
        &path,
        &proposal_request(&proposal, &[]),
        FIELD_TOO_LONG,
    )
    .await;
    alice_commits(&hub, &mut room, &[], no_components, NOW).await;
    close_hub(store, hub).await;
}

/// Way 5 of bead mimid-hehk.46: in a franked room, a `safe_aad`
/// AppDataUpdate that leaves frank_aad out of the list, or removes it,
/// would make every Commit refused for dropping frank_aad (decision
/// mimid-1wgh.4.76.2), so the hub refuses it on arrival. alice's next
/// Commit is accepted.
#[tokio::test]
async fn safe_aad_update_dropping_frank_aad_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = open_hub(&path).await;
    let mut room = room(&hub, b"group-drop-frank", false).await;
    for proposal in [update(SAFE_AAD, &NO_SAFE_AAD_COMPONENTS), remove(SAFE_AAD)] {
        let message = room.dave.propose(&proposal);
        assert_refused(
            &hub,
            &store,
            &path,
            &proposal_request(&message, &[]),
            FRANK_AAD_DROPPED,
        )
        .await;
    }
    alice_commits(&hub, &mut room, &[], no_components, NOW).await;
    close_hub(store, hub).await;
}

/// The per-epoch cap of bead mimid-hehk.46 (INVENTED, NOT FROM SPEC),
/// computed from the room (decision mimid-1wgh.376): a room of alice's and
/// dave's leaves listing alice, dave and `others` more users. dave fills
/// the epoch to the cap, leaves + listed + [`PENDING_PROPOSAL_SLACK`], with
/// list additions in one request, which is accepted; one more is refused.
/// alice's Commit of the pending ones is accepted, as every Commit must
/// include them all.
async fn fill_to_the_pending_cap(group_id: &[u8], others: usize) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = open_hub(&path).await;
    let others: Vec<Vec<u8>> = (0..others)
        .map(|n| format!("mimi://c.example/u/listed{n}").into_bytes())
        .collect();
    let listed: Vec<&[u8]> = [ALICE, DAVE]
        .into_iter()
        .chain(others.iter().map(Vec::as_slice))
        .collect();
    let mut room = room_of(
        &hub,
        group_id,
        false,
        &FRANK_AAD_ONLY,
        roles_list(),
        base_room_policy(),
        &listed,
    )
    .await;
    let cap = 2 + listed.len() + PENDING_PROPOSAL_SLACK;
    let users: Vec<Vec<u8>> = (0..=cap)
        .map(|n| format!("mimi://c.example/u/n{n}").into_bytes())
        .collect();
    let mut proposals: Vec<Vec<u8>> = users
        .iter()
        .map(|user| room.dave.propose(&add_users(&[user])))
        .collect();
    let past = proposals.pop().unwrap();
    let more: Vec<&[u8]> = proposals[1..].iter().map(Vec::as_slice).collect();
    assert_accepted(&hub, &proposal_request(&proposals[0], &more), NOW).await;
    assert_refused(
        &hub,
        &store,
        &path,
        &proposal_request(&past, &[]),
        TOO_MANY_PENDING,
    )
    .await;
    let pending: Vec<&[u8]> = proposals.iter().map(Vec::as_slice).collect();
    let added: Vec<&[u8]> = others
        .iter()
        .chain(&users[..cap])
        .map(Vec::as_slice)
        .collect();
    alice_commits(&hub, &mut room, &pending, list_apply(&added), NOW + 1).await;
    close_hub(store, hub).await;
}

/// [`fill_to_the_pending_cap`] in a room listing its two members only: a
/// cap of 2 + 2 + 16.
#[tokio::test]
async fn proposals_past_the_pending_cap_are_refused() {
    fill_to_the_pending_cap(b"group-cap", 0).await;
}

/// [`fill_to_the_pending_cap`] in a room listing 30 users beside its two
/// members: a cap of 2 + 32 + 16, which grows with the list.
#[tokio::test]
async fn the_pending_cap_grows_with_the_participant_list() {
    fill_to_the_pending_cap(b"group-cap-listed", 30).await;
}

// --- Bead mimid-hehk.46, step 2 ---------------------------------------------

const POLICY_WITH_PARTICIPANT_CHANGE: (&str, &str) = (
    "a proposal is refused by room policy",
    "policy-with-participant-change",
);
const NOT_VALID_MLS: (&str, &str) = ("a proposal is not valid MLS", "invalid-mls");

/// [`roles_list`] with the member role also holding
/// `canChangeRoleDefinitions` (room-policy-04 §8.6).
fn roles_changeable() -> Vec<u8> {
    use mimi_room_policy::{Capability, RoleData};
    let mut roles = RoleData::tls_deserialize_exact(roles_list()).unwrap();
    for role in &mut roles.roles {
        if role.role_index == ROLE_MEMBER {
            role.role_capabilities
                .push(Capability::CAN_CHANGE_ROLE_DEFINITIONS);
        }
    }
    roles.tls_serialize_detached().unwrap()
}

/// Way 6 of bead mimid-hehk.46: a `roles_list` update "is not valid in the
/// same commit as any Participant List change" (room-policy-04 §3), so
/// with dave's list addition of carol pending, his roles_list update is
/// refused, as is the pair in one request. alice's Commit of the list
/// addition is accepted.
#[tokio::test]
async fn roles_list_update_with_a_participant_change_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = open_hub(&path).await;
    let mut room = room_of(
        &hub,
        b"group-roles-mixed",
        false,
        &FRANK_AAD_ONLY,
        roles_changeable(),
        base_room_policy(),
        &[ALICE, DAVE],
    )
    .await;
    let roles = room.dave.propose(&update(ROLES_LIST, &roles_changeable()));
    let listing = room.dave.propose(&add_users(&[CAROL]));
    assert_refused(
        &hub,
        &store,
        &path,
        &proposal_request(&roles, &[&listing]),
        POLICY_WITH_PARTICIPANT_CHANGE,
    )
    .await;
    assert_accepted(&hub, &proposal_request(&listing, &[]), NOW).await;
    assert_refused(
        &hub,
        &store,
        &path,
        &proposal_request(&roles, &[]),
        POLICY_WITH_PARTICIPANT_CHANGE,
    )
    .await;
    alice_commits(&hub, &mut room, &[&listing], list_apply(&[CAROL]), NOW + 1).await;
    close_hub(store, hub).await;
}

/// From bead mimid-hehk.89: a proposal whose keys a member's leaf already
/// holds makes every Commit invalid (RFC 9420 §12.2: an Add of "a client
/// already in the group"; OpenMLS's key-uniqueness check, which also
/// covers an Update reusing an encryption key). dave proposes an Add of
/// the KeyPackage his own client joined with; the hub refuses it on
/// arrival, and alice's next Commit is accepted.
#[tokio::test]
async fn add_of_keys_already_in_the_tree_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = open_hub(&path).await;
    let mut room = room(&hub, b"group-key-reuse", false).await;
    let key_package = room.dave_key_package.clone();
    let add = room.dave.propose_add(&key_package);
    assert_refused(
        &hub,
        &store,
        &path,
        &proposal_request(&add, &[]),
        NOT_VALID_MLS,
    )
    .await;
    alice_commits(&hub, &mut room, &[], no_components, NOW).await;
    close_hub(store, hub).await;
}

/// Bead mimid-hehk.46, step 2: with `max_users` 2 and alice and dave
/// listed, dave's list addition of carol would put every Commit over the
/// maximum (room-policy-04 §5, §8.1.1; decision mimid-1wgh.377), so it is
/// refused on arrival; alice's next Commit is accepted.
#[tokio::test]
async fn list_addition_past_max_users_is_refused() {
    use mimi_room_policy::BaseRoomPolicy;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = open_hub(&path).await;
    let base = BaseRoomPolicy {
        max_users: Some(2),
        ..base_policy()
    }
    .tls_serialize_detached()
    .unwrap();
    let mut room = room_of(
        &hub,
        b"group-max-users",
        false,
        &FRANK_AAD_ONLY,
        roles_list(),
        base,
        &[ALICE, DAVE],
    )
    .await;
    let listing = room.dave.propose(&add_users(&[CAROL]));
    assert_refused(
        &hub,
        &store,
        &path,
        &proposal_request(&listing, &[]),
        ("a proposal is refused by room policy", "too-many-users"),
    )
    .await;
    alice_commits(&hub, &mut room, &[], no_components, NOW).await;
    close_hub(store, hub).await;
}
