//! Hub foundation (mimid-1wgh.6.25): room creation rules, restart from the
//! stored snapshot, secret handling and HTTP framing.
//!
//! Oracles: alice's mimi-mls Member (a different code path from the hub's
//! Observer) and mls-rs (an independent MLS implementation, decision
//! mimid-1wgh.4.13) supply the expected ratchet tree and GroupContext bytes.

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;
#[path = "fixtures/suite/generate.rs"]
mod generate;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use common::*;
use mimi_mls::observer::ObserverError;
use mimi_mls::tls_codec::Serialize;
use mimi_protocol::component_id;
use mimi_protocol::components::decode;
use mimi_room_policy::component_id::{BASE_ROOM_POLICY, PREAUTH_LIST, ROLES_LIST};
use mimi_room_policy::{PreAuthData, PreAuthRoleEntry, Role, RoleData};
use mimid_server::config::BaseUrl;
use mimid_server::directory::directory;
use mimid_server::follower::Follower;
use mimid_server::http::{MAX_BODY_LEN, router};
use mimid_server::hub::{Hub, HubError, HubRequirements};
use mimid_server::store::{Store, StoreError, StoredHubSecret};
use mls_rs::client_builder::MlsConfig;
use mls_rs::crypto::SignaturePublicKey;
use mls_rs::extension::ExtensionType;
use mls_rs::extension::built_in::ExternalSendersExt;
use mls_rs::identity::SigningIdentity;
use mls_rs::identity::basic::{BasicCredential, BasicIdentityProvider};
use mls_rs::mls_rs_codec::MlsEncode;
use mls_rs::time::MlsTime;
use mls_rs::{CipherSuite, CipherSuiteProvider, Client, CryptoProvider, Extension, ExtensionList};
use mls_rs_crypto_rustcrypto::RustCryptoProvider;
use tower::ServiceExt;

/// RFC 9420 §17.1: ciphersuite 0x0001.
const SUITE_1: CipherSuite = CipherSuite::CURVE25519_AES128;
/// mls-extensions-11 §4.6: the `app_data_dictionary` extension type.
const APP_DATA_DICTIONARY: ExtensionType = ExtensionType::new(0x0006);
/// 2000-01-01T00:00:00Z. The expired KeyPackage is valid for one day from
/// here.
const EXPIRED_NOT_BEFORE: u64 = 946_684_800;
const ONE_DAY: Duration = Duration::from_secs(24 * 60 * 60);

async fn create_valid_room(hub: &Hub, room_id: &str, group_id: &[u8]) {
    let group = build_group(&GroupSpec::valid_for(hub), group_id);
    hub.create_room(room_id, ALICE, &group.group_info, &group.ratchet_tree)
        .await
        .unwrap();
}

#[tokio::test]
async fn restart_rebuilds_identical_public_state() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = open_hub(&path).await;
    let group = build_group(&GroupSpec::valid_for(&hub), b"group-restart");
    hub.create_room(ROOM_ID, ALICE, &group.group_info, &group.ratchet_tree)
        .await
        .unwrap();
    let before = hub.public_state(ROOM_ID).await.unwrap();
    assert_eq!(before.epoch, 1);
    assert_eq!(before.ratchet_tree, group.ratchet_tree, "Member's tree");
    let key = *hub.signature_public_key();
    close_hub(store, hub).await;

    let (store, hub) = open_hub(&path).await;
    assert_eq!(*hub.signature_public_key(), key, "hub key reloaded");
    let after = hub.public_state(ROOM_ID).await.unwrap();
    assert_eq!(after.group_context, before.group_context);
    assert_eq!(after.ratchet_tree, before.ratchet_tree);
    assert_eq!(after.epoch, before.epoch);

    let rooms = store.rooms().await.unwrap();
    assert_eq!(rooms.len(), 1);
    assert_eq!(rooms[0].room_id, ROOM_ID);
    assert_eq!(rooms[0].group_id, b"group-restart");
    assert_eq!(rooms[0].group_info, group.group_info, "stored as received");
    assert_eq!(
        rooms[0].ratchet_tree, group.ratchet_tree,
        "stored as received"
    );
    assert_eq!(rooms[0].created_at, 1_700_000_000_000, "injected clock");
    close_hub(store, hub).await;
}

/// An mls-rs client on suite 1 for `name` that accepts the
/// `app_data_dictionary` extension, whose KeyPackages last `lifetime`.
fn mls_rs_client(name: &[u8], lifetime: Duration) -> Client<impl MlsConfig + use<>> {
    let crypto = RustCryptoProvider::default();
    let suite = crypto.cipher_suite_provider(SUITE_1).unwrap();
    let (secret, public) = suite.signature_key_generate().unwrap();
    Client::builder()
        .identity_provider(BasicIdentityProvider)
        .crypto_provider(crypto)
        .extension_type(APP_DATA_DICTIONARY)
        .key_package_lifetime(lifetime)
        .signing_identity(
            SigningIdentity::new(
                BasicCredential::new(name.to_vec()).into_credential(),
                public,
            ),
            secret,
            SUITE_1,
        )
        .build()
}

/// mls-rs builds a mimid room whose tree holds a leaf whose lifetime ended
/// on 2000-01-02 (RFC 9420 §7.3). The hub accepts it, and after a restart
/// still agrees with mls-rs byte for byte: rebuilding skips the lifetime
/// check (decisions mimid-1wgh.4.38, mimid-1wgh.6.6).
#[tokio::test]
async fn room_with_expired_leaf_loads_after_restart() {
    const CAROL: &[u8] = b"mimi://b.example/u/carol";
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = open_hub(&path).await;
    let key = *hub.signature_public_key();

    let mut context_extensions = ExtensionList::new();
    context_extensions
        .set_from(ExternalSendersExt::new(vec![SigningIdentity::new(
            BasicCredential::new(HUB_IDENTITY.to_vec()).into_credential(),
            SignaturePublicKey::from(key.to_vec()),
        )]))
        .unwrap();
    context_extensions.set(Extension::new(
        APP_DATA_DICTIONARY,
        app_data_dictionary(&[
            (APP_COMPONENTS, &ROOM_APP_COMPONENTS),
            // The hub requires frank_aad as a Safe AAD component (bead
            // mimid-1wgh.6.74).
            (SAFE_AAD, &FRANK_AAD_ONLY),
            (
                component_id::FRANKING_AGENT,
                &franking_agent(&key, HUB_IDENTITY),
            ),
            (
                component_id::PARTICIPANT_LIST,
                &participant_list(&[ALICE, CAROL]),
            ),
            (BASE_ROOM_POLICY, &base_room_policy()),
        ]),
    ));
    // Each leaf lists the room's components in its app_components list
    // (decision mimid-krmn.12) and frank_aad in its safe_aad list, as the
    // group requires.
    let mut leaf = ExtensionList::new();
    leaf.set(Extension::new(
        APP_DATA_DICTIONARY,
        app_data_dictionary(&[
            (APP_COMPONENTS, &ROOM_APP_COMPONENTS),
            (SAFE_AAD, &FRANK_AAD_ONLY),
        ]),
    ));
    let mut alice = mls_rs_client(ALICE, 84 * ONE_DAY)
        .create_group(context_extensions, leaf.clone(), None)
        .unwrap();
    let carol_key_package = mls_rs_client(CAROL, ONE_DAY)
        .generate_key_package_message(
            Default::default(),
            leaf,
            Some(MlsTime::from(EXPIRED_NOT_BEFORE)),
        )
        .unwrap();
    let not_after = carol_key_package
        .as_key_package()
        .unwrap()
        .expiration()
        .unwrap()
        .seconds_since_epoch();
    assert_eq!(
        not_after,
        EXPIRED_NOT_BEFORE + ONE_DAY.as_secs(),
        "expired leaf"
    );
    alice
        .commit_builder()
        .commit_time(MlsTime::from(EXPIRED_NOT_BEFORE + 60))
        .add_member(carol_key_package)
        .unwrap()
        .build()
        .unwrap();
    alice.apply_pending_commit().unwrap();
    let group_info = alice.group_info_message(false).unwrap().to_bytes().unwrap();
    let tree = alice.export_tree().to_bytes().unwrap();
    let expected_context = alice.context().mls_encode_to_vec().unwrap();

    hub.create_room(ROOM_ID, ALICE, &group_info, &tree)
        .await
        .unwrap();
    let before = hub.public_state(ROOM_ID).await.unwrap();
    assert_eq!(before.group_context, expected_context);
    assert_eq!(before.ratchet_tree, tree);
    close_hub(store, hub).await;

    let (store, hub) = open_hub(&path).await;
    let after = hub.public_state(ROOM_ID).await.unwrap();
    assert_eq!(after.epoch, alice.current_epoch());
    assert_eq!(after.group_context, expected_context);
    assert_eq!(after.ratchet_tree, tree);
    close_hub(store, hub).await;
}

/// mls-extensions-11 §5 ComponentsList naming the room's components except
/// base_room_policy (0x0027), hand-encoded: `component_ids<V>` of 16 bytes.
const ROOM_APP_COMPONENTS_WITHOUT_0027: [u8; 17] = [
    0x10, // component_ids<V>: 16 bytes
    0x00, 0x21, 0x00, 0x22, 0x00, 0x23, 0x00, 0x24, 0x00, 0x25, 0x00, 0x26, // 0x0021..0x0026
    0x00, 0x28, 0x00, 0x29, // 0x0028, 0x0029
];

/// mls-extensions-11 §5: a GroupContext whose
/// app_data_dictionary holds state for a component its app_components list
/// does not name is invalid (decision mimid-krmn.6). mls-rs, which does not
/// enforce the rule, builds a room holding base_room_policy state; the hub
/// refuses it and stores nothing unless app_components lists 0x0027.
#[tokio::test]
async fn create_room_refuses_state_for_an_unlisted_component() {
    for (app_components, refused) in [
        (&ROOM_APP_COMPONENTS_WITHOUT_0027[..], true),
        (&ROOM_APP_COMPONENTS[..], false),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
        let key = *hub.signature_public_key();
        let mut context_extensions = ExtensionList::new();
        context_extensions
            .set_from(ExternalSendersExt::new(vec![SigningIdentity::new(
                BasicCredential::new(HUB_IDENTITY.to_vec()).into_credential(),
                SignaturePublicKey::from(key.to_vec()),
            )]))
            .unwrap();
        context_extensions.set(Extension::new(
            APP_DATA_DICTIONARY,
            app_data_dictionary(&[
                (APP_COMPONENTS, app_components),
                (SAFE_AAD, &FRANK_AAD_ONLY),
                (
                    component_id::FRANKING_AGENT,
                    &franking_agent(&key, HUB_IDENTITY),
                ),
                (component_id::PARTICIPANT_LIST, &participant_list(&[ALICE])),
                (BASE_ROOM_POLICY, &base_room_policy()),
            ]),
        ));
        let mut leaf = ExtensionList::new();
        leaf.set(Extension::new(
            APP_DATA_DICTIONARY,
            app_data_dictionary(&[
                (APP_COMPONENTS, &ROOM_APP_COMPONENTS),
                (SAFE_AAD, &FRANK_AAD_ONLY),
            ]),
        ));
        let alice = mls_rs_client(ALICE, 84 * ONE_DAY)
            .create_group(context_extensions, leaf, None)
            .unwrap();
        let group_info = alice.group_info_message(false).unwrap().to_bytes().unwrap();
        let tree = alice.export_tree().to_bytes().unwrap();

        let result = hub.create_room(ROOM_ID, ALICE, &group_info, &tree).await;
        if refused {
            assert!(
                matches!(
                    result,
                    Err(HubError::InvalidGroupInfo(
                        ObserverError::ComponentNotListed(0x0027)
                    ))
                ),
                "{result:?}"
            );
            assert!(store.rooms().await.unwrap().is_empty(), "nothing stored");
        } else {
            result.expect("app_components lists 0x0027");
        }
        close_hub(store, hub).await;
    }
}

/// Builds a group per `spec`, offers it to a fresh hub with `creator`, and
/// returns the error. Checks that nothing was stored.
async fn rejected(spec: impl FnOnce(&Hub) -> GroupSpec, creator: &[u8]) -> HubError {
    rejected_requiring(HubRequirements::default(), spec, creator).await
}

/// As [`rejected`], for a hub with `requirements` (decision
/// mimid-1wgh.52).
async fn rejected_requiring(
    requirements: HubRequirements,
    spec: impl FnOnce(&Hub) -> GroupSpec,
    creator: &[u8],
) -> HubError {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    let hub = hub.with_requirements(requirements);
    let group = build_group(&spec(&hub), b"group-rejected");
    let err = hub
        .create_room(ROOM_ID, creator, &group.group_info, &group.ratchet_tree)
        .await
        .unwrap_err();
    assert!(store.rooms().await.unwrap().is_empty(), "nothing stored");
    assert!(matches!(
        hub.public_state(ROOM_ID).await,
        Err(HubError::NoSuchRoom)
    ));
    close_hub(store, hub).await;
    err
}

#[tokio::test]
async fn create_room_rejects_wrong_external_senders() {
    let other = [0x42; 32];
    for senders in [vec![], vec![other], vec![[0; 32]]] {
        let err = rejected(
            |hub| GroupSpec {
                external_senders: senders.clone(),
                ..GroupSpec::valid_for(hub)
            },
            ALICE,
        )
        .await;
        assert!(matches!(err, HubError::WrongExternalSenders), "{err:?}");
    }
    // The hub's key under another credential (decision mimid-1wgh.6.35).
    for identity in [&b"mimi://b.example"[..], b"a.example", b"hub.example"] {
        let err = rejected(
            |hub| GroupSpec {
                sender_identity: identity.to_vec(),
                ..GroupSpec::valid_for(hub)
            },
            ALICE,
        )
        .await;
        assert!(matches!(err, HubError::WrongExternalSenders), "{err:?}");
    }
    // The hub's key plus a follower's (protocol-07 §7.4 MAY; decision
    // mimid-1wgh.4.21 allows only the hub in v1).
    let err = rejected(
        |hub| GroupSpec {
            external_senders: vec![*hub.signature_public_key(), other],
            ..GroupSpec::valid_for(hub)
        },
        ALICE,
    )
    .await;
    assert!(matches!(err, HubError::WrongExternalSenders), "{err:?}");
}

#[tokio::test]
async fn create_room_rejects_missing_or_wrong_franking_agent() {
    let err = rejected(
        |hub| GroupSpec {
            franking_agent: None,
            ..GroupSpec::valid_for(hub)
        },
        ALICE,
    )
    .await;
    assert!(matches!(err, HubError::MissingFrankingAgent), "{err:?}");

    let err = rejected(
        |hub| GroupSpec {
            franking_agent: Some(franking_agent(&[0x42; 32], HUB_IDENTITY)),
            ..GroupSpec::valid_for(hub)
        },
        ALICE,
    )
    .await;
    assert!(matches!(err, HubError::WrongFrankingAgent), "{err:?}");

    // The hub's key under another credential (decision mimid-1wgh.6.35).
    for identity in [&b"mimi://b.example"[..], b"a.example", b"mimi://a.example/"] {
        let err = rejected(
            |hub| GroupSpec {
                franking_agent: Some(franking_agent(hub.signature_public_key(), identity)),
                ..GroupSpec::valid_for(hub)
            },
            ALICE,
        )
        .await;
        assert!(matches!(err, HubError::WrongFrankingAgent), "{err:?}");
    }

    let err = rejected(
        |hub| GroupSpec {
            franking_agent: Some(vec![0x20, 0x01]),
            ..GroupSpec::valid_for(hub)
        },
        ALICE,
    )
    .await;
    assert!(matches!(err, HubError::WrongFrankingAgent), "{err:?}");
}

#[tokio::test]
async fn create_room_requires_frank_aad_only_where_the_deployment_does() {
    // Franking is a SHOULD (decision mimid-1wgh.52): by default a room that
    // does not require frank_aad (0x0020) as a Safe AAD component is
    // hosted; a deployment with require_franking refuses it, the rule of
    // bead mimid-1wgh.6.74 (rohanmahy on mimi-protocol#166; protocol-07
    // §5.4.1).
    for (case, safe_aad) in [
        ("no safe_aad component", None),
        // ComponentsList with an empty component_ids<V>.
        ("empty list", Some(vec![0x00])),
    ] {
        let spec = |hub: &Hub| GroupSpec {
            safe_aad: safe_aad.clone(),
            ..GroupSpec::valid_for(hub)
        };
        hosted(spec).await;
        let err = rejected_requiring(HubRequirements::new(true, false), spec, ALICE).await;
        assert!(
            matches!(err, HubError::FrankAadNotRequired),
            "{case}: {err:?}"
        );
    }
}

/// Builds a group per `spec` and checks that a fresh hub with the default
/// requirements hosts it.
async fn hosted(spec: impl FnOnce(&Hub) -> GroupSpec) {
    hosted_requiring(HubRequirements::default(), spec).await;
}

/// As [`hosted`], on a hub with `requirements`.
async fn hosted_requiring(requirements: HubRequirements, spec: impl FnOnce(&Hub) -> GroupSpec) {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    let hub = hub.with_requirements(requirements);
    let group = build_group(&spec(&hub), b"group-hosted");
    hub.create_room(ROOM_ID, ALICE, &group.group_info, &group.ratchet_tree)
        .await
        .expect("hosted");
    hub.public_state(ROOM_ID)
        .await
        .expect("the hub hosts the room");
    close_hub(store, hub).await;
}

#[tokio::test]
async fn create_room_rejects_creator_not_in_participant_list() {
    let err = rejected(GroupSpec::valid_for, b"mimi://a.example/u/dave").await;
    assert!(matches!(err, HubError::CreatorNotListed), "{err:?}");
}

#[tokio::test]
async fn create_room_rejects_member_not_in_participant_list() {
    let err = rejected(
        |hub| GroupSpec {
            participant_list: Some(participant_list(&[ALICE])),
            ..GroupSpec::valid_for(hub)
        },
        ALICE,
    )
    .await;
    assert!(
        matches!(err, HubError::MemberNotListed { leaf_index: 1 }),
        "{err:?}"
    );
}

#[tokio::test]
async fn create_room_rejects_missing_or_malformed_participant_list() {
    let err = rejected(
        |hub| GroupSpec {
            participant_list: None,
            ..GroupSpec::valid_for(hub)
        },
        ALICE,
    )
    .await;
    assert!(matches!(err, HubError::MissingParticipantList), "{err:?}");

    let mut trailing = participant_list(&[ALICE, BOB]);
    trailing.push(0x00);
    let err = rejected(
        |hub| GroupSpec {
            participant_list: Some(trailing),
            ..GroupSpec::valid_for(hub)
        },
        ALICE,
    )
    .await;
    assert!(
        matches!(err, HubError::InvalidParticipantList(_)),
        "{err:?}"
    );
}

/// A `Role` with index 2 and the given name and description.
fn policy_role(name: &str, description: &str) -> Role {
    Role {
        role_index: 2,
        role_name: name.to_owned(),
        role_description: description.to_owned(),
        role_capabilities: vec![],
        minimum_participants_constraint: 0,
        maximum_participants_constraint: None,
        minimum_active_participants_constraint: 0,
        maximum_active_participants_constraint: None,
        authorized_role_changes: vec![],
    }
}

fn roles_list(role: Role) -> Vec<u8> {
    RoleData { roles: vec![role] }
        .tls_serialize_detached()
        .unwrap()
}

fn preauth_list(target_role: Role) -> Vec<u8> {
    PreAuthData {
        preauthorized_entries: vec![PreAuthRoleEntry {
            claimset: vec![],
            target_role,
        }],
    }
    .tls_serialize_detached()
    .unwrap()
}

/// Bead mimid-hehk.51: create_room must hold `roles_list` and
/// `preauth_list` to the decoder `state::room_state` uses for every later
/// request, so that a room which would refuse every request is never
/// hosted. The create error is that decoder's error, unchanged.
#[tokio::test]
async fn create_room_rejects_malformed_roles_and_preauth_lists() {
    let role = policy_role("member", "a member");
    for (component_id, valid) in [
        (ROLES_LIST, roles_list(role.clone())),
        (PREAUTH_LIST, preauth_list(role.clone())),
    ] {
        // An encoded empty list is 0x00, so these are malformed: no
        // length octet, trailing bytes after the list, and a list that
        // says it holds one entry but does not.
        let mut trailing = valid.clone();
        trailing.push(0x00);
        for malformed in [vec![], trailing, vec![0x01]] {
            let expected = match component_id {
                ROLES_LIST => decode::<RoleData>(ROLES_LIST, &malformed).unwrap_err(),
                PREAUTH_LIST => decode::<PreAuthData>(PREAUTH_LIST, &malformed).unwrap_err(),
                _ => unreachable!("the two components under test"),
            };
            let err = rejected(
                |hub| GroupSpec {
                    roles_list: (component_id == ROLES_LIST).then(|| malformed.clone()),
                    preauth_list: (component_id == PREAUTH_LIST).then(|| malformed.clone()),
                    ..GroupSpec::valid_for(hub)
                },
                ALICE,
            )
            .await;
            let actual = match (component_id, &err) {
                (ROLES_LIST, HubError::InvalidRolesList(error)) => error,
                (PREAUTH_LIST, HubError::InvalidPreauthList(error)) => error,
                _ => panic!("component {component_id:#06x}: {err:?}"),
            };
            // `state::room_state` decodes these components with this
            // same `decode`, so this is the error every later request
            // in the room would have had.
            assert_eq!(actual, &expected, "component {component_id:#06x}");
        }
    }
}

/// Bead mimid-hehk.51: the new check is the strict decoder, not a size
/// limit: components whose fields are exactly at the hub's limits still
/// create a room.
#[tokio::test]
async fn create_room_accepts_policy_lists_at_their_limits() {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    let role = policy_role(
        &"n".repeat(mimid_server::limits::DEFAULT_MAX_NAME_OCTETS),
        &"d".repeat(mimid_server::limits::DEFAULT_MAX_DESCRIPTION_OCTETS),
    );
    let group = build_group(
        &GroupSpec {
            roles_list: Some(roles_list(role.clone())),
            preauth_list: Some(preauth_list(role)),
            ..GroupSpec::valid_for(&hub)
        },
        b"group-limits",
    );
    hub.create_room(ROOM_ID, ALICE, &group.group_info, &group.ratchet_tree)
        .await
        .expect("fields at their limits are accepted");
    assert_eq!(hub.public_state(ROOM_ID).await.unwrap().epoch, 1);
    close_hub(store, hub).await;
}

/// Decision mimid-1wgh.6.57: a hosted room needs a valid base_room_policy.
#[tokio::test]
async fn create_room_rejects_malformed_and_by_setting_missing_base_room_policy() {
    // A room without base_room_policy is refused by default (bead
    // mimid-jf20) and hosted as an open room only when the operator allows
    // it (decision mimid-1wgh.52). A malformed one is refused.
    let missing = |hub: &Hub| GroupSpec {
        base_room_policy: None,
        ..GroupSpec::valid_for(hub)
    };
    let err = rejected(missing, ALICE).await;
    assert!(matches!(err, HubError::MissingBaseRoomPolicy), "{err:?}");
    let err = rejected_requiring(HubRequirements::new(false, true), missing, ALICE).await;
    assert!(matches!(err, HubError::MissingBaseRoomPolicy), "{err:?}");
    hosted_requiring(HubRequirements::new(false, false), missing).await;

    let mut trailing = base_room_policy();
    trailing.push(0x00);
    // room-policy-04 §5: the first field, `bool fixed_membership`, must be
    // 0 or 1.
    let mut bad_bool = base_room_policy();
    bad_bool[0] = 0x02;
    for malformed in [trailing, bad_bool, vec![]] {
        let err = rejected(
            |hub| GroupSpec {
                base_room_policy: Some(malformed.clone()),
                ..GroupSpec::valid_for(hub)
            },
            ALICE,
        )
        .await;
        assert!(
            matches!(err, HubError::InvalidBaseRoomPolicy(_)),
            "{malformed:02x?}: {err:?}"
        );
    }
}

/// A `RoomMetaData` encoded by hand from protocol-07 §7.6: `room_uri` as
/// `opaque uri<V>` with a one-octet RFC 9420 §2.1.2 length (every value
/// here is under 64 octets), then the five other fields empty, one
/// zero-length octet each.
fn raw_metadata(room_uri: &[u8]) -> Vec<u8> {
    let mut out = vec![u8::try_from(room_uri.len()).unwrap()];
    assert!(out[0] < 64);
    out.extend_from_slice(room_uri);
    out.extend_from_slice(&[0x00; 5]);
    out
}

/// Decision mimid-1wgh.351: the room_metadata a room is created with must
/// name the room's ID ([`ROOM_ID`], `mimi://a.example/r/one`) as its
/// room_uri byte for byte: a spelling equal to it only after RFC 3986
/// §6.2.2 normalization (scheme and host case, a percent-encoded
/// unreserved octet) is refused, as agents would take it for another room
/// (decision mimid-1wgh.351 as amended; bead mimid-1wgh.46.20.14).
#[tokio::test]
async fn create_room_requires_room_uri_to_be_the_room_id() {
    let with = |metadata: Vec<u8>| {
        move |hub: &Hub| GroupSpec {
            room_metadata: Some(metadata),
            ..GroupSpec::valid_for(hub)
        }
    };
    for uri in [
        "",
        "mimi://a.example/r/two",
        "mimi://b.example/r/one",
        "mimi://a.example/r/ONE",
        "mimi://a.example/r/one/",
        "mimi://a.example/r/one%00",
        "mimi://a.example/r/one%E2%80%8B",
        "mimi://a.example/u/one",
        "MIMI://A.Example/r/one",
        "mimi://A.EXAMPLE/r/one",
        "mimi://a.example/r/%6Fn%65",
    ] {
        let err = rejected(with(raw_metadata(uri.as_bytes())), ALICE).await;
        assert!(
            matches!(err, HubError::RoomUriNotRoomId),
            "{uri:?}: {err:?}"
        );
    }
    // Not URIs at all, and trailing bytes: the data does not decode.
    let mut trailing = raw_metadata(ROOM_ID.as_bytes());
    trailing.push(0x00);
    for malformed in [
        raw_metadata(b"mimi://a.example/r/one\0"),
        raw_metadata("mimi://a.example/r/one\u{202E}".as_bytes()),
        raw_metadata("mimi://a.example/r/\u{200B}one".as_bytes()),
        raw_metadata(b"mimi://a.example/r/one\xff"),
        trailing,
        vec![],
    ] {
        let err = rejected(with(malformed.clone()), ALICE).await;
        assert!(
            matches!(err, HubError::InvalidRoomMetadata(_)),
            "{malformed:02x?}: {err:?}"
        );
    }
    hosted(with(raw_metadata(ROOM_ID.as_bytes()))).await;
}

#[tokio::test]
async fn create_room_rejects_bad_ids_and_duplicates() {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    let group = build_group(&GroupSpec::valid_for(&hub), b"group-dup");
    let create = |room_id: &'static str| {
        hub.create_room(room_id, ALICE, &group.group_info, &group.ratchet_tree)
    };
    assert!(matches!(
        create("mimi://b.example/r/one").await,
        Err(HubError::ForeignRoom)
    ));
    assert!(matches!(create("").await, Err(HubError::InvalidRoomId)));
    create(ROOM_ID).await.unwrap();
    assert!(matches!(create(ROOM_ID).await, Err(HubError::RoomExists)));
    assert!(matches!(
        create("mimi://a.example/r/two").await,
        Err(HubError::GroupExists)
    ));
    let err = hub
        .create_room("mimi://a.example/r/three", ALICE, b"\x00\x01", &[])
        .await
        .unwrap_err();
    assert!(matches!(err, HubError::InvalidGroupInfo(_)), "{err:?}");
    assert_eq!(store.rooms().await.unwrap().len(), 1);
    close_hub(store, hub).await;
}

/// Opens the store at `path` with the RFC 8032 TEST 1 key pair as the hub
/// key, the key the ciphersuite fixtures name (`tests/fixtures/suite`), and
/// starts a hub on it.
async fn open_suite_fixture_hub(path: &Path) -> (Store, Hub) {
    let store = Store::open_without_fsync(path, &domain()).await.unwrap();
    store
        .hub_secret_or_insert(|| {
            Ok::<_, StoreError>(StoredHubSecret {
                signature_private_key: generate::HUB_PRIVATE_KEY,
                signature_public_key: generate::HUB_PUBLIC_KEY,
                hub_key: [0x42; 32],
            })
        })
        .await
        .unwrap();
    let hub = Hub::open(
        store.clone(),
        domain(),
        Arc::new(FixedClock(1_700_000_000_000)),
    )
    .await
    .unwrap();
    assert_eq!(*hub.signature_public_key(), generate::HUB_PUBLIC_KEY);
    (store, hub)
}

/// Control for the suite 3 test: the mls-rs suite 1 group, built the same
/// way, meets every hub rule. Its GroupContext starts with version mls10
/// (0x0001) and ciphersuite 0x0001 (RFC 9420 §6, §8.1).
#[tokio::test]
async fn create_room_accepts_mls_rs_suite_1_group() {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_suite_fixture_hub(&dir.path().join("mimid.sqlite")).await;
    hub.create_room(
        ROOM_ID,
        ALICE,
        include_bytes!("fixtures/suite/group_info_suite1.bin"),
        include_bytes!("fixtures/suite/ratchet_tree_suite1.bin"),
    )
    .await
    .unwrap();
    let state = hub.public_state(ROOM_ID).await.unwrap();
    assert_eq!(state.group_context[..4], [0x00, 0x01, 0x00, 0x01]);
    close_hub(store, hub).await;
}

/// An mls-rs group on ciphersuite 3 that otherwise meets every hub rule is
/// refused, and nothing is stored (decision mimid-1wgh.23).
#[tokio::test]
async fn create_room_rejects_suite_3_group() {
    let group_info = include_bytes!("fixtures/suite/group_info_suite3.bin");
    // RFC 9420 §6: MLSMessage version mls10 (0x0001), wire_format
    // mls_group_info (0x0004); §12.4.3 GroupInfo, §8.1 GroupContext:
    // version mls10 (0x0001), cipher_suite 0x0003.
    assert_eq!(
        group_info[..8],
        [0x00, 0x01, 0x00, 0x04, 0x00, 0x01, 0x00, 0x03]
    );
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_suite_fixture_hub(&dir.path().join("mimid.sqlite")).await;
    let err = hub
        .create_room(
            ROOM_ID,
            ALICE,
            group_info,
            include_bytes!("fixtures/suite/ratchet_tree_suite3.bin"),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, HubError::UnsupportedCipherSuite { cipher_suite: 3 }),
        "{err:?}"
    );
    assert!(store.rooms().await.unwrap().is_empty(), "nothing stored");
    assert!(matches!(
        hub.public_state(ROOM_ID).await,
        Err(HubError::NoSuchRoom)
    ));
    close_hub(store, hub).await;
}

#[tokio::test]
async fn hub_and_stored_secret_debug_redact_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    let secret = store.hub_secret().await.unwrap().unwrap();
    for text in [
        format!("{hub:?}"),
        format!("{secret:?}"),
        format!("{hub:#?}"),
    ] {
        assert_secret_absent(&text, &secret.signature_private_key, "signing key");
        assert_secret_absent(&text, &secret.hub_key, "hub_key");
    }
    close_hub(store, hub).await;
}

/// Every `tracing` event at TRACE, from create_room through a restart and
/// an undecodable update request, is free of the hub's signing key and
/// `hub_key`.
#[tokio::test]
async fn trace_logs_never_contain_hub_secrets() {
    let logs = capture_logs();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = open_hub(&path).await;
    create_valid_room(&hub, ROOM_ID, b"group-canary").await;
    close_hub(store, hub).await;
    let (store, hub) = open_hub(&path).await;
    let hub = Arc::new(hub);
    let (status, _, _) = send(
        &app(Arc::clone(&hub), &store),
        Method::POST,
        &format!("/v1/update/{ROOM_ID_ENCODED}"),
        Some("mimi@b.example"),
        vec![1, 2, 3],
    )
    .await;
    // Implemented (mimid-1wgh.6.27); the body does not decode.
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let secret = store.hub_secret().await.unwrap().unwrap();
    let text = logs.contents();
    assert!(text.contains("room created"), "capture works: {text}");
    assert!(text.contains("hub rooms rebuilt"), "capture works: {text}");
    assert!(
        text.contains("TRACE") || text.contains("DEBUG"),
        "verbose levels captured"
    );
    assert_secret_absent(&text, &secret.signature_private_key, "signing key");
    assert_secret_absent(&text, &secret.hub_key, "hub_key");
    drop(hub);
    store.close().await;
}

fn app(hub: Arc<Hub>, store: &Store) -> Router {
    let base = BaseUrl::try_from("https://mimi.a.example".to_owned()).unwrap();
    let follower = Follower::new(domain(), store.clone(), Arc::new(FixedClock(0)));
    router(directory(&base), hub, Arc::new(follower))
}

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    from: Option<&str>,
    body: Vec<u8>,
) -> (StatusCode, Option<String>, Bytes) {
    let mut request = Request::builder().method(method).uri(uri);
    if let Some(from) = from {
        request = request.header(header::FROM, from);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .map(|value| value.to_str().unwrap().to_owned());
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, content_type, body)
}

#[tokio::test]
async fn http_routes_stubs_and_status_mapping() {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    create_valid_room(&hub, ROOM_ID, b"group-http").await;
    let hub = Arc::new(hub);
    let app = app(Arc::clone(&hub), &store);
    let from = Some("mimi@b.example");

    for endpoint in ["update", "submitMessage", "groupInfo", "reportAbuse"] {
        let uri = format!("/v1/{endpoint}/{ROOM_ID_ENCODED}");
        let (status, _, _) = send(&app, Method::POST, &uri, from, vec![0]).await;
        // Every endpoint is implemented (mimid-1wgh.6.27, mimid-1wgh.6.29,
        // mimid-1wgh.6.30, mimid-1wgh.6.31); the body does not decode.
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");

        let unknown = format!("/v1/{endpoint}/mimi%3A%2F%2Fa.example%2Fr%2Fnope");
        let (status, _, _) = send(&app, Method::POST, &unknown, from, vec![0]).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{unknown}");

        let (status, _, _) = send(&app, Method::POST, &uri, None, vec![0]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri} without From");

        let (status, _, _) = send(&app, Method::GET, &uri, from, vec![]).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{uri}");
    }

    let (status, _, body) = send(
        &app,
        Method::POST,
        "/v1/keyMaterial/mimi%3A%2F%2Fa.example%2Fu%2Falice",
        from,
        vec![0],
    )
    .await;
    // Implemented (mimid-1wgh.6.31); the body does not decode.
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(problem_kind(&body), "undecodable-request");

    // The unencoded URI spans several path segments and matches no route.
    let (status, _, _) = send(
        &app,
        Method::POST,
        "/v1/update/mimi://a.example/r/one",
        from,
        vec![0],
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Invalid UTF-8 after percent-decoding.
    let (status, _, _) = send(&app, Method::POST, "/v1/update/%FF", from, vec![0]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // The directory is still served.
    let (status, content_type, _) = send(
        &app,
        Method::GET,
        "/.well-known/mimi-protocol-directory",
        None,
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(content_type.as_deref(), Some("application/json"));
    drop(app);
    drop(hub);
    store.close().await;
}

#[tokio::test]
async fn http_body_cap_is_enforced() {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    create_valid_room(&hub, ROOM_ID, b"group-cap").await;
    let hub = Arc::new(hub);
    let app = app(Arc::clone(&hub), &store);
    let uri = format!("/v1/update/{ROOM_ID_ENCODED}");
    let from = Some("mimi@b.example");

    let (status, _, _) = send(&app, Method::POST, &uri, from, vec![0; MAX_BODY_LEN]).await;
    // Implemented (mimid-1wgh.6.27); the body does not decode.
    assert_eq!(status, StatusCode::BAD_REQUEST, "at the cap");
    let (status, _, _) = send(&app, Method::POST, &uri, from, vec![0; MAX_BODY_LEN + 1]).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "past the cap");
    let unknown = "/v1/submitMessage/mimi%3A%2F%2Fa.example%2Fr%2Fnope";
    let (status, _, _) = send(&app, Method::POST, unknown, from, vec![0; MAX_BODY_LEN + 1]).await;
    assert_eq!(
        status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "cap applies before lookup"
    );
    drop(app);
    drop(hub);
    store.close().await;
}

/// A room may list the hub as an external receiver
/// (semiprivatemessage-08 §3), and must list nobody else: a second
/// receiver would read every handshake with nothing in the room's policy
/// saying who it is.
#[tokio::test]
async fn create_room_checks_external_receivers() {
    use mimi_mls::tls_codec::{Serialize as _, VLBytes};

    fn receivers(entries: &[(Vec<u8>, &[u8])]) -> Vec<u8> {
        let mut body = Vec::new();
        for (key, identity) in entries {
            body.extend(VLBytes::new(key.clone()).tls_serialize_detached().unwrap());
            // A BasicCredential, as hub_sender builds it.
            body.extend([0x00, 0x01]);
            body.extend(
                VLBytes::new(identity.to_vec())
                    .tls_serialize_detached()
                    .unwrap(),
            );
        }
        // The component is the list alone; VLBytes gives it the <V>
        // prefix an ExternalReceiver<V> vector carries.
        VLBytes::new(body).tls_serialize_detached().unwrap()
    }

    // The hub's own key and credential: accepted.
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    let hub_key = hub.hpke_public_key().to_vec();
    let group = build_group(
        &GroupSpec {
            external_receivers: Some(receivers(&[(hub_key.clone(), HUB_IDENTITY)])),
            ..GroupSpec::valid_for(&hub)
        },
        b"group-receivers",
    );
    hub.create_room(ROOM_ID, ALICE, &group.group_info, &group.ratchet_tree)
        .await
        .expect("the hub as the only external receiver is allowed");
    close_hub(store, hub).await;

    // Someone else's key: refused.
    for entries in [
        vec![(vec![0x42; 32], HUB_IDENTITY)],
        // The hub's key under another credential.
        vec![(hub_key.clone(), &b"mimi://b.example"[..])],
        // The hub plus a second receiver.
        vec![
            (hub_key.clone(), HUB_IDENTITY),
            (vec![0x42; 32], HUB_IDENTITY),
        ],
        // Empty: a component that says nothing.
        vec![],
    ] {
        let err = rejected(
            |hub| GroupSpec {
                external_receivers: Some(receivers(&entries)),
                ..GroupSpec::valid_for(hub)
            },
            ALICE,
        )
        .await;
        assert!(
            matches!(err, HubError::WrongExternalReceivers),
            "{entries:?} -> {err:?}"
        );
    }
}

/// The hub reads a member's handshake sent as a SemiPrivateMessage
/// (semiprivatemessage-08 §3.3), taking the GroupContext and the
/// sender's signature key from its own view of the group.
///
/// The crypto itself is proven in mimi-mls's wire_semiprivate tests.
/// What this covers is the hub's wiring: that it derives its own
/// external_receiver_ref the way a sender does, hands over the
/// GroupContext its group state produces, and finds the sender's key at
/// the leaf the sealed keys name.
#[tokio::test]
async fn the_hub_reads_a_semiprivate_handshake() {
    use mimi_mls::label::{self, LabelSigner};
    use mimi_mls::tls_codec::{Deserialize as _, Serialize as _, VLBytes};
    use mimi_mls::wire::{
        ContentType, KeyForExternalReceiver, PerMessageKeyAndNonces, RECEIVER_LABEL,
        SemiPrivateContentAAD, SemiPrivateMessage, SemiPrivateMessageContext, UnsealError,
    };

    const GROUP_ID: &[u8] = b"group-semiprivate";

    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    let hub_key = hub.hpke_public_key().to_vec();

    // A room that lists the hub as its external receiver.
    let mut entry_wire = VLBytes::new(hub_key.clone())
        .tls_serialize_detached()
        .unwrap();
    entry_wire.extend([0x00, 0x01]);
    entry_wire.extend(
        VLBytes::new(HUB_IDENTITY.to_vec())
            .tls_serialize_detached()
            .unwrap(),
    );
    let receivers = VLBytes::new(entry_wire).tls_serialize_detached().unwrap();
    let group = build_group(
        &GroupSpec {
            external_receivers: Some(receivers),
            ..GroupSpec::valid_for(&hub)
        },
        GROUP_ID,
    );
    hub.create_room(ROOM_ID, ALICE, &group.group_info, &group.ratchet_tree)
        .await
        .expect("the room is created");

    let group_context = hub
        .public_state(ROOM_ID)
        .await
        .expect("the room's state")
        .group_context;
    let reference = hub.external_receiver_ref().expect("the hub's reference");

    // alice proposes removing leaf 1, framed as a SemiPrivateMessage
    // sealed to the hub and signed as `claimed_leaf`.
    let build = |claimed_leaf: u32| {
        let proposal: &[u8] = &[0x00, 0x03, 0x00, 0x00, 0x00, 0x01];
        let keys = PerMessageKeyAndNonces {
            key: vec![0x33; 16].into(),
            nonce: vec![0x44; 12].into(),
            reuse_guard: [1, 2, 3, 4],
            sender_leaf_index: claimed_leaf,
        };
        let partial_context_hash = keys.partial_context_hash().unwrap();

        let mut tbs = vec![0x00, 0x01, 0x00, 0x11];
        tbs.extend(
            VLBytes::new(GROUP_ID.to_vec())
                .tls_serialize_detached()
                .unwrap(),
        );
        tbs.extend(1u64.tls_serialize_detached().unwrap());
        tbs.push(0x01);
        tbs.extend(claimed_leaf.tls_serialize_detached().unwrap());
        tbs.extend(VLBytes::new(Vec::new()).tls_serialize_detached().unwrap());
        tbs.push(0x02);
        tbs.extend(proposal);
        tbs.extend(&group_context);
        let framed_content_tbs_hash = label::hash(&tbs).unwrap();
        let signature = group
            .creator
            .sign_with_label("FramedContentTBS", &tbs)
            .expect("alice signs");

        let mut content = proposal.to_vec();
        content.extend(VLBytes::new(signature).tls_serialize_detached().unwrap());

        let context = SemiPrivateMessageContext {
            group_id: GROUP_ID.to_vec().into(),
            epoch: 1,
            partial_context_hash: partial_context_hash.clone().into(),
        };
        let sealed = label::encrypt_with_label(
            &hub_key,
            RECEIVER_LABEL,
            &context.tls_serialize_detached().unwrap(),
            &keys.tls_serialize_detached().unwrap(),
        )
        .unwrap();
        let mut entry = VLBytes::new(reference.clone())
            .tls_serialize_detached()
            .unwrap();
        entry.extend(
            VLBytes::new(sealed.kem_output)
                .tls_serialize_detached()
                .unwrap(),
        );
        entry.extend(
            VLBytes::new(sealed.ciphertext)
                .tls_serialize_detached()
                .unwrap(),
        );
        let key_entry = KeyForExternalReceiver::tls_deserialize(&mut &entry[..]).expect("an entry");

        let aad = SemiPrivateContentAAD {
            group_id: GROUP_ID.to_vec().into(),
            epoch: 1,
            content_type: ContentType::Proposal,
            authenticated_data: Vec::new().into(),
            partial_context_hash: partial_context_hash.clone().into(),
            keys_for_external_receivers: vec![key_entry.clone()],
            framed_content_tbs_hash: framed_content_tbs_hash.clone().into(),
        };
        let ciphertext = label::aead_seal(
            keys.key.as_slice(),
            &keys.guarded_nonce(),
            &aad.tls_serialize_detached().unwrap(),
            &content,
        )
        .unwrap();

        SemiPrivateMessage {
            group_id: GROUP_ID.to_vec().into(),
            epoch: 1,
            content_type: ContentType::Proposal,
            authenticated_data: Vec::new().into(),
            partial_context_hash: partial_context_hash.into(),
            keys_for_external_receivers: vec![key_entry],
            framed_content_tbs_hash: framed_content_tbs_hash.into(),
            encrypted_sender_data: vec![0; 8].into(),
            ciphertext: ciphertext.into(),
        }
    };

    let opened = hub
        .read_semiprivate(ROOM_ID, &build(0))
        .await
        .expect("the hub reads alice's proposal");
    assert_eq!(opened.sender_leaf_index, 0, "alice is leaf 0");

    // Oracle: the hub looks the sender up in its own tree, so a message
    // claiming a leaf the room does not have is refused -- and refused
    // as an unknown sender, not as a bad signature.
    let err = hub
        .read_semiprivate(ROOM_ID, &build(99))
        .await
        .expect_err("leaf 99 is not in this room");
    assert!(
        matches!(err, HubError::Unseal(UnsealError::UnknownSender(99))),
        "{err:?}"
    );

    // Oracle: the one that matters. alice signs, but claims bob's leaf.
    // The lookup succeeds -- leaf 1 exists -- so the hub gets bob's key
    // and alice's signature, and must refuse. This is the invariant that
    // the sender is the authenticated MLS sender and not whoever a field
    // says it is.
    let err = hub
        .read_semiprivate(ROOM_ID, &build(1))
        .await
        .expect_err("alice must not sign as bob");
    assert!(
        matches!(err, HubError::Unseal(UnsealError::Signature)),
        "{err:?}"
    );

    // Oracle: RFC 9420 §6 makes these receiver checks a MUST. The frame
    // carries both in the clear, and a member is free to put anything
    // there, so the hub compares them with the room's own.
    let mut wrong_group = build(0);
    wrong_group.group_id = b"some-other-group".to_vec().into();
    let err = hub
        .read_semiprivate(ROOM_ID, &wrong_group)
        .await
        .expect_err("another group");
    assert!(matches!(err, HubError::WrongGroup), "{err:?}");

    let mut wrong_epoch = build(0);
    wrong_epoch.epoch = 9;
    let err = hub
        .read_semiprivate(ROOM_ID, &wrong_epoch)
        .await
        .expect_err("another epoch");
    assert!(
        matches!(
            err,
            HubError::WrongEpoch {
                expected: 1,
                found: 9
            }
        ),
        "{err:?}"
    );

    // Oracle: a message addressed to some other external receiver is not
    // the hub's to read.
    let mut elsewhere = build(0);
    elsewhere.keys_for_external_receivers.clear();
    let err = hub
        .read_semiprivate(ROOM_ID, &elsewhere)
        .await
        .expect_err("not addressed to the hub");
    assert!(
        matches!(err, HubError::Unseal(UnsealError::NotAddressed)),
        "{err:?}"
    );

    // Oracle: an unknown room is refused before any crypto runs.
    let err = hub
        .read_semiprivate("mimi://a.example/r/absent", &build(0))
        .await
        .expect_err("an unknown room");
    assert!(matches!(err, HubError::NoSuchRoom), "{err:?}");

    close_hub(store, hub).await;
}

/// semiprivatemessage-08 §3 L173-179 needs both conditions for
/// SemiPrivateMessage to be used: the wire format in
/// `required_wire_formats` and at least one entry in
/// `external_receivers`. A room with the first and not the second is
/// refused.
#[tokio::test]
async fn a_room_requiring_semiprivate_must_list_a_receiver() {
    use mimi_mls::tls_codec::{Serialize as _, VLBytes};
    use mimi_mls::wire::SEMIPRIVATE_WIRE_FORMAT;

    // Requires the format, lists no receiver: refused.
    let err = rejected(
        |_hub| GroupSpec {
            required_wire_formats: vec![SEMIPRIVATE_WIRE_FORMAT],
            ..GroupSpec::valid_for(_hub)
        },
        ALICE,
    )
    .await;
    assert!(matches!(err, HubError::MissingExternalReceivers), "{err:?}");

    // Requires the format and lists the hub: accepted.
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    let mut entry = VLBytes::new(hub.hpke_public_key().to_vec())
        .tls_serialize_detached()
        .unwrap();
    entry.extend([0x00, 0x01]);
    entry.extend(
        VLBytes::new(HUB_IDENTITY.to_vec())
            .tls_serialize_detached()
            .unwrap(),
    );
    let group = build_group(
        &GroupSpec {
            required_wire_formats: vec![SEMIPRIVATE_WIRE_FORMAT],
            external_receivers: Some(VLBytes::new(entry).tls_serialize_detached().unwrap()),
            ..GroupSpec::valid_for(&hub)
        },
        b"group-requires-sp",
    );
    hub.create_room(ROOM_ID, ALICE, &group.group_info, &group.ratchet_tree)
        .await
        .expect("both conditions met");
    close_hub(store, hub).await;

    // A room requiring some other non-default format, with no receiver,
    // is untouched by this rule.
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    let group = build_group(
        &GroupSpec {
            required_wire_formats: vec![0x0001],
            ..GroupSpec::valid_for(&hub)
        },
        b"group-other-format",
    );
    hub.create_room(ROOM_ID, ALICE, &group.group_info, &group.ratchet_tree)
        .await
        .expect("another required format is not this rule's business");
    close_hub(store, hub).await;
}
