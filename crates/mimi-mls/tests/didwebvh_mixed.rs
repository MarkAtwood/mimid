//! A BasicCredential member and a `did_webvh` user in one group
//! (decisions mimid-1wgh.4.81.21, mimid-1wgh.4.81.23, mimid-1wgh.4.81.33,
//! mimid-1wgh.4.81.36).
//!
//! Bob holds a BasicCredential and supports `did_webvh`
//! ([`Identity::support_did_webvh`]); Alice has two devices whose log lists
//! her MIMI user URI in `alsoKnownAs`. Bob adds both devices, Alice revokes
//! one, and a hub Observer enforcing the rules follows along.
//!
//! Oracles: the logs come from `mls_didwebvh::controller`, which the
//! mls-didwebvh tests check against an independent did:webvh verifier; the
//! user URI, the SCID and who is a member are what the test put into the
//! logs and the Commits, not values computed by the code under test.

#![forbid(unsafe_code)]

use std::convert::Infallible;

use mimi_mls::didwebvh::{DidWebvhError, did_keys, mimi_user_uri};
use mimi_mls::member::{ComponentOp, Incoming, Member, MemberError};
use mimi_mls::mls_didwebvh::controller::{DidLog, Parameters, UpdateKey};
use mimi_mls::mls_didwebvh::{CodePoints, DidWebvhCredential, PublicKey, verify_credential};
use mimi_mls::observer::{Observed, Observer, ObserverError, ObserverStart, ProposalKind};
use mimi_mls::tls_codec::{Deserialize, Serialize};
use mimi_mls::wire::{KeyPackage, RequiredCapabilities};
use mimi_mls::{ErrorSource, Identity, KeyPackageKind, Store};
use mls_rs::client_builder::MlsConfig;
use mls_rs::extension::ExtensionType;
use mls_rs::group::ExportedTree;
use mls_rs::identity::basic::BasicCredential;
use mls_rs::identity::{CredentialType, SigningIdentity};
use mls_rs::time::MlsTime;
use mls_rs::{
    CipherSuite, CipherSuiteProvider, Client, CryptoProvider, Extension, ExtensionList,
    IdentityProvider, MlsMessage,
};
use mls_rs_core::identity::MemberValidationContext;
use mls_rs_crypto_rustcrypto::RustCryptoProvider;

const CP: CodePoints = CodePoints::DEFAULT;
const ALICE: &str = "mimi://example.com/u/alice";
const BOB: &[u8] = b"mimi://example.org/u/bob";

fn device(identity: &[u8]) -> Identity {
    Identity::generate(identity, Store::open_in_memory().expect("store")).expect("identity")
}

fn key(identity: &Identity) -> PublicKey {
    identity
        .signature_public_key()
        .try_into()
        .expect("Ed25519 key")
}

fn time(s: u32) -> String {
    format!("2026-11-20T09:00:{s:02}Z")
}

fn no_components(
    component_id: u16,
    _current: Option<&[u8]>,
    _op: ComponentOp<'_>,
) -> Result<Option<Vec<u8>>, ErrorSource> {
    Err(format!("unexpected AppDataUpdate for {component_id:#06x}").into())
}

/// Alice's log listing `devices`, her user URI in `alsoKnownAs`; one update
/// key signs every entry.
fn alice_log(devices: &[PublicKey]) -> DidLog {
    let signer = UpdateKey::from_seed(&[0x11; 32]);
    DidLog::create_also_known_as(
        "example.com",
        "alice",
        &time(1),
        &Parameters {
            update_keys: Some(vec![signer.multikey()]),
            next_key_hashes: None,
        },
        &signer,
        devices,
        &[
            ALICE.to_owned(),
            "did:web:example.com:alice".to_owned(),
            "did:key:z6MkAlice".to_owned(),
        ],
    )
    .expect("create")
}

#[test]
fn a_basic_member_shares_a_group_with_a_did_webvh_user() {
    let mut bob = device(BOB);
    bob.support_did_webvh(CP);
    let mut alice_d1 = device(b"unset");
    let mut alice_d2 = device(b"unset");
    let mut log = alice_log(&[key(&alice_d1), key(&alice_d2)]);
    let scid = log.verified().scid().to_owned();
    alice_d1
        .set_did_webvh_credential(CP, log.credential().expect("credential"))
        .expect("d1");
    alice_d2
        .set_did_webvh_credential(CP, log.credential().expect("credential"))
        .expect("d2");

    // A KeyPackage tells its user URI and SCID once verified.
    let d1_kp = alice_d1.key_package(KeyPackageKind::OneTime).expect("kp");
    let d2_kp = alice_d2.key_package(KeyPackageKind::OneTime).expect("kp");
    let info = KeyPackage::tls_deserialize_exact(&d1_kp[..])
        .expect("decode")
        .verify(std::time::SystemTime::now())
        .expect("verify");
    assert_eq!(info.identity(), None, "not a BasicCredential");
    let verified = info.did_webvh(CP).expect("verifies").expect("did_webvh");
    assert_eq!(verified.scid(), scid);
    assert_eq!(mimi_user_uri(&verified), Some(ALICE));
    // Under other code points it is not a did_webvh credential.
    let other = CodePoints::new(0xf008, 0xf013).expect("code points");
    assert!(info.did_webvh(other).expect("no error").is_none());

    // Bob creates the group: no record yet, since his leaf is basic.
    let mut b = Member::create(&bob, b"room", &[], &[]).expect("create");
    assert!(b.did_webvh_heads(&bob).expect("heads").is_none());
    // An empty Commit gives the hub a GroupInfo to start from.
    let first = b
        .commit(&bob, &[], &[], &[], no_components)
        .expect("empty Commit");
    b.merge_pending_commit(&bob).expect("merge");
    let hub_store = Store::open_in_memory().expect("store");
    let tree = b.ratchet_tree().expect("tree");
    let group_info = first.group_info;
    let ObserverStart {
        observer: mut hub, ..
    } = Observer::from_group_info(&hub_store, &group_info, Some(&tree)).expect("hub");
    hub.enforce_did_webvh(CP).expect("nothing to check yet");

    // Bob adds both of Alice's devices. The Commit sets the record with
    // AppDataUpdate proposals Bob did not ask for: one that adds the record
    // component to app_components, then the record (decision
    // mimid-1wgh.4.81.33), and no GroupContextExtensions proposal.
    let bundle = b
        .commit(&bob, &[&d1_kp, &d2_kp], &[], &[], no_components)
        .expect("add alice");
    let Observed::Commit(_) = hub
        .process(&hub_store, &bundle.commit, no_components)
        .expect("the hub accepts")
    else {
        panic!("not a Commit");
    };
    let detail = hub.pending_commit_detail().expect("detail");
    let kinds: Vec<&ProposalKind> = detail.proposals.iter().map(|p| &p.proposal).collect();
    let updated: Vec<u16> = kinds
        .iter()
        .filter_map(|kind| match kind {
            ProposalKind::AppDataUpdate {
                component_id,
                update: Some(_),
            } => Some(*component_id),
            _ => None,
        })
        .collect();
    assert_eq!(updated, [0x0001, CP.heads_component()], "{kinds:?}");
    // mls-extensions-11 §5 ComponentsList: the record component appended.
    assert_eq!(
        kinds.iter().find_map(|kind| match kind {
            ProposalKind::AppDataUpdate {
                component_id: 0x0001,
                update: Some(update),
            } => Some(update.as_slice()),
            _ => None,
        }),
        Some([0x02, 0xf0, 0x13].as_slice())
    );
    assert!(
        !kinds.contains(&&ProposalKind::GroupContextExtensions),
        "{kinds:?}"
    );
    let added: Vec<&[u8]> = detail
        .proposals
        .iter()
        .filter_map(|p| match &p.proposal {
            ProposalKind::Add { identity, .. } => Some(identity.as_slice()),
            _ => None,
        })
        .collect();
    assert_eq!(added, [ALICE.as_bytes(), ALICE.as_bytes()]);
    hub.merge_pending_commit(&hub_store).expect("hub merges");
    b.merge_pending_commit(&bob).expect("merge");

    let heads = b.did_webvh_heads(&bob).expect("heads").expect("record");
    assert!(
        heads
            .get(&scid)
            .is_some_and(|h| h.authorizes(&key(&alice_d2)))
    );

    // Members are known by user URI, did_webvh leaves also by SCID.
    let mut members = hub.members();
    members.sort();
    assert_eq!(
        members,
        [
            (0, BOB.to_vec()),
            (1, ALICE.as_bytes().to_vec()),
            (2, ALICE.as_bytes().to_vec())
        ]
    );
    assert_eq!(
        hub.did_webvh_members(),
        [(1, scid.clone()), (2, scid.clone())]
    );

    let tree = b.ratchet_tree().expect("tree");
    let welcome = bundle.welcome.expect("Welcome");
    assert_eq!(
        Member::welcome_sender(&alice_d1, &welcome, Some(&tree)).expect("sender"),
        BOB
    );
    let mut a1 = Member::join_welcome(&alice_d1, &welcome, Some(&tree))
        .expect("d1 joins")
        .member;
    let mut a2 = Member::join_welcome(&alice_d2, &welcome, Some(&tree))
        .expect("d2 joins")
        .member;
    assert_eq!(a1.members(), b.members());

    // Messages flow both ways, senders reported by user URI.
    let message = a2.send(&alice_d2, b"hi bob", &[]).expect("send");
    let Incoming::Application {
        sender_identity, ..
    } = b.process(&bob, &message, no_components).expect("bob reads")
    else {
        panic!("not an application message");
    };
    assert_eq!(sender_identity, ALICE.as_bytes());
    let message = b.send(&bob, b"hi alice", &[]).expect("send");
    let Incoming::Application {
        sender_identity, ..
    } = a1
        .process(&alice_d1, &message, no_components)
        .expect("d1 reads")
    else {
        panic!("not an application message");
    };
    assert_eq!(sender_identity, BOB);
    a2.process(&alice_d2, &message, no_components)
        .expect("d2 reads");

    // Alice revokes d2; d1 takes the new log and commits. The Remove and
    // the record change are added by Member::commit.
    let signer = UpdateKey::from_seed(&[0x11; 32]);
    log.append(&time(2), &Parameters::default(), &signer, &[key(&alice_d1)])
        .expect("append");
    alice_d1
        .set_did_webvh_credential(CP, log.credential().expect("credential"))
        .expect("d1 takes v2");
    let bundle = a1
        .commit(&alice_d1, &[], &[], &[], no_components)
        .expect("revocation");
    hub.process(&hub_store, &bundle.commit, no_components)
        .expect("the hub accepts");
    let detail = hub.pending_commit_detail().expect("detail");
    assert!(detail.proposals.iter().any(|p| matches!(
        &p.proposal,
        ProposalKind::AppDataUpdate { component_id, update: Some(_) }
            if *component_id == CP.heads_component()
    )));
    assert!(
        !detail
            .proposals
            .iter()
            .any(|p| p.proposal == ProposalKind::GroupContextExtensions)
    );
    assert!(detail.proposals.iter().any(|p| matches!(
        &p.proposal,
        ProposalKind::Remove { removed: 2, identity } if identity == ALICE.as_bytes()
    )));
    // The UpdatePath's leaf has a newer log but the same user: not an
    // identity change.
    let path = detail.path.expect("UpdatePath");
    assert_eq!(path.identity, ALICE.as_bytes());
    assert!(!path.identity_changed);
    hub.merge_pending_commit(&hub_store).expect("hub merges");
    a1.merge_pending_commit(&alice_d1).expect("merge");
    let Incoming::Commit(summary) = b
        .process(&bob, &bundle.commit, no_components)
        .expect("bob accepts")
    else {
        panic!("not a Commit");
    };
    assert_eq!(summary.removed, vec![2]);
    assert!(matches!(
        a2.process(&alice_d2, &bundle.commit, no_components),
        Ok(Incoming::Commit(summary)) if summary.self_removed
    ));
    assert_eq!(hub.did_webvh_members(), [(1, scid.clone())]);
}

#[test]
fn a_basic_member_without_support_cannot_add_a_did_webvh_user() {
    // RFC 9420 §7.2: every member must support every credential type in
    // use. Bob does not list did_webvh, so Alice's leaf cannot join.
    let bob = device(BOB);
    let mut alice = device(b"unset");
    let log = alice_log(&[key(&alice)]);
    alice
        .set_did_webvh_credential(CP, log.credential().expect("credential"))
        .expect("alice");
    let kp = alice.key_package(KeyPackageKind::OneTime).expect("kp");
    let mut b = Member::create(&bob, b"room", &[], &[]).expect("create");
    let refused = b.commit(&bob, &[&kp], &[], &[], no_components);
    // OpenMLS: LeafNodeValidation(UnsupportedCredentials).
    assert!(
        format!("{refused:?}").contains("UnsupportedCredentials"),
        "{refused:?}"
    );
}

#[test]
fn a_log_naming_two_mimi_uris_gives_no_user() {
    let mut bob = device(BOB);
    bob.support_did_webvh(CP);
    let mut alice = device(b"unset");
    let signer = UpdateKey::from_seed(&[0x22; 32]);
    let log = DidLog::create_also_known_as(
        "example.com",
        "alice",
        &time(1),
        &Parameters {
            update_keys: Some(vec![signer.multikey()]),
            next_key_hashes: None,
        },
        &signer,
        &[key(&alice)],
        &[ALICE.to_owned(), "MIMI://example.com/u/mallory".to_owned()],
    )
    .expect("create");
    assert_eq!(mimi_user_uri(log.verified()), None);
    alice
        .set_did_webvh_credential(CP, log.credential().expect("credential"))
        .expect("alice");
    let kp = alice.key_package(KeyPackageKind::OneTime).expect("kp");
    let mut b = Member::create(&bob, b"room", &[], &[]).expect("create");
    b.commit(&bob, &[&kp], &[], &[], no_components)
        .expect("MLS and the rules allow it");
    b.merge_pending_commit(&bob).expect("merge");
    // The leaf is in the group, but no user claims it: the application
    // (the hub's participant list check) refuses it.
    assert_eq!(b.members()[1], (1, Vec::new()));
}

/// Decision mimid-1wgh.4.81.36: a keyMaterial request that requires the
/// `did_webvh` credential type takes it to imply the record component, so
/// a KeyPackage that lists the credential type but not the component in its
/// leaf's `app_components` is not served, though it satisfies the
/// `RequiredCapabilities` (RFC 9420 §11.1). Oracle: that KeyPackage comes
/// from plain OpenMLS; the requirements are hand-encoded.
#[test]
fn a_did_webvh_key_material_request_implies_the_record_component() {
    use mimi_mls::didwebvh::key_package_lists_record;
    use openmls::prelude::{
        BasicCredential, Capabilities, Ciphersuite, CredentialType, CredentialWithKey,
        ExtensionType, KeyPackage as OpenMlsKeyPackage, ProposalType,
    };

    // RFC 9420 §11.1: three vectors, each a one-octet length and uint16s.
    let with_did_webvh = RequiredCapabilities::tls_deserialize_exact([
        0x02, 0x00, 0x06, // extension_types: app_data_dictionary
        0x02, 0x00, 0x08, // proposal_types: AppDataUpdate
        0x02, 0xf0, 0x13, // credential_types: did_webvh
    ])
    .expect("requirements");
    let without =
        RequiredCapabilities::tls_deserialize_exact([0x02, 0x00, 0x06, 0x02, 0x00, 0x08, 0x00])
            .expect("requirements");
    let verify = |bytes: &[u8]| {
        KeyPackage::tls_deserialize_exact(bytes)
            .expect("decode")
            .verify(std::time::SystemTime::now())
            .expect("verify")
    };

    // mimi-mls lists the record component with did_webvh, for a did_webvh
    // identity and for a BasicCredential one that supports it.
    let mut bob = device(BOB);
    bob.support_did_webvh(CP);
    let mut alice = device(b"unset");
    let log = alice_log(&[key(&alice)]);
    alice
        .set_did_webvh_credential(CP, log.credential().expect("credential"))
        .expect("alice");
    for identity in [&bob, &alice] {
        let info = verify(&identity.key_package(KeyPackageKind::OneTime).expect("kp"));
        assert!(info.app_components().contains(&CP.heads_component()));
        assert!(info.satisfies(&with_did_webvh, &[info_suite()]));
        assert!(key_package_lists_record(&info, &with_did_webvh, CP));
    }

    // Plain OpenMLS: did_webvh in the capabilities, no app_components.
    let suite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
    let provider = openmls_rust_crypto::OpenMlsRustCrypto::default();
    let signer =
        openmls_basic_credential::SignatureKeyPair::new(suite.signature_algorithm()).expect("key");
    let bytes = OpenMlsKeyPackage::builder()
        .leaf_node_capabilities(
            Capabilities::builder()
                .ciphersuites(vec![suite])
                .credentials(vec![
                    CredentialType::Basic,
                    CredentialType::Other(CP.credential_type()),
                ])
                .extensions(vec![ExtensionType::AppDataDictionary])
                .proposals(vec![ProposalType::AppDataUpdate])
                .build(),
        )
        .build(
            suite,
            &provider,
            &signer,
            CredentialWithKey {
                credential: BasicCredential::new(b"mimi://example.net/u/carol".to_vec()).into(),
                signature_key: signer.to_public_vec().into(),
            },
        )
        .expect("KeyPackage")
        .key_package()
        .tls_serialize_detached()
        .expect("encode");
    let info = verify(&bytes);
    assert!(info.app_components().is_empty());
    assert!(
        info.satisfies(&with_did_webvh, &[info_suite()]),
        "RequiredCapabilities alone lets it through"
    );
    assert!(!key_package_lists_record(&info, &with_did_webvh, CP));
    // A request that does not require did_webvh asks nothing of it.
    assert!(key_package_lists_record(&info, &without, CP));
}

/// Suite 1 as a wire `CipherSuite`.
fn info_suite() -> mimi_mls::wire::CipherSuite {
    mimi_mls::wire::CipherSuite::tls_deserialize_exact([0x00, 0x01]).expect("suite")
}

/// Decision mimid-1wgh.97: many `did:key` aliases are all read in
/// document order, they survive the credential's encode/decode round
/// trip (the fixture direction of AGENTS.md), and they leave
/// `mimi_user_uri` and credential acceptance as they were: the log is
/// the only authority.
#[test]
fn many_did_key_aliases_survive_a_credential_round_trip() {
    let alice = device(b"unset");
    let signer = UpdateKey::from_seed(&[0x33; 32]);
    let wanted: Vec<String> = (0..64).map(|n| format!("did:key:z6Mk{n:02}")).collect();
    let mut also_known_as = vec![ALICE.to_owned(), "did:web:example.com".to_owned()];
    also_known_as.extend(wanted.iter().cloned());
    also_known_as.push("did:key:z6MkLast".to_owned());
    let log = DidLog::create_also_known_as(
        "example.com",
        "alice",
        &time(1),
        &Parameters {
            update_keys: Some(vec![signer.multikey()]),
            next_key_hashes: None,
        },
        &signer,
        &[key(&alice)],
        &also_known_as,
    )
    .expect("create");
    let mut expected = wanted.clone();
    expected.push("did:key:z6MkLast".to_owned());

    assert_eq!(
        did_keys(log.verified()),
        expected.iter().map(String::as_str).collect::<Vec<_>>()
    );
    // The mimi: URI is still the one there, and it is all the user
    // binding reads; the did:key entries change nothing about it.
    assert_eq!(mimi_user_uri(log.verified()), Some(ALICE));

    // Round trip: decode the credential's exact bytes, verify, read.
    let credential = log.credential().expect("credential");
    let encoded = credential.encode().expect("encode");
    let decoded = DidWebvhCredential::decode(&encoded).expect("decode");
    assert_eq!(decoded, credential);
    let verified = verify_credential(&decoded).expect("verify");
    assert_eq!(
        did_keys(&verified),
        expected.iter().map(String::as_str).collect::<Vec<_>>()
    );

    // A log with no did:key reads as empty, not as a refusal.
    let plain = DidLog::create_also_known_as(
        "example.com",
        "alice",
        &time(1),
        &Parameters {
            update_keys: Some(vec![signer.multikey()]),
            next_key_hashes: None,
        },
        &signer,
        &[key(&alice)],
        &[ALICE.to_owned(), "did:web:example.com".to_owned()],
    )
    .expect("create");
    assert!(did_keys(plain.verified()).is_empty());
}

/// `Member::leaves` reads each leaf's user URI, signature key, SCID and
/// DID with one decode of its credential (bead mimid-7n7n.24).
///
/// Oracle: what the test put in Alice's log (her user URI, through
/// `create_also_known_as`) and the controller's own verified log (the
/// SCID and the head DID), and each device's signature key; Bob's
/// BasicCredential leaf has his identity and neither SCID nor DID.
#[test]
fn leaves_read_the_user_scid_and_did_of_each_leaf() {
    let mut bob = device(BOB);
    bob.support_did_webvh(CP);
    let mut alice_d1 = device(b"unset");
    let log = alice_log(&[key(&alice_d1)]);
    alice_d1
        .set_did_webvh_credential(CP, log.credential().expect("credential"))
        .expect("d1");
    let d1_kp = alice_d1.key_package(KeyPackageKind::OneTime).expect("kp");
    let mut b = Member::create(&bob, b"room", &[], &[]).expect("create");
    b.commit(&bob, &[&d1_kp], &[], &[], no_components)
        .expect("add alice");
    b.merge_pending_commit(&bob).expect("merge");

    let leaves: Vec<_> = b
        .leaves(&bob)
        .into_iter()
        .map(|l| {
            (
                l.leaf,
                l.identity,
                l.signature_key,
                l.scid,
                l.did,
                l.did_keys,
            )
        })
        .collect();
    assert_eq!(
        leaves,
        [
            (
                0,
                BOB.to_vec(),
                bob.signature_public_key().to_vec(),
                None,
                None,
                Vec::new(),
            ),
            (
                1,
                ALICE.as_bytes().to_vec(),
                alice_d1.signature_public_key().to_vec(),
                Some(log.verified().scid().to_owned()),
                Some(log.verified().head_did().to_owned()),
                vec!["did:key:z6MkAlice".to_owned()],
            ),
        ]
    );
}

/// RFC 9420 §17.1: ciphersuite 0x0001.
const SUITE_1: CipherSuite = CipherSuite::CURVE25519_AES128;

/// mls-extensions-11 §7.1.1: app_data_dictionary extension type.
const APP_DATA_DICTIONARY: ExtensionType = ExtensionType::new(0x0006);

/// mls-extensions-11 §4.6 AppDataDictionary for the mls-rs LeafNode:
/// its `app_components` list names the record component.
const LEAF_LISTS_HEADS: [u8; 7] = [
    0x06, // ComponentData component_data<V>: 6 bytes
    0x00, 0x01, // component_id = app_components
    0x03, // opaque data<V>: 3 bytes
    0x02, //   ComponentsList.component_ids<V>: 2 bytes
    0xf0, 0x13, //   did_webvh_heads
];

/// An mls-rs identity provider that accepts every successor, so that the
/// independent implementation builds and signs an external Commit whose
/// Remove targets a leaf of another user. mimi-mls must refuse it (RFC
/// 9420 §12.4.3.2), however the room policy rates the joiner.
#[derive(Clone, Debug)]
struct Permissive;

impl IdentityProvider for Permissive {
    type Error = Infallible;

    fn validate_member(
        &self,
        _signing_identity: &SigningIdentity,
        _timestamp: Option<MlsTime>,
        _context: MemberValidationContext<'_>,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    fn validate_external_sender(
        &self,
        _signing_identity: &SigningIdentity,
        _timestamp: Option<MlsTime>,
        _extensions: Option<&ExtensionList>,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    fn identity(
        &self,
        signing_identity: &SigningIdentity,
        _extensions: &ExtensionList,
    ) -> Result<Vec<u8>, Self::Error> {
        Ok(signing_identity.signature_key.as_bytes().to_vec())
    }

    fn valid_successor(
        &self,
        _predecessor: &SigningIdentity,
        _successor: &SigningIdentity,
        _extensions: &ExtensionList,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }

    fn supported_types(&self) -> Vec<CredentialType> {
        vec![
            CredentialType::BASIC,
            CredentialType::new(CP.credential_type()),
        ]
    }
}

fn permissive_client(name: &[u8]) -> Client<impl MlsConfig + use<>> {
    let crypto = RustCryptoProvider::default();
    let suite = crypto.cipher_suite_provider(SUITE_1).expect("suite 1");
    let (secret, public) = suite.signature_key_generate().expect("key");
    let signing_identity = SigningIdentity::new(
        BasicCredential::new(name.to_vec()).into_credential(),
        public,
    );
    Client::builder()
        .identity_provider(Permissive)
        .crypto_provider(crypto)
        .extension_type(APP_DATA_DICTIONARY)
        .signing_identity(signing_identity, secret, SUITE_1)
        .build()
}

/// RFC 9420 §12.2 and decision mimid-1wgh.4.81.15: an external resync may
/// not replace a `did_webvh` leaf by a BasicCredential of the same user
/// URI. mls-rs builds and signs the Commit; mimi-mls refuses it as a
/// Member and as an Observer.
#[test]
fn an_external_resync_from_did_webvh_to_basic_is_not_a_successor() {
    let mut bob = device(BOB);
    bob.support_did_webvh(CP);
    let mut alice_d1 = device(b"unset");
    let log = alice_log(&[key(&alice_d1)]);
    alice_d1
        .set_did_webvh_credential(CP, log.credential().expect("credential"))
        .expect("d1");

    let mut b = Member::create(&bob, b"room", &[], &[]).expect("create");
    let alice_kp = alice_d1
        .key_package(KeyPackageKind::OneTime)
        .expect("alice KeyPackage");
    let bundle = b
        .commit(&bob, &[&alice_kp], &[], &[], no_components)
        .expect("add alice");
    b.merge_pending_commit(&bob).expect("merge");
    let tree = b.ratchet_tree().expect("tree");
    let group_info = bundle.group_info;
    assert_eq!(
        b.members(),
        vec![(0, BOB.to_vec()), (1, ALICE.as_bytes().to_vec())]
    );

    // A BasicCredential naming Alice's user URI, removing her did_webvh
    // leaf 1. mls-rs signs this valid external Commit.
    let mut leaf_extensions = ExtensionList::new();
    leaf_extensions.set(Extension::new(
        APP_DATA_DICTIONARY,
        LEAF_LISTS_HEADS.to_vec(),
    ));
    let joiner = permissive_client(ALICE.as_bytes());
    let (_, commit) = joiner
        .external_commit_builder()
        .expect("builder")
        .with_removal(1)
        .with_leaf_node_extensions(leaf_extensions)
        .with_tree_data(ExportedTree::from_bytes(&tree).expect("tree").into_owned())
        .build(MlsMessage::from_bytes(&group_info).expect("GroupInfo"))
        .expect("external Commit");
    let commit = commit.to_bytes().expect("encode");

    let refused = b.process(&bob, &commit, no_components);
    assert!(
        matches!(
            refused,
            Err(MemberError::DidWebvh(DidWebvhError::NotASuccessor))
        ),
        "{refused:?}"
    );

    let hub_store = Store::open_in_memory().expect("store");
    let ObserverStart { mut observer, .. } =
        Observer::from_group_info(&hub_store, &group_info, Some(&tree)).expect("observer");
    observer.enforce_did_webvh(CP).expect("the rules");
    let refused = observer.process(&hub_store, &commit, no_components);
    assert!(
        matches!(
            refused,
            Err(ObserverError::DidWebvh(DidWebvhError::NotASuccessor))
        ),
        "{refused:?}"
    );
}
