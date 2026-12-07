//! A component listed in one group's leaf only (docs/design/self-room.md
//! §3.4; bead mimid-7n7n.23.1).
//!
//! mls-extensions-11 §5: once a component is in the GroupContext's
//! `app_components`, every LeafNode in the group must list it. A LeafNode
//! set at creation or by an external Commit is the joiner's own choice
//! (§4.6: "can be set when the object is created"); RFC 9420 §12.4.3.2
//! builds an external joiner's leaf without any KeyPackage. So a device can
//! list a component in the leaves of the groups that need it and leave it
//! out of the KeyPackages that peers in every other room see.
//!
//! Oracle: the leaves are read from the ratchet tree and the KeyPackages
//! by OpenMLS's own decoders, and the expected lists follow from what each
//! test passes in, not from the code under test. The GroupContext data is
//! hand-encoded below.

#![forbid(unsafe_code)]

use mimi_mls::member::{ComponentOp, ExternalJoin, Incoming, Member, MemberError};
use mimi_mls::mls_didwebvh::controller::{DidLog, Parameters, UpdateKey};
use mimi_mls::mls_didwebvh::{CodePoints, PublicKey};
use mimi_mls::observer::{Observed, Observer, ObserverStart};
use mimi_mls::tls_codec::{Deserialize, Serialize};
use mimi_mls::{ErrorSource, Identity, KeyPackageKind, Store};
use openmls::component::{ComponentId, ComponentsList};
use openmls::prelude::{
    Ciphersuite, Extensions, GroupId, KeyPackageIn, LeafNode, OpenMlsProvider, ProtocolVersion,
    RatchetTreeIn,
};
use openmls_rust_crypto::OpenMlsRustCrypto;

/// mls-extensions-11 §5: the `app_components` component id.
const APP_COMPONENTS: ComponentId = 0x0001;

/// The self-room marker (docs/design/self-room.md §3.4): a private-use
/// component id (mls-extensions-11 §7.5) that no built-in list names.
const MARKER: ComponentId = 0xF023;

/// mls-extensions-11 §5 ComponentsList, hand-encoded: the GroupContext's
/// `app_components` requirement, the marker alone.
const APP_COMPONENTS_MARKER: [u8; 3] = [
    0x02, // ComponentID component_ids<V>: 2 bytes
    0xF0, 0x23, // ComponentID 0xF023
];

/// The marker's data, `MimidSelfRoom { uint8 version = 1; }` (self-room.md
/// §3.4).
const MARKER_DATA: [u8; 1] = [
    0x01, // version
];

const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

const ALICE: &[u8] = b"mimi://a.example/u/alice";

fn device() -> Identity {
    Identity::generate(ALICE, Store::open_in_memory().expect("store")).expect("identity")
}

/// The GroupContext components of a self room: `app_components` requiring
/// the marker, and the marker itself.
fn marked() -> [(ComponentId, Vec<u8>); 2] {
    [
        (APP_COMPONENTS, APP_COMPONENTS_MARKER.to_vec()),
        (MARKER, MARKER_DATA.to_vec()),
    ]
}

fn no_components(
    component_id: u16,
    _current: Option<&[u8]>,
    _op: ComponentOp<'_>,
) -> Result<Option<Vec<u8>>, ErrorSource> {
    Err(format!("unexpected AppDataUpdate for {component_id:#06x}").into())
}

/// The `app_components` list of a LeafNode's `app_data_dictionary`, or an
/// empty list without one (mls-extensions-11 §5).
fn listed(extensions: &Extensions<LeafNode>) -> Vec<ComponentId> {
    extensions
        .app_data_dictionary()
        .and_then(|extension| extension.dictionary().get(&APP_COMPONENTS))
        .map(|bytes| {
            ComponentsList::tls_deserialize_exact(bytes)
                .expect("ComponentsList")
                .ids()
                .to_vec()
        })
        .unwrap_or_default()
}

/// One leaf of a ratchet tree: the (signature key, encryption key,
/// credential, `app_components` list).
type TreeLeaf = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<ComponentId>);

/// Each leaf of `member`'s ratchet tree.
fn leaves(member: &Member) -> Vec<TreeLeaf> {
    let crypto = OpenMlsRustCrypto::default();
    RatchetTreeIn::tls_deserialize_exact(member.ratchet_tree().expect("tree"))
        .expect("decode tree")
        .into_verified(
            SUITE,
            crypto.crypto(),
            &GroupId::from_slice(member.group_id()),
        )
        .expect("tree")
        .leaves()
        .map(|leaf| {
            (
                leaf.signature_key().as_slice().to_vec(),
                leaf.encryption_key()
                    .tls_serialize_detached()
                    .expect("encode"),
                leaf.credential().serialized_content().to_vec(),
                listed(leaf.extensions()),
            )
        })
        .collect()
}

/// `identity`'s own leaf in `member`'s tree.
fn own_leaf(member: &Member, identity: &Identity) -> (Vec<u8>, Vec<u8>, Vec<ComponentId>) {
    let (_, encryption_key, credential, components) = leaves(member)
        .into_iter()
        .find(|(key, ..)| key == identity.signature_public_key())
        .expect("own leaf");
    (encryption_key, credential, components)
}

/// The `app_components` list of a KeyPackage's LeafNode.
fn key_package_lists(key_package: &[u8]) -> Vec<ComponentId> {
    let crypto = OpenMlsRustCrypto::default();
    let key_package = KeyPackageIn::tls_deserialize_exact(key_package)
        .expect("decode KeyPackage")
        .validate(crypto.crypto(), ProtocolVersion::Mls10)
        .expect("valid KeyPackage");
    listed(key_package.leaf_node().extensions())
}

/// Neither kind of `identity`'s KeyPackage lists the marker: a peer in any
/// other room does not learn of it.
fn assert_key_packages_unmarked(identity: &Identity) {
    for kind in [KeyPackageKind::OneTime, KeyPackageKind::LastResort] {
        let key_package = identity.key_package(kind).expect("KeyPackage");
        let components = key_package_lists(&key_package);
        assert!(!components.is_empty(), "the leaf lists the built-ins");
        assert!(!components.contains(&MARKER), "{kind:?}: {components:04x?}");
    }
}

/// A self room created by `d1`, with its epoch-1 GroupInfo and tree for a
/// joiner. The empty Commit is how the creator publishes a GroupInfo.
fn self_room(d1: &Identity) -> (Member, Vec<u8>, Vec<u8>) {
    let mut m1 = Member::create_with_leaf_components(d1, b"self-room", &[], &marked(), &[MARKER])
        .expect("create");
    let bundle = m1
        .commit(d1, &[], &[], &[], no_components)
        .expect("empty Commit");
    m1.merge_pending_commit(d1).expect("merge");
    let tree = m1.ratchet_tree().expect("tree");
    (m1, bundle.group_info, tree)
}

#[test]
fn create_lists_the_group_component_in_this_groups_leaf_only() {
    let d1 = device();

    // Without the per-group list the creator's leaf does not meet the
    // GroupContext it would create (decision mimid-1wgh.4.57).
    let refused = Member::create(&d1, b"self-room", &[], &marked());
    assert!(
        matches!(refused, Err(MemberError::MissingAppComponent(MARKER))),
        "{refused:?}"
    );

    let m1 = Member::create_with_leaf_components(&d1, b"self-room", &[], &marked(), &[MARKER])
        .expect("create");
    assert_eq!(m1.component(MARKER), Some(&MARKER_DATA[..]));
    assert_eq!(
        m1.component(APP_COMPONENTS),
        Some(&APP_COMPONENTS_MARKER[..])
    );
    let (_, _, components) = own_leaf(&m1, &d1);
    assert!(components.contains(&MARKER), "{components:04x?}");

    // The list is the group's, not the identity's: another group and the
    // KeyPackages do not carry it.
    let other = Member::create(&d1, b"ordinary", &[], &[]).expect("create another");
    let (_, _, components) = own_leaf(&other, &d1);
    assert!(!components.contains(&MARKER), "{components:04x?}");
    assert_key_packages_unmarked(&d1);
}

#[test]
fn a_group_leaf_list_refuses_what_an_identity_list_refuses() {
    let d1 = device();
    // app_components is implied (mls-extensions-11 §5), 0x0a0a is GREASE
    // (§7.5), and 0x0020 is a built-in.
    for id in [APP_COMPONENTS, 0x0a0a, 0x0020] {
        let refused =
            Member::create_with_leaf_components(&d1, b"self-room", &[], &marked(), &[MARKER, id]);
        assert!(
            matches!(refused, Err(MemberError::Identity(_))),
            "{id:#06x}: {refused:?}"
        );
    }
    let refused =
        Member::create_with_leaf_components(&d1, b"self-room", &[], &marked(), &[MARKER, MARKER]);
    assert!(
        matches!(refused, Err(MemberError::Identity(_))),
        "{refused:?}"
    );
}

#[test]
fn an_external_join_lists_the_component_its_key_packages_do_not() {
    let d1 = device();
    let d2 = device();
    let (mut m1, group_info, tree) = self_room(&d1);
    let hub_store = Store::open_in_memory().expect("store");
    let ObserverStart { mut observer, .. } =
        Observer::from_group_info(&hub_store, &group_info, Some(&tree)).expect("hub");

    // The identity-wide leaf does not list the marker, so the plain join
    // is refused before anything is stored.
    let refused = Member::join_external(&d2, &group_info, Some(&tree));
    assert!(
        matches!(refused, Err(MemberError::MissingAppComponent(MARKER))),
        "{:?}",
        refused.err()
    );

    let ExternalJoin {
        member: m2,
        commit_bundle,
        ..
    } = Member::join_external_with_leaf_components(
        &d2,
        &group_info,
        Some(&tree),
        &[],
        &[MARKER],
        no_components,
    )
    .expect("external join");

    let Observed::Commit(_) = observer
        .process(&hub_store, &commit_bundle.commit, no_components)
        .expect("the hub accepts the join")
    else {
        panic!("not a Commit");
    };
    let Incoming::Commit(_) = m1
        .process(&d1, &commit_bundle.commit, no_components)
        .expect("d1 accepts the join")
    else {
        panic!("not a Commit");
    };

    for member in [&m1, &m2] {
        let leaves = leaves(member);
        assert_eq!(leaves.len(), 2);
        for (_, _, _, components) in &leaves {
            assert!(components.contains(&MARKER), "{components:04x?}");
        }
    }
    assert_key_packages_unmarked(&d2);
}

#[test]
fn later_commits_and_update_proposals_keep_the_group_leaf_list() {
    let d1 = device();
    let d2 = device();
    let (mut m1, group_info, tree) = self_room(&d1);
    let ExternalJoin {
        member: mut m2,
        commit_bundle,
        ..
    } = Member::join_external_with_leaf_components(
        &d2,
        &group_info,
        Some(&tree),
        &[],
        &[MARKER],
        no_components,
    )
    .expect("external join");
    m1.process(&d1, &commit_bundle.commit, no_components)
        .expect("d1 accepts the join");

    // An empty Commit carries an UpdatePath (RFC 9420 §12.4): d2's leaf is
    // signed again with a new encryption key and the same list.
    let (before, _, _) = own_leaf(&m2, &d2);
    let bundle = m2
        .commit(&d2, &[], &[], &[], no_components)
        .expect("d2 self-update");
    m2.merge_pending_commit(&d2).expect("merge");
    m1.process(&d1, &bundle.commit, no_components)
        .expect("d1 accepts");
    let (after, _, components) = own_leaf(&m2, &d2);
    assert_ne!(before, after, "the path replaced d2's leaf");
    assert!(components.contains(&MARKER), "{components:04x?}");

    // An Update proposal (propose_credential_update) that d1 commits.
    let before = after;
    let proposal = m2.propose_credential_update(&d2).expect("Update proposal");
    let Incoming::Proposal { .. } = m1
        .process(&d1, &proposal, no_components)
        .expect("d1 stores the proposal")
    else {
        panic!("not a proposal");
    };
    let bundle = m1
        .commit(&d1, &[], &[], &[], no_components)
        .expect("d1 commits the Update");
    m1.merge_pending_commit(&d1).expect("merge");
    m2.process(&d2, &bundle.commit, no_components)
        .expect("d2 accepts");
    let (after, _, components) = own_leaf(&m2, &d2);
    assert_ne!(before, after, "the Update replaced d2's leaf");
    assert!(components.contains(&MARKER), "{components:04x?}");

    // d1's own path in that Commit kept its list too, in both views.
    for member in [&m1, &m2] {
        for (_, _, _, components) in leaves(member) {
            assert!(components.contains(&MARKER), "{components:04x?}");
        }
    }
    assert_key_packages_unmarked(&d1);
    assert_key_packages_unmarked(&d2);
}

const CP: CodePoints = CodePoints::DEFAULT;

fn log_time(s: u32) -> String {
    format!("2026-12-03T09:00:{s:02}Z")
}

#[test]
fn a_commit_carrying_a_newer_did_webvh_credential_keeps_the_group_leaf_list() {
    let mut d1 = device();
    let d1_key: PublicKey = d1.signature_public_key().try_into().expect("Ed25519 key");
    let first = UpdateKey::from_seed(&[10; 32]);
    let second = UpdateKey::from_seed(&[11; 32]);
    let third = UpdateKey::from_seed(&[12; 32]);
    let mut log = DidLog::create(
        "example.com",
        "alice",
        &log_time(1),
        &Parameters {
            update_keys: Some(vec![first.multikey()]),
            next_key_hashes: Some(vec![second.key_hash()]),
            portable: false,
        },
        &first,
        &[d1_key],
    )
    .expect("log v1");
    d1.set_did_webvh_credential(CP, log.credential().expect("credential"))
        .expect("d1 takes v1");

    let mut m1 = Member::create_with_leaf_components(&d1, b"self-room", &[], &marked(), &[MARKER])
        .expect("create");
    let (_, v1_credential, components) = own_leaf(&m1, &d1);
    assert!(components.contains(&MARKER), "{components:04x?}");
    // The record component is the identity's, and stays beside the
    // group's (decision mimid-1wgh.4.81.33).
    assert!(
        components.contains(&CP.heads_component()),
        "{components:04x?}"
    );

    log.append(
        &log_time(2),
        &Parameters {
            update_keys: Some(vec![second.multikey()]),
            next_key_hashes: Some(vec![third.key_hash()]),
            portable: false,
        },
        &second,
        &[d1_key],
    )
    .expect("log v2");
    d1.set_did_webvh_credential(CP, log.credential().expect("credential"))
        .expect("d1 takes v2");

    // Member::commit puts the newer credential in the UpdatePath's leaf
    // (draft-atwood-mls-didwebvh-credential-00 §Revoking a Device, step 2).
    m1.commit(&d1, &[], &[], &[], no_components)
        .expect("Commit with the new credential");
    m1.merge_pending_commit(&d1).expect("merge");
    let (_, v2_credential, components) = own_leaf(&m1, &d1);
    assert_ne!(v1_credential, v2_credential, "the leaf carries v2");
    assert!(components.contains(&MARKER), "{components:04x?}");
    assert!(
        components.contains(&CP.heads_component()),
        "{components:04x?}"
    );
    assert_key_packages_unmarked(&d1);
}
