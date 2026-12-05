//! `mimi_mls::member::Member::inspect_group_info`: a GroupInfo read
//! without joining, verified against its ratchet tree (RFC 9420
//! §12.4.3.1: the signature against the signer's leaf; the tree hash
//! against the GroupContext). For a look-up of a room one is not in
//! (docs/design/room-catalogue.md §5; bead mimid-7n7n.41.5).
//!
//! Oracle: an independent MLS implementation, mls-rs. A group of two
//! mls-rs members exports a GroupInfo and its tree; what the inspection
//! reports (group ID, epoch, components, leaves) must be what mls-rs says
//! of its own group. A GroupInfo whose signature is broken, a tree of
//! another epoch, and a missing tree are refused.

use mimi_mls::member::{Member, MemberError};
use mls_rs::client_builder::MlsConfig;
use mls_rs::extension::ExtensionType;
use mls_rs::identity::SigningIdentity;
use mls_rs::identity::basic::{BasicCredential, BasicIdentityProvider};
use mls_rs::{CipherSuite, CipherSuiteProvider, Client, CryptoProvider, Extension, ExtensionList};
use mls_rs_crypto_rustcrypto::RustCryptoProvider;

/// RFC 9420 §17.1: ciphersuite 0x0001.
const SUITE_1: CipherSuite = CipherSuite::CURVE25519_AES128;

/// RFC 9420 §17.1: ciphersuite 0x0003, which mimid does not support.
const SUITE_3: CipherSuite = CipherSuite::CURVE25519_CHACHA;

/// mls-extensions-11 §7.1.1: app_data_dictionary extension type.
const APP_DATA_DICTIONARY: ExtensionType = ExtensionType::new(0x0006);

/// mls-extensions-11 §4.6 AppDataDictionary, hand-encoded: a `safe_aad`
/// (§5) list naming component 0x0020 (protocol-07 §5.4.1 `frank_aad`).
const SAFE_AAD_0020: [u8; 7] = [
    0x06, // ComponentData component_data<V>: 6 bytes
    0x00, 0x02, // component_id = safe_aad
    0x03, // opaque data<V>: 3 bytes
    0x02, //   ComponentsList.component_ids<V>: 2 bytes
    0x00, 0x20, //   ComponentID 0x0020
];

fn client(name: &[u8], suite: CipherSuite) -> Client<impl MlsConfig + use<>> {
    let crypto = RustCryptoProvider::default();
    let provider = crypto.cipher_suite_provider(suite).expect("suite");
    let (secret, public) = provider.signature_key_generate().expect("key");
    let signing_identity = SigningIdentity::new(
        BasicCredential::new(name.to_vec()).into_credential(),
        public,
    );
    Client::builder()
        .identity_provider(BasicIdentityProvider)
        .crypto_provider(crypto)
        .extension_type(APP_DATA_DICTIONARY)
        .signing_identity(signing_identity, secret, suite)
        .build()
}

fn dictionary() -> ExtensionList {
    let mut extensions = ExtensionList::new();
    extensions.set(Extension::new(APP_DATA_DICTIONARY, SAFE_AAD_0020.to_vec()));
    extensions
}

/// What [`group`] gives.
struct Group {
    /// The GroupInfo of epoch 1, without its tree.
    bare: Vec<u8>,
    /// The same, with its tree.
    with_tree: Vec<u8>,
    /// The tree of epoch 1.
    tree: Vec<u8>,
    /// The tree of epoch 0.
    epoch_0_tree: Vec<u8>,
    group_id: Vec<u8>,
}

/// bob's group on `suite`, its GroupContext requiring 0x0020 by
/// [`SAFE_AAD_0020`], with dave added.
fn group(suite: CipherSuite) -> Group {
    let mut bob = client(b"bob", suite)
        .create_group(dictionary(), dictionary(), None)
        .expect("mls-rs creates the group");
    let epoch_0_tree = bob.export_tree().to_bytes().expect("tree");
    let dave = client(b"dave", suite);
    let key_package = dave
        .generate_key_package_message(Default::default(), dictionary(), None)
        .expect("KeyPackage");
    bob.commit_builder()
        .add_member(key_package)
        .expect("add dave")
        .build()
        .expect("commit");
    bob.apply_pending_commit().expect("merge");
    assert_eq!(bob.current_epoch(), 1);
    let bare = bob
        .group_info_message(false)
        .expect("GroupInfo")
        .to_bytes()
        .expect("encode");
    let with_tree = bob
        .group_info_message(true)
        .expect("GroupInfo")
        .to_bytes()
        .expect("encode");
    let tree = bob.export_tree().to_bytes().expect("tree");
    Group {
        bare,
        with_tree,
        tree,
        epoch_0_tree,
        group_id: bob.group_id().to_vec(),
    }
}

/// What mls-rs says of its group is what the inspection reports, with
/// the tree beside the GroupInfo or inside it.
#[test]
fn reports_what_mls_rs_says_of_its_group() {
    let Group {
        bare,
        with_tree,
        tree,
        group_id,
        ..
    } = group(SUITE_1);
    for details in [
        Member::inspect_group_info(&bare, Some(&tree)).expect("beside"),
        Member::inspect_group_info(&with_tree, None).expect("inside"),
    ] {
        assert_eq!(details.group.group_id, group_id);
        assert_eq!(details.group.epoch, 1);
        assert_eq!(details.leaves, 2, "bob and dave");
        assert_eq!(
            details.group.components.into_iter().collect::<Vec<_>>(),
            vec![(0x0002, vec![0x02, 0x00, 0x20])],
            "the safe_aad entry as hand-encoded"
        );
        assert!(details.external_senders.is_empty());
    }
}

/// RFC 9420 §12.4.3.1: a GroupInfo whose signature (its last field) has
/// one bit flipped is refused, as is one whose tree is the group's tree
/// of the epoch before (its hash is not the GroupContext's tree_hash).
#[test]
fn refuses_a_bad_signature_and_a_tree_of_another_epoch() {
    let Group {
        bare,
        tree,
        epoch_0_tree,
        ..
    } = group(SUITE_1);
    let mut forged = bare.clone();
    *forged.last_mut().unwrap() ^= 0x01;
    match Member::inspect_group_info(&forged, Some(&tree)) {
        Err(MemberError::InvalidGroupInfo(source)) => assert!(
            source.to_string().contains("signature"),
            "the signature: {source}"
        ),
        other => panic!("a forged signature: {other:?}"),
    }
    match Member::inspect_group_info(&bare, Some(&epoch_0_tree)) {
        Err(MemberError::InvalidGroupInfo(source)) => assert!(
            source.to_string().contains("tree hash"),
            "the tree hash: {source}"
        ),
        other => panic!("a tree of epoch 0: {other:?}"),
    }
}

/// No tree; a ciphersuite mimid does not use; not a GroupInfo; truncated
/// and trailing bytes.
#[test]
fn refuses_what_cannot_be_inspected() {
    let Group { bare, tree, .. } = group(SUITE_1);
    assert!(matches!(
        Member::inspect_group_info(&bare, None),
        Err(MemberError::MissingRatchetTree)
    ));
    let Group {
        bare: bare_3,
        tree: tree_3,
        ..
    } = group(SUITE_3);
    assert!(matches!(
        Member::inspect_group_info(&bare_3, Some(&tree_3)),
        Err(MemberError::InvalidGroupInfo(_))
    ));
    let key_package = client(b"erin", SUITE_1)
        .generate_key_package_message(Default::default(), Default::default(), None)
        .expect("KeyPackage")
        .to_bytes()
        .expect("encode");
    assert!(matches!(
        Member::inspect_group_info(&key_package, Some(&tree)),
        Err(MemberError::UnexpectedMessage)
    ));
    assert!(matches!(
        Member::inspect_group_info(&bare[..bare.len() - 1], Some(&tree)),
        Err(MemberError::Decode(_))
    ));
    let trailing = [bare.as_slice(), &[0x00]].concat();
    assert!(matches!(
        Member::inspect_group_info(&trailing, Some(&tree)),
        Err(MemberError::Decode(_))
    ));
    assert!(matches!(
        Member::inspect_group_info(&bare, Some(&tree[..tree.len() - 1])),
        Err(MemberError::Decode(_))
    ));
}
