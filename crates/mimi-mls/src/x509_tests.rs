//! `x509` credentials (RFC 9420 §5.3) in groups: a [`Member`] refuses a
//! leaf whose end entity is not bound to its key or that is not a valid
//! successor, keeps one whose chain does not validate and reports it
//! ([`Member::x509_members`]; decisions mimid-1wgh.189, mimid-1wgh.190),
//! and an identity lists `x509` only with a trust store (bead
//! mimid-7yn7.4.1.3).
//!
//! The clients' keys are the fixtures' Ed25519 keys
//! (tests/fixtures/x509/generate.py), written into each client's store
//! with OpenMLS's own key pair type, which needs this crate's private
//! store access; hence a unit test.

use openmls::prelude::{BasicCredential, Credential, CredentialType, OpenMlsProvider as _};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::types::SignatureScheme;
use tls_codec::Deserialize as _;

use crate::member::{ComponentOp, Incoming, Member, MemberError, WelcomeJoin, X509Member};
use crate::observer::{Observer, ObserverStart};
use crate::wire::{KeyPackage, RequiredCapabilities};
use crate::x509::{ChainProblem, TrustStore, X509Credential, X509Error};
use crate::{Error, ErrorSource, Identity, KeyPackageKind, Store};

/// 2026-06-01T00:00:00Z (see tests/x509_credential.rs).
const NOW: u64 = 1_780_272_000;
/// 2026-02-01T00:00:00Z, inside expired.der's validity.
const BEFORE_EXPIRY: u64 = 1_769_904_000;

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/x509/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn ec_trust() -> TrustStore {
    TrustStore::new(&[fixture("ec-root.der")], &[fixture("ec-int.der")]).expect("trust store")
}

fn other_trust() -> TrustStore {
    TrustStore::new(&[fixture("other-root.der")], &[]).expect("trust store")
}

fn no_components(
    component_id: u16,
    _current: Option<&[u8]>,
    _op: ComponentOp<'_>,
) -> Result<Option<Vec<u8>>, ErrorSource> {
    Err(format!("unexpected AppDataUpdate for {component_id:#06x}").into())
}

/// A client whose signature key is the fixture `name`'s Ed25519 key, with
/// the fixture's certificate (and ec-int) as its `x509` credential, set at
/// `at`, and `trust` to check others with.
fn x509_client(name: &str, trust: TrustStore, at: u64) -> Identity {
    let mut identity = keyed_client(name);
    identity.support_x509(trust);
    let credential =
        X509Credential::new(vec![fixture(&format!("{name}.der")), fixture("ec-int.der")])
            .expect("credential");
    identity
        .set_x509_credential(credential, at)
        .expect("own credential");
    identity
}

/// A BasicCredential client whose key is the fixture `name`'s key.
fn keyed_client(name: &str) -> Identity {
    let seed = fixture(&format!("{name}.ed25519"));
    let certificate = X509Credential::new(vec![fixture(&format!("{name}.der"))]).expect("cert");
    // The public key: the one the end entity binds, found by trying the
    // fixture's own key against it.
    let public = public_key_of(&certificate);
    let store = Store::open_in_memory().expect("store");
    SignatureKeyPair::from_raw(SignatureScheme::ED25519, seed, public.clone())
        .store(store.provider().storage())
        .expect("store the key pair");
    Identity::load(b"", &public, store).expect("load")
}

/// The Ed25519 key of an end entity: the last 32 octets of its
/// subjectPublicKeyInfo (RFC 8410 §4), checked by the binding itself.
fn public_key_of(certificate: &X509Credential) -> Vec<u8> {
    const PREFIX: [u8; 12] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    let der = certificate.certificates()[0].cert_data();
    let at = der
        .windows(PREFIX.len())
        .position(|w| w == PREFIX)
        .expect("an Ed25519 SPKI");
    let key = der[at + PREFIX.len()..at + PREFIX.len() + 32].to_vec();
    certificate.check_binding(&key).expect("the key is bound");
    key
}

fn basic_client(name: &[u8], trust: Option<TrustStore>) -> Identity {
    let mut identity =
        Identity::generate(name, Store::open_in_memory().expect("store")).expect("identity");
    if let Some(trust) = trust {
        identity.support_x509(trust);
    }
    identity
}

/// alice creates a group and adds `joiner`; returns both members.
fn group_with(alice: &Identity, joiner: &Identity) -> (Member, Member) {
    let mut alice_group = Member::create(alice, b"x509-room", &[], &[]).expect("create");
    let key_package = joiner
        .key_package(KeyPackageKind::OneTime)
        .expect("key package");
    let bundle = alice_group
        .commit(alice, &[&key_package], &[], &[], no_components)
        .expect("add");
    alice_group.merge_pending_commit(alice).expect("merge");
    let WelcomeJoin { member, .. } = Member::join_welcome(
        joiner,
        &bundle.welcome.expect("Welcome"),
        Some(&alice_group.ratchet_tree().expect("tree")),
    )
    .expect("join");
    (alice_group, member)
}

#[test]
fn an_x509_member_joins_is_known_by_its_uri_san_and_validates() {
    let alice = basic_client(b"mimi://a.example/u/alice", Some(ec_trust()));
    let bob = x509_client("bob", ec_trust(), NOW);
    assert_eq!(bob.identity(), b"mimi://a.example/u/bob");
    let (alice_group, bob_group) = group_with(&alice, &bob);
    let bob_leaf = bob_group.own_leaf_index();
    assert!(
        alice_group
            .members()
            .contains(&(bob_leaf, b"mimi://a.example/u/bob".to_vec()))
    );
    let reported = alice_group.x509_members(&ec_trust(), NOW);
    let [
        X509Member {
            leaf,
            user,
            problem,
            ..
        },
    ] = reported.as_slice()
    else {
        panic!("one x509 member: {reported:?}");
    };
    assert_eq!(*leaf, bob_leaf);
    assert_eq!(user.as_deref(), Some("mimi://a.example/u/bob"));
    assert_eq!(*problem, None);
    // The joiner sees its own x509 leaf, and not alice's BasicCredential.
    let own = bob_group.x509_members(&ec_trust(), NOW);
    assert_eq!(own.len(), 1);
    assert_eq!(own[0].leaf, bob_leaf);
}

#[test]
fn a_member_whose_certificate_expires_is_kept_and_reported() {
    // Decision mimid-1wgh.189: valid when it joined, expired later.
    let alice = basic_client(b"mimi://a.example/u/alice", Some(ec_trust()));
    let carol = x509_client("expired", ec_trust(), BEFORE_EXPIRY);
    let (alice_group, carol_group) = group_with(&alice, &carol);
    assert_eq!(
        alice_group.x509_members(&ec_trust(), BEFORE_EXPIRY)[0].problem,
        None
    );
    let later = alice_group.x509_members(&ec_trust(), NOW);
    assert_eq!(later[0].problem, Some(ChainProblem::Expired { index: 0 }));
    assert_eq!(later[0].leaf, carol_group.own_leaf_index());
    assert_eq!(alice_group.members().len(), 2, "carol is still a member");
}

#[test]
fn a_member_whose_chain_does_not_validate_is_accepted_and_reported() {
    // Decision mimid-1wgh.190: alice's only anchor is other-root, so bob's
    // chain does not validate for her; the Commit and the join succeed.
    let alice = basic_client(b"mimi://a.example/u/alice", Some(other_trust()));
    let bob = x509_client("bob", ec_trust(), NOW);
    let (alice_group, _bob_group) = group_with(&alice, &bob);
    let reported = alice_group.x509_members(&other_trust(), NOW);
    assert!(
        matches!(
            reported[0].problem,
            Some(ChainProblem::Untrusted { .. } | ChainProblem::UntrustedPolicy(_))
        ),
        "{reported:?}"
    );
    assert_eq!(reported[0].user.as_deref(), Some("mimi://a.example/u/bob"));
}

#[test]
fn a_leaf_whose_end_entity_is_not_its_key_is_refused() {
    // RFC 9420 §5.3's MUST is not softened (decision mimid-1wgh.190):
    // mallory's KeyPackage carries alice's certificate over its own key.
    let alice = basic_client(b"mimi://a.example/u/alice", Some(ec_trust()));
    let mut mallory = basic_client(b"mallory", Some(ec_trust()));
    let stolen =
        X509Credential::new(vec![fixture("alice.der"), fixture("ec-int.der")]).expect("cert");
    mallory.set_credential_unchecked(Credential::new(CredentialType::X509, stolen.content()));
    let key_package = mallory
        .key_package(KeyPackageKind::OneTime)
        .expect("key package");
    let mut group = Member::create(&alice, b"x509-room", &[], &[]).expect("create");
    let refused = group.commit(&alice, &[&key_package], &[], &[], no_components);
    assert!(
        matches!(refused, Err(MemberError::X509(X509Error::KeyMismatch))),
        "{refused:?}"
    );
    assert_eq!(group.members().len(), 1);
}

#[test]
fn a_welcome_signed_by_a_stolen_certificate_names_no_inviter() {
    // Bead mimid-hehk.15: the previews check the signer's leaf as the join
    // does (RFC 9420 §5.3). mallory's leaf carries alice's certificate over
    // mallory's own key, so it must not be named as alice.
    let mut mallory = basic_client(b"mallory", Some(ec_trust()));
    let stolen =
        X509Credential::new(vec![fixture("alice.der"), fixture("ec-int.der")]).expect("cert");
    mallory.set_credential_unchecked(Credential::new(CredentialType::X509, stolen.content()));
    let bob = x509_client("bob", ec_trust(), NOW);
    let mut group = Member::create(&mallory, b"x509-room", &[], &[]).expect("create");
    let key_package = bob
        .key_package(KeyPackageKind::OneTime)
        .expect("key package");
    let bundle = group
        .commit(&mallory, &[&key_package], &[], &[], no_components)
        .expect("add bob");
    group.merge_pending_commit(&mallory).expect("merge");
    let welcome = bundle.welcome.expect("Welcome");
    let tree = group.ratchet_tree().expect("tree");

    let sender = Member::welcome_sender(&bob, &welcome, Some(&tree));
    assert!(
        matches!(sender, Err(MemberError::X509(X509Error::KeyMismatch))),
        "{sender:?}"
    );
    let details = Member::welcome_details(&bob, &welcome, Some(&tree));
    assert!(
        matches!(details, Err(MemberError::X509(X509Error::KeyMismatch))),
        "{:?}",
        details.map(|details| details.sender)
    );
    let joined = Member::join_welcome(&bob, &welcome, Some(&tree));
    assert!(
        matches!(joined, Err(MemberError::X509(X509Error::KeyMismatch))),
        "{:?}",
        joined.map(|joined| joined.inviter)
    );
}

#[test]
fn a_leaf_whose_x509_credential_does_not_decode_is_refused() {
    let alice = basic_client(b"mimi://a.example/u/alice", Some(ec_trust()));
    let mut mallory = basic_client(b"mallory", Some(ec_trust()));
    // One cert_data of two octets, a null byte and 0xff: not DER.
    mallory.set_credential_unchecked(Credential::new(
        CredentialType::X509,
        vec![0x02, 0x00, 0xff],
    ));
    let key_package = mallory
        .key_package(KeyPackageKind::OneTime)
        .expect("key package");
    let mut group = Member::create(&alice, b"x509-room", &[], &[]).expect("create");
    let refused = group.commit(&alice, &[&key_package], &[], &[], no_components);
    assert!(
        matches!(
            refused,
            Err(MemberError::X509(X509Error::NotDer { index: 0 }))
        ),
        "{refused:?}"
    );
}

#[test]
fn an_update_from_x509_to_basic_is_not_a_successor() {
    // RFC 9420 §5.3.1; decision mimid-1wgh.192.
    let alice = basic_client(b"mimi://a.example/u/alice", Some(ec_trust()));
    let mut bob = x509_client("bob", ec_trust(), NOW);
    let (mut alice_group, mut bob_group) = group_with(&alice, &bob);
    bob.set_credential_unchecked(BasicCredential::new(b"mimi://a.example/u/bob".to_vec()).into());
    let proposal = bob_group.propose_credential_update(&bob).expect("propose");
    let refused = alice_group.process(&alice, &proposal, no_components);
    assert!(
        matches!(refused, Err(MemberError::X509(X509Error::NotASuccessor))),
        "{:?}",
        refused.map(|incoming| matches!(incoming, Incoming::Proposal { .. }))
    );
}

#[test]
fn an_identity_switches_to_x509_only_with_a_bound_valid_credential() {
    let credential =
        X509Credential::new(vec![fixture("bob.der"), fixture("ec-int.der")]).expect("cert");
    // No trust store: it could not check others, so it may not use x509.
    let mut bob = keyed_client("bob");
    assert!(matches!(
        bob.set_x509_credential(credential.clone(), NOW),
        Err(Error::X509(X509Error::TrustStore(_)))
    ));
    // Another client's certificate.
    let mut alice = keyed_client("alice");
    alice.support_x509(ec_trust());
    assert!(matches!(
        alice.set_x509_credential(credential.clone(), NOW),
        Err(Error::X509(X509Error::KeyMismatch))
    ));
    // A chain its own anchors do not validate.
    bob.support_x509(other_trust());
    assert!(matches!(
        bob.set_x509_credential(credential.clone(), NOW),
        Err(Error::X509(X509Error::Chain(
            ChainProblem::Untrusted { .. } | ChainProblem::UntrustedPolicy(_)
        )))
    ));
    bob.support_x509(ec_trust());
    bob.set_x509_credential(credential, NOW).expect("valid");
    assert_eq!(bob.identity(), b"mimi://a.example/u/bob");
}

/// RFC 9420 §11.1 `RequiredCapabilities` asking for the `x509` credential
/// type and nothing else, by hand: `extension_types<V>` empty (0x00),
/// `proposal_types<V>` empty (0x00), `credential_types<V>` of two octets
/// (0x02) holding 0x0002.
fn requiring_x509() -> RequiredCapabilities {
    RequiredCapabilities::tls_deserialize_exact(&[0x00, 0x00, 0x02, 0x00, 0x02][..])
        .expect("RequiredCapabilities")
}

#[test]
fn x509_is_listed_only_with_a_trust_store() {
    // Bead mimid-7yn7.4.1.3: advertising support mimid cannot honour is a
    // claim the group acts on.
    let satisfies = |identity: &Identity| {
        let bytes = identity
            .key_package(KeyPackageKind::OneTime)
            .expect("key package");
        KeyPackage::tls_deserialize_exact(&bytes[..])
            .expect("decode")
            .verify(std::time::SystemTime::now())
            .expect("verify")
            .satisfies(&requiring_x509(), &[crate::wire::CipherSuite::from(0x0001)])
    };
    assert!(!satisfies(&basic_client(b"mimi://a.example/u/alice", None)));
    assert!(satisfies(&basic_client(
        b"mimi://a.example/u/alice",
        Some(ec_trust())
    )));
    assert!(satisfies(&x509_client("bob", ec_trust(), NOW)));
}

#[test]
fn a_key_package_to_add_is_refused_unless_its_chain_validates() {
    let verified = |identity: &Identity| {
        let bytes = identity
            .key_package(KeyPackageKind::OneTime)
            .expect("key package");
        KeyPackage::tls_deserialize_exact(&bytes[..])
            .expect("decode")
            .verify(std::time::SystemTime::now())
            .expect("verify")
    };
    let bob = verified(&x509_client("bob", ec_trust(), NOW));
    let credential = bob.x509(&ec_trust(), NOW).expect("valid").expect("x509");
    assert_eq!(
        credential.user_uri().as_deref(),
        Some("mimi://a.example/u/bob")
    );
    assert!(matches!(
        bob.x509(&other_trust(), NOW),
        Err(X509Error::Chain(
            ChainProblem::Untrusted { .. } | ChainProblem::UntrustedPolicy(_)
        ))
    ));
    let carol = verified(&x509_client("expired", ec_trust(), BEFORE_EXPIRY));
    assert_eq!(
        carol.x509(&ec_trust(), NOW).unwrap_err(),
        X509Error::Chain(ChainProblem::Expired { index: 0 })
    );
    let alice = verified(&basic_client(b"mimi://a.example/u/alice", None));
    assert_eq!(alice.x509(&ec_trust(), NOW), Ok(None));
}

/// RFC 9420 §12.2: a resync's external Commit removes only the joiner's
/// old leaf, and its path leaf must meet the Update successor
/// rules for that leaf. Here the old leaf is `x509`; the joiner has the
/// same signature key but a BasicCredential with the same user URI. The
/// Commit is built and signed by OpenMLS itself, then both a Member and an
/// Observer must refuse it (decision mimid-1wgh.192).
#[test]
fn an_external_resync_from_x509_to_basic_is_not_a_successor() {
    let alice = basic_client(b"mimi://a.example/u/alice", Some(ec_trust()));
    let bob = x509_client("bob", ec_trust(), NOW);
    let (mut alice_group, _bob_group) = group_with(&alice, &bob);
    let bundle = alice_group
        .commit(&alice, &[], &[], &[], no_components)
        .expect("empty Commit");
    alice_group.merge_pending_commit(&alice).expect("merge");
    let group_info = bundle.group_info;
    let tree = alice_group.ratchet_tree().expect("tree");

    // The same key as bob's x509 leaf, a fresh store, and a BasicCredential
    // naming the same MIMI user URI.
    let mut joiner = keyed_client("bob");
    joiner.support_x509(ec_trust());
    joiner
        .set_credential_unchecked(BasicCredential::new(b"mimi://a.example/u/bob".to_vec()).into());
    let joined = Member::join_external(&joiner, &group_info, Some(&tree)).expect("external join");
    assert_eq!(joined.resync_removed, Some(1), "bob's leaf");
    let refused = alice_group.process(&alice, &joined.commit_bundle.commit, no_components);
    assert!(
        matches!(refused, Err(MemberError::X509(X509Error::NotASuccessor))),
        "{refused:?}"
    );

    let store = Store::open_in_memory().expect("store");
    let ObserverStart { mut observer, .. } =
        Observer::from_group_info(&store, &group_info, Some(&tree)).expect("observer");
    let refused = observer.process(&store, &joined.commit_bundle.commit, no_components);
    assert!(
        matches!(
            refused,
            Err(crate::observer::ObserverError::X509(
                X509Error::NotASuccessor
            ))
        ),
        "{refused:?}"
    );
}
