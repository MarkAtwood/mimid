//! `Member::set_padding`: RFC 9420 §6.3.1 padding of the PrivateMessages
//! a member sends (decision mimid-1wgh.236; bead mimid-7n7n.23.9).
//!
//! Oracles: mls-rs, an independent implementation, decrypts each padded
//! message to the bytes sent; the `ciphertext` length is read out of the
//! TLS encoding by hand, from the RFC 9420 §6 and §6.3 presentation
//! language, not through either library.

use std::path::{Path, PathBuf};

use mimi_mls::member::{Member, WelcomeJoin};
use mimi_mls::{Identity, KeyPackageKind, Store};
use mls_rs::group::ReceivedMessage;
use mls_rs::identity::SigningIdentity;
use mls_rs::identity::basic::{BasicCredential, BasicIdentityProvider};
use mls_rs::{CipherSuite, CipherSuiteProvider, Client, CryptoProvider, MlsMessage};
use mls_rs_crypto_rustcrypto::RustCryptoProvider;

/// RFC 9420 suite 1: `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`.
const SUITE_1: CipherSuite = CipherSuite::CURVE25519_AES128;

/// The bucket the self room uses (decision mimid-1wgh.236).
const BLOCK: usize = 2048;

fn db_path(name: &str) -> PathBuf {
    let path =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("member_padding-{name}.sqlite"));
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => panic!("cannot remove stale {}: {e}", path.display()),
    }
    path
}

fn open(path: &Path) -> Store {
    Store::open(path).expect("open store")
}

fn mls_rs_client() -> Client<impl mls_rs::client_builder::MlsConfig> {
    let crypto = RustCryptoProvider::default();
    let suite = crypto
        .cipher_suite_provider(SUITE_1)
        .expect("mls-rs supports suite 1");
    let (secret, public) = suite
        .signature_key_generate()
        .expect("mls-rs signature key");
    let signing_identity = SigningIdentity::new(
        BasicCredential::new(b"oracle".to_vec()).into_credential(),
        public,
    );
    Client::builder()
        .identity_provider(BasicIdentityProvider)
        .crypto_provider(crypto)
        .signing_identity(signing_identity, secret, SUITE_1)
        .build()
}

/// A QUIC-style variable-length integer (RFC 9420 §2.1.2) at `at`: its
/// value and the offset after it.
fn varint(bytes: &[u8], at: usize) -> (usize, usize) {
    let first = bytes[at];
    let len = 1usize << (first >> 6);
    let mut value = usize::from(first & 0x3f);
    for b in &bytes[at + 1..at + len] {
        value = (value << 8) | usize::from(*b);
    }
    (value, at + len)
}

/// The length of the `ciphertext` of the PrivateMessage in `message`, an
/// MLSMessage (RFC 9420 §6: `version` u16, `wire_format` u16 = 2; §6.3:
/// `group_id<V>`, `epoch` u64, `content_type` u8,
/// `authenticated_data<V>`, `encrypted_sender_data<V>`,
/// `ciphertext<V>`).
fn ciphertext_len(message: &[u8]) -> usize {
    assert_eq!(
        &message[..4],
        &[0x00, 0x01, 0x00, 0x02],
        "mls10 PrivateMessage"
    );
    let (group_id, at) = varint(message, 4);
    let at = at + group_id + 8 + 1;
    let (aad, at) = varint(message, at);
    let (sender_data, at) = varint(message, at + aad);
    let (ciphertext, at) = varint(message, at + sender_data);
    assert_eq!(
        at + ciphertext,
        message.len(),
        "nothing after the ciphertext"
    );
    ciphertext
}

/// With a block set, a short and a long message encrypt to ciphertexts of
/// the same length, a multiple of the block, which mls-rs decrypts; the
/// block survives a reload; 0 pads nothing again.
#[test]
fn padded_messages_are_one_size_and_decrypt_elsewhere() {
    let path = db_path("padding");
    let bob = Identity::generate(b"bob", open(&path)).expect("identity");
    let public_key = bob.signature_public_key().to_vec();
    let mut alice = mls_rs_client()
        .create_group(Default::default(), Default::default(), None)
        .expect("mls-rs group");
    let key_package = bob
        .key_package(KeyPackageKind::OneTime)
        .expect("KeyPackage");
    let mut wrapped = vec![0x00, 0x01, 0x00, 0x05];
    wrapped.extend_from_slice(&key_package);
    let output = alice
        .commit_builder()
        .add_member(MlsMessage::from_bytes(&wrapped).expect("KeyPackage"))
        .expect("add")
        .build()
        .expect("commit");
    alice.apply_pending_commit().expect("apply");
    let welcome = output.welcome_messages[0].to_bytes().expect("encode");
    let WelcomeJoin { mut member, .. } = Member::join_welcome(&bob, &welcome, None).expect("join");
    assert_eq!(member.padding(), 0, "none by default");

    let mut decrypts = |member: &mut Member, identity: &Identity, data: &[u8]| -> usize {
        let message = member.send(identity, data, &[]).expect("send");
        let received = alice
            .process_incoming_message(MlsMessage::from_bytes(&message).expect("decode"))
            .expect("mls-rs decrypts");
        let ReceivedMessage::ApplicationMessage(description) = received else {
            panic!("an application message");
        };
        assert_eq!(description.data(), data);
        ciphertext_len(&message)
    };

    let short = [7u8; 10];
    let long = [9u8; 1200];
    let unpadded = (
        decrypts(&mut member, &bob, &short),
        decrypts(&mut member, &bob, &long),
    );
    assert_ne!(unpadded.0, unpadded.1, "unpadded sizes follow the data");

    member.set_padding(&bob, BLOCK).expect("set");
    member.set_padding(&bob, BLOCK).expect("again, a no-op");
    assert_eq!(member.padding(), BLOCK);
    let short_padded = decrypts(&mut member, &bob, &short);
    let long_padded = decrypts(&mut member, &bob, &long);
    eprintln!("ciphertext: unpadded {unpadded:?}, padded {short_padded} and {long_padded}");
    assert_eq!(short_padded, long_padded, "one size");
    assert_eq!(short_padded % BLOCK, 0, "a multiple of the block");
    assert!(short_padded > unpadded.0);

    // Kept with the group state.
    let group_id = member.group_id().to_vec();
    drop(member);
    drop(bob);
    let bob = Identity::load(b"bob", &public_key, open(&path)).expect("reload");
    let mut member = Member::load(&bob, &group_id).expect("load");
    assert_eq!(member.padding(), BLOCK, "kept across a reload");
    assert_eq!(decrypts(&mut member, &bob, &short), short_padded);

    member.set_padding(&bob, 0).expect("off");
    assert_eq!(decrypts(&mut member, &bob, &short), unpadded.0);
}
