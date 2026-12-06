//! A Commit sent as a SemiPrivateMessage through protocol-07 §5.3
//! `/update` (draft-mahy-mls-semiprivatemessage-08 §3.3; bead
//! mimid-1wgh.4.79.13).
//!
//! No mimid member sends a SemiPrivateMessage yet (bead
//! mimid-1wgh.4.79.3), so the test stands in for the sender: alice's
//! Member builds a real Commit, and the test re-frames its content by
//! hand as §3.1 says, signing it again under the semiprivate wire format
//! (decision mimid-1wgh.4.79.9). The GroupInfo for the new epoch is built
//! by hand too, its transcript hash computed here from RFC 9420 §8.2
//! rather than taken from the code under test, so the hub accepting it
//! shows the hub's state took the Commit in as a SemiPrivateMessage.

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/update.rs"]
mod update;

use common::*;
use mimi_mls::label::{self, LabelSigner};
use mimi_mls::member::{ExternalSender, Member};
use mimi_mls::tls_codec::{Deserialize as _, Serialize as _, VLBytes};
use mimi_mls::wire::{
    ContentType, EXTERNAL_RECEIVERS_COMPONENT, KeyForExternalReceiver, PerMessageKeyAndNonces,
    RECEIVER_LABEL, SemiPrivateContentAAD, SemiPrivateMessage, SemiPrivateMessageContext,
};
use mimi_mls::{Identity, KeyPackageKind};
use mimi_protocol::UpdateResult;
use mimid_server::config::Domain;
use update::*;

/// `mls_semiprivate_message`, as semiprivatemessage-08 §5.1 suggests.
const WIRE_FORMAT_SEMIPRIVATE: [u8; 2] = [0x00, 0x11];

/// RFC 9420 §2.1.2: `bytes` as a variable-size vector.
fn vl(bytes: &[u8]) -> Vec<u8> {
    VLBytes::new(bytes.to_vec())
        .tls_serialize_detached()
        .unwrap()
}

/// Reads one `opaque<V>` from the front of `bytes`, returning it and the
/// rest.
fn take_vl(bytes: &[u8]) -> (Vec<u8>, &[u8]) {
    let mut reader = bytes;
    let value = VLBytes::tls_deserialize(&mut reader).unwrap();
    (value.as_slice().to_vec(), reader)
}

/// RFC 9420 §8.1's GroupContext, split at `confirmed_transcript_hash`:
/// the fields before it, the hash, and the extensions after it.
struct GroupContextParts {
    head: Vec<u8>,
    confirmed_transcript_hash: Vec<u8>,
    tail: Vec<u8>,
}

/// Splits an encoded GroupContext and returns it with the bytes after it.
fn split_group_context(bytes: &[u8]) -> (GroupContextParts, &[u8]) {
    // version, cipher_suite, then group_id<V>, epoch, tree_hash<V>.
    let (_, rest) = take_vl(&bytes[4..]);
    let (_, rest) = take_vl(&rest[8..]);
    let head = bytes[..bytes.len() - rest.len()].to_vec();
    let (confirmed_transcript_hash, rest) = take_vl(rest);
    let (extensions, rest) = take_vl(rest);
    (
        GroupContextParts {
            head,
            confirmed_transcript_hash,
            tail: vl(&extensions),
        },
        rest,
    )
}

/// The hub stages a Commit sent as a SemiPrivateMessage, with its own HPKE
/// key, merges it, and serves the GroupInfo of the epoch it leads to.
#[tokio::test]
async fn a_semiprivate_commit_advances_the_room() {
    const GROUP_ID: &[u8] = b"group-semiprivate-commit";

    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    let hub_key = hub.hpke_public_key().to_vec();

    // A room as `member_room` builds one, which also lists the hub as its
    // only external receiver: component 0x0007 carries the entry, and the
    // room and every leaf list it (mls-extensions-11 §5; bead
    // mimid-1wgh.4.79.8).
    let mut entry = vl(&hub_key);
    entry.extend([0x00, 0x01]); // credential_type: basic
    entry.extend(vl(HUB_IDENTITY));
    let receivers = EXTERNAL_RECEIVERS_COMPONENT;
    let alice = Identity::generate_with_components(
        ALICE,
        mimi_mls::Store::open_in_memory().unwrap(),
        &[receivers],
    )
    .unwrap();
    let bob = Identity::generate_with_components(
        BOB,
        mimi_mls::Store::open_in_memory().unwrap(),
        &[receivers],
    )
    .unwrap();
    let mut components = components(&hub, &members_list(&[ALICE, BOB]));
    let mut listed = ROOM_APP_COMPONENTS[1..].to_vec();
    listed.extend(receivers.to_be_bytes());
    components[0].1 = vl(&listed);
    // After safe_aad (0x0002), before franking_agent (0x0021).
    components.insert(2, (receivers, vl(&entry)));
    let senders = [ExternalSender {
        signature_key: hub.signature_public_key().to_vec(),
        identity: HUB_IDENTITY.to_vec(),
    }];
    let mut alice_group = Member::create(&alice, GROUP_ID, &senders, &components).unwrap();
    let key_package = bob.key_package(KeyPackageKind::OneTime).unwrap();
    let added = alice_group
        .commit(&alice, &[&key_package], &[], &[], no_components)
        .unwrap();
    alice_group.merge_pending_commit(&alice).unwrap();
    let tree = alice_group.ratchet_tree().unwrap();
    hub.create_room(ROOM_ID, ALICE, &added.group_info, &tree)
        .await
        .expect("the room is created");
    let before = hub.public_state(ROOM_ID).await.unwrap();
    assert_eq!(before.epoch, 1);

    // alice's Member commits with an UpdatePath, as a PublicMessage.
    let bundle = alice_group
        .commit(&alice, &[], &[], &[], no_components)
        .unwrap();
    // MLSMessage: version, wire_format mls_public_message, then
    // FramedContent, signature<V> (Ed25519, 64 octets), confirmation_tag<V>
    // and membership_tag<V> (HMAC-SHA256, 32 octets each).
    let public = &bundle.commit[..];
    assert_eq!(&public[..4], [0x00, 0x01, 0x00, 0x01]);
    let tags_at = public.len() - 2 * 33;
    let signature_at = tags_at - 66;
    assert_eq!(public[signature_at..signature_at + 2], [0x40, 0x40]);
    assert_eq!(public[tags_at], 0x20);
    let framed_content = &public[4..signature_at];
    let confirmation_tag = &public[tags_at + 1..tags_at + 33];
    // FramedContent: group_id<V>, epoch, sender (member, leaf 0),
    // authenticated_data<V>, content_type commit, then the Commit.
    let (_, rest) = take_vl(framed_content);
    assert_eq!(&rest[8..13], [0x01, 0x00, 0x00, 0x00, 0x00]);
    let (authenticated_data, rest) = take_vl(&rest[13..]);
    assert_eq!(rest[0], 0x03);
    let commit_body = &rest[1..];

    // The FramedContentTBS under the semiprivate wire format, which alice
    // signs again: the signature binds the wire format (RFC 9420 §6.1).
    let mut tbs = vec![0x00, 0x01];
    tbs.extend(WIRE_FORMAT_SEMIPRIVATE);
    tbs.extend(framed_content);
    tbs.extend(&before.group_context);
    let framed_content_tbs_hash = label::hash(&tbs).unwrap();
    let signature = alice.sign_with_label("FramedContentTBS", &tbs).unwrap();

    // §3.1: the per-message keys sealed to the hub, then the content.
    let keys = PerMessageKeyAndNonces {
        key: vec![0x33; 16].into(),
        nonce: vec![0x44; 12].into(),
        reuse_guard: [1, 2, 3, 4],
        sender_leaf_index: 0,
    };
    let partial_context_hash = keys.partial_context_hash().unwrap();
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
    let mut key_entry = vl(&hub.external_receiver_ref().unwrap());
    key_entry.extend(vl(&sealed.kem_output));
    key_entry.extend(vl(&sealed.ciphertext));
    let key_entry = KeyForExternalReceiver::tls_deserialize_exact(&key_entry).unwrap();
    let aad = SemiPrivateContentAAD {
        group_id: GROUP_ID.to_vec().into(),
        epoch: 1,
        content_type: ContentType::Commit,
        authenticated_data: authenticated_data.clone().into(),
        partial_context_hash: partial_context_hash.clone().into(),
        keys_for_external_receivers: vec![key_entry.clone()],
        framed_content_tbs_hash: framed_content_tbs_hash.clone().into(),
    };
    let mut content = commit_body.to_vec();
    content.extend(vl(&signature));
    content.extend(vl(confirmation_tag));
    content.extend([0x00; 5]); // padding
    let ciphertext = label::aead_seal(
        keys.key.as_slice(),
        &keys.guarded_nonce(),
        &aad.tls_serialize_detached().unwrap(),
        &content,
    )
    .unwrap();
    let frame = SemiPrivateMessage {
        group_id: GROUP_ID.to_vec().into(),
        epoch: 1,
        content_type: ContentType::Commit,
        authenticated_data: authenticated_data.into(),
        partial_context_hash: partial_context_hash.into(),
        keys_for_external_receivers: vec![key_entry],
        framed_content_tbs_hash: framed_content_tbs_hash.into(),
        encrypted_sender_data: vec![0; 8].into(),
        ciphertext: ciphertext.into(),
    };
    let mut commit = vec![0x00, 0x01];
    commit.extend(WIRE_FORMAT_SEMIPRIVATE);
    commit.extend(frame.tls_serialize_detached().unwrap());

    // The GroupInfo of epoch 2. alice's own is for the PublicMessage, so
    // its confirmed_transcript_hash is not the one this Commit leads to.
    // RFC 9420 §8.2: interim = Hash(confirmed || confirmation_tag<V>) of
    // epoch 1, then confirmed = Hash(interim || wire_format ||
    // FramedContent || signature<V>).
    let (epoch1, rest) = split_group_context(&added.group_info[4..]);
    let (_, rest) = take_vl(rest); // extensions<V>
    let (epoch1_tag, _) = take_vl(rest);
    let mut interim = epoch1.confirmed_transcript_hash.clone();
    interim.extend(vl(&epoch1_tag));
    let mut confirmed = label::hash(&interim).unwrap();
    confirmed.extend(WIRE_FORMAT_SEMIPRIVATE);
    confirmed.extend(framed_content);
    confirmed.extend(vl(&signature));
    let confirmed = label::hash(&confirmed).unwrap();

    let (epoch2, rest) = split_group_context(&bundle.group_info[4..]);
    assert_ne!(epoch2.confirmed_transcript_hash, confirmed);
    let (group_info_extensions, _) = take_vl(rest);
    let mut group_context = epoch2.head.clone();
    group_context.extend(vl(&confirmed));
    group_context.extend(&epoch2.tail);
    // GroupInfoTBS: group_context, extensions<V>, confirmation_tag<V>,
    // signer.
    let mut group_info_tbs = group_context.clone();
    group_info_tbs.extend(vl(&group_info_extensions));
    group_info_tbs.extend(vl(confirmation_tag));
    group_info_tbs.extend(0u32.to_be_bytes());
    let group_info_signature = alice
        .sign_with_label("GroupInfoTBS", &group_info_tbs)
        .unwrap();
    let mut group_info = vec![0x00, 0x01, 0x00, 0x04];
    group_info.extend(&group_info_tbs);
    group_info.extend(vl(&group_info_signature));

    let request = commit_request(&commit, None, &group_info, &tree);
    let answer = hub
        .update(
            ROOM_ID,
            &Domain::try_from(DOMAIN.to_owned()).unwrap(),
            &request,
        )
        .await
        .unwrap();
    assert!(
        matches!(response(&answer).0, UpdateResult::Success { .. }),
        "{:?}",
        response(&answer)
    );

    let after = hub.public_state(ROOM_ID).await.unwrap();
    assert_eq!(after.epoch, 2, "the Commit advanced the room");
    assert_eq!(
        after.group_context, group_context,
        "the hub's GroupContext is the one the semiprivate Commit leads to"
    );
    let stored = store.room(ROOM_ID).await.unwrap().unwrap();
    assert_eq!(
        stored.group_info, group_info,
        "the hub serves the new epoch's GroupInfo"
    );

    close_hub(store, hub).await;
}
