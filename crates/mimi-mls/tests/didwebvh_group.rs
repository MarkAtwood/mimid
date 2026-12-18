//! draft-atwood-mls-didwebvh-credential-01 end to end over OpenMLS: two
//! users whose devices carry `did_webvh` credentials share a group, and
//! revoking one of Alice's devices in her log removes it from the group.
//! The virtual-client tests cover one shared key as one leaf in two rooms,
//! and the removal of an emulator by rotating that key: the group rules
//! remove the old leaf (draft-ietf-mls-virtual-clients-02 §5, §6.3, §7.5).
//!
//! Oracles: the logs are written by `mls_didwebvh::controller`, whose
//! output the mls-didwebvh tests check against an independent did:webvh
//! verifier; every expectation (who is a member, which record the group
//! holds) follows from the device keys the test puts in each log, not from
//! the code under test.

#![forbid(unsafe_code)]

use mimi_mls::didwebvh::DidWebvhError;
use mimi_mls::member::{ComponentOp, Incoming, Member, MemberError};
use mimi_mls::mls_didwebvh::controller::{DidLog, Parameters, UpdateKey};
use mimi_mls::mls_didwebvh::{CodePoints, PublicKey};
use mimi_mls::observer::{Observed, Observer, ObserverStart};
use mimi_mls::{ErrorSource, Identity, KeyPackageKind, Store};

const CP: CodePoints = CodePoints::DEFAULT;

fn device() -> Identity {
    Identity::generate(b"unset", Store::open_in_memory().expect("store")).expect("identity")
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

/// A user's controller: update keys with pre-rotation and a recovery key.
struct Controller {
    log: DidLog,
    next: u8,
    recovery: UpdateKey,
}

impl Controller {
    fn create(name: &str, seed: u8, devices: &[PublicKey]) -> Self {
        let first = UpdateKey::from_seed(&[seed; 32]);
        let recovery = UpdateKey::from_seed(&[seed ^ 0xff; 32]);
        let second = UpdateKey::from_seed(&[seed + 1; 32]);
        let log = DidLog::create(
            "example.com",
            name,
            &time(1),
            &Parameters {
                update_keys: Some(vec![first.multikey()]),
                next_key_hashes: Some(vec![second.key_hash(), recovery.key_hash()]),
            },
            &first,
            devices,
        )
        .expect("create");
        Self {
            log,
            next: seed + 1,
            recovery,
        }
    }

    /// Appends an entry listing `devices`, signed by the next update key.
    fn set_devices(&mut self, devices: &[PublicKey]) {
        let signer = UpdateKey::from_seed(&[self.next; 32]);
        let after = UpdateKey::from_seed(&[self.next + 1; 32]);
        let n = u32::try_from(self.log.verified().version_ids().len()).expect("small") + 1;
        self.log
            .append(
                &time(n),
                &Parameters {
                    update_keys: Some(vec![signer.multikey()]),
                    next_key_hashes: Some(vec![after.key_hash(), self.recovery.key_hash()]),
                },
                &signer,
                devices,
            )
            .expect("append");
        self.next += 1;
    }

    fn credential(&self) -> mimi_mls::mls_didwebvh::DidWebvhCredential {
        self.log.credential().expect("credential")
    }
}

struct Room {
    alice: Controller,
    alice_d1: Identity,
    alice_d2: Identity,
    bob_d1: Identity,
    a1: Member,
    a2: Member,
    b1: Member,
    /// The hub's view of the group, enforcing the rules.
    hub: Observer,
    hub_store: Store,
}

/// Alice (devices d1, d2) and Bob (d1) in one group. Alice's d1 carries her
/// v1 log (d1 only), d2 her v2 log (d1 and d2).
fn room() -> Room {
    let mut alice_d1 = device();
    let mut alice_d2 = device();
    let mut bob_d1 = device();

    let mut alice = Controller::create("alice", 10, &[key(&alice_d1)]);
    alice_d1
        .set_did_webvh_credential(CP, alice.credential())
        .expect("alice d1 v1");
    alice.set_devices(&[key(&alice_d1), key(&alice_d2)]);
    alice_d2
        .set_did_webvh_credential(CP, alice.credential())
        .expect("alice d2 v2");
    let bob = Controller::create("bob", 50, &[key(&bob_d1)]);
    bob_d1
        .set_did_webvh_credential(CP, bob.credential())
        .expect("bob d1");

    let mut a1 = Member::create(&alice_d1, b"room", &[], &[]).expect("create");
    let heads = a1
        .did_webvh_heads(&alice_d1)
        .expect("heads")
        .expect("record");
    assert_eq!(heads.heads().len(), 1);

    let bob_kp = bob_d1.key_package(KeyPackageKind::OneTime).expect("bob kp");
    let d2_kp = alice_d2
        .key_package(KeyPackageKind::OneTime)
        .expect("d2 kp");
    let bundle = a1
        .commit(&alice_d1, &[&bob_kp, &d2_kp], &[], &[], no_components)
        .expect("add bob and d2");
    a1.merge_pending_commit(&alice_d1).expect("merge");

    // The Commit raised Alice's record to v2 and recorded Bob, although the
    // caller asked only for the Adds (§Expected Heads).
    let heads = a1
        .did_webvh_heads(&alice_d1)
        .expect("heads")
        .expect("record");
    let alice_head = heads.get(alice.log.verified().scid()).expect("alice entry");
    assert_eq!(
        alice_head.version_id(),
        alice.log.verified().head_version_id()
    );
    assert!(alice_head.authorizes(&key(&alice_d2)));
    assert!(heads.get(bob.log.verified().scid()).is_some());

    let tree = a1.ratchet_tree().expect("tree");
    let welcome = bundle.welcome.expect("Welcome");
    let b1 = Member::join_welcome(&bob_d1, &welcome, Some(&tree))
        .expect("bob joins")
        .member;
    let a2 = Member::join_welcome(&alice_d2, &welcome, Some(&tree))
        .expect("alice d2 joins")
        .member;
    let hub_store = Store::open_in_memory().expect("store");
    let ObserverStart { mut observer, .. } =
        Observer::from_group_info(&hub_store, &bundle.group_info, Some(&tree)).expect("hub");
    observer
        .enforce_did_webvh(CP)
        .expect("the hub checks the GroupInfo");
    Room {
        alice,
        alice_d1,
        alice_d2,
        bob_d1,
        a1,
        a2,
        b1,
        hub: observer,
        hub_store,
    }
}

#[test]
fn two_users_share_a_group_and_a_revocation_removes_a_device() {
    let Room {
        mut alice,
        mut alice_d1,
        alice_d2,
        bob_d1,
        mut a1,
        mut a2,
        mut b1,
        mut hub,
        hub_store,
    } = room();

    // Messages flow.
    let message = a1.send(&alice_d1, b"hello bob", &[]).expect("send");
    let received = b1
        .process(&bob_d1, &message, no_components)
        .expect("bob reads");
    assert!(
        matches!(received, Incoming::Application { ref data, .. } if data == b"hello bob"),
        "{received:?}"
    );
    let members = b1.did_webvh_members(&bob_d1);
    assert_eq!(members.len(), 3);

    // Alice revokes d2: her controller appends v3 listing d1 only, and d1
    // takes the new log.
    let d2_leaf = a2.own_leaf_index();
    alice.set_devices(&[key(&alice_d1)]);
    alice_d1
        .set_did_webvh_credential(CP, alice.credential())
        .expect("d1 takes v3");

    // d1 commits with no explicit Remove: the rules require one, and the
    // Commit carries it with the new record (§Revoking a Device).
    let bundle = a1
        .commit(&alice_d1, &[], &[], &[], no_components)
        .expect("revocation Commit");
    a1.merge_pending_commit(&alice_d1).expect("merge");

    // The hub, enforcing the same rules, accepts it.
    let Observed::Commit(summary) = hub
        .process(&hub_store, &bundle.commit, no_components)
        .expect("the hub accepts")
    else {
        panic!("not a Commit");
    };
    assert_eq!(summary.removed, vec![d2_leaf]);
    hub.merge_pending_commit(&hub_store).expect("hub merges");

    let Incoming::Commit(summary) = b1
        .process(&bob_d1, &bundle.commit, no_components)
        .expect("bob accepts")
    else {
        panic!("not a Commit");
    };
    assert_eq!(summary.removed, vec![d2_leaf]);
    let Incoming::Commit(summary) = a2
        .process(&alice_d2, &bundle.commit, no_components)
        .expect("d2 sees its removal")
    else {
        panic!("not a Commit");
    };
    assert!(summary.self_removed);
    assert!(!a2.is_active());

    for (member, identity) in [(&a1, &alice_d1), (&b1, &bob_d1)] {
        let heads = member
            .did_webvh_heads(identity)
            .expect("heads")
            .expect("record");
        let head = heads.get(alice.log.verified().scid()).expect("alice");
        assert_eq!(head.version_id(), alice.log.verified().head_version_id());
        assert!(!head.authorizes(&key(&alice_d2)));
        assert_eq!(member.did_webvh_members(identity).len(), 2);
    }

    // The group stays usable.
    let message = b1.send(&bob_d1, b"bye d2", &[]).expect("send");
    assert!(matches!(
        a1.process(&alice_d1, &message, no_components),
        Ok(Incoming::Application { .. })
    ));
}

#[test]
fn a_revoked_devices_old_key_package_cannot_be_added() {
    let Room {
        mut alice,
        mut alice_d1,
        alice_d2,
        bob_d1,
        mut a1,
        a2: _,
        mut b1,
        ..
    } = room();
    // d2's KeyPackage carries the v2 log, which authorizes it.
    let stale = alice_d2
        .key_package(KeyPackageKind::OneTime)
        .expect("stale kp");
    let d2_leaf = 2;
    alice.set_devices(&[key(&alice_d1)]);
    alice_d1
        .set_did_webvh_credential(CP, alice.credential())
        .expect("v3");
    let bundle = a1
        .commit(&alice_d1, &[], &[d2_leaf], &[], no_components)
        .expect("revocation with an explicit Remove");
    a1.merge_pending_commit(&alice_d1).expect("merge");
    b1.process(&bob_d1, &bundle.commit, no_components)
        .expect("bob accepts");

    // §Withheld or Stale Logs: the record keeps v3, so the provider replaying
    // d2's old KeyPackage gets nowhere.
    let refused = b1.commit(&bob_d1, &[&stale], &[], &[], no_components);
    assert!(
        matches!(
            refused,
            Err(MemberError::DidWebvh(DidWebvhError::AddedUnauthorized))
        ),
        "{refused:?}"
    );
}

#[test]
fn a_device_the_log_does_not_list_cannot_take_the_credential() {
    let Room { alice, .. } = room();
    // The provider builds a device of its own and tries to give it Alice's
    // real log, which does not list its key (§Binding to the LeafNode).
    // A client that skips this check is refused by the receivers; see
    // didwebvh_rogue.rs.
    let mut ghost = device();
    let refused = ghost.set_did_webvh_credential(CP, alice.credential());
    assert!(
        matches!(
            refused,
            Err(mimi_mls::Error::DidWebvh(DidWebvhError::NotAuthorized))
        ),
        "{refused:?}"
    );
}

#[test]
fn a_device_not_yet_in_the_record_joins_externally_and_raises_it() {
    let Room {
        mut alice,
        alice_d1,
        mut a1,
        ..
    } = room();
    let group_info = a1
        .commit(&alice_d1, &[], &[], &[], no_components)
        .expect("refresh")
        .group_info;
    a1.merge_pending_commit(&alice_d1).expect("merge");
    let tree = a1.ratchet_tree().expect("tree");

    // Alice adds d3 to her log; d3 tries to join by external Commit.
    let mut alice_d3 = device();
    let d2 = alice
        .log
        .verified()
        .authorized_keys()
        .iter()
        .copied()
        .collect::<Vec<_>>();
    let mut devices = d2;
    devices.push(key(&alice_d3));
    alice.set_devices(&devices);
    alice_d3
        .set_did_webvh_credential(CP, alice.credential())
        .expect("d3");
    // The draft's §Rules say an external Commit cannot change the record,
    // so d3, whose log is newer than the recorded head, could not join. As
    // an app_data_dictionary component the record can be set by an
    // AppDataUpdate in the external Commit (mls-extensions-11 §4.7;
    // decision mimid-1wgh.4.81.33), and d3 raises Alice's entry itself.
    let joined = Member::join_external(&alice_d3, &group_info, Some(&tree)).expect("d3 joins");
    let record = joined
        .member
        .did_webvh_heads(&alice_d3)
        .expect("heads")
        .expect("record");
    let head = record.get(alice.log.verified().scid()).expect("alice");
    assert_eq!(head.version_id(), alice.log.verified().head_version_id());
    a1.process(&alice_d1, &joined.commit_bundle.commit, no_components)
        .expect("d1 accepts the external Commit");
    assert_eq!(
        a1.did_webvh_heads(&alice_d1)
            .expect("heads")
            .expect("record"),
        record
    );
}

/// §Rules: "A committer whose own key the new head does not authorize
/// cannot send that Commit ... Another member has to commit it, for example
/// by committing an Update proposal, sent by one of the user's other
/// devices, that carries the new log." Alice revokes d1 from d2; Bob
/// commits d2's Update and the Commit removes d1.
#[test]
fn another_member_commits_a_revocation_sent_as_an_update_proposal() {
    let Room {
        mut alice,
        mut alice_d1,
        mut alice_d2,
        bob_d1,
        mut a1,
        mut a2,
        mut b1,
        mut hub,
        hub_store,
    } = room();
    let d1_leaf = a1.own_leaf_index();

    // d1 cannot take a log that does not list it, and so cannot commit it
    // (a Commit cannot remove its committer, RFC 9420 §12.2).
    alice.set_devices(&[key(&alice_d2)]);
    let refused = alice_d1.set_did_webvh_credential(CP, alice.credential());
    assert!(
        matches!(
            refused,
            Err(mimi_mls::Error::DidWebvh(DidWebvhError::NotAuthorized))
        ),
        "{refused:?}"
    );

    // d2 takes the new log and proposes it; Bob commits.
    alice_d2
        .set_did_webvh_credential(CP, alice.credential())
        .expect("d2 takes v3");
    let proposal = a2.propose_credential_update(&alice_d2).expect("Update");
    b1.process(&bob_d1, &proposal, no_components)
        .expect("bob stores it");
    a1.process(&alice_d1, &proposal, no_components)
        .expect("d1 stores it");
    hub.process(&hub_store, &proposal, no_components)
        .expect("the hub stores it");
    let bundle = b1
        .commit(&bob_d1, &[], &[], &[], no_components)
        .expect("bob commits the revocation");
    b1.merge_pending_commit(&bob_d1).expect("merge");

    let Observed::Commit(summary) = hub
        .process(&hub_store, &bundle.commit, no_components)
        .expect("the hub accepts")
    else {
        panic!("not a Commit");
    };
    assert_eq!(summary.removed, vec![d1_leaf]);
    let Incoming::Commit(summary) = a2
        .process(&alice_d2, &bundle.commit, no_components)
        .expect("d2 accepts")
    else {
        panic!("not a Commit");
    };
    assert_eq!(summary.removed, vec![d1_leaf]);
    let Incoming::Commit(summary) = a1
        .process(&alice_d1, &bundle.commit, no_components)
        .expect("d1 sees its removal")
    else {
        panic!("not a Commit");
    };
    assert!(summary.self_removed);
    let heads = b1.did_webvh_heads(&bob_d1).expect("heads").expect("record");
    let head = heads.get(alice.log.verified().scid()).expect("alice");
    assert_eq!(head.version_id(), alice.log.verified().head_version_id());
}

/// `Member::leaves` agrees with the accessors it stands in for, for logs
/// of one entry (alice's d1, bob's) and of two (alice's d2), where the
/// SCID comes from the first entry and the DID from the last (bead
/// mimid-7n7n.24).
///
/// Oracle: the controllers' verified logs (SCID, head DID) and each
/// device's signature key; the logs name no user URI, so the identity
/// is empty as `Member::members` says.
#[test]
fn leaves_agree_with_the_logs_and_the_single_accessors() {
    let Room {
        alice,
        alice_d1,
        alice_d2,
        bob_d1,
        b1,
        ..
    } = room();
    let alice_ids = (
        Some(alice.log.verified().scid().to_owned()),
        Some(alice.log.verified().head_did().to_owned()),
    );
    let leaves = b1.leaves(&bob_d1);
    let mut by_key: Vec<_> = leaves
        .iter()
        .map(|l| (l.signature_key.clone(), (l.scid.clone(), l.did.clone())))
        .collect();
    by_key.sort();
    let bob_scid = b1
        .did_webvh_members(&bob_d1)
        .into_iter()
        .find(|(leaf, _)| *leaf == b1.own_leaf_index())
        .map(|(_, scid)| scid);
    let bob_did = b1
        .did_webvh_member_dids(&bob_d1)
        .into_iter()
        .find(|(leaf, _)| *leaf == b1.own_leaf_index())
        .map(|(_, did)| did);
    let mut expected = vec![
        (alice_d1.signature_public_key().to_vec(), alice_ids.clone()),
        (alice_d2.signature_public_key().to_vec(), alice_ids),
        (bob_d1.signature_public_key().to_vec(), (bob_scid, bob_did)),
    ];
    expected.sort();
    assert_eq!(by_key, expected);
    assert!(leaves.iter().all(|l| l.scid.is_some() && l.did.is_some()));
    assert_eq!(
        leaves
            .iter()
            .map(|l| (l.leaf, l.identity.clone()))
            .collect::<Vec<_>>(),
        b1.members()
    );
}

/// draft-ietf-mls-virtual-clients-02 §5: one virtual client is one leaf
/// in each higher-level group. draft-atwood-mls-didwebvh-credential-01
/// §5.3 binds that leaf's signature key to an authorized key of the log;
/// it does not require the key to belong to only one device or to appear
/// in only one group (RFC 9420 §7.3's uniqueness check is per group).
/// So the same shared key, and the same log head, can be the user's one
/// leaf in two rooms. Adding an emulator does not need a log entry: the
/// emulation group admits it (Open Issues 7 and 9).
#[test]
fn one_shared_key_leaf_in_two_rooms() {
    let mut vc = device();
    let mut bob = device();
    let vc_log = Controller::create("alice-vc", 10, &[key(&vc)]);
    vc.set_did_webvh_credential(CP, vc_log.credential())
        .expect("vc takes the log");
    let bob_log = Controller::create("bob", 50, &[key(&bob)]);
    bob.set_did_webvh_credential(CP, bob_log.credential())
        .expect("bob takes the log");

    let mut vc_room1 = Member::create(&vc, b"room-one", &[], &[]).expect("vc creates room one");
    let mut vc_room2 = Member::create(&vc, b"room-two", &[], &[]).expect("vc creates room two");

    let join_bob = |vc_member: &mut Member| {
        let bob_kp = bob.key_package(KeyPackageKind::OneTime).expect("bob kp");
        let bundle = vc_member
            .commit(&vc, &[&bob_kp], &[], &[], no_components)
            .expect("add bob");
        vc_member.merge_pending_commit(&vc).expect("merge");
        let tree = vc_member.ratchet_tree().expect("tree");
        Member::join_welcome(&bob, &bundle.welcome.expect("Welcome"), Some(&tree))
            .expect("bob joins")
            .member
    };
    let mut bob_room1 = join_bob(&mut vc_room1);
    let mut bob_room2 = join_bob(&mut vc_room2);

    // Each room has exactly one leaf for the shared key, carrying the same
    // SCID and log head; Bob's credential does not make it two leaves.
    for vc_member in [&vc_room1, &vc_room2] {
        let leaves = vc_member.leaves(&vc);
        let vc_leaves: Vec<_> = leaves
            .iter()
            .filter(|leaf| leaf.signature_key == vc.signature_public_key())
            .collect();
        assert_eq!(vc_leaves.len(), 1, "{leaves:?}");
        assert_eq!(
            vc_leaves[0].scid.as_deref(),
            Some(vc_log.log.verified().scid())
        );
        assert_eq!(
            vc_leaves[0].did.as_deref(),
            Some(vc_log.log.verified().head_did())
        );
        let heads = vc_member
            .did_webvh_heads(&vc)
            .expect("heads")
            .expect("record");
        assert_eq!(
            heads
                .get(vc_log.log.verified().scid())
                .expect("vc entry")
                .version_id(),
            vc_log.log.verified().head_version_id()
        );
    }

    // The one virtual-client leaf can act in both rooms.
    let message1 = vc_room1.send(&vc, b"from room one", &[]).expect("send");
    assert!(matches!(
        bob_room1.process(&bob, &message1, no_components),
        Ok(Incoming::Application { ref data, .. }) if data == b"from room one"
    ));
    let message2 = vc_room2.send(&vc, b"from room two", &[]).expect("send");
    assert!(matches!(
        bob_room2.process(&bob, &message2, no_components),
        Ok(Incoming::Application { ref data, .. }) if data == b"from room two"
    ));
}

/// draft-ietf-mls-virtual-clients-02 §6.3 and §7.5: removing an emulator
/// requires new credential and authentication key material, because the
/// removed emulator keeps the old shared key and could otherwise rejoin a
/// higher-level group by external Commit. With did:webvh the application
/// rotates the shared key in the log. draft-atwood-mls-didwebvh-credential-01
/// §5.5.3 then makes the Commit that raises the recorded head remove the
/// old leaf, since the new head no longer authorizes it. Another member
/// commits, because the virtual client cannot remove its own leaf
/// (RFC 9420 §12.2; §5.5.3).
#[test]
fn removing_an_emulator_rotates_the_shared_key_and_removes_the_old_leaf() {
    let mut old_vc = device();
    let mut new_vc = device();
    let mut bob = device();
    let mut vc_log = Controller::create("alice-vc", 10, &[key(&old_vc)]);
    old_vc
        .set_did_webvh_credential(CP, vc_log.credential())
        .expect("old vc takes the log");
    let bob_log = Controller::create("bob", 50, &[key(&bob)]);
    bob.set_did_webvh_credential(CP, bob_log.credential())
        .expect("bob takes the log");

    let mut vc_member =
        Member::create(&old_vc, b"room-rotation", &[], &[]).expect("vc creates the room");
    let bob_kp = bob.key_package(KeyPackageKind::OneTime).expect("bob kp");
    let bundle = vc_member
        .commit(&old_vc, &[&bob_kp], &[], &[], no_components)
        .expect("add bob");
    vc_member.merge_pending_commit(&old_vc).expect("merge");
    let tree = vc_member.ratchet_tree().expect("tree");
    let mut bob_member = Member::join_welcome(&bob, &bundle.welcome.expect("Welcome"), Some(&tree))
        .expect("bob joins")
        .member;
    let old_leaf = vc_member.own_leaf_index();

    // One emulator is removed. The remaining emulator gets a fresh shared
    // signature key, which the user's log now authorizes in place of the
    // old one; the emulation group's own epoch change is not enough.
    vc_log.set_devices(&[key(&new_vc)]);
    new_vc
        .set_did_webvh_credential(CP, vc_log.credential())
        .expect("new vc takes the rotated log");
    let new_kp = new_vc
        .key_package(KeyPackageKind::OneTime)
        .expect("new vc kp");

    // Bob commits the new shared leaf. The rules add the Remove of the old
    // leaf and the did_webvh_heads update, though Bob asked for neither.
    let bundle = bob_member
        .commit(&bob, &[&new_kp], &[], &[], no_components)
        .expect("key-rotation Commit");
    bob_member.merge_pending_commit(&bob).expect("merge");

    // The old emulator sees its own leaf removed by the group rules.
    let Incoming::Commit(summary) = vc_member
        .process(&old_vc, &bundle.commit, no_components)
        .expect("old emulator processes the rotation")
    else {
        panic!("not a Commit");
    };
    assert_eq!(summary.removed, vec![old_leaf]);
    assert!(summary.self_removed);
    assert!(!vc_member.is_active());
    // Forget the removed group's local state, as an emulator would after
    // being removed; the identity, its old key and its old log remain.
    vc_member.delete(&old_vc).expect("forget the old room");

    // The room now has the new shared key only, and its record authorizes
    // the new key, not the old one.
    let keys = bob_member.member_signature_keys();
    assert!(!keys.iter().any(|(_, k)| k == old_vc.signature_public_key()));
    assert_eq!(
        keys.iter()
            .filter(|(_, k)| k == new_vc.signature_public_key())
            .count(),
        1
    );
    let heads = bob_member
        .did_webvh_heads(&bob)
        .expect("heads")
        .expect("record");
    let head = heads.get(vc_log.log.verified().scid()).expect("vc entry");
    assert_eq!(head.version_id(), vc_log.log.verified().head_version_id());
    assert!(head.authorizes(&key(&new_vc)));
    assert!(!head.authorizes(&key(&old_vc)));

    // The remaining emulator joins under the new shared key and can talk.
    let tree = bob_member.ratchet_tree().expect("tree");
    let mut new_member =
        Member::join_welcome(&new_vc, &bundle.welcome.expect("Welcome"), Some(&tree))
            .expect("new emulator joins")
            .member;
    let message = new_member.send(&new_vc, b"rotated", &[]).expect("send");
    assert!(matches!(
        bob_member.process(&bob, &message, no_components),
        Ok(Incoming::Application { ref data, .. }) if data == b"rotated"
    ));

    // The removed emulator still has its old credential and key, but the
    // record no longer authorizes that key, so the rules refuse its
    // external-Commit rejoin (§7.5 of the virtual-clients draft).
    let refused = Member::join_external(&old_vc, &bundle.group_info, Some(&tree));
    assert!(
        matches!(
            refused,
            Err(MemberError::DidWebvh(DidWebvhError::Rule(
                mimi_mls::mls_didwebvh::rules::RuleError::Unauthorized { .. }
            )))
        ),
        "{refused:?}"
    );
}
