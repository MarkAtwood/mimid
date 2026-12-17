//! `Member::pending_ratchet_tree`: the tree that goes with a pending
//! Commit's GroupInfo (draft-ietf-mls-ratchet-tree-options-02 §3), for a
//! CommitBundle sent with a `full` RatchetTreeOption (protocol-07 §5.3).
//! A hub that keeps a room's tree seeds it from that GroupInfo and tree
//! (Haven mimi-hubd, bead mimid-1wgh.46.20.3), so the tree must be the
//! next epoch's, not the current one.
//!
//! Also the one pending Commit a member holds (bead mimid-hehk.90): a
//! second Commit is refused while one is pending, since staging it would
//! discard the first, which the hub may already have accepted; and a merge
//! with nothing pending fails, so a caller never records a Commit it lost
//! as merged.

use mimi_mls::member::{ComponentOp, Member, MemberError};
use mimi_mls::{ErrorSource, Identity, KeyPackageKind, Store};

fn identity(name: &[u8]) -> Identity {
    Identity::generate(name, Store::open_in_memory().expect("in-memory store"))
        .expect("generate identity")
}

/// An `apply` function for Commits that carry no AppDataUpdate.
fn no_components(
    component_id: u16,
    _current: Option<&[u8]>,
    _op: ComponentOp<'_>,
) -> Result<Option<Vec<u8>>, ErrorSource> {
    Err(format!("unexpected AppDataUpdate for {component_id:#06x}").into())
}

#[test]
fn pending_ratchet_tree_is_the_tree_after_the_commit() {
    let alice = identity(b"alice");
    let mut group = Member::create(&alice, b"room-pending-tree", &[], &[]).expect("create");
    let before = group.ratchet_tree().expect("tree before");
    let bob = identity(b"bob");
    let bob_key_package = bob
        .key_package(KeyPackageKind::OneTime)
        .expect("KeyPackage");
    group
        .commit(&alice, &[&bob_key_package], &[], &[], no_components)
        .expect("commit");

    let pending = group.pending_ratchet_tree(&alice).expect("pending tree");
    assert_ne!(pending, before, "the pending tree must hold bob's leaf");
    // Until the merge, the group's own tree is still the current epoch's.
    assert_eq!(group.ratchet_tree().expect("tree"), before);

    group.merge_pending_commit(&alice).expect("merge");
    assert_eq!(group.ratchet_tree().expect("tree after"), pending);
}

/// The users a pending Commit adds are read from the group's store: after
/// a reload, the member names them still (bead mimid-hehk.257).
#[test]
fn pending_commit_added_survives_a_reload() {
    let path =
        std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("member-pending-added.sqlite");
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => panic!("cannot remove stale {}: {e}", path.display()),
    }
    let alice =
        Identity::generate(b"alice", Store::open(&path).expect("open store")).expect("identity");
    let mut group = Member::create(&alice, b"room-pending-added", &[], &[]).expect("create");
    assert!(group.pending_commit_added().is_empty());
    let bob = identity(b"bob");
    let bob_key_package = bob
        .key_package(KeyPackageKind::OneTime)
        .expect("KeyPackage");
    group
        .commit(&alice, &[&bob_key_package], &[], &[], no_components)
        .expect("commit");
    assert_eq!(group.pending_commit_added(), vec![b"bob".to_vec()]);
    let group_id = group.group_id().to_vec();
    drop(group);

    let group = Member::load(&alice, &group_id).expect("load member");
    assert!(group.has_pending_commit());
    assert_eq!(
        group.pending_commit_added(),
        vec![b"bob".to_vec()],
        "the pending Commit is in the store"
    );
}

#[test]
fn pending_ratchet_tree_needs_a_pending_commit() {
    let alice = identity(b"alice");
    let group = Member::create(&alice, b"room-no-pending", &[], &[]).expect("create");
    assert!(matches!(
        group.pending_ratchet_tree(&alice),
        Err(MemberError::Commit(_))
    ));
}

/// Regression test for bead mimid-hehk.90: OpenMLS's commit builder
/// replaces a pending Commit without a word. The second Commit is refused
/// and the first stays pending, unchanged: its tree is the one that merges.
#[test]
fn a_second_commit_is_refused_while_one_is_pending() {
    let alice = identity(b"alice");
    let mut group = Member::create(&alice, b"room-two-commits", &[], &[]).expect("create");
    let bob = identity(b"bob");
    let bob_key_package = bob
        .key_package(KeyPackageKind::OneTime)
        .expect("KeyPackage");
    group
        .commit(&alice, &[&bob_key_package], &[], &[], no_components)
        .expect("first commit");
    assert!(group.has_pending_commit());
    let first = group.pending_ratchet_tree(&alice).expect("pending tree");

    let second = group.commit(&alice, &[], &[], &[], no_components);
    assert!(
        matches!(second, Err(MemberError::Commit(_))),
        "{:?}",
        second.err()
    );
    assert_eq!(
        group.pending_ratchet_tree(&alice).expect("pending tree"),
        first,
        "the first Commit stays pending"
    );

    group.merge_pending_commit(&alice).expect("merge");
    assert!(!group.has_pending_commit());
    assert_eq!(group.ratchet_tree().expect("tree after"), first);
}

/// Regression test for bead mimid-hehk.90: OpenMLS merges nothing and
/// returns success when no Commit is pending; the member says so instead,
/// and its epoch does not move.
#[test]
fn merge_without_a_pending_commit_fails() {
    let alice = identity(b"alice");
    let mut group = Member::create(&alice, b"room-nothing-pending", &[], &[]).expect("create");
    assert!(!group.has_pending_commit());
    let epoch = group.epoch();
    let merged = group.merge_pending_commit(&alice);
    assert!(matches!(merged, Err(MemberError::Merge(_))), "{merged:?}");
    assert_eq!(group.epoch(), epoch);
}
