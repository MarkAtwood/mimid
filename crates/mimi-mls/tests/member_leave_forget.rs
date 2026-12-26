//! [`Member::forget_later_epochs`]: a member whose removal is proposed
//! and accepted, but not yet committed, cannot follow the group into any
//! later epoch, yet still processes the Commit that removes it (bead
//! mimid-1wgh.198).
//!
//! RFC 9420 §8: the next epoch's `joiner_secret` comes from this epoch's
//! `init_secret` and the Commit's `commit_secret`. A member's Commit, with
//! an UpdatePath or without one, needs this epoch's `init_secret`. An
//! external Commit replaces it with one the joiner encapsulates to the
//! epoch's external key (§8.3), and members then need the path secret,
//! which is encrypted to their HPKE keys (§12.4.2). Each kind of Commit
//! has its test, so each of the two deletions is shown to be needed.
//!
//! Oracles: bob, a member that forgot nothing, processes the same Commit
//! and reaches the epoch its committer made, so the Commit is valid and
//! only what the leaver forgot stops it; and the control test shows the
//! leaver following such a Commit when it has not forgotten.

#![forbid(unsafe_code)]

use mimi_mls::member::{
    ComponentOp, ExternalJoin, Incoming, Member, MemberError, PendingProposal, Sender, WelcomeJoin,
};
use mimi_mls::{ErrorSource, Identity, KeyPackageKind, Store};

const GROUP: &[u8] = b"room-leave";

fn identity(name: &[u8]) -> Identity {
    Identity::generate(name, Store::open_in_memory().expect("in-memory store"))
        .expect("generate identity")
}

/// No component carries state here, so any AppDataUpdate is refused.
fn no_components(
    component_id: u16,
    _current: Option<&[u8]>,
    _op: ComponentOp<'_>,
) -> Result<Option<Vec<u8>>, ErrorSource> {
    Err(format!("no component {component_id:#06x}").into())
}

struct Group {
    alice: (Identity, Member),
    bob: (Identity, Member),
    carol: (Identity, Member),
    /// The GroupInfo and ratchet tree of epoch 1, for an external joiner.
    group_info: Vec<u8>,
    tree: Vec<u8>,
}

/// alice (leaf 0), bob (leaf 1) and carol (leaf 2) at epoch 1.
fn group() -> Group {
    let alice = identity(b"alice");
    let bob = identity(b"bob");
    let carol = identity(b"carol");
    let mut alice_group = Member::create(&alice, GROUP, &[], &[]).expect("create");
    let packages = [
        bob.key_package(KeyPackageKind::OneTime)
            .expect("KeyPackage"),
        carol
            .key_package(KeyPackageKind::OneTime)
            .expect("KeyPackage"),
    ];
    let bundle = alice_group
        .commit(
            &alice,
            &[&packages[0], &packages[1]],
            &[],
            &[],
            no_components,
        )
        .expect("add bob and carol");
    alice_group.merge_pending_commit(&alice).expect("merge");
    let welcome = bundle.welcome.expect("Welcome");
    let tree = alice_group.ratchet_tree().expect("tree");
    let join = |who: &Identity| {
        let WelcomeJoin { member, .. } =
            Member::join_welcome(who, &welcome, Some(&tree)).expect("join");
        member
    };
    let bob_group = join(&bob);
    let carol_group = join(&carol);
    assert_eq!(carol_group.own_leaf_index(), 2);
    Group {
        alice: (alice, alice_group),
        bob: (bob, bob_group),
        carol: (carol, carol_group),
        group_info: bundle.group_info,
        tree,
    }
}

/// carol proposes her own Remove and, with `forget`, forgets the later
/// epochs; returns the proposal.
fn carol_leaves(group: &mut Group, forget: bool) -> Vec<u8> {
    let (carol, carol_group) = &mut group.carol;
    let remove = carol_group.propose_self_remove(carol).expect("propose");
    if forget {
        carol_group.forget_later_epochs(carol).expect("forget");
    }
    remove
}

/// A Commit that does not remove carol, as a hub that let one leave out
/// her proposal would order it. Nobody else saw her proposal.
#[derive(Debug, Clone, Copy)]
enum Keeping {
    /// alice adds dave: no UpdatePath (RFC 9420 §12.4).
    MemberWithoutPath,
    /// alice commits no proposal at all, which needs an UpdatePath
    /// (RFC 9420 §12.4).
    MemberWithPath,
    /// dave joins by external Commit (RFC 9420 §12.4.3.2).
    External,
}

/// The Commit `kind`, which bob, who forgot nothing, follows.
fn commit_keeping_carol(group: &mut Group, kind: Keeping) -> Vec<u8> {
    let dave = identity(b"dave");
    let (commit, authenticator) = match kind {
        Keeping::MemberWithoutPath | Keeping::MemberWithPath => {
            let (alice, alice_group) = &mut group.alice;
            let package = dave
                .key_package(KeyPackageKind::OneTime)
                .expect("KeyPackage");
            let bundle = if matches!(kind, Keeping::MemberWithPath) {
                alice_group.commit(alice, &[], &[], &[], no_components)
            } else {
                alice_group.commit(alice, &[&package], &[], &[], no_components)
            }
            .expect("alice commits");
            alice_group.merge_pending_commit(alice).expect("merge");
            (bundle.commit, alice_group.epoch_authenticator().to_vec())
        }
        Keeping::External => {
            let ExternalJoin {
                member,
                commit_bundle,
                ..
            } = Member::join_external(&dave, &group.group_info, Some(&group.tree))
                .expect("dave joins");
            (commit_bundle.commit, member.epoch_authenticator().to_vec())
        }
    };
    let (bob, bob_group) = &mut group.bob;
    bob_group
        .process(bob, &commit, no_components)
        .unwrap_or_else(|e| panic!("bob follows the {kind:?} Commit: {e:?}"));
    assert_eq!(bob_group.epoch_authenticator(), authenticator);
    commit
}

#[test]
fn without_forgetting_a_leaver_follows_a_commit_that_keeps_it() {
    for kind in [
        Keeping::MemberWithoutPath,
        Keeping::MemberWithPath,
        Keeping::External,
    ] {
        let mut group = group();
        carol_leaves(&mut group, false);
        let commit = commit_keeping_carol(&mut group, kind);
        let (carol, carol_group) = &mut group.carol;
        carol_group
            .process(carol, &commit, no_components)
            .unwrap_or_else(|e| panic!("{kind:?}: {e:?}"));
        assert_eq!(carol_group.epoch(), 2);
        assert_eq!(
            carol_group.epoch_authenticator(),
            group.bob.1.epoch_authenticator()
        );
    }
}

#[test]
fn after_forgetting_no_commit_that_keeps_the_leaver_can_be_followed() {
    for kind in [
        Keeping::MemberWithoutPath,
        Keeping::MemberWithPath,
        Keeping::External,
    ] {
        let mut group = group();
        carol_leaves(&mut group, true);
        let commit = commit_keeping_carol(&mut group, kind);
        // Also after a restart: what was forgotten is gone from the store.
        let (carol, carol_group) = &mut group.carol;
        let mut reloaded = Member::load(carol, carol_group.group_id()).expect("load");
        for member in [carol_group, &mut reloaded] {
            let result = member.process(carol, &commit, no_components);
            // `InvalidCommit`: the signature verifies, and the Commit
            // fails on its confirmation tag, which the forgotten
            // secrets can no longer produce.
            assert!(
                matches!(result, Err(MemberError::InvalidCommit(_))),
                "{kind:?}: {result:?}"
            );
            assert_eq!(member.epoch(), 1, "{kind:?}");
        }
    }
}

#[test]
fn after_forgetting_the_commit_that_removes_the_leaver_is_processed() {
    let mut group = group();
    let remove = carol_leaves(&mut group, true);
    let (alice, alice_group) = &mut group.alice;
    assert_eq!(
        alice_group.process(alice, &remove, no_components).unwrap(),
        Incoming::Proposal {
            sender: Sender::Member(2)
        }
    );
    assert_eq!(
        alice_group.pending_proposals().unwrap(),
        [PendingProposal {
            sender: Sender::Member(2),
            removes: Some(2),
        }]
    );
    let bundle = alice_group
        .commit(alice, &[], &[], &[], no_components)
        .expect("alice commits carol's Remove by reference");
    alice_group.merge_pending_commit(alice).expect("merge");
    let (carol, carol_group) = &mut group.carol;
    match carol_group.process(carol, &bundle.commit, no_components) {
        Ok(Incoming::Commit(summary)) => {
            assert!(summary.self_removed);
            assert_eq!(summary.removed, [2]);
        }
        other => panic!("{other:?}"),
    }
}

/// A Commit removes bob (leaf 1) and adds dave, which reuses leaf 1
/// (RFC 9420 §12.4.2: Removes, then Adds). Bob's own leaf is then dave's,
/// and loading him must not compare dave's signature key with bob's: his
/// own key is gone with his membership, and the state must stay loadable
/// so that he can delete it (bead mimid-hehk.93).
#[test]
fn a_removed_member_loads_and_deletes_when_its_leaf_is_reused() {
    let mut group = group();
    let dave = identity(b"dave");
    let dave_package = dave
        .key_package(KeyPackageKind::OneTime)
        .expect("KeyPackage");
    let (alice, alice_group) = &mut group.alice;
    let bundle = alice_group
        .commit(alice, &[&dave_package], &[1], &[], no_components)
        .expect("alice removes bob and adds dave");
    alice_group.merge_pending_commit(alice).expect("merge");

    let (bob, bob_group) = &mut group.bob;
    assert_eq!(bob_group.own_leaf_index(), 1);
    let group_id = bob_group.group_id().to_vec();
    let incoming = bob_group
        .process(bob, &bundle.commit, no_components)
        .expect("bob processes his removal");
    let Incoming::Commit(summary) = incoming else {
        panic!("expected a Commit, got {incoming:?}");
    };
    assert!(summary.self_removed);
    assert_eq!(summary.removed, [1]);
    assert_eq!(summary.added, [b"dave".to_vec()]);
    assert!(!bob_group.is_active());

    // The Add took the removed leaf, and its key is not bob's.
    let leaves = bob_group.leaves(bob);
    let dave_leaf = leaves
        .iter()
        .find(|leaf| leaf.identity == b"dave")
        .expect("dave is in the tree");
    assert_eq!(dave_leaf.leaf, 1);
    assert_ne!(dave_leaf.signature_key, bob.signature_public_key());

    let loaded = Member::load(bob, &group_id).expect("the removed member loads");
    assert!(!loaded.is_active());
    assert_eq!(loaded.own_leaf_index(), 1);
    loaded.delete(bob).expect("the removed member deletes");
    assert!(
        matches!(
            Member::load(bob, &group_id),
            Err(MemberError::GroupNotFound)
        ),
        "the deleted group is gone"
    );
}

#[test]
fn forgetting_with_a_commit_pending_is_refused() {
    let mut group = group();
    let (bob, bob_group) = &mut group.bob;
    bob_group
        .commit(bob, &[], &[], &[], no_components)
        .expect("bob's Commit, left pending");
    let result = bob_group.forget_later_epochs(bob);
    assert!(matches!(result, Err(MemberError::Merge(_))), "{result:?}");
}

#[test]
fn forgetting_with_another_identity_is_refused() {
    let mut group = group();
    let alice = &group.alice.0;
    let result = group.carol.1.forget_later_epochs(alice);
    assert!(
        matches!(result, Err(MemberError::WrongIdentity)),
        "{result:?}"
    );
}

/// alice stores bob's and carol's leave proposals; returns them.
fn bob_and_carol_leave(group: &mut Group) -> (Vec<u8>, Vec<u8>) {
    let bob_leave = group.bob.1.propose_self_remove(&group.bob.0).expect("bob");
    let carol_leave = carol_leaves(group, false);
    let (alice, alice_group) = &mut group.alice;
    for proposal in [&bob_leave, &carol_leave] {
        alice_group
            .process(alice, proposal, no_components)
            .expect("alice stores it");
    }
    assert_eq!(alice_group.pending_proposals().unwrap().len(), 2);
    (bob_leave, carol_leave)
}

/// The hub dropped carol's proposal and still holds bob's (decision
/// mimid-1wgh.378): alice discards carol's only, and her Commit then
/// removes bob alone. Oracle: bob's own group follows the Commit
/// (so it is valid) and finds itself removed, carol stays.
#[test]
fn proposals_the_hub_does_not_hold_are_discarded() {
    let mut group = group();
    let (bob_leave, _) = bob_and_carol_leave(&mut group);
    let (alice, alice_group) = &mut group.alice;
    assert_eq!(
        alice_group
            .discard_proposals_not_held(alice, &[&bob_leave])
            .unwrap(),
        1
    );
    assert_eq!(
        alice_group.pending_proposals().unwrap(),
        [PendingProposal {
            sender: Sender::Member(1),
            removes: Some(1),
        }]
    );
    // Nothing more to discard while the hub still lists bob's.
    assert_eq!(
        alice_group
            .discard_proposals_not_held(alice, &[&bob_leave])
            .unwrap(),
        0
    );
    let bundle = alice_group
        .commit(alice, &[], &[], &[], no_components)
        .expect("alice commits bob's leave");
    alice_group.merge_pending_commit(alice).expect("merge");
    let (bob, bob_group) = &mut group.bob;
    match bob_group.process(bob, &bundle.commit, no_components) {
        Ok(Incoming::Commit(summary)) => {
            assert!(summary.self_removed);
            assert_eq!(summary.removed, [1]);
        }
        other => panic!("{other:?}"),
    }
}

/// An empty list from the hub discards every stored proposal.
#[test]
fn an_empty_list_discards_every_stored_proposal() {
    let mut group = group();
    bob_and_carol_leave(&mut group);
    let (alice, alice_group) = &mut group.alice;
    assert_eq!(
        alice_group.discard_proposals_not_held(alice, &[]).unwrap(),
        2
    );
    assert!(alice_group.pending_proposals().unwrap().is_empty());
}

/// An entry alice cannot read as a proposal of this epoch (garbage, a
/// truncated or tampered proposal, a Commit) discards nothing: a stored
/// proposal it might match cannot be told apart from a dropped one.
#[test]
fn an_unreadable_entry_discards_nothing() {
    let mut group = group();
    // A Commit of carol's in this epoch, which alice never processes.
    let (carol, carol_group) = &mut group.carol;
    let commit = carol_group
        .commit(carol, &[], &[], &[], no_components)
        .expect("carol's Commit")
        .commit;
    carol_group.clear_pending_commit(carol).expect("clear");
    let (bob_leave, carol_leave) = bob_and_carol_leave(&mut group);
    let (alice, alice_group) = &mut group.alice;
    let mut truncated = bob_leave.clone();
    truncated.pop();
    let mut tampered = carol_leave.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    for (what, entry) in [
        ("garbage", &[0u8, 1, 2][..]),
        ("truncated", &truncated[..]),
        ("tampered", &tampered[..]),
        ("a Commit", &commit[..]),
    ] {
        let result = alice_group.discard_proposals_not_held(alice, &[&bob_leave, entry]);
        assert!(result.is_err(), "{what}: {result:?}");
        assert_eq!(alice_group.pending_proposals().unwrap().len(), 2, "{what}");
    }
    let result = group.bob.1.discard_proposals_not_held(alice, &[]);
    assert!(
        matches!(result, Err(MemberError::WrongIdentity)),
        "{result:?}"
    );
}

/// Bob sent two proposals in one outbox entry, and another member's
/// proposal is stored beside them. Only the proposals of the refused
/// entry go; a proposal another outbox entry still waits on stays; a
/// proposal another member sent is never touched (bead
/// mimid-hehk.167).
#[test]
fn own_proposals_are_discarded_only_for_the_refused_entry() {
    let mut group = group();
    let (bob, bob_group) = &mut group.bob;
    let own_remove = bob_group.propose_self_remove(bob).expect("own Remove");
    let own_update = bob_group
        .propose_credential_update(bob)
        .expect("own Update");
    let carol_leave = carol_leaves(&mut group, false);
    let (bob, bob_group) = &mut group.bob;
    bob_group
        .process(bob, &carol_leave, no_components)
        .expect("bob stores carol's leave");
    assert_eq!(bob_group.pending_proposals().unwrap().len(), 3);

    // The refused entry also waits in another outbox entry: it stays.
    assert_eq!(
        bob_group
            .discard_own_proposals(bob, &[&own_remove], &[&own_remove])
            .unwrap(),
        0
    );
    assert_eq!(bob_group.pending_proposals().unwrap().len(), 3);

    // The refused entry alone: its two proposals go, carol's stays.
    assert_eq!(
        bob_group
            .discard_own_proposals(bob, &[&own_remove, &own_update], &[])
            .unwrap(),
        2
    );
    assert_eq!(
        bob_group.pending_proposals().unwrap(),
        [PendingProposal {
            sender: Sender::Member(2),
            removes: Some(2),
        }]
    );
    // Already gone.
    assert_eq!(
        bob_group
            .discard_own_proposals(bob, &[&own_remove, &own_update], &[])
            .unwrap(),
        0
    );
}

/// A proposal in the refused entry that another member sent is not this
/// member's to discard, and nothing changes (bead mimid-hehk.167).
#[test]
fn a_refused_entry_does_not_discard_another_members_proposal() {
    let mut group = group();
    let carol_leave = carol_leaves(&mut group, false);
    let (bob, bob_group) = &mut group.bob;
    bob_group
        .process(bob, &carol_leave, no_components)
        .expect("bob stores carol's leave");
    let result = bob_group.discard_own_proposals(bob, &[&carol_leave], &[]);
    assert!(
        matches!(result, Err(MemberError::UnexpectedMessage)),
        "{result:?}"
    );
    assert_eq!(bob_group.pending_proposals().unwrap().len(), 1);
    let result = group.bob.1.discard_own_proposals(&group.alice.0, &[], &[]);
    assert!(
        matches!(result, Err(MemberError::WrongIdentity)),
        "{result:?}"
    );
}

/// Regression test for bead mimid-hehk.92: the proposal queue is stored in
/// arrival order, but without an ORDER BY SQLite reads it back in
/// proposal_ref order, a hash. The reloaded member keeps the arrival order.
#[test]
fn pending_proposals_survive_a_reload_oldest_first() {
    let mut group = group();
    let bob_leave = {
        let (bob, bob_group) = &mut group.bob;
        bob_group.propose_self_remove(bob).expect("bob leaves")
    };
    let carol_leave = carol_leaves(&mut group, false);
    let (alice, alice_group) = &mut group.alice;
    for proposal in [&bob_leave, &carol_leave] {
        alice_group
            .process(alice, proposal, no_components)
            .expect("alice stores it");
    }

    // The rows come back in arrival order; the refs decide how the primary
    // key would order them.
    let refs = {
        let mut statement = alice
            .store()
            .connection()
            .prepare("SELECT proposal_ref FROM openmls_proposals ORDER BY rowid")
            .expect("read proposal refs");
        let rows = statement
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .expect("query proposal refs");
        rows.collect::<Result<Vec<_>, _>>()
            .expect("decode proposal refs")
    };
    assert_eq!(refs.len(), 2);
    let mut arrivals = [
        (
            &bob_leave,
            PendingProposal {
                sender: Sender::Member(1),
                removes: Some(1),
            },
        ),
        (
            &carol_leave,
            PendingProposal {
                sender: Sender::Member(2),
                removes: Some(2),
            },
        ),
    ];
    // Store them in the order the refs sort against, then reload.
    if refs[0] < refs[1] {
        arrivals.reverse();
    }
    assert_eq!(
        alice_group
            .discard_proposals_not_held(alice, &[])
            .expect("clear"),
        2
    );
    for (proposal, _) in &arrivals {
        alice_group
            .process(alice, proposal, no_components)
            .expect("alice stores it again");
    }
    let expected: Vec<PendingProposal> = arrivals.iter().map(|(_, pending)| *pending).collect();
    assert_eq!(alice_group.pending_proposals().unwrap(), expected);

    let reloaded = Member::load(alice, alice_group.group_id()).expect("reload");
    assert_eq!(
        reloaded.pending_proposals().unwrap(),
        expected,
        "the reloaded queue is oldest first, not proposal_ref order"
    );
}
