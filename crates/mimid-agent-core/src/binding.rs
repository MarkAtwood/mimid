//! How a leaf's signature key is bound to the user URI it presents, as
//! the agent knows it (docs/design/identity-trust.md §2.1; decision
//! mimid-1wgh.207): the [`SenderBinding`] of every received message's
//! sender ([`crate::ReceivedMessage::sender_binding`]) and of every leaf
//! [`crate::Agent::clients`] lists ([`crate::RoomClient::binding`]).
//!
//! A binding is a fact of the moment it is computed: for a message, the
//! epoch the message was decrypted in, with the contact pins and the last
//! `x509` check as they were then. What the user has verified is not part
//! of it; the store keeps that.
//!
//! A room's leaves are read once per epoch and kept, with each `x509`
//! leaf's last check (module [`crate::x509`]), so a message costs neither
//! a credential decode nor a chain validation. A room's leaves change only
//! with its epoch (RFC 9420 §12.4), so an entry is right while its epoch
//! and epoch authenticator are the group's.
//!
//! # Limitations
//!
//! - The user's own other devices are bound by their credential alone: no
//!   pin is kept for the user's own identity, so an own `did_webvh` device
//!   is [`SenderBinding::DidWebvh`] whatever its SCID.
//! - A leaf that is not `did_webvh` for a contact pinned to an SCID is
//!   [`SenderBinding::DidWebvhChanged`] even when it is an `x509` leaf
//!   whose chain validates, as [`crate::Event::IdentityChanged`] reports
//!   it: the pin is what it breaks.
//! - An `x509` leaf's binding is that of the last check, which runs when
//!   the room's epoch moves and at most every
//!   [`crate::x509::RECHECK_SECONDS`]: a certificate that expires between
//!   two checks is still [`SenderBinding::X509`] until the next.
//! - Past [`MAX_CACHED_LEAVES`] a room's leaves are read for every message,
//!   as without the cache: right, only slower.

use std::collections::BTreeMap;
use std::sync::Arc;

use mimi_mls::member::{Leaf, Member};
use serde::{Deserialize, Serialize};

use crate::didwebvh::{Pin, peek_pin};
use crate::uri::normalized_uri;
use crate::x509::LeafCheck;

/// How a leaf's key is bound to its user URI
/// (docs/design/identity-trust.md §2.1). INVENTED, NOT FROM SPEC: the
/// enum, its names and its JSON form (decision mimid-1wgh.207).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
#[non_exhaustive]
pub enum SenderBinding {
    /// A BasicCredential leaf of a user with no pinned SCID: the provider's
    /// word only (RFC 9420 §5.3).
    Basic,
    /// A `did_webvh` leaf whose SCID is the one pinned for its user, or the
    /// first this agent has seen for that user
    /// (draft-atwood-mls-didwebvh-credential-01 §Reference Identifiers).
    DidWebvh {
        /// The SCID.
        scid: String,
        /// The DID its log's head names, which the draft says applications
        /// SHOULD display.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        did: Option<String>,
    },
    /// A leaf of a user pinned to another SCID: a `did_webvh` leaf with
    /// another SCID, or a leaf with another credential (`scid` is `None`),
    /// which the draft's §Reference Identifiers says to alert the user of.
    DidWebvhChanged {
        /// The SCID the leaf presents; `None` for another credential.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scid: Option<String>,
        /// The SCID pinned for the user.
        pinned: String,
    },
    /// An `x509` leaf whose chain validated against the agent's anchors at
    /// the last check (module [`crate::x509`]).
    X509 {
        /// The SHA-256 of its end-entity certificate's DER, lowercase hex.
        certificate: String,
    },
    /// An `x509` leaf whose chain did not validate at the last check
    /// (decisions mimid-1wgh.189, mimid-1wgh.190).
    X509Unverified {
        /// The SHA-256 of its end-entity certificate's DER, lowercase hex.
        certificate: String,
        /// Whether it validated but for an expired certificate.
        expired: bool,
        /// Why it does not validate.
        problem: String,
    },
}

/// What [`binding_of`] reads of a leaf.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LeafFacts<'a> {
    /// The leaf index.
    pub leaf: u32,
    /// The user URI it presents, as [`Leaf::identity`] holds it.
    pub user: &'a str,
    /// [`Leaf::scid`].
    pub scid: Option<&'a str>,
    /// [`Leaf::did`].
    pub did: Option<&'a str>,
}

/// The binding of `leaf`, a leaf of a room of user `me` (a normalized
/// URI), given the room's `x509` checks and the contact pins.
pub(crate) fn leaf_binding(
    leaf: &Leaf,
    x509: &BTreeMap<u32, LeafCheck>,
    pins: &BTreeMap<String, String>,
    me: &str,
) -> SenderBinding {
    let user = String::from_utf8_lossy(&leaf.identity);
    let facts = LeafFacts {
        leaf: leaf.leaf,
        user: &user,
        scid: leaf.scid.as_deref(),
        did: leaf.did.as_deref(),
    };
    binding_of(facts, x509, pins, me)
}

/// The binding of the leaf `facts` describes, in a room of user `me` (a
/// normalized URI), given the room's `x509` checks and the contact pins.
/// Reads the pins only: a message or a listing never pins
/// (identity-trust.md §4.1).
pub(crate) fn binding_of(
    facts: LeafFacts<'_>,
    x509: &BTreeMap<u32, LeafCheck>,
    pins: &BTreeMap<String, String>,
    me: &str,
) -> SenderBinding {
    let user = normalized_uri(facts.user);
    if user != me
        && let Pin::Changed { pinned, presented } = peek_pin(pins, &user, facts.scid)
    {
        return SenderBinding::DidWebvhChanged {
            scid: presented,
            pinned,
        };
    }
    if let Some(scid) = facts.scid {
        return SenderBinding::DidWebvh {
            scid: scid.to_owned(),
            did: facts.did.map(str::to_owned),
        };
    }
    match x509.get(&facts.leaf) {
        Some(check) => check.binding(),
        None => SenderBinding::Basic,
    }
}

/// The most leaves, summed over the rooms, the agent keeps read. The same
/// volume as mimid-agent-store's leaf cache (bead mimid-7n7n.24): a few
/// hundred groups, a few of them of a thousand members with up to five
/// devices each, with room to spare. INVENTED, NOT FROM SPEC.
pub const MAX_CACHED_LEAVES: usize = 1 << 17;

/// One room's leaves at one epoch, with its `x509` leaves' last check.
#[derive(Debug, Clone)]
pub(crate) struct RoomLeaves {
    /// The epoch and epoch authenticator they were read at.
    epoch: (u64, Vec<u8>),
    pub leaves: Arc<[Leaf]>,
    pub x509: Arc<BTreeMap<u32, LeafCheck>>,
}

impl RoomLeaves {
    /// Reads `member`'s leaves now, and checks its `x509` leaves at `now`
    /// (seconds since the UNIX epoch) if `identity` has anchors.
    pub fn read(member: &Member, identity: &mimi_mls::Identity, now: u64) -> Self {
        Self {
            epoch: epoch_of(member),
            leaves: member.leaves(identity).into(),
            x509: Arc::new(crate::x509::check_leaves(member, identity, now)),
        }
    }

    /// Whether these are `member`'s leaves at its current epoch.
    pub fn current(&self, member: &Member) -> bool {
        self.epoch.0 == member.epoch() && self.epoch.1 == member.epoch_authenticator()
    }

    /// The leaf at index `leaf`.
    pub fn leaf(&self, leaf: u32) -> Option<&Leaf> {
        self.leaves.iter().find(|l| l.leaf == leaf)
    }
}

fn epoch_of(member: &Member) -> (u64, Vec<u8>) {
    (member.epoch(), member.epoch_authenticator().to_vec())
}

/// Each room's [`RoomLeaves`]; see the module. In memory only.
#[derive(Debug, Default)]
pub(crate) struct LeafCache {
    rooms: BTreeMap<String, RoomLeaves>,
    /// The leaves in `rooms`, summed.
    held: usize,
}

impl LeafCache {
    /// `room`'s entry, if it is `member`'s current epoch's.
    pub fn get(&self, room: &str, member: &Member) -> Option<&RoomLeaves> {
        self.rooms.get(room).filter(|entry| entry.current(member))
    }

    /// Replaces `room`'s entry, unless that would hold more than
    /// [`MAX_CACHED_LEAVES`].
    pub fn insert(&mut self, room: &str, entry: RoomLeaves) {
        self.remove(room);
        if self.held + entry.leaves.len() <= MAX_CACHED_LEAVES {
            self.held += entry.leaves.len();
            self.rooms.insert(room.to_owned(), entry);
        }
    }

    /// Replaces the `x509` checks of `room`'s entry, if it is `member`'s
    /// current epoch's. Whether the room's checks may differ from those
    /// last read: they changed, or no current entry held them, so the
    /// next read checks afresh.
    pub fn set_x509(
        &mut self,
        room: &str,
        member: &Member,
        x509: BTreeMap<u32, LeafCheck>,
    ) -> bool {
        match self.rooms.get_mut(room) {
            Some(entry) if entry.current(member) => {
                if *entry.x509 == x509 {
                    return false;
                }
                entry.x509 = Arc::new(x509);
                true
            }
            _ => true,
        }
    }

    /// Drops `room`'s entry.
    pub fn remove(&mut self, room: &str) {
        if let Some(entry) = self.rooms.remove(room) {
            self.held -= entry.leaves.len();
        }
    }
}

#[cfg(test)]
mod tests {
    use mimi_mls::x509::ChainProblem;

    use super::*;

    const ME: &str = "mimi://a.example/u/me";
    const ALICE: &str = "mimi://a.example/u/alice";
    const SCID: &str = "QmPinned";
    const OTHER_SCID: &str = "QmOther";

    /// Leaf `index`'s facts, with a DID where it has an SCID.
    fn leaf(index: u32, user: &'static str, scid: Option<&'static str>) -> LeafFacts<'static> {
        LeafFacts {
            leaf: index,
            user,
            scid,
            did: scid.map(|_| "did:webvh:scid:a.example:alice"),
        }
    }

    fn pins() -> BTreeMap<String, String> {
        BTreeMap::from([(ALICE.to_owned(), SCID.to_owned())])
    }

    #[test]
    fn a_basic_leaf_of_an_unpinned_user_is_basic() {
        let bob = "mimi://a.example/u/bob";
        assert_eq!(
            binding_of(leaf(1, bob, None), &BTreeMap::new(), &pins(), ME),
            SenderBinding::Basic
        );
    }

    #[test]
    fn a_did_webvh_leaf_matching_its_pin_is_did_webvh() {
        assert_eq!(
            binding_of(leaf(1, ALICE, Some(SCID)), &BTreeMap::new(), &pins(), ME),
            SenderBinding::DidWebvh {
                scid: SCID.to_owned(),
                did: Some("did:webvh:scid:a.example:alice".to_owned()),
            }
        );
    }

    #[test]
    fn a_did_webvh_leaf_of_an_unpinned_user_is_did_webvh_and_pins_nothing() {
        let pins = BTreeMap::new();
        assert!(matches!(
            binding_of(leaf(1, ALICE, Some(SCID)), &BTreeMap::new(), &pins, ME),
            SenderBinding::DidWebvh { .. }
        ));
        assert!(pins.is_empty());
    }

    #[test]
    fn a_did_webvh_leaf_with_another_scid_breaks_its_pin() {
        let pins = pins();
        assert_eq!(
            binding_of(
                leaf(1, ALICE, Some(OTHER_SCID)),
                &BTreeMap::new(),
                &pins,
                ME
            ),
            SenderBinding::DidWebvhChanged {
                scid: Some(OTHER_SCID.to_owned()),
                pinned: SCID.to_owned(),
            }
        );
        assert_eq!(pins, self::pins(), "the pin does not move");
        // The user URI is compared normalized, as the pins are kept.
        assert!(matches!(
            binding_of(
                leaf(1, "MIMI://A.example/u/alice", None),
                &BTreeMap::new(),
                &pins,
                ME
            ),
            SenderBinding::DidWebvhChanged { scid: None, .. }
        ));
    }

    #[test]
    fn own_devices_are_not_held_to_a_pin() {
        let pins = BTreeMap::from([(ME.to_owned(), SCID.to_owned())]);
        assert!(matches!(
            binding_of(leaf(1, ME, Some(OTHER_SCID)), &BTreeMap::new(), &pins, ME),
            SenderBinding::DidWebvh { .. }
        ));
    }

    #[test]
    fn an_x509_leaf_that_validates_is_x509() {
        let x509 = BTreeMap::from([(2, LeafCheck::new(Some(ALICE.to_owned()), [0xab; 32], None))]);
        assert_eq!(
            binding_of(leaf(2, ALICE, None), &x509, &BTreeMap::new(), ME),
            SenderBinding::X509 {
                certificate: "ab".repeat(32)
            }
        );
    }

    #[test]
    fn an_x509_leaf_that_does_not_validate_is_x509_unverified() {
        let x509 = BTreeMap::from([
            (
                2,
                LeafCheck::new(
                    Some(ALICE.to_owned()),
                    [0x01; 32],
                    Some(&ChainProblem::Expired { index: 0 }),
                ),
            ),
            (
                3,
                LeafCheck::new(
                    None,
                    [0x02; 32],
                    Some(&ChainProblem::UntrustedPolicy("no path".to_owned())),
                ),
            ),
        ]);
        assert_eq!(
            binding_of(leaf(2, ALICE, None), &x509, &BTreeMap::new(), ME),
            SenderBinding::X509Unverified {
                certificate: "01".repeat(32),
                expired: true,
                problem: "certificate 0 of the path has expired".to_owned(),
            }
        );
        assert_eq!(
            binding_of(leaf(3, "", None), &x509, &BTreeMap::new(), ME),
            SenderBinding::X509Unverified {
                certificate: "02".repeat(32),
                expired: false,
                problem: "no valid path to a configured anchor: no path".to_owned(),
            }
        );
    }

    /// Each binding's JSON form, written by hand, decodes to the value and
    /// encodes back to the same bytes: the journal keeps it in this form.
    #[test]
    fn bindings_round_trip_in_their_json_form() {
        let cases = [
            (r#"{"kind":"basic"}"#, SenderBinding::Basic),
            (
                r#"{"kind":"didWebvh","scid":"QmA","did":"did:webvh:QmA:a.example"}"#,
                SenderBinding::DidWebvh {
                    scid: "QmA".to_owned(),
                    did: Some("did:webvh:QmA:a.example".to_owned()),
                },
            ),
            (
                r#"{"kind":"didWebvhChanged","scid":"QmB","pinned":"QmA"}"#,
                SenderBinding::DidWebvhChanged {
                    scid: Some("QmB".to_owned()),
                    pinned: "QmA".to_owned(),
                },
            ),
            (
                r#"{"kind":"didWebvhChanged","pinned":"QmA"}"#,
                SenderBinding::DidWebvhChanged {
                    scid: None,
                    pinned: "QmA".to_owned(),
                },
            ),
            (
                r#"{"kind":"x509","certificate":"00ff"}"#,
                SenderBinding::X509 {
                    certificate: "00ff".to_owned(),
                },
            ),
            (
                r#"{"kind":"x509Unverified","certificate":"00ff","expired":true,"problem":"p"}"#,
                SenderBinding::X509Unverified {
                    certificate: "00ff".to_owned(),
                    expired: true,
                    problem: "p".to_owned(),
                },
            ),
        ];
        for (json, binding) in cases {
            let decoded: SenderBinding = serde_json::from_str(json).unwrap();
            assert_eq!(decoded, binding, "{json}");
            assert_eq!(serde_json::to_string(&decoded).unwrap(), json);
        }
        assert!(serde_json::from_str::<SenderBinding>(r#"{"kind":"pgp"}"#).is_err());
    }
}
