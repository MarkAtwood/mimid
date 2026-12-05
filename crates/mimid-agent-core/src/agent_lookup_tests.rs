//! A look-up's checks on a hostile or broken hub (docs/design/room-catalogue.md
//! §8 "Agent and protocol"; bead mimid-7n7n.41.5): the GroupInfoResponse
//! answering [`super::Agent::room_details`] is built here as a hub would
//! build it (protocol-07 §5.6), from a real group, and then broken one
//! way at a time.
//!
//! Oracle: the room's state is what the test put in the group (its name,
//! `discoverable`, the default roles, one participant, one leaf); each
//! broken answer must be refused, and no refusal may pass for details.

use std::collections::BTreeMap;

use mimi_mls::label::{HpkePrivateKey, SignatureKeyPair};
use mimi_mls::member::{ExternalSender, Member};
use mimi_mls::tls_codec::{Deserialize, Serialize, VLBytes};
use mimi_mls::wire::{CipherSuite, GroupInfo, HPKEPublicKey, RatchetTreeOption};
use mimi_mls::{Identity, Store};
use mimi_protocol::component_id::{PARTICIPANT_LIST, ROOM_METADATA};
use mimi_protocol::components::apply_commit_op;
use mimi_protocol::{
    GroupInfoCode, GroupInfoRatchetTreeTbe, GroupInfoResponse, GroupInfoResponseTbs, Protocol,
    RoomMetaData, Utf8String, encrypt_group_info,
};
use mimi_room_policy::component_id::{BASE_ROOM_POLICY, ROLES_LIST};

use super::{
    ADMIN_ROLE, AgentError, GROUP_INFO_HEADER, HostOptions, add_component_id, base_policy,
    default_roles, encode, participant_list, room_metadata,
};
use crate::lookup::{
    FetchFailure, MAX_LOOKUP_COMPONENT_LEN, Opened, RoomRefusal, details_of, open_response, refusal,
};

const ROOM: &str = "mimi://a.example/r/lookup";

/// A change to a room's components, by component id.
type Change<'a> = &'a dyn Fn(&mut BTreeMap<u16, Vec<u8>>);
const ALICE: &str = "mimi://a.example/u/alice";

/// The hub's ExternalSender (RFC 9420 §12.1.8.1) for `key`.
fn hub_sender(key: &SignatureKeyPair) -> ExternalSender {
    ExternalSender {
        signature_key: key.verification_key().to_vec(),
        identity: b"a.example".to_vec(),
    }
}

/// The components of a room alice made: `room_metadata` naming it
/// "Lookup", `discoverable` true, the default roles, alice the admin;
/// then `change` applied to them.
fn components(change: impl FnOnce(&mut BTreeMap<u16, Vec<u8>>)) -> Vec<(u16, Vec<u8>)> {
    let mut options = HostOptions::named("Lookup");
    options.discoverable = true;
    let mut map = BTreeMap::new();
    map.insert(
        PARTICIPANT_LIST,
        participant_list(ALICE, ADMIN_ROLE).unwrap(),
    );
    map.insert(ROOM_METADATA, room_metadata(ROOM, "Lookup").unwrap());
    map.insert(ROLES_LIST, encode(&default_roles()).unwrap());
    map.insert(
        BASE_ROOM_POLICY,
        encode(&base_policy(&options).unwrap()).unwrap(),
    );
    change(&mut map);
    let mut list = vec![0x00];
    for id in map.keys() {
        list = add_component_id(&list, *id).unwrap();
    }
    std::iter::once((0x0001, list)).chain(map).collect()
}

/// A group alice made with `components` and the hub `hub` as its
/// external sender, after one Commit: its GroupInfo (an MLSMessage), its
/// tree, and the tree of the epoch before.
struct Group {
    group_info: Vec<u8>,
    tree: Vec<u8>,
    old_tree: Vec<u8>,
}

fn group(hub: &SignatureKeyPair, components: &[(u16, Vec<u8>)]) -> Group {
    let identity = Identity::generate(ALICE.as_bytes(), Store::open_in_memory().unwrap()).unwrap();
    let mut member = Member::create(&identity, b"lookup group", &[hub_sender(hub)], components)
        .expect("the group");
    let old_tree = member.ratchet_tree().unwrap();
    let bundle = member
        .commit(&identity, &[], &[], &[], apply_commit_op)
        .expect("a Commit");
    member.merge_pending_commit(&identity).unwrap();
    Group {
        group_info: bundle.group_info,
        tree: member.ratchet_tree().unwrap(),
        old_tree,
    }
}

/// What the hub sends, and the key it is encrypted to.
struct Answer {
    hpke_key: HpkePrivateKey,
    response: Vec<u8>,
}

/// How the answer is built: each field one way the hub can lie.
struct Build<'a> {
    /// The GroupInfo, an MLSMessage.
    group_info: &'a [u8],
    /// The full tree, or `None` for `distributionService`.
    tree: Option<&'a [u8]>,
    /// The room the response and its encryption name.
    room_id: &'a str,
    /// The key that signs the response, whose ExternalSender it carries.
    signer: &'a SignatureKeyPair,
}

fn answer(build: &Build<'_>) -> Answer {
    let (hpke_key, hpke_public) = HpkePrivateKey::generate().unwrap();
    let group_info = build.group_info.strip_prefix(&GROUP_INFO_HEADER).unwrap();
    let tbe = GroupInfoRatchetTreeTbe {
        group_info: GroupInfo::tls_deserialize_exact(group_info).unwrap(),
        ratchet_tree_option: match build.tree {
            Some(tree) => RatchetTreeOption::full(tree).unwrap(),
            None => RatchetTreeOption::distribution_service(),
        },
        pending_proposals: Vec::new(),
    };
    let public = HPKEPublicKey::tls_deserialize_exact(
        VLBytes::new(hpke_public).tls_serialize_detached().unwrap(),
    )
    .unwrap();
    let encrypted = encrypt_group_info(&public, build.room_id.as_bytes(), &tbe).unwrap();
    let sender = hub_sender(build.signer);
    let sender = [
        VLBytes::new(sender.signature_key)
            .tls_serialize_detached()
            .unwrap(),
        vec![0x00, 0x01], // CredentialType basic
        VLBytes::new(sender.identity)
            .tls_serialize_detached()
            .unwrap(),
    ]
    .concat();
    let success = GroupInfoResponseTbs {
        protocol: Protocol::Mls10,
        room_id: build.room_id.as_bytes().to_vec(),
        cipher_suite: CipherSuite::tls_deserialize_exact([0x00, 0x01]).unwrap(),
        hub_sender: mimi_mls::wire::ExternalSender::tls_deserialize_exact(sender).unwrap(),
        encrypted_groupinfo_and_tree: encrypted,
    }
    .sign(build.signer)
    .unwrap();
    Answer {
        hpke_key,
        response: GroupInfoResponse::Success(success)
            .tls_serialize_detached()
            .unwrap(),
    }
}

/// The answer opened and read, as `Agent::room_details` does.
fn look_up(answer: &Answer) -> Result<crate::lookup::RoomDetails, AgentError> {
    let opened: Opened = open_response(ROOM, &answer.hpke_key, &answer.response)
        .map_err(FetchFailure::into_error)?;
    details_of(ROOM, &opened)
}

fn malformed(result: Result<crate::lookup::RoomDetails, AgentError>, what: &str) -> String {
    match result {
        Err(AgentError::Malformed { detail, .. }) => detail,
        other => panic!("{what}: {other:?}"),
    }
}

/// An honest hub: the details are what alice put in the room.
#[test]
fn an_honest_answer_gives_the_room_as_made() {
    let hub = SignatureKeyPair::generate().unwrap();
    let g = group(&hub, &components(|_| {}));
    let details = look_up(&answer(&Build {
        group_info: &g.group_info,
        tree: Some(&g.tree),
        room_id: ROOM,
        signer: &hub,
    }))
    .expect("the details");
    assert_eq!(details.room, ROOM);
    assert_eq!(details.epoch, 1, "after the one Commit");
    let metadata = details.room_metadata.expect("room_metadata");
    assert_eq!(metadata.room_name.as_str(), "Lookup");
    assert_eq!(metadata.room_uri.as_str(), ROOM);
    assert!(bool::from(
        details.base_room_policy.expect("policy").discoverable
    ));
    assert_eq!(details.roles_list, Some(default_roles()));
    assert_eq!(details.users, 1, "alice");
    assert_eq!(details.leaves, 1, "alice's one client");
}

/// The response is for another room; its signature is broken; it is
/// signed by a hub that is not the room's external sender; it is not a
/// GroupInfoResponse at all.
#[test]
fn a_response_that_fails_its_own_checks_is_refused() {
    let hub = SignatureKeyPair::generate().unwrap();
    let g = group(&hub, &components(|_| {}));
    let honest = Build {
        group_info: &g.group_info,
        tree: Some(&g.tree),
        room_id: ROOM,
        signer: &hub,
    };

    let other = answer(&Build {
        room_id: "mimi://a.example/r/other",
        ..honest
    });
    let detail = malformed(look_up(&other), "another room");
    assert!(detail.contains("another room"), "{detail}");

    let mut forged = answer(&honest);
    *forged.response.last_mut().unwrap() ^= 0x01;
    assert!(matches!(
        open_response(ROOM, &forged.hpke_key, &forged.response),
        Err(FetchFailure::Invalid(AgentError::Encoding { .. }))
    ));

    let stranger = SignatureKeyPair::generate().unwrap();
    let detail = malformed(
        look_up(&answer(&Build {
            signer: &stranger,
            ..honest
        })),
        "a stranger hub",
    );
    assert!(detail.contains("external sender"), "{detail}");

    let garbage = answer(&honest);
    assert!(matches!(
        open_response(ROOM, &garbage.hpke_key, &[0x00, 0x01, 0x00]),
        Err(FetchFailure::Undecodable(_))
    ));
    // Encrypted to another key.
    let (other_key, _) = HpkePrivateKey::generate().unwrap();
    assert!(matches!(
        open_response(ROOM, &other_key, &garbage.response),
        Err(FetchFailure::Invalid(_))
    ));
}

/// RFC 9420 §12.4.3.1: a GroupInfo whose signature is broken, and a tree
/// whose hash is not the GroupContext's (the tree of the epoch before),
/// are refused before anything is read; so is an answer without the full
/// tree, which leaves nothing to verify against.
#[test]
fn a_group_info_that_does_not_verify_against_its_tree_is_refused() {
    let hub = SignatureKeyPair::generate().unwrap();
    let g = group(&hub, &components(|_| {}));
    let mut forged = g.group_info.clone();
    *forged.last_mut().unwrap() ^= 0x01;
    for (what, build) in [
        (
            "a forged GroupInfo",
            Build {
                group_info: &forged,
                tree: Some(&g.tree),
                room_id: ROOM,
                signer: &hub,
            },
        ),
        (
            "the tree of epoch 0",
            Build {
                group_info: &g.group_info,
                tree: Some(&g.old_tree),
                room_id: ROOM,
                signer: &hub,
            },
        ),
    ] {
        assert!(
            matches!(look_up(&answer(&build)), Err(AgentError::Mls { .. })),
            "{what}"
        );
    }
    let detail = malformed(
        look_up(&answer(&Build {
            group_info: &g.group_info,
            tree: None,
            room_id: ROOM,
            signer: &hub,
        })),
        "no tree",
    );
    assert!(detail.contains("full ratchet tree"), "{detail}");
}

/// `room_metadata` of exactly `len` octets, its name padded to fit.
fn metadata_of_len(len: usize) -> Vec<u8> {
    let of = |n: usize| {
        encode(&RoomMetaData {
            room_name: Utf8String::new("n".repeat(n)).unwrap(),
            ..RoomMetaData::tls_deserialize_exact(room_metadata(ROOM, "").unwrap()).unwrap()
        })
        .unwrap()
    };
    let n = len - of(len / 2).len() + len / 2;
    let data = of(n);
    assert_eq!(data.len(), len);
    data
}

/// Each component is read up to [`MAX_LOOKUP_COMPONENT_LEN`] octets: at
/// the limit it is read, one past it the look-up fails. A component that
/// does not decode, or trails bytes, fails it; so does a `room_metadata`
/// naming another room. Fail closed: no partial details.
#[test]
fn components_past_their_limit_or_malformed_fail_the_look_up() {
    let hub = SignatureKeyPair::generate().unwrap();
    let look = |change: Change<'_>| {
        let g = group(&hub, &components(change));
        look_up(&answer(&Build {
            group_info: &g.group_info,
            tree: Some(&g.tree),
            room_id: ROOM,
            signer: &hub,
        }))
    };

    let at = look(&|map| {
        map.insert(ROOM_METADATA, metadata_of_len(MAX_LOOKUP_COMPONENT_LEN));
    })
    .expect("at the limit");
    assert_eq!(
        encode(&at.room_metadata.expect("room_metadata"))
            .unwrap()
            .len(),
        MAX_LOOKUP_COMPONENT_LEN,
        "read whole"
    );

    for id in [
        ROOM_METADATA,
        BASE_ROOM_POLICY,
        ROLES_LIST,
        PARTICIPANT_LIST,
    ] {
        let detail = malformed(
            look(&|map| {
                map.insert(id, vec![0x00; MAX_LOOKUP_COMPONENT_LEN + 1]);
            }),
            "past the limit",
        );
        assert!(detail.contains("more than"), "{id:#06x}: {detail}");

        let detail = malformed(
            look(&|map| {
                map.insert(id, vec![0xff]);
            }),
            "malformed",
        );
        assert!(detail.contains("component"), "{id:#06x}: {detail}");

        let detail = malformed(
            look(&|map| {
                let mut data = map[&id].clone();
                data.push(0x00);
                map.insert(id, data);
            }),
            "trailing",
        );
        assert!(detail.contains("component"), "{id:#06x}: {detail}");
    }

    let detail = malformed(
        look(&|map| {
            map.insert(
                ROOM_METADATA,
                room_metadata("mimi://a.example/r/elsewhere", "x").unwrap(),
            );
        }),
        "another room_uri",
    );
    assert!(detail.contains("another room"), "{detail}");
}

/// The hub's refusals, and the provider's, as a look-up records them
/// (decision mimid-1wgh.337); anything else is no refusal.
#[test]
fn refusals_are_told_apart_from_failures() {
    let (key, _) = HpkePrivateKey::generate().unwrap();
    let refused = |code: GroupInfoCode| {
        let response = match code {
            GroupInfoCode::NotAuthorized => GroupInfoResponse::NotAuthorized {
                protocol: Protocol::Mls10,
                room_id: ROOM.as_bytes().to_vec(),
            },
            _ => GroupInfoResponse::NoSuchRoom {
                protocol: Protocol::Mls10,
                room_id: ROOM.as_bytes().to_vec(),
            },
        };
        let failure = open_response(ROOM, &key, &response.tls_serialize_detached().unwrap())
            .expect_err("a refusal");
        refusal(&failure)
    };
    assert_eq!(
        refused(GroupInfoCode::NotAuthorized),
        Some(RoomRefusal::NotAuthorized)
    );
    assert_eq!(
        refused(GroupInfoCode::NoSuchRoom),
        Some(RoomRefusal::NoSuchRoom)
    );
    let method = |kind: &str, description: &str| {
        refusal(&FetchFailure::Provider(AgentError::Method {
            method: "GroupInfo/fetch".to_owned(),
            kind: kind.to_owned(),
            description: description.to_owned(),
            retry_after: None,
        }))
    };
    assert_eq!(method("tooLarge", ""), Some(RoomRefusal::TooLarge));
    assert_eq!(
        method("invalidArguments", "no such room"),
        Some(RoomRefusal::NoSuchRoom)
    );
    assert_eq!(
        method(
            "invalidArguments",
            "the room's GroupInfo and ratchet tree are too large to send"
        ),
        Some(RoomRefusal::TooLarge)
    );
    assert_eq!(method("serverUnavailable", ""), None);
    assert_eq!(method("forbidden", ""), None);
    assert_eq!(
        refusal(&FetchFailure::Invalid(AgentError::Invalid("x".to_owned()))),
        None
    );
}
