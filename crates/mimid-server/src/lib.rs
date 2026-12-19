//! The library behind the `mimid` binary: the MIMI provider server of the
//! mimid reference implementation.
//!
//! One server plays both MIMI roles at once: hub for the rooms this provider
//! hosts and follower for rooms hosted elsewhere (decision mimid-1wgh.15).
//! Local users' agents reach it over the live stream ([`stream`];
//! decision mimid-1wgh.177), the only protocol between agent and server.
//! The binary is a thin wrapper; the modules live here so integration
//! tests can use them.
//!
//! # Limitations
//!
//! - Provider authentication ([`provider_auth`]) runs on every `/v1/`
//!   request in the `mimid` binary. In order, the mechanisms are RFC 9421
//!   request signatures with Ed25519 keys configured per peer
//!   ([`provider_auth::Mechanism::TrustList`]), the same signatures with
//!   keys published at `<selector>._mimi.<domain>`
//!   ([`provider_auth::Mechanism::DnsKey`]), a client certificate checked
//!   against DNSSEC-secure TLSA records at `_mimi._client.<domain>`
//!   ([`provider_auth::Mechanism::Dane`]), and a client certificate whose
//!   RFC 5280 path validates to configured anchors and whose DNS-ID
//!   matches the `From` domain ([`provider_auth::Mechanism::Pkix`];
//!   mimid-75nk; decision mimid-1wgh.17 reversed). `enforce` is the
//!   default; a peer in `observe` mode is let through unauthenticated,
//!   and a router mounted without [`provider_auth::check`] has no
//!   provider authentication.
//! - Both halves of the mutually authenticated TLS protocol-07 §4.1
//!   requires are implemented (mimid-75nk.4, .5, .6) and exercised
//!   between two mimid binaries; outbound PKIX has also run against a
//!   local instance of another implementation. Inbound PKIX from another
//!   implementation and DANE through real DNSSEC have not run
//!   (bead mimid-6x2f), so mimid does not claim conformance to §4.1.
//!   With BasicCredential, a provider can still claim any identity for
//!   its own users.
//! - Peer providers are found through the configured peer map, not DNS.
//! - The listener speaks plain HTTP unless `[tls]` is configured, when it
//!   serves HTTPS and asks for client certificates ([`tls`]).
//! - keyMaterial for users of this provider is served from the KeyPackages
//!   they upload, with implicit consent ([`follower::key_packages`];
//!   decision mimid-1wgh.7.9), and limited per (From domain, target user)
//!   and per From domain (bead mimid-7yn7.10). The hub proxies keyMaterial
//!   for users of other providers. reportAbuse checks `canReportAbuse`, validates
//!   franks, counts unfranked messages (mimid's own `abuse_extensions`
//!   component 0xF020, INVENTED, NOT FROM SPEC; decision mimid-1wgh.60) as
//!   unverified and logs the outcome; no action follows (decision
//!   mimid-1wgh.21). A user sends one with the live stream's `ReportAbuse`,
//!   an operation draft-atwood-jmap-chat-mimi-00 does not define
//!   (INVENTED, NOT FROM SPEC; decision mimid-1wgh.58).
//! - [`peer`] sends `/notify` requests to configured peers, and
//!   [`hub::fanout`] delivers the outbox through it, at least once, so
//!   followers must deduplicate ([`follower`] does, decision
//!   mimid-1wgh.7.3). A peer that stays away longer than the message
//!   retention loses what was queued for it, which the message sweep
//!   drops ([`retention`]); each peer's queue is capped by its share of
//!   the free disk space, which the server reads with `statvfs` on the
//!   database's directory, and past it fanout is kept only for catch-up
//!   (bead mimid-hehk.303).
//! - Attachments (bead mimid-1wgh.14): the server stores encrypted blobs
//!   and serves them at an unauthenticated asset URL, and fetches a
//!   room's attachments for its members through the room's hub
//!   ([`stream::blobs`]). The blobs are files in a `blobs` directory
//!   beside the database, not rows in it (bead mimid-1wgh.14.8). Every
//!   blob is deleted a fixed lifetime after
//!   upload (30 days by default, `blob_lifetime_secs`; decision
//!   mimid-1wgh.67), whether or not a message still names it, and the
//!   sending agent sets the ExternalPart's `expires` from the
//!   `assetLifetime` in the provider's hello, or to 0 if it states none
//!   (mimi-content-10 §4.5; `mimid-agent-core`'s
//!   `ProviderHandle::upload_attachment`). room-policy-04's
//!   `asset_policy` is not
//!   consulted ([`hub::assets`]). Each account's blob byte quota is the
//!   smaller of its configured ceiling (512 MiB by default) and its
//!   share of the free disk space, free octets divided by the number of
//!   accounts, which the blob sweep rechecks (bead mimid-hehk.306); the
//!   count quota stays 4096.
//! - The follower runs no MLS Observer: it checks decoding and envelope
//!   consistency only (decision mimid-1wgh.7.2). Its other limitations are
//!   listed in [`follower`].
//! - The hub's signing and franking keys are stored unencrypted in the
//!   database, created readable by its owner only (mode 0600). One others
//!   can access is refused unless the operator allows it, and one its
//!   group can access is opened with a warning (see [`store`]).
//! - Every client of a user carries the same BasicCredential identity, the
//!   user URI (decision mimid-1wgh.6.1). Stock mls-rs clients reject two
//!   leaves with the same identity, so a user with two devices cannot share
//!   a group with mls-rs-based members.
//! - draft-atwood-mls-didwebvh-credential-01 (bead mimid-1wgh.4.81.18): the
//!   hub enforces the draft's group rules in every hosted room under the
//!   code points of `[did_webvh]` (default -01's interim private-use
//!   0xF013 for both the credential type and the component), and
//!   KeyPackage upload accepts a `did_webvh` KeyPackage whose
//!   log names the uploading user. The record is an `app_data_dictionary`
//!   component changed by AppDataUpdate (-01 §The Heads Component), so the
//!   hub refuses every
//!   GroupContextExtensions proposal (decision mimid-1wgh.6.2) and room
//!   policy needs no capability for the record. A `did_webvh` leaf is
//!   taken to belong to the one `mimi:` URI its log lists in `alsoKnownAs`
//!   (decision mimid-1wgh.4.81.21, INVENTED, NOT FROM SPEC), and room
//!   policy judges it by that URI. A Remove the rules require of a Commit
//!   (a revoked device) needs no capability (-01 §Revoking a Device;
//!   decisions mimid-1wgh.4.81.26, mimid-1wgh.4.81.31). A keyMaterial
//!   request that requires `did_webvh` is served only KeyPackages that list
//!   the record component (-01 §The Heads Component, a SHOULD; decision
//!   mimid-1wgh.4.81.36). keyMaterial requests still carry a
//!   BasicCredential for the requester. The hub
//!   cannot itself bring a newer log to a room (draft §Withheld or Stale
//!   Logs).
//! - Room policy ([`hub::policy`]):
//!   - A room without a `base_room_policy` is an open room, in which every
//!     participant holds every capability (decision mimid-1wgh.52). The
//!     hub hosts a new one only if its operator sets `require_room_policy
//!     = false` (bead mimid-jf20); a peer cannot make it host one, since
//!     only local Room/create and the local control route create rooms,
//!     and no Commit can remove a room's `base_room_policy`. Rooms stored
//!     before the setting was turned on stay open rooms (logged at start
//!     as `open_room_kept`). Rooms other providers host follow their
//!     hub's policy: the follower relays them whatever they carry, and a
//!     local user may join a policy-less room hosted elsewhere.
//!   - The hub supplies no claims from the requester's credential, of
//!     any type, so preauthorization matches only `preauth_list` entries
//!     with an empty `claimset` (room-policy-04 §4; decision
//!     mimid-1wgh.3.47).
//!   - Join codes are not supported: `canUseJoinCode` never authorizes
//!     anything, and a GroupInfo request with a joining code is refused
//!     (decision mimid-1wgh.6.13).
//!   - `room_uri` in `room_metadata` must be the room's ID, byte for
//!     byte without normalization, in the `room_metadata` a room
//!     is created with and in every update; anything else, empty
//!     included, is refused, so `room_metadata` cannot be removed. This
//!     goes beyond protocol-07 §7.6 as written (decision mimid-1wgh.351;
//!     wg question mimi-protocol#225). AppDataUpdates to the
//!     room-policy §6 and §7
//!     components are refused as unknown to the hub (decision
//!     mimid-1wgh.6.53).
//!   - The room-policy-04 §5 rules of a fixed-membership room are enforced
//!     as decision mimid-1wgh.89 reads them (replacing mimid-1wgh.3.50):
//!     "ordinary users" is every user, and its participants are those its
//!     creator's first Commits name. "Only a single fixed-membership room
//!     can exist for any unique set of participants" is checked among the
//!     rooms this hub hosts only. `pseudonyms_allowed` is not checked:
//!     BasicCredential has no notion of a pseudonym.
//!   - The room-policy-04 §5 rules of a parent-dependent room are
//!     enforced over the parent this hub hosts, since §5 puts the two on
//!     one hub: such a room is hosted only if its `parent_room` is a room
//!     here and its participants are a subset of the parent's, and a
//!     Commit that would take them outside the parent's is refused
//!     (decision mimid-1wgh.110, which reads §5's "strict subset" as a
//!     subset). When a user leaves the parent, the hub proposes their
//!     removal from each parent-dependent room of it; it cannot remove
//!     them, not being an MLS member, so they are in the room until a
//!     member of it next commits (decision mimid-1wgh.111).
//!   - `canDestroyRoom` is not enforced: the hub offers no way to destroy a
//!     room.
//!   - The hub is a hosted room's only MLS external sender (decision
//!     mimid-1wgh.4.21). Its external proposals are accepted only as a
//!     Remove or a `participant_list` update, which it sends for operator
//!     remove and ban (decision mimid-1wgh.6.46 as amended 2026-11-15; an
//!     operator power outside the drafts); any other is refused.
//!   - A new-member (external) proposal can only add a client of a user
//!     already in the participant list (`canAddOwnClient`);
//!     preauthorization is consulted only for external Commits (decision
//!     mimid-1wgh.6.46).
//!   - An AppDataUpdate `remove` of a hub-tracked component is refused, and
//!     so is any AppDataUpdate of `franking_agent`, which must stay the
//!     hub's key (decisions mimid-1wgh.6.3, mimid-1wgh.6.42).
//!   - A `base_room_policy` update needs `canChangeRoomMembershipStyle`
//!     whatever fields it changes (decision mimid-1wgh.6.43).

#![forbid(unsafe_code)]

pub mod admin;
pub mod admission;
pub mod budget;
pub mod client_idle;
pub mod config;
pub mod connections;
pub mod directory;
pub mod fanout_sequence;
pub mod follower;
pub mod http;
pub mod httpsig;
pub mod hub;
pub mod limits;
pub mod local;
pub mod metrics;
pub mod net;
pub mod peer;
pub mod peer_clock;
pub mod peer_posture;
pub mod provider_auth;
pub mod retention;
pub mod retry_hint;
pub mod store;
pub mod stream;
pub mod tls;
